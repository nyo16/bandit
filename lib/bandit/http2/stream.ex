defmodule Bandit.HTTP2.Stream do
  @moduledoc false
  # This module implements an HTTP/2 stream as described in RFC 9113, without concern for the higher-level
  # HTTP semantics described in RFC 9110. It is similar in spirit to `Bandit.HTTP1.Socket` for
  # HTTP/1, and indeed both implement the `Bandit.HTTPTransport` behaviour. An instance of this
  # struct is maintained as the state of a `Bandit.HTTP2.StreamProcess` process, and it moves an
  # HTTP/2 stream through its lifecycle by calling functions defined on this module. This state is
  # also tracked within the `Bandit.Adapter` instance that backs Bandit's Plug API.
  #
  # A note about naming:
  #
  # This module has several intended callers, and due to its nature as a coordinator, needs to be
  # careful about how it uses terms like 'read', 'send', 'receive', etc. To that end, there are
  # some conventions in place:
  #
  # * Functions on this module which are intended to be called internally by the containing
  #   `Bandit.HTTP2.Connection` to pass information received from the client (such as headers or
  #   request data) to this stream. These functions are named `deliver_*`, and are intended to be
  #   called by the connection process. As such, they take a `stream_handle()` argument, which
  #   corresponds either to a pid (in the case of an active stream), or the value `:closed` (in the
  #   case of a stream which has already completed processing)
  #
  # * Functions on this module which are intended to be called by the higher-level implementation
  #   that is processing this stream are implemented via the `Bandit.HTTPTransport` protocol
  #
  # * In order for this stream to receive information from the containing connection process, we
  #   use carefully crafted `receive` calls (we do this in a manner that is safe to do within a
  #   GenServer). This work is handled internally by a number of functions named `do_recv_*`, which
  #   generally present a blocking interface in order to align with the expectations of the
  #   `Plug.Conn.Adapter` behaviour.
  #
  # This module also uses exceptions by convention rather than error tuples since many
  # of these functions are called within `Plug.Conn.Adapter` calls, which makes it
  # difficult to properly unwind many error conditions back to a place where we can properly shut
  # down the stream by sending a RstStream frame to the client and terminating our process. The
  # pattern here is to raise exceptions, and have the `Bandit.HTTP2.StreamProcess`'s `terminate/2`
  # callback take care of calling back into us via the `reset_stream/2` and `close_connection/2`
  # functions here, with the luxury of a nicely unwound stack and a process that is guaranteed to
  # be terminated as soon as these functions are called

  require Logger

  defstruct connection_pid: nil,
            stream_id: nil,
            state: :idle,
            recv_window_size: 65_535,
            recv_window_target: 65_535,
            send_window_size: nil,
            sendfile_chunk_size: nil,
            bytes_remaining: nil,
            pending_headers: nil,
            initial_headers: nil,
            consumed_messages: 0,
            read_timeout: 15_000

  @typedoc "An HTTP/2 stream identifier"
  @type stream_id :: non_neg_integer()

  @typedoc "A handle to a stream, suitable for passing to the `deliver_*` functions on this module"
  @type stream_handle :: pid() | :closed

  @typedoc "An HTTP/2 stream state"
  @type state :: :idle | :open | :local_closed | :remote_closed | :closed

  @typedoc "The information necessary to communicate to/from a stream"
  @type t :: %__MODULE__{
          connection_pid: pid(),
          stream_id: non_neg_integer(),
          state: state(),
          recv_window_size: integer(),
          recv_window_target: pos_integer(),
          send_window_size: non_neg_integer(),
          sendfile_chunk_size: pos_integer(),
          bytes_remaining: non_neg_integer() | nil,
          pending_headers: nil | list(),
          initial_headers: nil | {Plug.Conn.headers(), boolean()},
          consumed_messages: non_neg_integer(),
          read_timeout: timeout()
        }

  def init(
        connection_pid,
        stream_id,
        initial_send_window_size,
        initial_recv_window_size,
        sendfile_chunk_size,
        initial_headers \\ nil
      ) do
    %__MODULE__{
      connection_pid: connection_pid,
      stream_id: stream_id,
      send_window_size: initial_send_window_size,
      recv_window_size: initial_recv_window_size,
      recv_window_target:
        Bandit.HTTP2.FlowControl.stream_recv_window_target(initial_recv_window_size),
      sendfile_chunk_size: sendfile_chunk_size,
      initial_headers: initial_headers
    }
  end

  # Collection API - Delivery
  #
  # These functions are intended to be called by the connection process which contains this
  # stream. All of these start with `deliver_`

  @spec deliver_headers(stream_handle(), Plug.Conn.headers(), boolean()) :: term()
  def deliver_headers(:closed, _headers, _end_stream), do: :ok

  def deliver_headers(pid, headers, end_stream),
    do: send(pid, {:bandit, {:headers, headers, end_stream}})

  @spec deliver_data(stream_handle(), iodata(), non_neg_integer(), boolean()) :: term()
  def deliver_data(:closed, _data, _padding, _end_stream), do: :ok

  def deliver_data(pid, data, padding, end_stream),
    do: send(pid, {:bandit, {:data, data, padding, end_stream}})

  @spec deliver_send_window_update(stream_handle(), non_neg_integer()) :: term()
  def deliver_send_window_update(:closed, _delta), do: :ok

  def deliver_send_window_update(pid, delta),
    do: send(pid, {:bandit, {:send_window_update, delta}})

  @spec deliver_rst_stream(stream_handle(), Bandit.HTTP2.Errors.error_code()) :: term()
  def deliver_rst_stream(:closed, _error_code), do: :ok
  def deliver_rst_stream(pid, error_code), do: send(pid, {:bandit, {:rst_stream, error_code}})

  defimpl Bandit.HTTPTransport do
    # How many messages we consume from the connection between reports back to it. See
    # `Bandit.HTTP2.Connection`'s `@max_queued_stream_messages`
    @consumed_messages_report_interval 16

    # RFC9113§8.2.2 - connection-specific header fields
    @connection_specific_headers ~w[connection keep-alive proxy-connection transfer-encoding upgrade]

    # Common valid lowercase HTTP/2 field names for O(1) validation without byte scanning.
    # Includes connection-specific names so their dedicated error message is preserved.
    @common_valid_h2_field_names ~w[
      accept accept-charset accept-encoding accept-language access-control-request-headers
      access-control-request-method authorization cache-control connection content-encoding
      content-language content-length content-type cookie dnt expect forwarded from host
      if-match if-modified-since if-none-match if-range if-unmodified-since keep-alive
      max-forwards origin pragma priority proxy-authorization proxy-connection range referer
      sec-ch-ua sec-ch-ua-mobile sec-ch-ua-platform sec-fetch-dest sec-fetch-mode
      sec-fetch-site sec-fetch-user te trailer transfer-encoding upgrade
      upgrade-insecure-requests user-agent via x-forwarded-for x-forwarded-host
      x-forwarded-port x-forwarded-proto x-request-id x-requested-with
    ]

    @standard_status_codes [
      100,
      101,
      102,
      103,
      200,
      201,
      202,
      203,
      204,
      205,
      206,
      207,
      208,
      226,
      300,
      301,
      302,
      303,
      304,
      305,
      306,
      307,
      308,
      400,
      401,
      402,
      403,
      404,
      405,
      406,
      407,
      408,
      409,
      410,
      411,
      412,
      413,
      414,
      415,
      416,
      417,
      418,
      421,
      422,
      423,
      424,
      425,
      426,
      428,
      429,
      431,
      451,
      500,
      501,
      502,
      503,
      504,
      505,
      506,
      507,
      508,
      510,
      511
    ]

    def peer_data(%@for{} = stream), do: call(stream, :peer_data, :infinity)

    def sock_data(%@for{} = stream), do: call(stream, :sock_data, :infinity)

    def ssl_data(%@for{} = stream), do: call(stream, :ssl_data, :infinity)

    def version(%@for{}), do: :"HTTP/2"

    def read_headers(%@for{state: :idle, initial_headers: {headers, end_stream}} = stream) do
      next_state = if end_stream, do: :remote_closed, else: :open
      process_read_headers(headers, %{stream | state: next_state, initial_headers: nil})
    end

    def read_headers(%@for{state: :idle} = stream) do
      case do_recv(stream, stream.read_timeout) do
        {:headers, headers, stream} ->
          process_read_headers(headers, stream)

        :timeout ->
          stream_error!("Timed out waiting for HEADER", stream)
      end
    end

    defp process_read_headers(headers, stream) do
      {method, scheme, authority, path, regular_headers} =
        parse_pseudo_headers!(headers, nil, nil, nil, nil, stream)

      {raw_host, raw_cl, cookie_count} =
        scan_regular_headers!(regular_headers, :none, :none, 0, stream)

      request_target = build_request_target!(method, scheme, authority, path, stream)
      valid_method!(method, stream)
      host_matches_authority!(raw_host, request_target, stream)
      content_length = resolve_content_length!(raw_cl, stream)

      final_headers =
        if cookie_count >= 2,
          do: combine_cookie_crumbs(regular_headers),
          else: regular_headers

      if stream.state in [:remote_closed, :closed] and content_length not in [nil, 0],
        do: stream_error!("Received END_STREAM with byte still pending", stream)

      stream =
        if content_length == nil,
          do: stream,
          else: %{stream | bytes_remaining: content_length}

      {:ok, method, request_target, final_headers, stream}
    end

    # RFC9113§8.3 / §8.3.1 - parse leading pseudo-headers in a single pass
    defp parse_pseudo_headers!(
           [{<<?:, _::binary>> = key, value} | rest],
           method,
           scheme,
           authority,
           path,
           stream
         ) do
      if not valid_field_value?(value) do
        stream_error!("Field value contains invalid characters (RFC9113§8.2.1)", stream)
      end

      case key do
        ":method" when is_nil(method) ->
          parse_pseudo_headers!(rest, value, scheme, authority, path, stream)

        ":method" ->
          stream_error!("Expected 1 :method headers", stream)

        ":scheme" when is_nil(scheme) ->
          parse_pseudo_headers!(rest, method, value, authority, path, stream)

        ":scheme" ->
          stream_error!("Expected 1 :scheme headers", stream)

        ":authority" when is_nil(authority) ->
          parse_pseudo_headers!(rest, method, scheme, value, path, stream)

        ":authority" ->
          stream_error!("Expected at most 1 :authority headers", stream)

        ":path" when is_nil(path) ->
          parse_pseudo_headers!(rest, method, scheme, authority, value, stream)

        ":path" ->
          stream_error!("Expected 1 :path headers", stream)

        _ ->
          stream_error!("Received invalid pseudo header", stream)
      end
    end

    defp parse_pseudo_headers!(regular_headers, method, scheme, authority, path, _stream) do
      {method, scheme, authority, path, regular_headers}
    end

    # Single pass over regular headers: checks no late pseudo-headers, field name validity,
    # field value validity, no hop-by-hop headers, valid TE, unique host & content-length,
    # and counts cookie headers for zero-copy fast path.
    defp scan_regular_headers!([], raw_host, raw_cl, cookie_count, _stream) do
      {raw_host, raw_cl, cookie_count}
    end

    defp scan_regular_headers!([{<<?:, _::binary>>, _value} | _rest], _h, _cl, _cc, stream) do
      stream_error!("Received pseudo headers after regular one", stream)
    end

    defp scan_regular_headers!([{key, value} | rest], raw_host, raw_cl, cookie_count, stream) do
      validate_h2_field_name!(key, rest, stream)

      if not valid_field_value?(value) do
        stream_error!("Field value contains invalid characters (RFC9113§8.2.1)", stream)
      end

      case key do
        k when k in @connection_specific_headers ->
          stream_error!("Received connection-specific header", stream)

        "te" ->
          validate_te_value!(value, stream)
          scan_regular_headers!(rest, raw_host, raw_cl, cookie_count, stream)

        "host" ->
          next_host = if raw_host == :none, do: {:one, value}, else: :dup
          scan_regular_headers!(rest, next_host, raw_cl, cookie_count, stream)

        "content-length" ->
          next_cl = if raw_cl == :none, do: {:one, value}, else: :dup
          scan_regular_headers!(rest, raw_host, next_cl, cookie_count, stream)

        "cookie" ->
          scan_regular_headers!(rest, raw_host, raw_cl, cookie_count + 1, stream)

        _ ->
          scan_regular_headers!(rest, raw_host, raw_cl, cookie_count, stream)
      end
    end

    defp validate_h2_field_name!(<<>>, rest, stream) do
      if Enum.any?(rest, fn {k, _} -> not lowercase?(k) end) do
        stream_error!("Received uppercase header", stream)
      else
        stream_error!("Received invalid header field name (RFC9113§8.2.1)", stream)
      end
    end

    defp validate_h2_field_name!(name, rest, stream) do
      if not valid_field_name_bytes?(name) do
        if not lowercase?(name) or Enum.any?(rest, fn {k, _} -> not lowercase?(k) end) do
          stream_error!("Received uppercase header", stream)
        else
          stream_error!("Received invalid header field name (RFC9113§8.2.1)", stream)
        end
      end
    end

    defp validate_te_value!("trailers", _stream), do: :ok

    defp validate_te_value!(value, stream) do
      invalid? =
        case Plug.Conn.Utils.list(value) do
          [] -> true
          members -> Enum.any?(members, &(not Bandit.Headers.ascii_iequal_lower?(&1, "trailers")))
        end

      if invalid?, do: stream_error!("Received invalid TE header", stream)
    end

    # RFC9113§8.5 - a CONNECT request has no :scheme or :path, and its :authority is the host and
    # port to connect to. This is the authority-form target of an HTTP/1 CONNECT (RFC9112§3.2.3)
    defp build_request_target!(nil, _scheme, _authority, _path, stream) do
      stream_error!("Expected 1 :method headers", stream)
    end

    defp build_request_target!("CONNECT", scheme, authority, path, stream) do
      if scheme != nil or path != nil,
        do: stream_error!("Received CONNECT with :scheme or :path (RFC9113§8.5)", stream)

      case parse_authority!(authority, stream) do
        {host, port} when is_integer(port) -> {nil, host, port, nil}
        _ -> stream_error!("Received CONNECT without a host and port (RFC9113§8.5)", stream)
      end
    end

    # RFC9113§8.3.1 - every other request has exactly one :scheme and one :path
    defp build_request_target!(_method, nil, _authority, _path, stream) do
      stream_error!("Expected 1 :scheme headers", stream)
    end

    defp build_request_target!(_method, _scheme, _authority, nil, stream) do
      stream_error!("Received empty :path", stream)
    end

    defp build_request_target!(_method, scheme, authority, path, stream) do
      {host, port} = parse_authority!(authority, stream)
      resolved_path = validate_path!(path, stream)
      {scheme, host, port, resolved_path}
    end

    defp parse_authority!(nil, _stream), do: {nil, nil}

    defp parse_authority!(authority, stream) do
      Bandit.Headers.parse_hostlike_header!(authority)
    rescue
      _error in Bandit.HTTPError -> stream_error!("Received invalid :authority", stream)
    end

    # RFC9113§8.3.1 - host and :authority must agree. An absent port only matches
    # another absent port; do not substitute the scheme's default.
    defp host_matches_authority!(:dup, _request_target, stream) do
      stream_error!("Expected at most 1 host headers", stream)
    end

    defp host_matches_authority!(:none, _request_target, _stream), do: :ok
    defp host_matches_authority!(_raw_host, {_scheme, nil, _port, _path}, _stream), do: :ok

    defp host_matches_authority!(
           {:one, host_header},
           {_scheme, authority_host, authority_port, _path},
           stream
         ) do
      {host, port} = Bandit.Headers.parse_hostlike_header!(host_header)

      if not ascii_iequal?(host, authority_host) or port != authority_port,
        do: stream_error!("Host header differs from :authority (RFC9113§8.3.1)", stream)
    rescue
      _error in Bandit.HTTPError -> stream_error!("Received invalid host header", stream)
    end

    defp ascii_iequal?(a, a), do: true
    defp ascii_iequal?(a, b) when byte_size(a) == byte_size(b), do: do_ascii_iequal?(a, b)
    defp ascii_iequal?(_a, _b), do: false

    defp do_ascii_iequal?(<<c, r1::binary>>, <<c, r2::binary>>), do: do_ascii_iequal?(r1, r2)

    defp do_ascii_iequal?(<<c1, r1::binary>>, <<c2, r2::binary>>)
         when (c1 >= ?A and c1 <= ?Z and c1 + 32 == c2) or
                (c2 >= ?A and c2 <= ?Z and c2 + 32 == c1),
         do: do_ascii_iequal?(r1, r2)

    defp do_ascii_iequal?(<<>>, <<>>), do: true
    defp do_ascii_iequal?(_, _), do: false

    # RFC9113§8.3.1 - path should be non-empty and absolute
    defp validate_path!("*", _stream), do: :*

    defp validate_path!("/" <> _ = path, stream) do
      if Bandit.Headers.request_line_component_valid?(path),
        do: path,
        else: stream_error!("Received invalid :path (RFC9113§8.3.1)", stream)
    end

    defp validate_path!(_path, stream), do: stream_error!("Path does not start with /", stream)

    # RFC9113§8.3.1 - method must be valid, and RFC9110§9.1 defines a method as a token
    defp valid_method!(method, _stream)
         when method in ~w[GET POST PUT DELETE PATCH HEAD OPTIONS CONNECT TRACE],
         do: :ok

    defp valid_method!(method, stream) do
      if not Bandit.Headers.token?(method),
        do: stream_error!("Received invalid :method (RFC9113§8.3.1)", stream)
    end

    # RFC9110§5.1 defines a field name as a non-empty token, and RFC9113§8.2.1 additionally
    # prohibits uppercase characters in HTTP/2 field names. Check uppercase first so that the
    # more specific existing diagnostic is preserved.
    defp headers_all_lowercase!(headers, stream) do
      cond do
        Enum.any?(headers, fn {key, _value} -> not lowercase?(key) end) ->
          stream_error!("Received uppercase header", stream)

        Enum.any?(headers, fn {key, _value} -> not valid_field_name?(key) end) ->
          stream_error!("Received invalid header field name (RFC9113§8.2.1)", stream)

        true ->
          :ok
      end
    end

    defp lowercase?(<<char, _rest::binary>>) when char >= ?A and char <= ?Z, do: false
    defp lowercase?(<<_char, rest::binary>>), do: lowercase?(rest)
    defp lowercase?(<<>>), do: true

    defp valid_field_name?(<<>>), do: false
    defp valid_field_name?(name), do: valid_field_name_bytes?(name)

    for name <- @common_valid_h2_field_names do
      defp valid_field_name_bytes?(unquote(name)), do: true
    end

    defp valid_field_name_bytes?(<<c1, c2, c3, c4, rest::binary>>)
         when (c1 in ?a..?z or c1 == ?-) and
                (c2 in ?a..?z or c2 == ?-) and
                (c3 in ?a..?z or c3 == ?-) and
                (c4 in ?a..?z or c4 == ?-),
         do: valid_field_name_bytes_rest?(rest)

    defp valid_field_name_bytes?(name), do: valid_field_name_bytes_rest?(name)

    defp valid_field_name_bytes_rest?(<<c1, c2, c3, c4, rest::binary>>)
         when (c1 in ?a..?z or c1 == ?-) and
                (c2 in ?a..?z or c2 == ?-) and
                (c3 in ?a..?z or c3 == ?-) and
                (c4 in ?a..?z or c4 == ?-),
         do: valid_field_name_bytes_rest?(rest)

    defp valid_field_name_bytes_rest?(<<char, rest::binary>>)
         when char in ?a..?z or char in ?0..?9 or char in ~c"!#$%&'*+-.^_`|~",
         do: valid_field_name_bytes_rest?(rest)

    defp valid_field_name_bytes_rest?(<<>>), do: true
    defp valid_field_name_bytes_rest?(<<_, _::binary>>), do: false

    # RFC9113§8.2.2 - no hop-by-hop headers (used by trailer validation)
    defp no_connection_headers!(headers, stream) do
      if Enum.any?(headers, fn {key, _value} -> key in @connection_specific_headers end),
        do: stream_error!("Received connection-specific header", stream)
    end

    # RFC9113§8.2.2 - TE header may be present if it contains exactly 'trailers' (used by trailers)
    defp valid_te_header!(headers, stream) do
      Enum.each(headers, fn
        {"te", value} -> validate_te_value!(value, stream)
        _ -> :ok
      end)
    end

    # RFC9113§8.2.1 - field values containing CR, LF, or NUL characters, or beginning or
    # ending with SP or HTAB, are malformed.
    defp valid_field_values!(headers, stream) do
      if Enum.any?(headers, fn {_key, value} -> not valid_field_value?(value) end),
        do: stream_error!("Field value contains invalid characters (RFC9113§8.2.1)", stream)
    end

    defp valid_field_value?(<<>>), do: true
    defp valid_field_value?(<<c, _::binary>>) when c == 0x20 or c == 0x09, do: false

    defp valid_field_value?(value) do
      skip = byte_size(value) - 1
      <<_::binary-size(^skip), last>> = value
      last != 0x20 and last != 0x09 and Bandit.Headers.field_value_valid?(value)
    end

    defp resolve_content_length!(:none, _stream), do: nil

    defp resolve_content_length!(:dup, stream),
      do: stream_error!("invalid content-length header (RFC9112§6.3)", stream)

    defp resolve_content_length!({:one, value}, stream) do
      case Bandit.Headers.parse_content_length(value) do
        {:ok, content_length} -> content_length
        {:error, reason} -> stream_error!(reason, stream)
      end
    end

    # RFC9113§8.2.3 - cookie headers may be split during transmission
    defp combine_cookie_crumbs(headers) do
      {crumbs, other_headers} = split_cookies(headers, [], [])

      case IO.iodata_to_binary(Enum.intersperse(:lists.reverse(crumbs), "; ")) do
        "" -> :lists.reverse(other_headers)
        combined_cookie -> [{"cookie", combined_cookie} | :lists.reverse(other_headers)]
      end
    end

    defp split_cookies([], crumbs, others), do: {crumbs, others}

    defp split_cookies([{"cookie", crumb} | rest], crumbs, others),
      do: split_cookies(rest, [crumb | crumbs], others)

    defp split_cookies([header | rest], crumbs, others),
      do: split_cookies(rest, crumbs, [header | others])

    # Batch up to 64 DATA frames in a proper reversed list before coalescing into a binary.
    # Single-frame bodies (<= 16KB) are zero-copy, multi-frame bodies pay a single linear copy
    # at the end, and 1-byte-frame floods stay bounded to O(bytes) memory.
    @max_data_batch 64

    def read_data(%@for{} = stream, opts) do
      max_bytes = opt(opts, :length, 8_000_000)
      timeout = opt(opts, :read_timeout, 15_000)

      deadline =
        if timeout == :infinity, do: :infinity, else: now() + timeout

      do_read_data(stream, max_bytes, timeout, deadline, [], 0)
    end

    defp opt([], _key, default), do: default
    defp opt(opts, key, default), do: Keyword.get(opts, key, default)

    # `deadline` bounds this whole read. Like the send-side deadlines, it is only pushed back in
    # proportion to the data the peer actually delivers, so that frames which deliver nothing
    # (WINDOW_UPDATE, empty SETTINGS, PING) or a mere trickle of data cannot keep the read going
    # forever. See `Bandit.HTTP2.FlowControl.extend_send_deadline/4`
    defp do_read_data(%@for{state: state} = stream, max_bytes, timeout, deadline, acc_rev, count)
         when state in [:open, :local_closed] do
      case do_recv(stream, remaining(deadline)) do
        {:headers, trailers, stream} ->
          # Log the count only. The fields are client-controlled and HPACK lets a few bytes on the
          # wire stand for a very large field section, so inspecting them costs far more than
          # the request that carries them (GHSA-j9wq-h5xx-5qx5)
          Logger.warning("Ignoring #{length(trailers)} trailer field(s)", domain: [:bandit])
          do_read_data(stream, max_bytes, timeout, deadline, acc_rev, count)

        {:data, data, stream} ->
          data_size = byte_size(data)

          {acc_rev, count} =
            if data_size == 0 do
              {acc_rev, count}
            else
              next_rev = [data | acc_rev]
              next_count = count + 1

              if next_count >= @max_data_batch do
                {[IO.iodata_to_binary(:lists.reverse(next_rev))], 1}
              else
                {next_rev, next_count}
              end
            end

          max_bytes = max_bytes - data_size

          deadline =
            if deadline == :infinity,
              do: :infinity,
              else:
                Bandit.HTTP2.FlowControl.extend_send_deadline(
                  deadline,
                  data_size,
                  now(),
                  timeout
                )

          # Stop as soon as `length` bytes have been read, as HTTP/1 does, instead of waiting for
          # more data until the read times out. A stream whose remote end has closed has nothing
          # left to wait for, so it falls through to the clause below and reports `:ok`.
          #
          # A body that is exactly `length` bytes long may still be missing its END_STREAM (an
          # empty DATA frame or a trailers HEADERS frame can carry it). If `content-length` tells
          # us the body is complete (`bytes_remaining == 0`), we wait for that END_STREAM, since a
          # compliant client sends it right away. Without a `content-length` we cannot know the
          # body is complete without waiting, and waiting is the bug this guards against, so we
          # return `:more` there, even if END_STREAM turns out to arrive in a separate frame.
          if max_bytes > 0 or
               (max_bytes == 0 and (stream.state == :remote_closed or stream.bytes_remaining == 0)) do
            do_read_data(stream, max_bytes, timeout, deadline, acc_rev, count)
          else
            {:more, finalize_data_frames(acc_rev), stream}
          end

        :timeout ->
          {:more, finalize_data_frames(acc_rev), stream}

        %@for{} = stream ->
          do_read_data(stream, max_bytes, timeout, deadline, acc_rev, count)
      end
    end

    defp do_read_data(
           %@for{state: :remote_closed} = stream,
           _max_bytes,
           _timeout,
           _deadline,
           acc_rev,
           _count
         ) do
      {:ok, finalize_data_frames(acc_rev), stream}
    end

    defp finalize_data_frames([]), do: <<>>
    defp finalize_data_frames([bin]), do: bin
    defp finalize_data_frames(acc_rev), do: IO.iodata_to_binary(:lists.reverse(acc_rev))

    defp now, do: :erlang.monotonic_time(:millisecond)

    defp remaining(:infinity), do: :infinity
    defp remaining(deadline), do: max(deadline - now(), 0)

    defp no_pseudo_headers!(headers, stream) do
      if Enum.any?(headers, fn {key, _value} -> String.starts_with?(key, ":") end),
        do: stream_error!("Received trailers with pseudo headers", stream)
    end

    defp validate_trailers!(_headers, false, stream) do
      stream_error!("Received trailers without END_STREAM", stream)
    end

    # RFC9113§8.1 - a trailer field section terminates the stream and is subject
    # to the same field-name and field-value requirements as other field sections
    defp validate_trailers!(headers, true, stream) do
      no_pseudo_headers!(headers, stream)
      headers_all_lowercase!(headers, stream)
      valid_trailer_field_names!(headers, stream)
      no_connection_headers!(headers, stream)
      valid_te_header!(headers, stream)
      valid_field_values!(headers, stream)
      valid_trailer_edge_whitespace!(headers, stream)
    end

    defp valid_trailer_field_names!(headers, stream) do
      if Enum.any?(headers, fn {key, _value} -> not valid_trailer_field_name?(key) end),
        do: stream_error!("Received invalid trailer field name (RFC9113§8.2.1)", stream)
    end

    defp valid_trailer_field_name?(<<>>), do: false
    defp valid_trailer_field_name?(name), do: valid_trailer_field_name_bytes?(name)

    defp valid_trailer_field_name_bytes?(<<char, rest::binary>>)
         when char in ?a..?z or char in ?0..?9 or char in ~c"!#$%&'*+-.^_`|~",
         do: valid_trailer_field_name_bytes?(rest)

    defp valid_trailer_field_name_bytes?(<<_char, _rest::binary>>), do: false
    defp valid_trailer_field_name_bytes?(<<>>), do: true

    defp valid_trailer_edge_whitespace!(headers, stream) do
      if Enum.any?(headers, fn
           {_key, <<>>} ->
             false

           {_key, value} ->
             :binary.first(value) in [0x09, 0x20] or :binary.last(value) in [0x09, 0x20]
         end),
         do: stream_error!("Field value contains invalid characters (RFC9113§8.2.1)", stream)
    end

    # The connection may be holding DATA back until we catch up on the messages it has sent us, so
    # before we block waiting on it we let it know what we have consumed
    defp do_recv(stream, timeout) do
      receive do
        {:bandit, message} -> do_recv_message(stream, message)
      after
        0 ->
          stream = report_consumed(stream)

          receive do
            {:bandit, message} -> do_recv_message(stream, message)
          after
            timeout -> :timeout
          end
      end
    end

    defp do_recv_message(%@for{state: :idle} = stream, message) do
      case message do
        {:headers, headers, end_stream} ->
          next_state = if end_stream, do: :remote_closed, else: :open
          count = stream.consumed_messages + 1

          stream =
            if count >= @consumed_messages_report_interval do
              do_send(stream, {:messages_consumed, count})
              %{stream | state: next_state, consumed_messages: 0}
            else
              %{stream | state: next_state, consumed_messages: count}
            end

          {:headers, headers, stream}

        {:data, _data, _padding, _end_stream} ->
          connection_error!("Received DATA in idle state")

        {:send_window_update, _delta} ->
          connection_error!("Received WINDOW_UPDATE in idle state")

        {:rst_stream, _error_code} ->
          connection_error!("Received RST_STREAM in idle state")
      end
    end

    defp do_recv_message(%@for{state: state} = stream, message)
         when state in [:open, :local_closed] do
      case message do
        {:headers, headers, end_stream} ->
          validate_trailers!(headers, end_stream, stream)

          {:headers, headers,
           stream |> consumed() |> do_recv_headers() |> do_recv_end_stream(end_stream)}

        {:data, data, padding, end_stream} ->
          {:data, data,
           stream
           |> consumed()
           |> do_recv_data(data, padding, end_stream)
           |> do_recv_end_stream(end_stream)}

        {:send_window_update, delta} ->
          stream |> consumed() |> do_recv_send_window_update(delta)

        {:rst_stream, error_code} ->
          do_recv_rst_stream!(stream, error_code)
      end
    end

    defp do_recv_headers(%@for{state: :idle} = stream), do: %{stream | state: :open}
    defp do_recv_headers(stream), do: stream

    # Padding counts toward flow control, so it is given back to the peer along with the data
    defp do_recv_data(stream, data, padding, end_stream) do
      {new_window, increment} =
        Bandit.HTTP2.FlowControl.compute_recv_window(
          stream.recv_window_size,
          byte_size(data) + padding,
          stream.recv_window_target
        )

      if increment > 0 && !end_stream, do: do_send(stream, {:send_recv_window_update, increment})

      bytes_remaining =
        case stream.bytes_remaining do
          nil -> nil
          bytes_remaining -> bytes_remaining - byte_size(data)
        end

      %{stream | recv_window_size: new_window, bytes_remaining: bytes_remaining}
    end

    # Lets the connection know (every so often) how many of its messages we have consumed
    defp consumed(stream) do
      stream = %{stream | consumed_messages: stream.consumed_messages + 1}

      if stream.consumed_messages >= @consumed_messages_report_interval,
        do: report_consumed(stream),
        else: stream
    end

    defp report_consumed(%@for{consumed_messages: 0} = stream), do: stream

    defp report_consumed(stream) do
      do_send(stream, {:messages_consumed, stream.consumed_messages})
      %{stream | consumed_messages: 0}
    end

    defp do_recv_end_stream(stream, false), do: stream

    defp do_recv_end_stream(stream, true) do
      next_state =
        case stream.state do
          :open -> :remote_closed
          :local_closed -> :closed
        end

      if stream.bytes_remaining not in [nil, 0],
        do: stream_error!("Received END_STREAM with byte still pending", stream)

      %{stream | state: next_state}
    end

    defp do_recv_send_window_update(stream, delta) do
      case Bandit.HTTP2.FlowControl.update_send_window(stream.send_window_size, delta) do
        {:ok, new_window} ->
          %{stream | send_window_size: new_window}

        {:error, reason} ->
          stream_error!(reason, stream, Bandit.HTTP2.Errors.flow_control_error())
      end
    end

    @spec do_recv_rst_stream!(term(), term()) :: no_return()
    defp do_recv_rst_stream!(_stream, error_code) do
      case Bandit.HTTP2.Errors.to_reason(error_code) do
        reason when reason in [:no_error, :cancel] ->
          raise(Bandit.TransportError, message: "Client reset stream normally", error: :closed)

        reason ->
          raise(Bandit.TransportError,
            message: "Received RST_STREAM from client: #{reason} (#{error_code})",
            error: reason
          )
      end
    end

    # Stream API - Sending

    for code <- @standard_status_codes do
      defp status_to_binary(unquote(code)), do: unquote(Integer.to_string(code))
    end

    defp status_to_binary(status), do: Integer.to_string(status)

    # `:raw` always precedes a body (via send_data/sendfile), so buffer the headers and let
    # send_data flush them with the first DATA frame in a single write (cf. HTTP/1 send_buffer).
    def send_headers(%@for{state: state} = stream, status, headers, :raw)
        when state in [:open, :remote_closed] do
      headers = [{:store, ":status", status_to_binary(status)} | prepare_headers(headers)]
      %{stream | pending_headers: headers}
    end

    def send_headers(%@for{state: state} = stream, status, headers, body_disposition)
        when state in [:open, :remote_closed] do
      # We need to map body_disposition into the state model of HTTP/2. This turns out to be really
      # easy, since HTTP/2 only has one way to send data. The only bit we need from the disposition
      # is whether there will be any data forthcoming (ie: whether or not to end the stream). That
      # will possibly walk us to a different state per RFC9113§5.1, as determined by the tail call
      # to set_state_on_send_end_stream/2
      end_stream = body_disposition == :no_body
      headers = [{:store, ":status", status_to_binary(status)} | prepare_headers(headers)]
      do_send(stream, {:send_headers, headers, end_stream})
      set_state_on_send_end_stream(stream, end_stream)
    end

    # RFC9113§8.2.2 - drop connection-specific headers; RFC9113§8.2.3 - split cookie headers;
    # and pre-tag response headers for HPAX on the parallel stream process so the single-threaded
    # connection process does not have to walk and re-allocate the header list.
    @unindexed_headers ~w[age content-length etag location set-cookie x-request-id]

    defp prepare_headers([]), do: []

    defp prepare_headers([{"cookie", cookie} | rest]) do
      crumbs =
        for crumb <- :binary.split(cookie, "; ", [:global]), do: {:store, "cookie", crumb}

      crumbs ++ prepare_headers(rest)
    end

    defp prepare_headers([{header, _value} | rest]) when header in @connection_specific_headers,
      do: prepare_headers(rest)

    defp prepare_headers([{header, value} | rest]) when header in @unindexed_headers,
      do: [{:store_name, header, value} | prepare_headers(rest)]

    defp prepare_headers([{header, value} | rest]),
      do: [{:store, header, value} | prepare_headers(rest)]

    # The body crosses a process boundary here: the connection process does the sending, and the
    # call in do_send_data/4 copies the whole term onto its heap. A rendered template is a deep
    # iolist of many small binaries, and that copy is paid per element, so flatten it first. A
    # binary over 64 bytes lives off-heap and crosses the boundary by reference, making the copy a
    # constant cost whatever the body's size or shape. Bodies larger than the send window were
    # already flattened in split_data/2, so this only changes the smaller ones
    def send_data(%@for{} = stream, data, end_stream) when is_binary(data),
      do: do_send_data(stream, data, end_stream, nil)

    def send_data(%@for{} = stream, data, end_stream),
      do: do_send_data(stream, IO.iodata_to_binary(data), end_stream, nil)

    # `deadline` bounds how long we will wait on the stream send window; it is nil until we first
    # have to wait, and is then extended only as the peer actually lets us send data (see
    # `Bandit.HTTP2.FlowControl.extend_send_deadline/4`) rather than being reset by every
    # window update, so that a trickle of window updates cannot keep us waiting indefinitely
    defp do_send_data(%@for{state: state} = stream, data, end_stream, deadline)
         when state in [:open, :remote_closed] do
      stream =
        receive do
          {:bandit, {:send_window_update, delta}} ->
            stream |> consumed() |> do_recv_send_window_update(delta)

          {:bandit, {:rst_stream, error_code}} ->
            do_recv_rst_stream!(stream, error_code)
        after
          0 -> stream
        end

      max_bytes_to_send = max(stream.send_window_size, 0)
      {data_to_send, bytes_to_send, rest} = split_data(data, max_bytes_to_send)
      end_stream_to_send = end_stream && byte_size(rest) == 0

      if stream.pending_headers != nil or end_stream or bytes_to_send > 0 do
        headers = stream.pending_headers || []

        case call(stream, {:send_data, headers, data_to_send, end_stream_to_send}, :infinity) do
          :ok when byte_size(rest) == 0 ->
            next_state = next_send_end_state(stream.state, end_stream)

            %{
              stream
              | state: next_state,
                pending_headers: nil,
                send_window_size: stream.send_window_size - bytes_to_send
            }

          :ok ->
            stream = %{
              stream
              | pending_headers: nil,
                send_window_size: stream.send_window_size - bytes_to_send
            }

            wait_for_send_window(stream, rest, end_stream, bytes_to_send, deadline)

          {:error, :timeout} ->
            stream_error!(
              "Timeout waiting for space in the connection send_window",
              stream,
              Bandit.HTTP2.Errors.flow_control_error()
            )

          {:error, {:rst_stream, error_code}} ->
            do_recv_rst_stream!(stream, error_code)
        end
      else
        if byte_size(rest) == 0 do
          set_state_on_send_end_stream(stream, end_stream)
        else
          wait_for_send_window(stream, rest, end_stream, bytes_to_send, deadline)
        end
      end
    end

    defp next_send_end_state(state, false), do: state
    defp next_send_end_state(:open, true), do: :local_closed
    defp next_send_end_state(:remote_closed, true), do: :closed

    defp wait_for_send_window(stream, rest, end_stream, bytes_to_send, deadline) do
      now = :erlang.monotonic_time(:millisecond)

      deadline =
        if deadline,
          do:
            Bandit.HTTP2.FlowControl.extend_send_deadline(
              deadline,
              bytes_to_send,
              now,
              stream.read_timeout
            ),
          else: now + stream.read_timeout

      receive do
        {:bandit, {:send_window_update, delta}} ->
          stream
          |> consumed()
          |> do_recv_send_window_update(delta)
          |> do_send_data(rest, end_stream, deadline)

        # Observe a client reset promptly rather than sitting blocked until read_timeout
        # (after which we would send an RST_STREAM of our own, which RFC9113§6.4 forbids
        # after receiving one). Mirrors the handling in do_recv/2
        {:bandit, {:rst_stream, error_code}} ->
          do_recv_rst_stream!(stream, error_code)
      after
        max(deadline - :erlang.monotonic_time(:millisecond), 0) ->
          stream_error!(
            "Timeout waiting for space in the send_window",
            stream,
            Bandit.HTTP2.Errors.flow_control_error()
          )
      end
    end

    def sendfile(%@for{} = stream, path, offset, length) do
      case :file.open(path, [:raw, :binary]) do
        {:ok, fd} ->
          try do
            if length == 0 do
              send_data(stream, "", true)
            else
              sendfile_loop(stream, fd, offset, length, 0)
            end
          after
            :file.close(fd)
          end

        {:error, reason} ->
          raise "Error opening file for sendfile: #{inspect(reason)}"
      end
    end

    defp sendfile_loop(stream, _fd, _offset, length, sent) when sent >= length do
      stream
    end

    defp sendfile_loop(stream, fd, offset, length, sent) do
      read_size = min(length - sent, sendfile_chunk_size(stream))

      case :file.pread(fd, offset + sent, read_size) do
        {:ok, data} ->
          now_sent = byte_size(data)
          end_stream = sent + now_sent >= length
          stream = send_data(stream, data, end_stream)

          if end_stream do
            stream
          else
            sendfile_loop(stream, fd, offset, length, sent + now_sent)
          end

        :eof ->
          raise "Error reading file for sendfile: :eof"

        {:error, reason} ->
          raise "Error reading file for sendfile: #{inspect(reason)}"
      end
    end

    defp sendfile_chunk_size(%@for{sendfile_chunk_size: sendfile_chunk_size}) do
      max(sendfile_chunk_size, 1)
    end

    defp split_data(data, desired_length) do
      data_length = byte_size(data)

      if data_length <= desired_length do
        {data, data_length, <<>>}
      else
        <<to_send::binary-size(^desired_length), rest::binary>> = data
        {to_send, desired_length, rest}
      end
    end

    defp set_state_on_send_end_stream(stream, false), do: stream

    defp set_state_on_send_end_stream(%@for{state: :open} = stream, true),
      do: %{stream | state: :local_closed}

    defp set_state_on_send_end_stream(%@for{state: :remote_closed} = stream, true),
      do: %{stream | state: :closed}

    # Closing off the stream upon completion or error

    def ensure_completed(%@for{state: :closed} = stream), do: stream

    def ensure_completed(%@for{state: :local_closed} = stream),
      do: drain_request(stream, false)

    def ensure_completed(%@for{state: state} = stream) do
      stream_error!(
        "Terminating stream in #{state} state",
        stream,
        Bandit.HTTP2.Errors.internal_error()
      )
    end

    # The connection may be holding back DATA for us (see `do_recv/2`). Before we decide that the
    # request is incomplete, report what we have consumed synchronously, so that any DATA it then
    # releases to us is already in our mailbox when the call returns
    defp drain_request(stream, synced?) do
      receive do
        {:bandit, {:headers, headers, end_stream}} ->
          validate_trailers!(headers, end_stream, stream)
          %{stream | state: :closed}

        {:bandit, {:data, data, padding, end_stream}} ->
          stream = stream |> consumed() |> do_recv_data(data, padding, end_stream)

          if end_stream do
            %{stream | state: :closed}
          else
            drain_request(stream, false)
          end
      after
        0 ->
          if synced? do
            # RFC9113§8.1 - hint the client to stop sending data
            do_send(stream, {:send_rst_stream, Bandit.HTTP2.Errors.no_error()})
          else
            :ok = call(stream, {:messages_consumed, stream.consumed_messages}, :infinity)
            drain_request(%{stream | consumed_messages: 0}, true)
          end
      end
    end

    def supported_upgrade?(%@for{} = _stream, _protocol), do: false

    def send_on_error(%@for{} = stream, %Bandit.HTTP2.Errors.StreamError{} = error) do
      do_send(stream, {:send_rst_stream, error.error_code})
      %{stream | state: :closed}
    end

    def send_on_error(%@for{} = stream, %Bandit.HTTP2.Errors.ConnectionError{} = error) do
      do_send(stream, {:close_connection, error.error_code, error.message})
      stream
    end

    # A TransportError means the client reset the stream (do_recv_rst_stream!). RFC9113§6.4 forbids
    # sending any further frame except PRIORITY after receiving RST_STREAM, so send no response at
    # all -- not even an error one, unlike the generic clause below. Mirrors HTTP/1's handling.
    def send_on_error(%@for{} = stream, %Bandit.TransportError{}), do: %{stream | state: :closed}

    def send_on_error(%@for{state: state} = stream, error) when state in [:idle, :open] do
      stream = maybe_send_error(%{stream | state: :open}, error)
      %{stream | state: :local_closed}
    end

    def send_on_error(%@for{state: :remote_closed} = stream, error) do
      stream = maybe_send_error(%{stream | state: :open}, error)
      %{stream | state: :closed}
    end

    def send_on_error(%@for{} = stream, _error), do: stream

    defp maybe_send_error(stream, error) do
      receive do
        {:plug_conn, :sent} -> stream
      after
        0 ->
          status = error |> Plug.Exception.status() |> Plug.Conn.Status.code()

          # These responses do not pass through the adapter, which is where every other
          # response gets its date header (RFC9110§6.6.1)
          send_headers(stream, status, [Bandit.Clock.date_header()], :no_body)
      end
    end

    # Helpers

    defp do_send(stream, msg), do: send(stream.connection_pid, {msg, stream.stream_id})

    defp call(stream, msg, timeout),
      do: GenServer.call(stream.connection_pid, {msg, stream.stream_id}, timeout)

    @spec stream_error!(String.t(), Bandit.HTTP2.Stream.t()) :: no_return()
    @spec stream_error!(
            String.t(),
            Bandit.HTTP2.Stream.t(),
            Bandit.HTTP2.Errors.error_code()
          ) :: no_return()
    defp stream_error!(message, stream, error_code \\ Bandit.HTTP2.Errors.protocol_error()),
      do:
        raise(Bandit.HTTP2.Errors.StreamError,
          message: message,
          error_code: error_code,
          stream_id: stream.stream_id
        )

    @spec connection_error!(term()) :: no_return()
    @spec connection_error!(term(), Bandit.HTTP2.Errors.error_code()) :: no_return()
    defp connection_error!(message, error_code \\ Bandit.HTTP2.Errors.protocol_error()),
      do: raise(Bandit.HTTP2.Errors.ConnectionError, message: message, error_code: error_code)
  end
end
