defmodule Bandit.HTTP1.Socket do
  @moduledoc false
  # This module implements the lower level parts of HTTP/1 (roughly, the aspects of the protocol
  # described in RFC 9112 as opposed to RFC 9110). It is similar in spirit to
  # `Bandit.HTTP2.Stream` for HTTP/2, and indeed both implement the `Bandit.HTTPTransport`
  # behaviour. An instance of this struct is maintained as the state of a `Bandit.HTTP1.Handler`
  # process, and it moves an HTTP/1 request through its lifecycle by calling functions defined on
  # this module. This state is also tracked within the `Bandit.Adapter` instance that backs
  # Bandit's Plug API.

  defstruct socket: nil,
            buffer: <<>>,
            read_state: :unread,
            write_state: :unsent,
            unread_content_length: nil,
            body_encoding: nil,
            # The version of the request, once its request line has been parsed. Until then, error
            # responses go out as HTTP/1.1, the highest version that we support (RFC9110§6.2)
            version: :"HTTP/1.1",
            send_buffer: nil,
            request_connection_header: nil,
            close_after_response: false,
            keepalive: nil,
            opts: %{}

  @typedoc "An HTTP/1 read state"
  @type read_state :: :unread | :headers_read | :read

  @typedoc "An HTTP/1 write state"
  @type write_state :: :unsent | :writing | :chunking | :chunk_streaming | :sent

  @typedoc "The information necessary to communicate to/from a socket"
  @type t :: %__MODULE__{
          socket: ThousandIsland.Socket.t(),
          buffer: iodata(),
          read_state: read_state(),
          write_state: write_state(),
          unread_content_length: non_neg_integer() | :chunked | nil,
          body_encoding: nil | binary(),
          version: nil | :"HTTP/1.1" | :"HTTP/1.0",
          send_buffer: iolist(),
          request_connection_header: binary(),
          close_after_response: boolean(),
          keepalive: boolean(),
          opts: %{
            required(:http_1) => Bandit.http_1_options()
          }
        }

  defimpl Bandit.HTTPTransport do
    require Logger
    import Bandit.Headers, only: [is_tchar: 1]

    @max_chunk_size_byte_count 16

    # Standard HTTP header atoms returned by `:erlang.decode_packet(:httph_bin, ...)`.
    # Precomputing their lowercase binary equivalents at compile time avoids `to_string/1`
    # and `String.downcase/2` allocations for standard headers on every request.
    @standard_header_atoms [
      :"Cache-Control",
      :Connection,
      :Date,
      :Pragma,
      :"Transfer-Encoding",
      :Upgrade,
      :Via,
      :Accept,
      :"Accept-Charset",
      :"Accept-Encoding",
      :"Accept-Language",
      :Authorization,
      :From,
      :Host,
      :"If-Modified-Since",
      :"If-Match",
      :"If-None-Match",
      :"If-Range",
      :"If-Unmodified-Since",
      :"Max-Forwards",
      :"Proxy-Authorization",
      :Range,
      :Referer,
      :"User-Agent",
      :Age,
      :Location,
      :"Proxy-Authenticate",
      :Public,
      :"Retry-After",
      :Server,
      :Vary,
      :Warning,
      :"Www-Authenticate",
      :Allow,
      :"Content-Base",
      :"Content-Encoding",
      :"Content-Language",
      :"Content-Length",
      :"Content-Location",
      :"Content-Md5",
      :"Content-Range",
      :"Content-Type",
      :Etag,
      :Expires,
      :"Last-Modified",
      :"Accept-Ranges",
      :"Set-Cookie",
      :"Set-Cookie2",
      :"X-Forwarded-For",
      :Cookie,
      :"Keep-Alive",
      :"Proxy-Connection"
    ]

    # Common modern HTTP header binaries not in `:erlang.decode_packet`'s built-in atom table.
    @common_header_binaries [
      "Origin",
      "Sec-Fetch-Dest",
      "Sec-Fetch-Mode",
      "Sec-Fetch-Site",
      "Sec-Fetch-User",
      "Sec-Ch-Ua",
      "Sec-Ch-Ua-Mobile",
      "Sec-Ch-Ua-Platform",
      "Upgrade-Insecure-Requests",
      "DNT",
      "Priority",
      "TE",
      "X-Requested-With",
      "X-Forwarded-Proto",
      "X-Forwarded-Host",
      "X-Forwarded-Port",
      "X-Real-IP",
      "X-Real-Ip",
      "X-Request-Id",
      "X-Request-ID",
      "Forwarded",
      "Sec-WebSocket-Key",
      "Sec-WebSocket-Version",
      "Sec-WebSocket-Extensions",
      "Sec-WebSocket-Protocol"
    ]

    @compile {:inline,
              method_to_string: 1,
              trim_trailing_ows: 1,
              validate_field_value!: 1,
              normalize_header_name: 1,
              track_special_header: 3}
    # Pre-built HTTP/1.1 and HTTP/1.0 status lines for all standard status codes.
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

    def peer_data(%@for{} = socket), do: Bandit.SocketHelpers.peer_data(socket.socket)

    def sock_data(%@for{} = socket), do: Bandit.SocketHelpers.sock_data(socket.socket)

    def ssl_data(%@for{} = socket), do: Bandit.SocketHelpers.ssl_data(socket.socket)

    def version(%@for{} = socket), do: socket.version

    def read_headers(%@for{read_state: :unread} = socket) do
      http_1_opts = socket.opts.http_1

      {method, request_target, version, rest} =
        do_read_request_line!(socket.socket, socket.buffer, http_1_opts)

      {headers, raw_cl, raw_te, request_connection_header, rest} =
        do_read_headers_raw!(socket.socket, rest, http_1_opts, :lf)

      content_length = resolve_content_length!(raw_cl)
      body_encoding = raw_te |> resolve_transfer_encoding!() |> validate_transfer_encoding!()

      case {content_length, body_encoding} do
        {nil, nil} ->
          # No body, so just go straight to 'read'
          socket = %{
            socket
            | buffer: rest,
              version: version,
              request_connection_header: request_connection_header,
              read_state: :read
          }

          {:ok, method, request_target, headers, socket}

        {content_length, nil} ->
          socket = %{
            socket
            | buffer: rest,
              version: version,
              request_connection_header: request_connection_header,
              read_state: :headers_read,
              unread_content_length: content_length
          }

          {:ok, method, request_target, headers, socket}

        {nil, body_encoding} ->
          # Per RFC9112§6.1, a server that receives an HTTP/1.0 message with a
          # Transfer-Encoding header field MUST treat the message as if the framing is
          # faulty and close the connection after processing the message.
          if version == :"HTTP/1.0" do
            request_error!("Transfer-encoding is not valid for HTTP/1.0 requests (RFC9112§6.1)")
          end

          socket = %{
            socket
            | buffer: rest,
              version: version,
              request_connection_header: request_connection_header,
              read_state: :headers_read,
              body_encoding: body_encoding
          }

          {:ok, method, request_target, headers, socket}

        {_content_length, _body_encoding} ->
          request_error!(
            "Request cannot contain both 'content-length' and 'transfer-encoding' (RFC9112§6.3.3)"
          )
      end
    end

    defp do_read_request_line!(ti_socket, buffer, http_1_opts) do
      decode_opts = [packet_size: opt(http_1_opts, :max_request_line_length, 10_000)]
      do_read_request_line_loop!(ti_socket, buffer, decode_opts)
    end

    defp do_read_request_line_loop!(ti_socket, buffer, decode_opts) do
      case :erlang.decode_packet(:http_bin, buffer, decode_opts) do
        {:more, _len} ->
          chunk = read_available!(ti_socket, ti_socket.read_timeout)
          do_read_request_line_loop!(ti_socket, buffer <> chunk, decode_opts)

        {:ok, {:http_request, raw_method, raw_target, version}, rest} ->
          request_line_len = byte_size(buffer) - byte_size(rest)
          method = method_to_string(raw_method)

          {version, request_target} =
            fast_parse_request_line!(
              version,
              raw_method,
              method,
              raw_target,
              buffer,
              request_line_len
            )

          {method, request_target, version, rest}

        {:ok, {:http_error, "\r\n"}, rest} ->
          # RFC9112§2.2: servers SHOULD ignore at least one empty line (CRLF) received
          # prior to the request line
          do_read_request_line_loop!(ti_socket, rest, decode_opts)

        {:ok, {:http_error, reason}, _rest} ->
          request_error!("Request line HTTP error: #{inspect(reason)}")

        {:error, :invalid} ->
          request_error!("Request URI is too long", :request_uri_too_long)

        {:error, reason} ->
          request_error!("Request line unknown error: #{inspect(reason)}")
      end
    end

    defp fast_parse_request_line!(
           {1, 1},
           raw_method,
           method,
           {:abs_path, path},
           buffer,
           request_line_len
         )
         when is_atom(raw_method) do
      method_len = byte_size(method)
      path_len = byte_size(path)

      if request_line_len == method_len + path_len + 12 and
           binary_part(buffer, 0, method_len) == method and
           :binary.at(buffer, method_len) == ?\s and
           binary_part(buffer, method_len + 1, path_len) == path and
           binary_part(buffer, method_len + path_len + 1, 11) == " HTTP/1.1\r\n" do
        if Bandit.Headers.request_line_component_valid?(path) do
          {:"HTTP/1.1", {nil, nil, nil, path}}
        else
          request_error!("Request line contains invalid characters (RFC9112§3.2)")
        end
      else
        slow_parse_request_line!(
          {1, 1},
          raw_method,
          method,
          {:abs_path, path},
          buffer,
          request_line_len
        )
      end
    end

    defp fast_parse_request_line!(
           version,
           raw_method,
           method,
           raw_target,
           buffer,
           request_line_len
         ) do
      slow_parse_request_line!(version, raw_method, method, raw_target, buffer, request_line_len)
    end

    defp slow_parse_request_line!(
           version,
           raw_method,
           method,
           raw_target,
           buffer,
           request_line_len
         ) do
      request_line = binary_part(buffer, 0, request_line_len)
      version = get_version!(version, request_line)
      request_target = resolve_request_target!(raw_target, method, request_line)
      validate_request_line!(raw_method, method, request_target)
      {version, request_target}
    end

    defp method_to_string(:GET), do: "GET"
    defp method_to_string(:POST), do: "POST"
    defp method_to_string(:PUT), do: "PUT"
    defp method_to_string(:DELETE), do: "DELETE"
    defp method_to_string(:HEAD), do: "HEAD"
    defp method_to_string(:OPTIONS), do: "OPTIONS"
    defp method_to_string(:TRACE), do: "TRACE"
    defp method_to_string(method) when is_binary(method), do: method
    defp method_to_string(method), do: to_string(method)

    # RFC9112§3.2 - the request-target may not contain CTLs or whitespace. We check the method
    # and every component of the request-target, since all of them reach the Plug.Conn
    defp validate_request_line!(raw_method, _method, {nil, nil, nil, path})
         when is_atom(raw_method) do
      if Bandit.Headers.request_line_component_valid?(path) do
        :ok
      else
        request_error!("Request line contains invalid characters (RFC9112§3.2)")
      end
    end

    defp validate_request_line!(_raw_method, method, {scheme, host, port, path}) do
      if Bandit.Headers.request_line_component_valid?(method) and
           Bandit.Headers.request_line_component_valid?(scheme) and
           Bandit.Headers.request_line_component_valid?(host) and
           Bandit.Headers.request_line_component_valid?(port) and
           Bandit.Headers.request_line_component_valid?(path) do
        :ok
      else
        request_error!("Request line contains invalid characters (RFC9112§3.2)")
      end
    end

    # decode_packet reads the version numbers into C integers, which wrap (so 'HTTP/4294967297.1'
    # reads as HTTP/1.1), and it accepts more than the RFC9112§2.3 grammar allows ('HTTP/01.01',
    # 'HTTP/1.1.1', 'HTTP/1.1x'). It also ignores any words after the version. A front end that
    # reads such a request line differently can disagree with us about the target, or about how
    # the message is framed. Thus require the line to be exactly three words, the last of which
    # is the version text
    defp get_version!({1, 1}, request_line) do
      if exact_three_words_version?(request_line, "HTTP/1.1") do
        :"HTTP/1.1"
      else
        request_line_version_error!({1, 1}, request_line)
      end
    end

    defp get_version!({1, 0}, request_line) do
      if exact_three_words_version?(request_line, "HTTP/1.0") do
        :"HTTP/1.0"
      else
        request_line_version_error!({1, 0}, request_line)
      end
    end

    defp get_version!(other, _request_line),
      do: request_error!("Invalid HTTP version: #{inspect(other)}")

    defp exact_three_words_version?(line, expected_version) do
      case line |> skip_line_ws() |> skip_line_word() do
        {:ok, rest1} ->
          case rest1 |> require_line_ws() |> skip_line_word() do
            {:ok, rest2} ->
              case require_line_ws(rest2) do
                <<^expected_version::binary-size(8), tail::binary>> ->
                  valid_version_tail?(tail)

                _ ->
                  false
              end

            :error ->
              false
          end

        :error ->
          false
      end
    end

    defp skip_line_ws(<<c, rest::binary>>) when c in [?\s, ?\t], do: skip_line_ws(rest)
    defp skip_line_ws(rest), do: rest

    defp require_line_ws(<<c, rest::binary>>) when c in [?\s, ?\t], do: skip_line_ws(rest)
    defp require_line_ws(_), do: <<>>

    defp skip_line_word(<<c, rest::binary>>) when c not in [?\s, ?\t, ?\r, ?\n],
      do: {:ok, skip_line_word_rest(rest)}

    defp skip_line_word(_), do: :error

    defp skip_line_word_rest(<<c, rest::binary>>) when c not in [?\s, ?\t, ?\r, ?\n],
      do: skip_line_word_rest(rest)

    defp skip_line_word_rest(rest), do: rest

    defp valid_version_tail?("\r\n"), do: true
    defp valid_version_tail?("\n"), do: true
    defp valid_version_tail?(<<>>), do: true

    defp valid_version_tail?(<<c, rest::binary>>) when c in [?\s, ?\t],
      do: valid_version_tail?(rest)

    defp valid_version_tail?(_), do: false

    defp request_line_version_error!(version, request_line) do
      case {version, request_line_words(request_line)} do
        {{1, 1}, [_method, _target, "HTTP/1.1"]} ->
          :"HTTP/1.1"

        {{1, 0}, [_method, _target, "HTTP/1.0"]} ->
          :"HTTP/1.0"

        {_, [_method, _target, raw]} ->
          request_error!("Invalid HTTP version: #{inspect(raw)} (RFC9112§2.3)")

        _ ->
          request_error!("Request line does not have exactly three words (RFC9112§3)")
      end
    end

    # The words of a request line, without its CRLF or (per RFC9112§2.2) bare LF line ending
    defp request_line_words(request_line) do
      request_line
      |> String.replace_suffix("\n", "")
      |> String.replace_suffix("\r", "")
      |> :binary.split([" ", "\t"], [:global, :trim_all])
    end

    # Unwrap different request_targets returned by :erlang.decode_packet/3
    defp resolve_request_target!({:abs_path, path}, _, _), do: {nil, nil, nil, path}

    # decode_packet parses an absolute-form target loosely. It reads the port into a C integer,
    # which wraps (so 'host:4294967376' reads as port 80), and it silently drops a port that it
    # cannot parse (so 'host:-1' reads as no port). It also ends the authority only at ':' or
    # '/', so in 'http://host:80?q=/admin' it takes '/admin' as the path, where RFC3986§3 takes
    # an empty path and the query 'q=/admin'. Split the target from the request line as
    # RFC3986§3 does. The pipeline then holds the host and port to the same grammar as a Host
    # header. If the two parsers disagree about the path, other parsers can disagree too, so
    # reject the request
    defp resolve_request_target!({:absoluteURI, scheme, _host, _port, path}, _, request_line) do
      case parse_absolute_form(request_line) do
        {host, port, ^path} -> {to_string(scheme), host, port, path}
        _ -> request_error!("Request target has an ambiguous path (RFC9112§3.2.2)")
      end
    end

    defp resolve_request_target!(:*, "OPTIONS", _), do: {nil, nil, nil, :*}

    defp resolve_request_target!({:scheme, scheme, port}, "CONNECT", _),
      do: {nil, scheme, port, nil}

    defp resolve_request_target!(_request_target, _method, _),
      do: request_error!("Unsupported request target (RFC9112§3.2)")

    # The authority of an absolute-form target starts after the first '://' in the request line
    # (a method cannot contain ':' or '/'), and ends at the start of the path, query or fragment.
    # The target ends at the whitespace before the version. Control bytes are left in place, for
    # validate_request_line!/2 to reject
    defp parse_absolute_form(request_line) do
      [_method_and_scheme, rest] = :binary.split(request_line, "://")
      [target | _] = :binary.split(rest, [" ", "\t"])
      [authority | _] = :binary.split(target, ["/", "?", "#"])

      path_and_query =
        binary_part(target, byte_size(authority), byte_size(target) - byte_size(authority))

      {host, port} = split_authority(authority)
      {host, port, absolute_form_path(path_and_query)}
    end

    # RFC9110§4.2.1: an empty path is the same as '/'
    defp absolute_form_path(""), do: "/"
    defp absolute_form_path("/" <> _ = path), do: path
    defp absolute_form_path(query_or_fragment), do: "/" <> query_or_fragment

    # Leaves malformed authorities intact for the pipeline to reject (RFC3986§3.2)
    defp split_authority("[" <> _ = authority) do
      case :binary.split(authority, "]") do
        [literal, ""] -> {literal <> "]", nil}
        [literal, ":" <> port] -> {literal <> "]", port}
        [_literal, _suffix] -> {authority, nil}
        [_unterminated] -> {authority, nil}
      end
    end

    defp split_authority(authority) do
      case :binary.split(authority, ":") do
        [host, port] -> {host, port}
        [host] -> {host, nil}
      end
    end

    # RFC9112§2.2 lets a recipient take a bare LF as the end of a line, and :erlang.decode_packet/3
    # does so. That is kept for the header section. Within a chunked body (the trailer section)
    # every line must end in CRLF instead, as the chunk-size and chunk-data lines must: a proxy
    # that ends trailer lines only at CRLF reads a different end of body than one that also ends
    # them at a bare LF, which lets a client smuggle a request (see GHSA-w5wc-g2hc-g7m2)
    defp do_read_headers_raw!(ti_socket, buffer, http_1_opts, line_ending) do
      decode_opts = [packet_size: opt(http_1_opts, :max_header_length, 32_768)]
      max_header_count = opt(http_1_opts, :max_header_count, 50)
      read_cfg = {ti_socket, line_ending, decode_opts, max_header_count}

      {headers, {raw_cl, raw_te, conn_hdr}, rest} =
        do_read_headers_loop!(read_cfg, buffer, [], 0, {:none, :none, nil})

      {headers, raw_cl, raw_te, conn_hdr, rest}
    end

    defp do_read_headers_loop!(
           {ti_socket, line_ending, decode_opts, max_header_count} = read_cfg,
           buffer,
           headers,
           header_count,
           specials
         ) do
      case :erlang.decode_packet(:httph_bin, buffer, decode_opts) do
        {:more, _len} ->
          chunk = read_available!(ti_socket, ti_socket.read_timeout)
          do_read_headers_loop!(read_cfg, buffer <> chunk, headers, header_count, specials)

        {:ok, {:http_header, _, header, _, value}, rest} ->
          if line_ending == :crlf, do: validate_line_ending!(:crlf, buffer, rest)
          value = trim_trailing_ows(value)
          validate_field_value!(value)
          name = normalize_header_name(header)
          header_count = header_count + 1

          if header_count > max_header_count do
            request_error!("Too many headers", :request_header_fields_too_large)
          end

          specials = track_special_header(name, value, specials)

          do_read_headers_loop!(
            read_cfg,
            rest,
            [{name, value} | headers],
            header_count,
            specials
          )

        {:ok, :http_eoh, rest} ->
          if line_ending == :crlf, do: validate_line_ending!(:crlf, buffer, rest)
          {:lists.reverse(headers), specials, rest}

        {:ok, {:http_error, reason}, _rest} ->
          request_error!("Header read HTTP error: #{inspect(reason)}")

        {:error, :invalid} ->
          request_error!("Header too long", :request_header_fields_too_large)

        {:error, reason} ->
          request_error!("Header read unknown error: #{inspect(reason)}")
      end
    end

    defp track_special_header("content-length", value, {:none, raw_te, conn_hdr}),
      do: {{:one, value}, raw_te, conn_hdr}

    defp track_special_header("content-length", _value, {_raw_cl, raw_te, conn_hdr}),
      do: {:dup, raw_te, conn_hdr}

    defp track_special_header("transfer-encoding", value, {raw_cl, :none, conn_hdr}),
      do: {raw_cl, {:one, value}, conn_hdr}

    defp track_special_header("transfer-encoding", _value, {raw_cl, _raw_te, conn_hdr}),
      do: {raw_cl, :dup, conn_hdr}

    defp track_special_header("connection", value, {raw_cl, raw_te, nil}),
      do: {raw_cl, raw_te, value}

    defp track_special_header(_name, _value, specials), do: specials

    for atom <- @standard_header_atoms do
      defp normalize_header_name(unquote(atom)),
        do: unquote(atom |> Atom.to_string() |> String.downcase(:ascii))
    end

    for bin <- @common_header_binaries do
      defp normalize_header_name(unquote(bin)),
        do: unquote(String.downcase(bin, :ascii))
    end

    defp normalize_header_name(header) when is_binary(header),
      do: String.downcase(header, :ascii)

    defp normalize_header_name(header),
      do: header |> Atom.to_string() |> String.downcase(:ascii)

    defp resolve_content_length!(:none), do: nil

    defp resolve_content_length!({:one, value}) do
      case Bandit.Headers.parse_content_length(value) do
        {:ok, content_length} -> content_length
        {:error, reason} -> request_error!("Content length unknown error: #{inspect(reason)}")
      end
    end

    defp resolve_content_length!(:dup) do
      request_error!(
        "Content length unknown error: #{inspect("invalid content-length header (RFC9112§6.3)")}"
      )
    end

    defp resolve_transfer_encoding!(:none), do: nil
    defp resolve_transfer_encoding!({:one, value}), do: String.downcase(value, :ascii)

    defp resolve_transfer_encoding!(:dup) do
      request_error!(
        "Transfer encoding unknown error: #{inspect("multiple transfer-encoding headers (RFC9112§6.1, RFC9112§6.3)")}"
      )
    end

    # decode_packet consumed the line from buffer, leaving rest
    defp validate_line_ending!(:crlf, buffer, rest) do
      line_length = byte_size(buffer) - byte_size(rest)

      if line_length >= 2 and binary_part(buffer, line_length - 2, 2) == "\r\n" do
        :ok
      else
        request_error!("Trailer section line does not end in CRLF (RFC9112§7.1.2)")
      end
    end

    # RFC9110§5.5 - a field value does not include leading or trailing whitespace, and a parser MUST
    # exclude such whitespace before evaluating the value (RFC9112§5.1 says the same of the OWS
    # either side of a field line value). :erlang.decode_packet/3 drops the OWS before the value but
    # keeps any OWS after it, so remove that here. Nearly every value ends in a non-whitespace
    # byte, which makes this a single byte comparison; a value which does end in OWS is narrowed
    # with sub-binaries, so nothing is copied in either case
    defp trim_trailing_ows(<<>>), do: <<>>

    defp trim_trailing_ows(value) do
      size = byte_size(value)
      last = :binary.at(value, size - 1)

      if last == ?\s or last == ?\t,
        do: trim_trailing_ows(binary_part(value, 0, size - 1)),
        else: value
    end

    @spec validate_field_value!(binary()) :: :ok
    defp validate_field_value!(value) do
      if Bandit.Headers.field_value_valid?(value) do
        :ok
      else
        request_error!("Field value contains invalid characters (RFC9110§5.5)")
      end
    end

    # RFC9112§6.3 requires a 400 response when a request's final transfer coding
    # is not chunked. Reject it while reading the headers so the request cannot be
    # dispatched to Plug before its framing has been validated.
    defp validate_transfer_encoding!(nil), do: nil

    defp validate_transfer_encoding!(encoding) do
      codings = Plug.Conn.Utils.list(encoding)

      cond do
        codings == ["chunked"] ->
          "chunked"

        Enum.count(codings, &(&1 == "chunked")) > 1 ->
          request_error!("Transfer-encoding cannot apply chunked more than once (RFC9112§6.1)")

        List.last(codings) != "chunked" ->
          request_error!(
            "Final transfer coding in a request must be chunked (RFC9112§6.3 rule 4)"
          )

        true ->
          request_error!("Unsupported transfer-encoding", :not_implemented)
      end
    end

    def read_data(
          %@for{read_state: :headers_read, unread_content_length: unread_content_length} = socket,
          opts
        )
        when is_number(unread_content_length) do
      bytes_to_return = min(unread_content_length, opt(opts, :length, 8_000_000))
      read_size = opt(opts, :read_length, 1_000_000)
      read_timeout = opt(opts, :read_timeout, 15_000)

      {body, buffer} =
        read_exactly!(socket.socket, socket.buffer, bytes_to_return, read_size, read_timeout)

      remaining_unread_content_length = unread_content_length - bytes_to_return

      if remaining_unread_content_length == 0 do
        {:ok, body, %{socket | buffer: buffer, unread_content_length: 0, read_state: :read}}
      else
        {:more, body,
         %{socket | buffer: buffer, unread_content_length: remaining_unread_content_length}}
      end
    end

    def read_data(%@for{read_state: :headers_read, body_encoding: "chunked"} = socket, opts) do
      max_length = opt(opts, :length, 8_000_000)
      read_size = opt(opts, :read_length, 1_000_000)
      read_timeout = opt(opts, :read_timeout, 15_000)
      chunk_cfg = {socket.socket, max_length, read_size, read_timeout, socket.opts}

      case do_read_chunked_data!(chunk_cfg, socket.buffer, [], 0, 0) do
        {:ok, body, buffer} ->
          {:ok, body, %{socket | read_state: :read, buffer: buffer}}

        {:more, body, buffer} ->
          {:more, body, %{socket | buffer: buffer}}
      end
    end

    def read_data(%@for{read_state: :headers_read, body_encoding: body_encoding}, _opts)
        when not is_nil(body_encoding) do
      request_error!("Unsupported transfer-encoding")
    end

    def read_data(%@for{} = socket, _opts), do: {:ok, <<>>, socket}

    defp opt([], _key, default), do: default
    defp opt(opts, key, default), do: Keyword.get(opts, key, default)

    # Batch up to 64 chunks in a proper reversed list before coalescing into a single binary.
    # Single-chunk bodies are zero-copy, normal multi-chunk bodies pay one linear copy at the end,
    # and adversarial 1-byte-chunk floods (GHSA-jwh3-j29h-qfmw) stay bounded to O(bytes) memory.
    @max_chunk_batch 64

    defp do_read_chunked_data!(
           {_socket, max_length, _, _, _} = chunk_cfg,
           buffer,
           chunks_rev,
           batch_count,
           body_length
         ) do
      max_to_read = max_length - body_length

      if max_to_read <= 0 do
        {:more, finalize_chunks(chunks_rev), buffer}
      else
        do_read_next_chunk!(chunk_cfg, buffer, chunks_rev, batch_count, body_length, max_to_read)
      end
    end

    defp do_read_next_chunk!(chunk_cfg, buffer, chunks_rev, batch_count, body_length, max_to_read) do
      case do_read_chunk!(chunk_cfg, buffer, max_to_read) do
        {:done, rest} ->
          {:ok, finalize_chunks(chunks_rev), rest}

        {:chunk, chunk, length, rest} ->
          chunks_rev = [chunk | chunks_rev]
          batch_count = batch_count + 1

          {chunks_rev, batch_count} =
            if batch_count >= @max_chunk_batch do
              {[IO.iodata_to_binary(:lists.reverse(chunks_rev))], 1}
            else
              {chunks_rev, batch_count}
            end

          if length < max_to_read do
            do_read_chunked_data!(chunk_cfg, rest, chunks_rev, batch_count, body_length + length)
          else
            {:more, finalize_chunks(chunks_rev), rest}
          end
      end
    end

    defp finalize_chunks([]), do: <<>>
    defp finalize_chunks([bin]) when is_binary(bin), do: bin
    defp finalize_chunks([single]), do: IO.iodata_to_binary(single)
    defp finalize_chunks(chunks_rev), do: IO.iodata_to_binary(:lists.reverse(chunks_rev))

    # do_read_chunk will read a single chunk, including the header length and
    # trailing \r\n marker. In the case of chunks which are longer than max_to_read,
    # it will read max_to_read bytes and then push a fake chunk header onto the
    # buffer which subsequent calls will see as a regular chunk header.
    defp do_read_chunk!(
           {socket, _max_len, read_size, read_timeout, http_opts},
           buffer,
           max_to_read
         ) do
      # This is only called at the *start* of a chunk.  As such, the only well formed data here is
      # the start of a chunk (ie: a hex number followed by \r\n followed by data).
      # do_read_chunk_size! will raise an error if it is unable to find a valid chunk start within
      # the first @max_chunk_size_byte_count bytes

      case do_read_chunk_size!(socket, buffer, read_timeout) do
        {0, rest} ->
          # The trailer section is part of the body, so it is read on the body's read_timeout like
          # the chunks before it, rather than on the socket's own (much longer) timeout, and within
          # the max_header_length and max_header_count configured for the server (http_opts) rather
          # than their defaults
          socket = %{socket | read_timeout: read_timeout}

          {trailers, _cl, _te, _conn, rest} =
            do_read_headers_raw!(socket, rest, http_opts.http_1, :crlf)

          if trailers != [],
            do: Logger.warning("Encountered trailers in chunked request; ignoring")

          {:done, rest}

        {chunk_size, rest} ->
          to_read = min(chunk_size, max_to_read)
          {to_return, rest} = read_exactly!(socket, rest, to_read, read_size, read_timeout)

          case chunk_size - to_read do
            0 ->
              rest = consume_chunk_crlf!(socket, rest, read_size, read_timeout)
              {:chunk, to_return, to_read, rest}

            remaining when remaining > 0 ->
              # Build a binary since we'll be passing it to read_chunk_size! which expects a binary
              {:chunk, to_return, to_read, Integer.to_string(remaining, 16) <> "\r\n" <> rest}
          end
      end
    end

    defp consume_chunk_crlf!(_socket, <<"\r\n", after_crlf::binary>>, _read_size, _read_timeout),
      do: after_crlf

    defp consume_chunk_crlf!(socket, rest, read_size, read_timeout) do
      {newline, after_crlf} = read_exactly!(socket, rest, 2, read_size, read_timeout)

      if IO.iodata_to_binary(newline) != "\r\n",
        do: request_error!("Malformed chunked encoding request body")

      after_crlf
    end

    # Reads the chunk header, taking care to only read up to @max_chunk_size_byte_count bytes to do so. Protects
    # against arbitrarily long chunk headers per RFC9112§7.1
    defp do_read_chunk_size!(socket, buffer, read_timeout)
         when byte_size(buffer) < @max_chunk_size_byte_count do
      case :binary.match(buffer, "\r\n") do
        {chunk_size_size, 2} ->
          do_parse_chunk_size(buffer, chunk_size_size)

        :nomatch ->
          # We don't yet have a valid chunk prefix. Keep reading until we do
          # Intentionally build a binary and not an iolist so we safely call ourselves again
          more = read_available!(socket, read_timeout)
          do_read_chunk_size!(socket, buffer <> more, read_timeout)
      end
    end

    defp do_read_chunk_size!(_socket, buffer, _read_timeout) do
      case :binary.match(buffer, "\r\n", [{:scope, {0, @max_chunk_size_byte_count}}]) do
        {chunk_size_size, 2} ->
          do_parse_chunk_size(buffer, chunk_size_size)

        :nomatch ->
          request_error!(
            "Was not able to parse a chunk size less than #{@max_chunk_size_byte_count} octets in length"
          )
      end
    end

    defp do_parse_chunk_size(buffer, chunk_size_size) do
      <<chunk_size_line::binary-size(^chunk_size_size), "\r\n", rest::binary>> = buffer
      {chunk_size, chunk_ext} = parse_chunk_size_line!(chunk_size_line)

      # Chunk extensions are ignored per RFC9112§7.1.1, but they must still match its grammar.
      # Without this check, a bare CR or LF in an extension is discarded as part of it. A
      # proxy which ends the size line at the bare LF then disagrees with us about where the
      # chunk data starts, and so where the body ends (GHSA-w5wc-g2hc-g7m2)
      if chunk_ext != <<>> and not valid_chunk_ext?(chunk_ext),
        do: request_error!("Invalid chunk extension (RFC9112§7.1.1)")

      {chunk_size, rest}
    end

    # RFC9112§7.1 defines chunk-size as 1*HEXDIG; parse directly in a single pass
    defp parse_chunk_size_line!(<<digit, rest::binary>>) when digit in ?0..?9,
      do: parse_hex_rest(rest, digit - ?0)

    defp parse_chunk_size_line!(<<digit, rest::binary>>) when digit in ?a..?f,
      do: parse_hex_rest(rest, digit - ?a + 10)

    defp parse_chunk_size_line!(<<digit, rest::binary>>) when digit in ?A..?F,
      do: parse_hex_rest(rest, digit - ?A + 10)

    defp parse_chunk_size_line!(_line), do: request_error!("Unable to parse chunk size")

    defp parse_hex_rest(<<digit, rest::binary>>, acc) when digit in ?0..?9,
      do: parse_hex_rest(rest, acc * 16 + digit - ?0)

    defp parse_hex_rest(<<digit, rest::binary>>, acc) when digit in ?a..?f,
      do: parse_hex_rest(rest, acc * 16 + digit - ?a + 10)

    defp parse_hex_rest(<<digit, rest::binary>>, acc) when digit in ?A..?F,
      do: parse_hex_rest(rest, acc * 16 + digit - ?A + 10)

    defp parse_hex_rest(rest, acc), do: {acc, rest}

    # RFC9112§7.1.1:
    #
    #   chunk-ext      = *( BWS ";" BWS chunk-ext-name [ BWS "=" BWS chunk-ext-val ] )
    #   chunk-ext-name = token
    #   chunk-ext-val  = token / quoted-string
    defp valid_chunk_ext?(<<>>), do: true

    defp valid_chunk_ext?(chunk_ext) do
      case skip_bws(chunk_ext) do
        ";" <> rest -> rest |> skip_bws() |> valid_chunk_ext_name?()
        _ -> false
      end
    end

    defp valid_chunk_ext_name?(<<char, _::binary>> = chunk_ext) when is_tchar(char) do
      rest = skip_token(chunk_ext)

      case skip_bws(rest) do
        "=" <> value -> value |> skip_bws() |> valid_chunk_ext_val?()
        _ -> valid_chunk_ext?(rest)
      end
    end

    defp valid_chunk_ext_name?(_chunk_ext), do: false

    defp valid_chunk_ext_val?(<<?", rest::binary>>), do: valid_quoted_string_rest?(rest)

    defp valid_chunk_ext_val?(<<char, _::binary>> = chunk_ext) when is_tchar(char),
      do: chunk_ext |> skip_token() |> valid_chunk_ext?()

    defp valid_chunk_ext_val?(_chunk_ext), do: false

    # RFC9110§5.6.4: quoted-string = DQUOTE *( qdtext / quoted-pair ) DQUOTE, where
    # qdtext = HTAB / SP / %x21 / %x23-5B / %x5D-7E / obs-text and
    # quoted-pair = "\" ( HTAB / SP / VCHAR / obs-text )
    defp valid_quoted_string_rest?(<<?", rest::binary>>), do: valid_chunk_ext?(rest)

    defp valid_quoted_string_rest?(<<?\\, char, rest::binary>>)
         when char == ?\t or char in 0x20..0x7E or char in 0x80..0xFF,
         do: valid_quoted_string_rest?(rest)

    defp valid_quoted_string_rest?(<<char, rest::binary>>)
         when char == ?\t or char in 0x20..0x21 or char in 0x23..0x5B or char in 0x5D..0x7E or
                char in 0x80..0xFF,
         do: valid_quoted_string_rest?(rest)

    defp valid_quoted_string_rest?(_chunk_ext), do: false

    defp skip_bws(<<char, rest::binary>>) when char in [?\s, ?\t], do: skip_bws(rest)
    defp skip_bws(rest), do: rest

    defp skip_token(<<char, rest::binary>>) when is_tchar(char), do: skip_token(rest)
    defp skip_token(rest), do: rest

    ##################
    # Internal Reading
    ##################

    @compile {:inline, read_available!: 2}
    @spec read_available!(ThousandIsland.Socket.t(), timeout()) :: binary()
    defp read_available!(socket, read_timeout) do
      case ThousandIsland.Socket.recv(socket, 0, read_timeout) do
        {:ok, chunk} when byte_size(chunk) > 0 -> chunk
        # The empty body case is possible in some specific edge cases and we don't want to recurse
        {:ok, <<>>} -> handle_timeout_with_disconnect_check!(socket)
        {:error, :timeout} -> handle_timeout_with_disconnect_check!(socket)
        {:error, reason} -> socket_error!(reason)
      end
    end

    @compile {:inline, read_exactly!: 5}
    defp read_exactly!(socket, buffer, to_read, read_size, read_timeout) when to_read >= 0 do
      buf_len = if is_binary(buffer), do: byte_size(buffer), else: IO.iodata_length(buffer)

      cond do
        buf_len == to_read ->
          {buffer, <<>>}

        buf_len > to_read ->
          bin = if is_binary(buffer), do: buffer, else: IO.iodata_to_binary(buffer)
          <<to_return::binary-size(^to_read), rest::binary>> = bin
          {to_return, rest}

        true ->
          rev_acc = if buf_len == 0, do: [], else: [buffer]
          read_exactly_loop!(socket, rev_acc, buf_len, to_read, read_size, read_timeout)
      end
    end

    defp read_exactly_loop!(socket, rev_acc, acc_len, to_read, read_size, read_timeout) do
      bytes_still_to_read = to_read - acc_len
      actual_read_size = min(bytes_still_to_read, read_size)

      case ThousandIsland.Socket.recv(socket, actual_read_size, read_timeout) do
        {:ok, data} when byte_size(data) > 0 ->
          data_len = byte_size(data)

          cond do
            data_len == bytes_still_to_read ->
              body = if rev_acc == [], do: data, else: :lists.reverse([data | rev_acc])
              {body, <<>>}

            data_len > bytes_still_to_read ->
              <<part::binary-size(^bytes_still_to_read), rest::binary>> = data
              body = if rev_acc == [], do: part, else: :lists.reverse([part | rev_acc])
              {body, rest}

            true ->
              read_exactly_loop!(
                socket,
                [data | rev_acc],
                acc_len + data_len,
                to_read,
                read_size,
                read_timeout
              )
          end

        {:error, :timeout} ->
          handle_timeout_with_disconnect_check!(socket)

        {:error, reason} ->
          socket_error!(reason)
      end
    end

    # After a timeout, check if the peer is still connected. If not, this is
    # likely a client disconnect that manifested as a timeout.
    # We raise TransportError for disconnects and HTTPError for genuine timeouts.
    # Use a non-blocking recv (timeout: 0) to detect closed connections.
    @spec handle_timeout_with_disconnect_check!(ThousandIsland.Socket.t()) :: no_return()
    defp handle_timeout_with_disconnect_check!(socket) do
      case ThousandIsland.Socket.recv(socket, 0, 0) do
        {:error, :timeout} ->
          # Socket is still open but no data - genuine timeout
          request_error!("Read timeout", :request_timeout)

        {:error, reason} ->
          # Socket error (e.g., :closed) - client disconnected
          socket_error!(reason)

        {:ok, _data} ->
          # Unexpected: data arrived just after timeout. Treat as timeout
          # since we already committed to the timeout path.
          request_error!("Body read timeout", :request_timeout)
      end
    end

    # Fused fast path for `Bandit.Adapter.send_resp/4` on HTTP/1 `:raw` responses.
    # Avoids two `Bandit.HTTPTransport` protocol dispatches and two intermediate
    # `%Bandit.HTTP1.Socket{}` struct updates (`send_buffer` set + clear).
    @doc false
    def send_resp_raw(
          %@for{write_state: :unsent} = socket,
          status,
          headers,
          body,
          close_connect?,
          resp_conn
        ) do
      resp_line = resp_line(socket.version, status)
      {headers, keepalive} = handle_keepalive_scanned(status, headers, socket, resp_conn)
      headers = remove_http_1_0_transfer_encoding(headers, socket)
      send!(socket.socket, [resp_line, encode_headers(headers), body])
      keepalive = if close_connect?, do: false, else: keepalive
      %{socket | keepalive: keepalive, write_state: :sent}
    end

    def send_headers(%@for{write_state: :unsent} = socket, status, headers, body_disposition) do
      resp_line = resp_line(socket.version, status)

      {headers, keepalive} = handle_keepalive(status, headers, socket)
      headers = remove_http_1_0_transfer_encoding(headers, socket)

      case body_disposition do
        :raw ->
          # This is an optimization for the common case of sending a non-encoded body (or file),
          # and coalesces the header and body send calls into a single ThousandIsland.Socket.send/2
          # call. This makes a _substantial_ difference in practice
          %{
            socket
            | keepalive: keepalive,
              write_state: :writing,
              send_buffer: [resp_line | encode_headers(headers)]
          }

        :chunk_encoded ->
          has_content_length = Bandit.Headers.get_header(headers, "content-length") != nil

          cond do
            not has_content_length and socket.version == :"HTTP/1.0" ->
              # HTTP/1.0 has no chunked transfer coding. Delimit the response body by closing the
              # connection, even if the client requested a persistent connection.
              headers = [{"connection", "close"} | reject_connection_header(headers)]

              send!(socket.socket, [resp_line | encode_headers(headers)])
              %{socket | write_state: :chunk_streaming, keepalive: false}

            not has_content_length ->
              headers = [{"transfer-encoding", "chunked"} | headers]
              send!(socket.socket, [resp_line | encode_headers(headers)])
              %{socket | keepalive: keepalive, write_state: :chunking}

            true ->
              send!(socket.socket, [resp_line | encode_headers(headers)])
              %{socket | keepalive: keepalive, write_state: :chunk_streaming}
          end

        :no_body ->
          send!(socket.socket, [resp_line | encode_headers(headers)])
          %{socket | keepalive: keepalive, write_state: :sent}

        :inform ->
          send!(socket.socket, [resp_line | encode_headers(headers)])
          %{socket | keepalive: keepalive, write_state: :unsent}
      end
    end

    for code <- @standard_status_codes do
      reason = Plug.Conn.Status.reason_phrase(code)
      defp resp_line(:"HTTP/1.1", unquote(code)), do: unquote("HTTP/1.1 #{code} #{reason}\r\n")
      defp resp_line(:"HTTP/1.0", unquote(code)), do: unquote("HTTP/1.0 #{code} #{reason}\r\n")
    end

    defp resp_line(version, status),
      do: "#{version} #{status} #{Plug.Conn.Status.reason_phrase(status)}\r\n"

    # RFC9112§6.1 prohibits Transfer-Encoding in every response to an HTTP/1.0 request,
    # including a field supplied explicitly by the application.
    defp remove_http_1_0_transfer_encoding(headers, %@for{version: :"HTTP/1.0"}) do
      Enum.reject(headers, &(elem(&1, 0) == "transfer-encoding"))
    end

    defp remove_http_1_0_transfer_encoding(headers, _socket), do: headers

    defp handle_keepalive(status, headers, socket) do
      handle_keepalive_scanned(
        status,
        headers,
        socket,
        Bandit.Headers.get_header(headers, "connection")
      )
    end

    defp handle_keepalive_scanned(status, headers, socket, _resp_conn) when status in 100..199 do
      {headers, socket.keepalive}
    end

    defp handle_keepalive_scanned(
           _status,
           headers,
           %@for{close_after_response: true},
           _resp_conn
         ) do
      headers = [{"connection", "close"} | reject_connection_header(headers)]
      {headers, false}
    end

    defp handle_keepalive_scanned(_status, headers, socket, response_connection_header) do
      req_conn = socket.request_connection_header

      req_close? =
        req_conn != nil and req_conn != "keep-alive" and
          Bandit.Headers.token_list_member?(req_conn, "close")

      resp_close? =
        response_connection_header != nil and
          Bandit.Headers.token_list_member?(response_connection_header, "close")

      # Per RFC9112§9.3
      cond do
        req_close? or resp_close? ->
          # Per RFC9112§9.6, a party that intends to close the connection SHOULD send a
          # 'close' connection option in its final message. If the response hasn't already
          # declared this itself, do so now (this happens when the client, not the plug,
          # is the one that asked for the connection to close).
          headers =
            if resp_close? do
              headers
            else
              [{"connection", "close"} | reject_connection_header(headers)]
            end

          {headers, false}

        socket.version == :"HTTP/1.1" ->
          {headers, true}

        socket.version == :"HTTP/1.0" &&
            Bandit.Headers.token_list_member?(req_conn, "keep-alive") ->
          {[{"connection", "keep-alive"} | headers], true}

        true ->
          {[{"connection", "close"} | headers], false}
      end
    end

    defp reject_connection_header(headers) do
      if :lists.keymember("connection", 1, headers) do
        Enum.reject(headers, &(elem(&1, 0) == "connection"))
      else
        headers
      end
    end

    defp encode_headers([]), do: ["\r\n"]
    defp encode_headers([{k, v} | rest]), do: [k, ": ", v, "\r\n" | encode_headers(rest)]

    def send_data(%@for{write_state: :writing} = socket, data, end_request) do
      send!(socket.socket, [socket.send_buffer | data])
      write_state = if end_request, do: :sent, else: :writing
      %{socket | write_state: write_state, send_buffer: []}
    end

    def send_data(%@for{write_state: :chunking} = socket, "", true) do
      send!(socket.socket, "0\r\n\r\n")
      %{socket | write_state: :sent}
    end

    def send_data(%@for{write_state: :chunking} = socket, data, end_request) do
      byte_size = if is_binary(data), do: byte_size(data), else: IO.iodata_length(data)
      send!(socket.socket, [Integer.to_string(byte_size, 16), "\r\n", data, "\r\n"])
      write_state = if end_request, do: :sent, else: :chunking
      %{socket | write_state: write_state}
    end

    def send_data(%@for{write_state: :chunk_streaming} = socket, data, end_request) do
      send!(socket.socket, data)
      write_state = if end_request, do: :sent, else: :chunk_streaming
      %{socket | write_state: write_state}
    end

    # Coalesce headers + body into a single write for small clear-TCP files (<= 32KB) and all
    # TLS files (where kernel sendfile(2) is unavailable and SSL already reads in Erlang).
    @small_sendfile_threshold 32_768
    @ssl_sendfile_chunk_size 1_048_576

    def sendfile(%@for{write_state: :writing} = socket, _path, _offset, 0) do
      send!(socket.socket, socket.send_buffer)
      %{socket | write_state: :sent, send_buffer: []}
    end

    def sendfile(%@for{write_state: :writing} = socket, path, offset, length) do
      cond do
        ThousandIsland.Socket.secure?(socket.socket) ->
          sendfile_coalesced!(socket, path, offset, length, @ssl_sendfile_chunk_size)

        length <= @small_sendfile_threshold ->
          sendfile_coalesced!(socket, path, offset, length, length)

        true ->
          send!(socket.socket, socket.send_buffer)

          case ThousandIsland.Socket.sendfile(socket.socket, path, offset, length) do
            {:ok, _bytes_written} -> %{socket | write_state: :sent, send_buffer: []}
            {:error, reason} -> socket_error!(reason)
          end
      end
    end

    defp sendfile_coalesced!(socket, path, offset, length, chunk_size) do
      case :file.open(path, [:read, :raw, :binary]) do
        {:ok, fd} ->
          try do
            read_size = min(length, chunk_size)

            case :file.pread(fd, offset, read_size) do
              {:ok, data} ->
                send!(socket.socket, [socket.send_buffer | data])
                now_sent = byte_size(data)

                if now_sent < length do
                  sendfile_rest!(
                    socket.socket,
                    fd,
                    offset + now_sent,
                    length - now_sent,
                    chunk_size
                  )
                end

                %{socket | write_state: :sent, send_buffer: []}

              :eof ->
                send!(socket.socket, socket.send_buffer)
                %{socket | write_state: :sent, send_buffer: []}

              {:error, reason} ->
                socket_error!(reason)
            end
          after
            :file.close(fd)
          end

        {:error, reason} ->
          socket_error!(reason)
      end
    end

    defp sendfile_rest!(_ti_socket, _fd, _offset, remaining, _chunk_size) when remaining <= 0,
      do: :ok

    defp sendfile_rest!(ti_socket, fd, offset, remaining, chunk_size) do
      case :file.pread(fd, offset, min(remaining, chunk_size)) do
        {:ok, data} ->
          send!(ti_socket, data)
          now_sent = byte_size(data)
          sendfile_rest!(ti_socket, fd, offset + now_sent, remaining - now_sent, chunk_size)

        :eof ->
          :ok

        {:error, reason} ->
          socket_error!(reason)
      end
    end

    @spec send!(ThousandIsland.Socket.t(), iodata()) :: :ok | no_return()
    defp send!(socket, payload) do
      case ThousandIsland.Socket.send(socket, payload) do
        :ok ->
          :ok

        {:error, reason} ->
          # Prevent error handlers from possibly trying to send again
          send(self(), {:plug_conn, :sent})
          socket_error!(reason)
      end
    end

    def ensure_completed(%@for{read_state: :read} = socket), do: socket
    def ensure_completed(%@for{keepalive: false} = socket), do: socket

    def ensure_completed(%@for{} = socket) do
      case read_data(socket, []) do
        {:ok, _data, socket} -> socket
        {:more, _data, _socket} -> request_error!("Unable to read remaining data in request body")
      end
    rescue
      e in [Bandit.HTTPError] ->
        # If we got a timeout during ensure_completed (draining the body),
        # check if the client actually disconnected.
        if e.plug_status == :request_timeout do
          handle_timeout_with_disconnect_check!(socket.socket)
        else
          reraise e, __STACKTRACE__
        end
    end

    def supported_upgrade?(%@for{} = _socket, protocol), do: protocol == :websocket

    def send_on_error(%@for{}, %Bandit.TransportError{}), do: :ok

    def send_on_error(%@for{} = socket, error) do
      receive do
        {:plug_conn, :sent} -> %{socket | write_state: :sent}
      after
        0 ->
          status = error |> Plug.Exception.status() |> Plug.Conn.Status.code()

          # Empty error responses finish at the headers, without relying on a clean
          # EOF to delimit their body if the connection subsequently fails.
          headers = [{"connection", "close"}]
          headers = if status in 400..599, do: [{"content-length", "0"} | headers], else: headers

          # These responses do not pass through the adapter, which is where every other
          # response gets its date header (RFC9110§6.6.1)
          headers = [Bandit.Clock.date_header() | headers]

          try do
            send_headers(socket, status, headers, :no_body)
          rescue
            _e in [Bandit.TransportError, Bandit.HTTPError] -> :ok
          end
      end
    end

    @spec request_error!(term()) :: no_return()
    @spec request_error!(term(), Plug.Conn.status()) :: no_return()
    defp request_error!(reason, plug_status \\ :bad_request) do
      raise Bandit.HTTPError, message: to_string(reason), plug_status: plug_status
    end

    @spec socket_error!(term()) :: no_return()
    defp socket_error!(reason) do
      raise Bandit.TransportError, message: "Unrecoverable error: #{reason}", error: reason
    end
  end
end
