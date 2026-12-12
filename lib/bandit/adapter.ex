defmodule Bandit.Adapter do
  @moduledoc false
  # Implements the Plug-facing `Plug.Conn.Adapter` behaviour. These functions provide the primary
  # mechanism for Plug applications to interact with a client, including functions to read the
  # client body (if sent) and send response information back to the client. The concerns in this
  # module are broadly about the semantics of HTTP in general, and less about transport-specific
  # concerns, which are managed by the underlying `Bandit.HTTPTransport` implementation

  @behaviour Plug.Conn.Adapter
  @already_sent {:plug_conn, :sent}

  defstruct transport: nil,
            owner_pid: nil,
            method: nil,
            status: nil,
            content_encodings: [],
            compression_context: nil,
            upgrade: nil,
            expect_continue: false,
            metrics: %{},
            opts: []

  @typedoc "A struct for backing a Plug.Conn.Adapter"
  @type t :: %__MODULE__{
          transport: Bandit.HTTPTransport.t(),
          owner_pid: pid() | nil,
          method: Plug.Conn.method() | nil,
          status: Plug.Conn.status() | nil,
          content_encodings: [String.t()],
          compression_context: Bandit.Compression.t() | nil,
          upgrade: nil | {:websocket, opts :: keyword(), websocket_opts :: keyword()},
          expect_continue: boolean(),
          metrics: map(),
          opts: %{
            required(:http) => Bandit.http_options(),
            required(:websocket) => Bandit.websocket_options()
          }
        }

  def init(owner_pid, transport, method, headers, opts, version \\ nil) do
    accept_encoding = Bandit.Headers.get_header(headers, "accept-encoding")
    expect = Bandit.Headers.get_header(headers, "expect")
    init_extracted(owner_pid, transport, method, accept_encoding, expect, opts, version)
  end

  @doc false
  def init_extracted(owner_pid, transport, method, accept_encoding, expect, opts, version) do
    version = version || Bandit.HTTPTransport.version(transport)

    content_encodings =
      Bandit.Compression.negotiate_content_encodings(accept_encoding, opts.http)

    expect_continue =
      expect != nil and version in [:"HTTP/1.1", :"HTTP/2"] and
        Bandit.Headers.ascii_iequal_lower?(expect, "100-continue")

    %__MODULE__{
      transport: transport,
      owner_pid: owner_pid,
      method: method,
      content_encodings: content_encodings,
      expect_continue: expect_continue,
      metrics: %{req_header_end_time: :erlang.monotonic_time()},
      opts: opts
    }
  end

  @impl Plug.Conn.Adapter
  def read_req_body(%__MODULE__{} = adapter, opts) do
    validate_calling_process!(adapter)
    adapter = maybe_send_continue(adapter)

    metrics =
      case adapter.metrics do
        %{req_body_start_time: _} ->
          adapter.metrics

        m ->
          Map.put(m, :req_body_start_time, :erlang.monotonic_time())
      end

    case Bandit.HTTPTransport.read_data(adapter.transport, opts) do
      {:ok, body, transport} ->
        body = if is_binary(body), do: body, else: IO.iodata_to_binary(body)

        metrics =
          metrics
          |> Map.put(:req_body_bytes, Map.get(metrics, :req_body_bytes, 0) + byte_size(body))
          |> Map.put(:req_body_end_time, :erlang.monotonic_time())

        {:ok, body, %{adapter | transport: transport, metrics: metrics}}

      {:more, body, transport} ->
        body = if is_binary(body), do: body, else: IO.iodata_to_binary(body)

        metrics =
          Map.put(
            metrics,
            :req_body_bytes,
            Map.get(metrics, :req_body_bytes, 0) + byte_size(body)
          )

        {:more, body, %{adapter | transport: transport, metrics: metrics}}
    end
  end

  # Only send the interim response if nothing has been sent to the client yet - if the plug
  # already sent its own informational response (e.g. explicitly called `inform/3`) or has
  # already committed a final response, `adapter.status` will be non-nil and any response
  # already unblocks a client that's waiting on Expect: 100-continue, so sending our own would
  # be redundant (and, for a final response, would corrupt the response stream).
  defp maybe_send_continue(%__MODULE__{expect_continue: true, status: nil} = adapter),
    do: send_headers(%{adapter | expect_continue: false}, 100, [], :inform)

  # Any other body read also means the expectation is no longer pending, even if we didn't send
  # the 100 ourselves (eg: the plug already sent an informational response other than 100)
  defp maybe_send_continue(%__MODULE__{expect_continue: true} = adapter),
    do: %{adapter | expect_continue: false}

  defp maybe_send_continue(adapter), do: adapter

  ##################
  # Response Sending
  ##################

  @impl Plug.Conn.Adapter
  def send_resp(%__MODULE__{} = adapter, status, headers, body) do
    validate_calling_process!(adapter)
    start_time = :erlang.monotonic_time()

    body_length = if is_binary(body), do: byte_size(body), else: IO.iodata_length(body)
    {headers, compression_context} = Bandit.Compression.new(adapter, status, headers, body_length)
    {encoded_body, compression_metrics} = Bandit.Compression.close(compression_context, body)

    encoded_length =
      if compression_context.method == :identity,
        do: body_length,
        else: IO.iodata_length(encoded_body)

    compression_info =
      case compression_metrics do
        %{
          resp_compression_method: method_str,
          resp_uncompressed_body_bytes: uncompressed_bytes
        } ->
          {method_str, uncompressed_bytes}

        _ ->
          nil
      end

    {has_cl?, has_date?, resp_conn} = Bandit.Headers.scan_resp_headers(headers)

    headers =
      Bandit.Headers.add_content_length_scanned(
        headers,
        has_cl?,
        encoded_length,
        status,
        adapter.method
      )

    headers = if has_date?, do: headers, else: [Bandit.Clock.date_header() | headers]

    {headers, resp_conn} =
      if adapter.expect_continue and status not in 100..199 and
           get_http_protocol(adapter) == :"HTTP/1.1" and is_nil(resp_conn) do
        {[{"connection", "close"} | headers], "close"}
      else
        {headers, resp_conn}
      end

    send_body? = send_resp_body?(adapter.method, status)

    {socket, data_size} =
      case adapter.transport do
        %Bandit.HTTP1.Socket{write_state: :unsent} = h1_socket when send_body? ->
          close_connect? = adapter.method == "CONNECT" and status in 200..299

          socket =
            Bandit.HTTPTransport.Bandit.HTTP1.Socket.send_resp_raw(
              h1_socket,
              status,
              headers,
              encoded_body,
              close_connect?,
              resp_conn
            )

          {socket, encoded_length}

        transport ->
          body_disposition = if send_body?, do: :raw, else: :no_body

          socket =
            Bandit.HTTPTransport.send_headers(transport, status, headers, body_disposition)
            |> maybe_close_for_connect(adapter.method, status)

          if send_body? do
            {Bandit.HTTPTransport.send_data(socket, encoded_body, true), encoded_length}
          else
            {socket, 0}
          end
      end

    end_time = :erlang.monotonic_time()

    metrics =
      build_send_resp_metrics(adapter.metrics, start_time, end_time, data_size, compression_info)

    adapter = %{adapter | status: status, transport: socket, metrics: metrics}
    send(adapter.owner_pid, @already_sent)
    {:ok, nil, adapter}
  end

  defp build_send_resp_metrics(
         %{req_header_end_time: req_header_end_time} = old_metrics,
         start_time,
         end_time,
         data_size,
         nil
       )
       when map_size(old_metrics) == 1 do
    %{
      req_header_end_time: req_header_end_time,
      resp_start_time: start_time,
      resp_body_bytes: data_size,
      resp_end_time: end_time
    }
  end

  defp build_send_resp_metrics(
         %{req_header_end_time: req_header_end_time} = old_metrics,
         start_time,
         end_time,
         data_size,
         {method_str, uncompressed_bytes}
       )
       when map_size(old_metrics) == 1 do
    %{
      req_header_end_time: req_header_end_time,
      resp_start_time: start_time,
      resp_body_bytes: data_size,
      resp_end_time: end_time,
      resp_compression_method: method_str,
      resp_uncompressed_body_bytes: uncompressed_bytes
    }
  end

  defp build_send_resp_metrics(old_metrics, start_time, end_time, data_size, nil) do
    Map.merge(old_metrics, %{
      resp_start_time: start_time,
      resp_body_bytes: Map.get(old_metrics, :resp_body_bytes, 0) + data_size,
      resp_end_time: end_time
    })
  end

  defp build_send_resp_metrics(
         old_metrics,
         start_time,
         end_time,
         data_size,
         {method_str, uncompressed_bytes}
       ) do
    Map.merge(old_metrics, %{
      resp_start_time: start_time,
      resp_body_bytes: Map.get(old_metrics, :resp_body_bytes, 0) + data_size,
      resp_end_time: end_time,
      resp_compression_method: method_str,
      resp_uncompressed_body_bytes: uncompressed_bytes
    })
  end

  @impl Plug.Conn.Adapter
  def send_file(
        %__MODULE__{} = adapter,
        status,
        headers,
        path,
        offset,
        length
      ) do
    if offset < 0, do: raise("Offset cannot be negative")
    if is_number(length) && length <= 0, do: raise("Length cannot be zero or negative")

    validate_calling_process!(adapter)
    start_time = :erlang.monotonic_time()
    {:ok, fileinfo} = :file.read_file_info(path, [:raw, time: :universal])
    {:file_info, size, :regular, _, _, _, _, _, _, _, _, _, _, _} = fileinfo
    length = if length == :all, do: size - offset, else: length

    if length >= 0 and offset + length <= size do
      headers = Bandit.Headers.add_content_length(headers, length, status, adapter.method)
      adapter = send_headers(adapter, status, headers, :raw)

      {socket, bytes_actually_written} =
        if send_resp_body?(adapter),
          do: {Bandit.HTTPTransport.sendfile(adapter.transport, path, offset, length), length},
          else: {adapter.transport, 0}

      metrics =
        Map.merge(adapter.metrics, %{
          resp_body_bytes: bytes_actually_written,
          resp_start_time: start_time,
          resp_end_time: :erlang.monotonic_time()
        })

      send(adapter.owner_pid, @already_sent)
      {:ok, nil, %{adapter | transport: socket, metrics: metrics}}
    else
      raise "Cannot read #{length} bytes starting at #{offset} as #{path} is only #{size} octets in length"
    end
  end

  @impl Plug.Conn.Adapter
  def send_chunked(%__MODULE__{} = adapter, status, headers) do
    validate_calling_process!(adapter)
    start_time = :erlang.monotonic_time()
    metrics = Map.put(adapter.metrics, :resp_start_time, start_time)

    # When the caller declares a content-length up front, stream a
    # length-delimited body instead of chunked transfer-encoding. The HTTP/1
    # transport already does this (the `:chunk_encoded when has_content_length`
    # path writes raw bytes via the `:chunk_streaming` write state), and HTTP/2
    # carries the length in its header block with no framing change. Response
    # compression would rewrite the body and invalidate the declared length, so
    # it is disabled in this mode — the caller owns the exact bytes and must send
    # precisely `content-length` of them via chunk/2.
    {headers, compression_context} =
      if is_nil(Bandit.Headers.get_header(headers, "content-length")) do
        Bandit.Compression.new(adapter, status, headers, nil, true)
      else
        {headers, %Bandit.Compression{method: :identity}}
      end

    adapter = %{adapter | metrics: metrics, compression_context: compression_context}
    send(adapter.owner_pid, @already_sent)
    {:ok, nil, send_headers(adapter, status, headers, :chunk_encoded)}
  end

  @impl Plug.Conn.Adapter
  def chunk(%__MODULE__{} = adapter, chunk) do
    # Sending an empty chunk implicitly ends the response. This is a bit of an undefined corner of
    # the Plug.Conn.Adapter behaviour (see https://github.com/elixir-plug/plug/pull/535 for
    # details) and ending the response here carves closest to the underlying HTTP/1.1 behaviour
    # (RFC9112§7.1). Since there is no notion of chunked encoding is in HTTP/2 anyway (RFC9113§8.1)
    # this entire section of the API is a bit slanty regardless.

    validate_calling_process!(adapter)

    # chunk/2 is unique among Plug.Conn.Adapter's sending callbacks in that it can return an error
    # tuple instead of just raising or dying on error. Rescue here to implement this
    try do
      chunk_size = if is_binary(chunk), do: byte_size(chunk), else: IO.iodata_length(chunk)

      if chunk_size == 0 do
        if adapter.compression_context.method == :identity do
          {:ok, nil, send_data_with_size(adapter, "", 0, true)}
        else
          {encoded_chunk, compression_metrics} =
            Bandit.Compression.close(adapter.compression_context)

          adapter = %{adapter | metrics: Map.merge(adapter.metrics, compression_metrics)}

          adapter =
            if encoded_chunk != [] do
              send_data(adapter, encoded_chunk, false)
            else
              adapter
            end

          {:ok, nil, send_data_with_size(adapter, "", 0, true)}
        end
      else
        if adapter.compression_context.method == :identity do
          {:ok, nil, send_data_with_size(adapter, chunk, chunk_size, false)}
        else
          {encoded_chunk, compression_context} =
            Bandit.Compression.compress_chunk(chunk, adapter.compression_context)

          adapter = %{adapter | compression_context: compression_context}
          {:ok, nil, send_data(adapter, encoded_chunk, false)}
        end
      end
    rescue
      error in Bandit.TransportError -> {:error, error.error}
      error -> {:error, Exception.message(error)}
    end
  end

  @impl Plug.Conn.Adapter
  def inform(%__MODULE__{} = adapter, status, headers) do
    validate_calling_process!(adapter)

    # It's a bit weird to be casing on the underlying version here, but whether or not to send
    # an informational response is actually defined in RFC9110§15.2 so we consider it as an aspect
    # of semantics that belongs here and not in the underlying transport
    if get_http_protocol(adapter) == :"HTTP/1.0" do
      {:error, :not_supported}
    else
      adapter = if status == 100, do: %{adapter | expect_continue: false}, else: adapter

      # inform/3 headers may come in as a keyword list (atoms) or already-stringified tuples
      headers = normalize_inform_headers(headers)
      {:ok, send_headers(adapter, status, headers, :inform)}
    end
  end

  defp normalize_inform_headers([]), do: []

  defp normalize_inform_headers([{header, _value} | _rest] = headers) when is_binary(header) do
    if all_binary_keys?(headers),
      do: headers,
      else: Enum.map(headers, fn {h, v} -> {to_string(h), v} end)
  end

  defp normalize_inform_headers(headers) do
    Enum.map(headers, fn {header, value} -> {to_string(header), value} end)
  end

  defp all_binary_keys?([]), do: true
  defp all_binary_keys?([{k, _} | rest]) when is_binary(k), do: all_binary_keys?(rest)
  defp all_binary_keys?(_), do: false

  defp send_headers(adapter, status, headers, body_disposition) do
    headers =
      if is_nil(Bandit.Headers.get_header(headers, "date")) do
        [Bandit.Clock.date_header() | headers]
      else
        headers
      end

    headers = maybe_close_for_unhonored_expect(headers, adapter, status)

    adapter = %{adapter | status: status}

    # An informational response never has a body and is always followed by the final response
    # (RFC9110§15.2), so whether the final response carries a body has no bearing on it
    body_disposition =
      if body_disposition == :inform or send_resp_body?(adapter),
        do: body_disposition,
        else: :no_body

    socket =
      Bandit.HTTPTransport.send_headers(adapter.transport, status, headers, body_disposition)
      |> maybe_close_for_connect(adapter.method, status)

    %{adapter | transport: socket}
  end

  defp send_data(adapter, data, end_request) do
    if send_resp_body?(adapter) do
      data_size = if is_binary(data), do: byte_size(data), else: IO.iodata_length(data)
      send_data_with_size(adapter, data, data_size, end_request)
    else
      send_data_with_size(adapter, data, 0, end_request)
    end
  end

  defp send_data_with_size(adapter, data, data_size, end_request) do
    {socket, actual_size} =
      if send_resp_body?(adapter) do
        {Bandit.HTTPTransport.send_data(adapter.transport, data, end_request), data_size}
      else
        {adapter.transport, 0}
      end

    metrics =
      Map.put(
        adapter.metrics,
        :resp_body_bytes,
        Map.get(adapter.metrics, :resp_body_bytes, 0) + actual_size
      )

    metrics =
      if end_request,
        do: Map.put(metrics, :resp_end_time, :erlang.monotonic_time()),
        else: metrics

    %{adapter | transport: socket, metrics: metrics}
  end

  # Per RFC9110§10.1.1, a client that asked for a 100 Continue and never got one may never
  # send the request body, so close rather than trying to drain a body that may never arrive.
  # HTTP/1.1 only: an HTTP/2 stream's ensure_completed already handles an unread body without
  # draining. (This check is only needed to exclude HTTP/2)
  defp maybe_close_for_unhonored_expect(headers, adapter, status) do
    if adapter.expect_continue and status not in 100..199 and
         get_http_protocol(adapter) == :"HTTP/1.1" and
         is_nil(Bandit.Headers.get_header(headers, "connection")) do
      [{"connection", "close"} | headers]
    else
      headers
    end
  end

  # RFC9110§9.3.6 ends HTTP after a successful CONNECT. We do not implement tunneling.
  defp maybe_close_for_connect(%Bandit.HTTP1.Socket{} = socket, "CONNECT", status)
       when status in 200..299,
       do: %{socket | keepalive: false}

  defp maybe_close_for_connect(socket, _method, _status), do: socket

  defp send_resp_body?(%{method: method, status: status}), do: send_resp_body?(method, status)

  defp send_resp_body?("HEAD", _status), do: false
  defp send_resp_body?(_method, 204), do: false
  defp send_resp_body?(_method, 304), do: false
  defp send_resp_body?(_method, _status), do: true

  @impl Plug.Conn.Adapter
  def upgrade(%__MODULE__{} = adapter, protocol, opts) do
    if Keyword.get(adapter.opts.websocket, :enabled, true) &&
         Bandit.HTTPTransport.supported_upgrade?(adapter.transport, protocol),
       do: {:ok, %{adapter | upgrade: {protocol, opts, adapter.opts.websocket}}},
       else: {:error, :not_supported}
  end

  @impl Plug.Conn.Adapter
  def push(_adapter, _path, _headers), do: {:error, :not_supported}

  @impl Plug.Conn.Adapter
  def get_peer_data(%__MODULE__{} = adapter),
    do: Bandit.HTTPTransport.peer_data(adapter.transport)

  @impl Plug.Conn.Adapter
  def get_sock_data(%__MODULE__{} = adapter),
    do: Bandit.HTTPTransport.sock_data(adapter.transport)

  @impl Plug.Conn.Adapter
  def get_ssl_data(%__MODULE__{} = adapter),
    do: Bandit.HTTPTransport.ssl_data(adapter.transport)

  @impl Plug.Conn.Adapter
  def get_http_protocol(%__MODULE__{} = adapter),
    do: Bandit.HTTPTransport.version(adapter.transport)

  defp validate_calling_process!(%{owner_pid: owner}) when owner == self(), do: :ok
  defp validate_calling_process!(_), do: raise("Adapter functions must be called by stream owner")
end
