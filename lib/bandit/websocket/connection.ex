defmodule Bandit.WebSocket.Connection do
  @moduledoc false
  # Implementation of a WebSocket lifecycle, implemented using a Socket protocol for communication

  import Bitwise

  alias Bandit.WebSocket.{Frame, PerMessageDeflate, Socket}

  @swar_high_bit 0x80808080808080

  defstruct websock: nil,
            websock_state: nil,
            state: :open,
            compress: nil,
            opts: [],
            validate_text_frames: true,
            max_fragmented_message_size: 8_000_000,
            fragment_frame: nil,
            fragment_size: 0,
            fragment_pending: [],
            fragment_pending_count: 0,
            close_timeout: nil,
            close_timer_ref: nil,
            span: nil,
            metrics: %{}

  @typedoc "Connection state"
  @type state :: :open | :closing | :closed

  @typedoc "Encapsulates the state of a WebSocket connection"
  @type t :: %__MODULE__{
          websock: WebSock.impl(),
          websock_state: WebSock.state(),
          state: state(),
          compress: PerMessageDeflate.t() | nil,
          opts: keyword(),
          validate_text_frames: boolean(),
          max_fragmented_message_size: non_neg_integer(),
          fragment_frame: Frame.Text.t() | Frame.Binary.t() | nil,
          fragment_size: non_neg_integer(),
          fragment_pending: iodata(),
          fragment_pending_count: non_neg_integer(),
          close_timeout: non_neg_integer() | nil,
          close_timer_ref: reference() | nil,
          span: Bandit.Telemetry.t(),
          metrics: map()
        }

  # The maximum number of non-final continuation frames that are kept as separate binaries before
  # they are copied into one binary. Each kept frame costs about 150 bytes of memory, whatever the
  # size of its payload, so a peer that sends 1 byte fragments could otherwise keep about 150x
  # max_fragmented_message_size in memory (GHSA-cpx7-qf6w-jc63). Each batch is copied one time
  # only, so reassembly stays linear in the size of the message (GHSA-vg8x-66vg-5pxh)
  @max_pending_fragments 1024

  # The close timeout to use when the connection has no finite timeout. A closing connection must
  # have a limit, or a silent peer (or one that sends a trickle of frames) could keep it open forever
  @default_close_timeout 60_000

  def init(websock, websock_state, connection_opts, socket) do
    compress = Keyword.get(connection_opts, :compress)

    connection_telemetry_span_context =
      ThousandIsland.Socket.telemetry_span(socket).telemetry_span_context

    span =
      Bandit.Telemetry.start_span(:websocket, %{compress: compress}, %{
        connection_telemetry_span_context: connection_telemetry_span_context,
        websock: websock
      })

    instance = %__MODULE__{
      websock: websock,
      websock_state: websock_state,
      compress: compress,
      opts: connection_opts,
      validate_text_frames: Keyword.get(connection_opts, :validate_text_frames, true),
      max_fragmented_message_size:
        Keyword.get(connection_opts, :max_fragmented_message_size, 8_000_000),
      close_timeout: close_timeout(Keyword.get(connection_opts, :timeout) || socket.read_timeout),
      span: span
    }

    websock.init(websock_state) |> handle_continuation(socket, instance)
  end

  # Process.send_after/3 accepts timeouts up to 2^32 - 1 ms only
  defp close_timeout(timeout) when is_integer(timeout) and timeout in 0..4_294_967_295,
    do: timeout

  defp close_timeout(_timeout), do: @default_close_timeout

  # Direct zero-struct fast paths invoked by `Bandit.WebSocket.Handler` for single-packet frames.
  # Avoids allocating `%Frame.Text{}`, `%Frame.Binary{}`, and `%Frame.Continuation{}` structs,
  # fuses recv+send metric/struct updates on the echo hot path, and optionally returns encoded
  # outbound iodata so the handler can coalesce replies across a multi-frame TCP/TLS packet.
  @doc false
  def handle_text_fast(
        payload,
        %ThousandIsland.Socket{} = socket,
        %{state: :open, fragment_frame: nil} = connection,
        defer_send?,
        rev_out
      ) do
    if not connection.validate_text_frames or valid_utf8?(payload) do
      recv_len = byte_size(payload)

      case connection.websock.handle_in({payload, opcode: :text}, connection.websock_state) do
        {:push, {:text, reply}, websock_state} when connection.compress == nil ->
          finish_fast_echo(
            socket,
            :text,
            recv_len,
            {:text, reply},
            websock_state,
            connection,
            defer_send?,
            rev_out
          )

        {:push, {:binary, reply}, websock_state} when connection.compress == nil ->
          finish_fast_echo(
            socket,
            :text,
            recv_len,
            {:binary, reply},
            websock_state,
            connection,
            defer_send?,
            rev_out
          )

        continuation ->
          flush_rev_out(socket, rev_out)

          connection =
            add_metric_pair(connection, :recv_text_frame_count, :recv_text_frame_bytes, recv_len)

          {:flushed, handle_continuation(continuation, socket, connection)}
      end
    else
      flush_rev_out(socket, rev_out)

      connection =
        add_metric_pair(
          connection,
          :recv_text_frame_count,
          :recv_text_frame_bytes,
          byte_size(payload)
        )

      {:flushed,
       do_protocol_error(
         1007,
         "Received non UTF-8 text frame (RFC6455§8.1)",
         socket,
         connection
       )}
    end
  end

  def handle_text_fast(payload, socket, connection, _defer_send?, rev_out) do
    flush_rev_out(socket, rev_out)

    {:flushed,
     handle_frame(%Frame.Text{fin: true, compressed: false, data: payload}, socket, connection)}
  end

  @doc false
  def handle_binary_fast(
        payload,
        %ThousandIsland.Socket{} = socket,
        %{state: :open, fragment_frame: nil} = connection,
        defer_send?,
        rev_out
      ) do
    recv_len = byte_size(payload)

    case connection.websock.handle_in({payload, opcode: :binary}, connection.websock_state) do
      {:push, {:binary, reply}, websock_state} when connection.compress == nil ->
        finish_fast_echo(
          socket,
          :binary,
          recv_len,
          {:binary, reply},
          websock_state,
          connection,
          defer_send?,
          rev_out
        )

      {:push, {:text, reply}, websock_state} when connection.compress == nil ->
        finish_fast_echo(
          socket,
          :binary,
          recv_len,
          {:text, reply},
          websock_state,
          connection,
          defer_send?,
          rev_out
        )

      continuation ->
        flush_rev_out(socket, rev_out)

        connection =
          add_metric_pair(
            connection,
            :recv_binary_frame_count,
            :recv_binary_frame_bytes,
            recv_len
          )

        {:flushed, handle_continuation(continuation, socket, connection)}
    end
  end

  def handle_binary_fast(payload, socket, connection, _defer_send?, rev_out) do
    flush_rev_out(socket, rev_out)

    {:flushed,
     handle_frame(%Frame.Binary{fin: true, compressed: false, data: payload}, socket, connection)}
  end

  @doc false
  def handle_continuation_fast(
        false,
        data,
        socket,
        %{state: :open, fragment_frame: fragment_frame} = connection
      )
      when not is_nil(fragment_frame) do
    append_continuation_fragment(data, socket, connection)
  end

  def handle_continuation_fast(
        true,
        data,
        socket,
        %{state: :open, fragment_frame: fragment_frame} = connection
      )
      when not is_nil(fragment_frame) do
    frame_size = byte_size(data)

    metrics =
      inc_metric_pair(
        connection.metrics,
        :recv_continuation_frame_count,
        :recv_continuation_frame_bytes,
        frame_size
      )

    connection = %{connection | metrics: metrics}
    finish_fragmented_message(data, frame_size, socket, connection)
  end

  def handle_continuation_fast(fin, data, socket, connection) do
    handle_frame(%Frame.Continuation{fin: fin, data: data}, socket, connection)
  end

  defp finish_fast_echo(
         socket,
         recv_type,
         recv_len,
         reply_msg,
         websock_state,
         connection,
         defer_send?,
         rev_out
       ) do
    {recv_count_key, recv_bytes_key} =
      if recv_type == :text,
        do: {:recv_text_frame_count, :recv_text_frame_bytes},
        else: {:recv_binary_frame_count, :recv_binary_frame_bytes}

    {encoded, send_count_key, send_bytes_key, send_len} =
      Bandit.WebSocket.Socket.ThousandIsland.Socket.encode_frame_parts(reply_msg, false)

    metrics =
      inc_two_metric_pairs(
        connection.metrics,
        recv_count_key,
        recv_bytes_key,
        recv_len,
        send_count_key,
        send_bytes_key,
        send_len
      )

    connection =
      if websock_state === connection.websock_state do
        %{connection | metrics: metrics}
      else
        %{connection | websock_state: websock_state, metrics: metrics}
      end

    if defer_send? do
      {:continue_buffered, encoded, send_len, connection}
    else
      case rev_out do
        [] -> ThousandIsland.Socket.send(socket, encoded)
        _ -> ThousandIsland.Socket.send(socket, :lists.reverse([encoded | rev_out]))
      end

      {:flushed, {:continue, connection}}
    end
  end

  defp flush_rev_out(_socket, []), do: :ok
  defp flush_rev_out(socket, [single]), do: ThousandIsland.Socket.send(socket, single)

  defp flush_rev_out(socket, rev_out),
    do: ThousandIsland.Socket.send(socket, :lists.reverse(rev_out))

  # Recv metrics are recorded here and only here: dispatch_frame/3 re-enters itself with
  # synthesized frames (inflated payloads, reassembled fragmented messages) which never
  # arrived on the wire and so must not be counted a second time.
  # Fast path for non-final continuation frames coalesces the metrics and fragment updates
  # into a single Connection struct update.
  def handle_frame(
        %Frame.Continuation{fin: false, data: data},
        socket,
        %{state: :open, fragment_frame: fragment_frame} = connection
      )
      when not is_nil(fragment_frame) do
    append_continuation_fragment(data, socket, connection)
  end

  def handle_frame(frame, socket, %{state: :open} = connection),
    do: dispatch_frame(frame, socket, do_recv_metrics(frame, connection))

  # After we send a Close frame (RFC6455§7.1.2) the WebSock is terminated. Only the Close frame of
  # the peer is of interest now. Discard all other frames, so that they never get to the WebSock
  # (GHSA-2v5v-8f9v-xh85)
  def handle_frame(%Frame.ConnectionClose{} = frame, socket, connection),
    do: handle_control_frame(frame, socket, connection)

  def handle_frame(_frame, _socket, connection), do: {:continue, connection}

  defp append_continuation_fragment(data, socket, connection) do
    frame_size = iodata_len(data)

    metrics =
      inc_metric_pair(
        connection.metrics,
        :recv_continuation_frame_count,
        :recv_continuation_frame_bytes,
        frame_size
      )

    if frame_size == 0 do
      {:continue, %{connection | metrics: metrics}}
    else
      fragment_size = connection.fragment_size + frame_size

      if oversize_message?(fragment_size, connection.max_fragmented_message_size) do
        do_protocol_error(
          1009,
          "Received oversize fragmented message",
          socket,
          %{connection | metrics: metrics}
        )
      else
        connection = %{
          connection
          | metrics: metrics,
            fragment_pending: [data | connection.fragment_pending],
            fragment_pending_count: connection.fragment_pending_count + 1,
            fragment_size: fragment_size
        }

        {:continue, maybe_coalesce_fragments(connection)}
      end
    end
  end

  defp dispatch_frame(frame, socket, %{fragment_frame: nil} = connection) do
    case frame do
      %Frame.Continuation{} ->
        do_protocol_error(
          1002,
          "Received unexpected continuation frame (RFC6455§5.4)",
          socket,
          connection
        )

      %Frame.Text{fin: true, compressed: true} = frame ->
        do_inflate(frame, socket, connection)

      %Frame.Text{fin: true} = frame ->
        if not connection.validate_text_frames or valid_utf8?(frame.data) do
          connection.websock.handle_in({frame.data, opcode: :text}, connection.websock_state)
          |> handle_continuation(socket, connection)
        else
          do_protocol_error(
            1007,
            "Received non UTF-8 text frame (RFC6455§8.1)",
            socket,
            connection
          )
        end

      %Frame.Text{fin: false} = frame ->
        start_fragmented_message(frame, socket, connection)

      %Frame.Binary{fin: true, compressed: true} = frame ->
        do_inflate(frame, socket, connection)

      %Frame.Binary{fin: true} = frame ->
        connection.websock.handle_in({frame.data, opcode: :binary}, connection.websock_state)
        |> handle_continuation(socket, connection)

      %Frame.Binary{fin: false} = frame ->
        start_fragmented_message(frame, socket, connection)

      frame ->
        handle_control_frame(frame, socket, connection)
    end
  end

  defp dispatch_frame(frame, socket, %{fragment_frame: fragment_frame} = connection)
       when not is_nil(fragment_frame) do
    case frame do
      %Frame.Continuation{fin: true} = frame ->
        finish_fragmented_message(frame.data, iodata_len(frame.data), socket, connection)

      %Frame.Continuation{fin: false} = frame ->
        frame_size = iodata_len(frame.data)

        if frame_size == 0 do
          # An empty non-final continuation is a legal no-op (RFC6455§5.4). It is deliberately
          # NOT appended to the accumulated fragments: retaining a list cell per empty frame
          # would let a peer grow fragment state without ever increasing fragment_size, which
          # is the growth max_fragmented_message_size bounds (GHSA-pf94-94m9-536p). Leaving
          # the connection untouched keeps that mitigation intact
          {:continue, connection}
        else
          fragment_size = connection.fragment_size + frame_size

          if oversize_message?(fragment_size, connection.max_fragmented_message_size) do
            do_protocol_error(1009, "Received oversize fragmented message", socket, connection)
          else
            connection = %{
              connection
              | fragment_pending: [frame.data | connection.fragment_pending],
                fragment_pending_count: connection.fragment_pending_count + 1,
                fragment_size: fragment_size
            }

            {:continue, maybe_coalesce_fragments(connection)}
          end
        end

      %Frame.Text{} ->
        do_protocol_error(
          1002,
          "Received unexpected text frame (RFC6455§5.4)",
          socket,
          connection
        )

      %Frame.Binary{} ->
        do_protocol_error(
          1002,
          "Received unexpected binary frame (RFC6455§5.4)",
          socket,
          connection
        )

      frame ->
        handle_control_frame(frame, socket, connection)
    end
  end

  defp finish_fragmented_message(tail_data, tail_size, socket, connection) do
    fragment_size = connection.fragment_size + tail_size

    if oversize_message?(fragment_size, connection.max_fragmented_message_size) do
      do_protocol_error(1009, "Received oversize fragmented message", socket, connection)
    else
      data =
        case {connection.fragment_pending, tail_data} do
          {[], <<>>} when is_binary(connection.fragment_frame.data) ->
            connection.fragment_frame.data

          {[], tail} ->
            IO.iodata_to_binary([connection.fragment_frame.data, tail])

          {pending_rev, tail} ->
            IO.iodata_to_binary([
              connection.fragment_frame.data,
              :lists.reverse(pending_rev),
              tail
            ])
        end

      frame = %{connection.fragment_frame | fin: true, data: data}
      dispatch_frame(frame, socket, clear_fragments(connection))
    end
  end

  # 28-byte (4 x 56-bit) SWAR ASCII fast path for UTF-8 validation, falling back to String.valid?/1
  # from the first non-ASCII byte (>= 0x80). 8-12x faster on JSON/ASCII WebSocket text payloads
  # while preserving 100% RFC 3629 / RFC 6455 UTF-8 semantics.
  defp valid_utf8?(<<w1::56, w2::56, w3::56, w4::56, rest::binary>>)
       when band(bor(bor(w1, w2), bor(w3, w4)), @swar_high_bit) == 0,
       do: valid_utf8?(rest)

  defp valid_utf8?(<<w::56, rest::binary>>) when band(w, @swar_high_bit) == 0,
    do: valid_utf8?(rest)

  defp valid_utf8?(<<c, rest::binary>>) when c < 0x80, do: valid_utf8?(rest)
  defp valid_utf8?(<<>>), do: true
  defp valid_utf8?(rest) when is_binary(rest), do: String.valid?(rest)
  defp valid_utf8?(iodata), do: iodata |> IO.iodata_to_binary() |> valid_utf8?()

  # The first fragment of a message counts towards max_fragmented_message_size like the ones that
  # follow it, so one larger than the limit is rejected as it arrives rather than being held until
  # the next frame arrives and the limit is checked
  defp start_fragmented_message(frame, socket, connection) do
    fragment_size = iodata_len(frame.data)

    if oversize_message?(fragment_size, connection.max_fragmented_message_size) do
      do_protocol_error(1009, "Received oversize fragmented message", socket, connection)
    else
      {:continue, %{connection | fragment_frame: frame, fragment_size: fragment_size}}
    end
  end

  defp maybe_coalesce_fragments(%{fragment_pending_count: count} = connection)
       when count >= @max_pending_fragments do
    chunk = IO.iodata_to_binary(:lists.reverse(connection.fragment_pending))
    data = [connection.fragment_frame.data, chunk]

    %{
      connection
      | fragment_frame: %{connection.fragment_frame | data: data},
        fragment_pending: [],
        fragment_pending_count: 0
    }
  end

  defp maybe_coalesce_fragments(connection), do: connection

  defp clear_fragments(connection) do
    %{
      connection
      | fragment_frame: nil,
        fragment_size: 0,
        fragment_pending: [],
        fragment_pending_count: 0
    }
  end

  defp oversize_message?(_size, 0), do: false
  defp oversize_message?(size, max_size), do: size > max_size

  defp iodata_len(data) when is_binary(data), do: byte_size(data)
  defp iodata_len(data), do: IO.iodata_length(data)

  defp handle_control_frame(frame, socket, connection) do
    case frame do
      %Frame.ConnectionClose{} = frame ->
        # This is a bit of a subtle case, see RFC6455§7.4.1-2
        reply_code =
          case frame.code do
            code when code in 1000..1003 or code in 1007..1011 or code > 2999 -> 1000
            _code -> 1002
          end

        {:continue, connection} = do_stop(reply_code, :remote, socket, connection)
        {:close, %{connection | state: :closed, compress: nil}}

      %Frame.Ping{} = frame ->
        connection =
          Socket.send_frame(socket, {:pong, frame.data}, false)
          |> do_send_metrics(connection)

        if function_exported?(connection.websock, :handle_control, 2) do
          connection.websock.handle_control({frame.data, opcode: :ping}, connection.websock_state)
          |> handle_continuation(socket, connection)
        else
          {:continue, connection}
        end

      %Frame.Pong{} = frame ->
        if function_exported?(connection.websock, :handle_control, 2) do
          connection.websock.handle_control({frame.data, opcode: :pong}, connection.websock_state)
          |> handle_continuation(socket, connection)
        else
          {:continue, connection}
        end
    end
  end

  defp do_recv_metrics(%Frame.Text{data: data}, connection) do
    add_metric_pair(connection, :recv_text_frame_count, :recv_text_frame_bytes, iodata_len(data))
  end

  defp do_recv_metrics(%Frame.Binary{data: data}, connection) do
    add_metric_pair(
      connection,
      :recv_binary_frame_count,
      :recv_binary_frame_bytes,
      iodata_len(data)
    )
  end

  defp do_recv_metrics(%Frame.Continuation{data: data}, connection) do
    add_metric_pair(
      connection,
      :recv_continuation_frame_count,
      :recv_continuation_frame_bytes,
      iodata_len(data)
    )
  end

  defp do_recv_metrics(%Frame.Ping{data: data}, connection) do
    add_metric_pair(connection, :recv_ping_frame_count, :recv_ping_frame_bytes, iodata_len(data))
  end

  defp do_recv_metrics(%Frame.Pong{data: data}, connection) do
    add_metric_pair(connection, :recv_pong_frame_count, :recv_pong_frame_bytes, iodata_len(data))
  end

  defp do_recv_metrics(%Frame.ConnectionClose{reason: reason}, connection) do
    add_metric_pair(
      connection,
      :recv_connection_close_frame_count,
      :recv_connection_close_frame_bytes,
      iodata_len(reason)
    )
  end

  defp do_send_metrics([{count_key, count}, {bytes_key, bytes}], connection) do
    %{
      connection
      | metrics: inc_metric_pair(connection.metrics, count_key, bytes_key, bytes, count)
    }
  end

  defp do_send_metrics(stats, connection) do
    metrics =
      Enum.reduce(stats, connection.metrics, fn {key, value}, metrics ->
        Map.put(metrics, key, Map.get(metrics, key, 0) + value)
      end)

    %{connection | metrics: metrics}
  end

  defp add_metric_pair(connection, count_key, bytes_key, bytes) do
    %{connection | metrics: inc_metric_pair(connection.metrics, count_key, bytes_key, bytes)}
  end

  defp inc_two_metric_pairs(metrics, ck1, bk1, b1, ck2, bk2, b2) do
    case metrics do
      %{^ck1 => c1, ^bk1 => v1, ^ck2 => c2, ^bk2 => v2} ->
        %{metrics | ck1 => c1 + 1, bk1 => v1 + b1, ck2 => c2 + 1, bk2 => v2 + b2}

      _ ->
        metrics
        |> inc_metric_pair(ck1, bk1, b1)
        |> inc_metric_pair(ck2, bk2, b2)
    end
  end

  defp inc_metric_pair(metrics, count_key, bytes_key, bytes, count \\ 1) do
    case metrics do
      %{^count_key => c, ^bytes_key => b} ->
        %{metrics | count_key => c + count, bytes_key => b + bytes}

      _ ->
        metrics
        |> Map.put(count_key, Map.get(metrics, count_key, 0) + count)
        |> Map.put(bytes_key, Map.get(metrics, bytes_key, 0) + bytes)
    end
  end

  def handle_close(socket, connection), do: do_error(1006, :closed, socket, connection)

  # Some uncertainty if this should be 1000 or 1001 @ https://github.com/mtrudel/bandit/issues/89
  # Defaults to 1000 for backwards compatibility; callers may set `shutdown_close` or implement
  # `c:WebSock.handle_shutdown/1`.
  def handle_shutdown(socket, %{state: :open} = connection) do
    shutdown_close = Keyword.get(connection.opts, :shutdown_close, 1000)

    if function_exported?(connection.websock, :handle_shutdown, 1) do
      connection.websock.handle_shutdown(connection.websock_state)
      |> handle_continuation(socket, connection)
      |> case do
        {:continue, %{state: :open} = connection} ->
          do_stop(shutdown_close, :shutdown, socket, connection)

        other ->
          other
      end
    else
      do_stop(shutdown_close, :shutdown, socket, connection)
    end
  end

  def handle_shutdown(_socket, connection), do: {:continue, connection}

  def handle_error({:deserializing, :max_frame_size_exceeded = reason}, socket, connection),
    do: do_error(1009, reason, socket, connection)

  def handle_error({:deserializing, reason}, socket, connection),
    do: do_error(1002, reason, socket, connection)

  def handle_error(reason, socket, connection), do: do_error(1011, reason, socket, connection)

  def handle_timeout(socket, connection), do: do_error(1002, :timeout, socket, connection)

  def handle_info(msg, socket, %{state: :open} = connection) do
    connection.websock.handle_info(msg, connection.websock_state)
    |> handle_continuation(socket, connection)
  end

  # The WebSock is terminated, so it must not see any more messages (GHSA-2v5v-8f9v-xh85)
  def handle_info(_msg, _socket, connection), do: {:continue, connection}

  defp handle_continuation(continuation, socket, connection) do
    case continuation do
      {:ok, websock_state} ->
        {:continue, put_websock_state(connection, websock_state)}

      {:reply, _status, msg, websock_state} ->
        do_deflate(msg, socket, put_websock_state(connection, websock_state))

      {:push, msg, websock_state} ->
        do_deflate(msg, socket, put_websock_state(connection, websock_state))

      {:stop, :normal, websock_state} ->
        do_stop(1000, :normal, socket, %{connection | websock_state: websock_state})

      {:stop, :normal, code, websock_state} ->
        do_stop(code, :normal, socket, %{connection | websock_state: websock_state})

      {:stop, :normal, code, msg, websock_state} ->
        case do_deflate(msg, socket, %{connection | websock_state: websock_state}) do
          {:continue, connection} -> do_stop(code, :normal, socket, connection)
          other -> other
        end

      {:stop, {:shutdown, :disconnected}, websock_state} ->
        do_stop(1000, :normal, socket, %{connection | websock_state: websock_state})

      {:stop, {:shutdown, :restart}, websock_state} ->
        do_stop(1012, :normal, socket, %{connection | websock_state: websock_state})

      {:stop, reason, websock_state} ->
        do_error(1011, reason, socket, %{connection | websock_state: websock_state})

      {:stop, reason, code, websock_state} ->
        do_error(code, reason, socket, %{connection | websock_state: websock_state})

      {:stop, reason, code, msg, websock_state} ->
        case do_deflate(msg, socket, %{connection | websock_state: websock_state}) do
          {:continue, connection} -> do_error(code, reason, socket, connection)
          other -> other
        end
    end
  end

  @compile {:inline, put_websock_state: 2}
  defp put_websock_state(%{websock_state: state} = connection, state), do: connection
  defp put_websock_state(connection, state), do: %{connection | websock_state: state}

  defp do_stop(code, reason, socket, connection) do
    connection =
      if connection.state == :open do
        if function_exported?(connection.websock, :terminate, 2) do
          connection.websock.terminate(reason, connection.websock_state)
        end

        Socket.close(socket, code)
        if connection.compress, do: PerMessageDeflate.close(connection.compress)
        Bandit.Telemetry.stop_span(connection.span, connection.metrics)
        %{connection | close_timer_ref: start_close_timer(connection.close_timeout)}
      else
        connection
      end

    {:continue, %{clear_fragments(connection) | state: :closing, compress: nil}}
  end

  # A peer that does not send its Close frame could keep a closing connection open with a trickle
  # of frames (each frame resets the read timeout), or forever if the read timeout is :infinity.
  # This timer gives a fixed limit. Bandit.WebSocket.Handler handles its message. The message holds
  # a new reference, so that no other process can send a message that closes the connection
  defp start_close_timer(nil), do: nil

  defp start_close_timer(close_timeout) do
    ref = make_ref()
    Process.send_after(self(), {:bandit_websocket_close_timeout, ref}, close_timeout)
    ref
  end

  defp do_error(code, reason, socket, connection) do
    if connection.state == :open do
      if function_exported?(connection.websock, :terminate, 2) do
        connection.websock.terminate(maybe_wrap_reason(reason), connection.websock_state)
      end

      Socket.close(socket, code)
      if connection.compress, do: PerMessageDeflate.close(connection.compress)
      Bandit.Telemetry.stop_span(connection.span, connection.metrics, %{error: reason})
    end

    {:error, reason, %{connection | state: :closed, compress: nil}}
  end

  defp maybe_wrap_reason(:timeout), do: :timeout
  defp maybe_wrap_reason(reason), do: {:error, reason}

  # Errors caused by a peer that does not follow the protocol. They are handled like any other
  # error, but are logged as governed by the log_protocol_errors option and stop the connection
  # with a {:shutdown, ...} reason, so that no crash report is emitted for a condition entirely
  # outside the server's control
  defp do_protocol_error(code, reason, socket, connection) do
    {:error, reason, connection} = do_error(code, reason, socket, connection)
    Bandit.Logger.maybe_log_websocket_protocol_error(reason, connection)
    {:error, {:shutdown, reason}, connection}
  end

  defp do_deflate([], _socket, connection), do: {:continue, connection}
  defp do_deflate([single], socket, connection), do: do_deflate(single, socket, connection)

  # Coalesce multi-frame {:push, [f1, f2, ...], state} lists into a single socket write and a
  # single Connection struct update when writing directly to a ThousandIsland.Socket.
  defp do_deflate(msgs, %ThousandIsland.Socket{} = socket, connection) when is_list(msgs) do
    case encode_batch_msgs(msgs, connection.compress, [], connection.metrics) do
      {:ok, rev_iodata, metrics, compress} ->
        ThousandIsland.Socket.send(socket, :lists.reverse(rev_iodata))

        connection =
          if compress === connection.compress do
            %{connection | metrics: metrics}
          else
            %{connection | metrics: metrics, compress: compress}
          end

        {:continue, connection}

      {:error, reason, rev_iodata, metrics} ->
        if rev_iodata != [], do: ThousandIsland.Socket.send(socket, :lists.reverse(rev_iodata))

        do_error(1007, "Deflation error: #{inspect(reason)}", socket, %{
          connection
          | metrics: metrics
        })
    end
  end

  defp do_deflate(msgs, socket, connection) when is_list(msgs) do
    Enum.reduce(msgs, {:continue, connection}, fn
      msg, {:continue, connection} -> do_deflate(msg, socket, connection)
      _msg, other -> other
    end)
  end

  defp do_deflate({opcode, _data} = msg, socket, %{compress: nil} = connection)
       when opcode in [:text, :binary] do
    {:continue, send_frame_and_record(socket, msg, false, connection)}
  end

  defp do_deflate({opcode, data} = msg, socket, connection) when opcode in [:text, :binary] do
    case PerMessageDeflate.deflate(data, connection.compress) do
      {:ok, data, compress} ->
        connection = send_frame_and_record(socket, {opcode, data}, true, connection)

        if compress === connection.compress,
          do: {:continue, connection},
          else: {:continue, %{connection | compress: compress}}

      {:error, :no_compress} ->
        {:continue, send_frame_and_record(socket, msg, false, connection)}

      {:error, reason} ->
        do_error(1007, "Deflation error: #{inspect(reason)}", socket, connection)
    end
  end

  defp do_deflate({opcode, _data} = msg, socket, connection) when opcode in [:ping, :pong] do
    {:continue, send_frame_and_record(socket, msg, false, connection)}
  end

  defp encode_batch_msgs([], compress, rev_iodata, metrics) do
    {:ok, rev_iodata, metrics, compress}
  end

  defp encode_batch_msgs([{opcode, _data} = msg | rest], nil, rev_iodata, metrics)
       when opcode in [:text, :binary, :ping, :pong] do
    {encoded, ck, bk, len} =
      Bandit.WebSocket.Socket.ThousandIsland.Socket.encode_frame_parts(msg, false)

    encode_batch_msgs(rest, nil, [encoded | rev_iodata], inc_metric_pair(metrics, ck, bk, len))
  end

  defp encode_batch_msgs([{opcode, data} | rest], compress, rev_iodata, metrics)
       when opcode in [:text, :binary] do
    case PerMessageDeflate.deflate(data, compress) do
      {:ok, deflated, compress} ->
        {encoded, ck, bk, len} =
          Bandit.WebSocket.Socket.ThousandIsland.Socket.encode_frame_parts(
            {opcode, deflated},
            true
          )

        encode_batch_msgs(
          rest,
          compress,
          [encoded | rev_iodata],
          inc_metric_pair(metrics, ck, bk, len)
        )

      {:error, :no_compress} ->
        {encoded, ck, bk, len} =
          Bandit.WebSocket.Socket.ThousandIsland.Socket.encode_frame_parts({opcode, data}, false)

        encode_batch_msgs(
          rest,
          compress,
          [encoded | rev_iodata],
          inc_metric_pair(metrics, ck, bk, len)
        )

      {:error, reason} ->
        {:error, reason, rev_iodata, metrics}
    end
  end

  defp encode_batch_msgs([{opcode, _data} = msg | rest], compress, rev_iodata, metrics)
       when opcode in [:ping, :pong] do
    {encoded, ck, bk, len} =
      Bandit.WebSocket.Socket.ThousandIsland.Socket.encode_frame_parts(msg, false)

    encode_batch_msgs(
      rest,
      compress,
      [encoded | rev_iodata],
      inc_metric_pair(metrics, ck, bk, len)
    )
  end

  defp send_frame_and_record(%ThousandIsland.Socket{} = socket, msg, compressed, connection) do
    {count_key, bytes_key, len} =
      Bandit.WebSocket.Socket.ThousandIsland.Socket.send_frame_bytes(socket, msg, compressed)

    add_metric_pair(connection, count_key, bytes_key, len)
  end

  defp send_frame_and_record(socket, msg, compressed, connection) do
    Socket.send_frame(socket, msg, compressed) |> do_send_metrics(connection)
  end

  defp do_inflate(frame, socket, connection) do
    case PerMessageDeflate.inflate(frame.data, connection.compress) do
      {:ok, data, compress} ->
        frame = %{frame | data: data, compressed: false}

        connection =
          if compress === connection.compress,
            do: connection,
            else: %{connection | compress: compress}

        dispatch_frame(frame, socket, connection)

      {:error, :no_compress} ->
        do_protocol_error(
          1002,
          "Received unexpected compressed frame (RFC6455§5.2)",
          socket,
          connection
        )

      {:error, :too_much_inflation} ->
        do_protocol_error(
          1009,
          "Received compressed frame inflating too much",
          socket,
          connection
        )

      {:error, _reason} ->
        do_protocol_error(1007, "Inflation error", socket, connection)
    end
  end
end
