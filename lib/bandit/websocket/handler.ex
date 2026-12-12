defmodule Bandit.WebSocket.Handler do
  @moduledoc false
  # A WebSocket handler conforming to RFC6455, structured as a ThousandIsland.Handler

  use ThousandIsland.Handler

  alias Bandit.Extractor
  alias Bandit.WebSocket.{Connection, Frame}

  @impl ThousandIsland.Handler
  def handle_connection(socket, state) do
    {websock, websock_opts, connection_opts} = state.upgrade_opts

    connection_opts
    |> Keyword.take([:fullsweep_after, :max_heap_size])
    |> Enum.each(fn {key, value} -> :erlang.process_flag(key, value) end)

    # Accept `validate_utf8` (the name that WebSockAdapter documents) as an alias of
    # `validate_text_frames`
    connection_opts =
      case Keyword.pop(connection_opts, :validate_utf8) do
        {nil, connection_opts} ->
          connection_opts

        {validate, connection_opts} ->
          Keyword.put(connection_opts, :validate_text_frames, validate)
      end

    connection_opts =
      Keyword.merge(state.opts.websocket, Keyword.delete(connection_opts, :shutdown_close))

    primitive_ops_module =
      Keyword.get(state.opts.websocket, :primitive_ops_module, Bandit.PrimitiveOps.WebSocket)

    state =
      state
      |> Map.take([:handler_module])
      |> Map.put(:extractor, Extractor.new(Frame, primitive_ops_module, connection_opts))

    case Connection.init(websock, websock_opts, connection_opts, socket) do
      {:continue, connection} ->
        case Keyword.get(connection_opts, :timeout) do
          nil -> {:continue, Map.put(state, :connection, connection)}
          timeout -> {:continue, Map.put(state, :connection, connection), {:persistent, timeout}}
        end

      {:error, reason, connection} ->
        {:error, reason, Map.put(state, :connection, connection)}
    end
  end

  @max_packet_out_bytes 16_384

  @impl ThousandIsland.Handler
  def handle_data(
        data,
        socket,
        %{extractor: %Extractor{mode: :header_parsing, header: <<>>, frame_parser: Frame}} = state
      ) do
    handle_direct_frames(data, socket, state.connection, state, [], 0)
  end

  def handle_data(data, socket, state) do
    state.extractor
    |> Extractor.push_data(data)
    |> pop_frame(socket, state.connection, state)
  end

  defp handle_direct_frames(<<>>, socket, connection, state, rev_out, _out_bytes) do
    flush_out(socket, rev_out)
    {:continue, %{state | connection: connection}}
  end

  defp handle_direct_frames(data, socket, connection, state, rev_out, out_bytes) do
    extractor = state.extractor

    case Frame.decode_next(data, extractor.max_frame_size, extractor.primitive_ops_module) do
      {:text, true, false, payload, rest} ->
        defer? = rest != <<>>

        Connection.handle_text_fast(payload, socket, connection, defer?, rev_out)
        |> continue_direct(rest, socket, state, rev_out, out_bytes)

      {:binary, true, false, payload, rest} ->
        defer? = rest != <<>>

        Connection.handle_binary_fast(payload, socket, connection, defer?, rev_out)
        |> continue_direct(rest, socket, state, rev_out, out_bytes)

      {:continuation, fin?, payload, rest} ->
        if fin?, do: flush_out(socket, rev_out), else: :ok
        next_rev = if fin?, do: [], else: rev_out
        next_bytes = if fin?, do: 0, else: out_bytes

        Connection.handle_continuation_fast(fin?, payload, socket, connection)
        |> continue_direct(rest, socket, state, next_rev, next_bytes)

      {:text, fin?, compressed?, payload, rest} ->
        flush_out(socket, rev_out)

        %Frame.Text{fin: fin?, compressed: compressed?, data: payload}
        |> Connection.handle_frame(socket, connection)
        |> continue_direct(rest, socket, state, [], 0)

      {:binary, fin?, compressed?, payload, rest} ->
        flush_out(socket, rev_out)

        %Frame.Binary{fin: fin?, compressed: compressed?, data: payload}
        |> Connection.handle_frame(socket, connection)
        |> continue_direct(rest, socket, state, [], 0)

      {:frame, frame, rest} ->
        flush_out(socket, rev_out)

        Connection.handle_frame(frame, socket, connection)
        |> continue_direct(rest, socket, state, [], 0)

      {:error, reason} ->
        flush_out(socket, rev_out)
        error = {:deserializing, reason}
        {:error, _reason, connection} = Connection.handle_error(error, socket, connection)
        Bandit.Logger.maybe_log_websocket_protocol_error(error, connection)
        {:error, {:shutdown, error}, %{state | connection: connection}}

      :more ->
        flush_out(socket, rev_out)

        extractor
        |> Extractor.push_data(data)
        |> pop_frame(socket, connection, state)
    end
  end

  defp continue_direct(
         {:continue_buffered, encoded, len, connection},
         rest,
         socket,
         state,
         rev_out,
         out_bytes
       ) do
    rev_out = [encoded | rev_out]
    out_bytes = out_bytes + len

    if out_bytes >= @max_packet_out_bytes do
      flush_out(socket, rev_out)
      handle_direct_frames(rest, socket, connection, state, [], 0)
    else
      handle_direct_frames(rest, socket, connection, state, rev_out, out_bytes)
    end
  end

  defp continue_direct({:flushed, result}, rest, socket, state, _rev_out, _out_bytes) do
    continue_direct(result, rest, socket, state, [], 0)
  end

  defp continue_direct({:continue, connection}, rest, socket, state, rev_out, out_bytes) do
    handle_direct_frames(rest, socket, connection, state, rev_out, out_bytes)
  end

  defp continue_direct({:close, connection}, _rest, socket, state, rev_out, _out_bytes) do
    flush_out(socket, rev_out)
    {:close, %{state | connection: connection}}
  end

  defp continue_direct({:error, reason, connection}, _rest, socket, state, rev_out, _out_bytes) do
    flush_out(socket, rev_out)
    {:error, reason, %{state | connection: connection}}
  end

  defp flush_out(_socket, []), do: :ok

  defp flush_out(socket, [single]) do
    _ = ThousandIsland.Socket.send(socket, single)
    :ok
  end

  defp flush_out(socket, rev_out) do
    _ = ThousandIsland.Socket.send(socket, :lists.reverse(rev_out))
    :ok
  end

  defp pop_frame(extractor, socket, connection, state) do
    case Extractor.pop_frame(extractor) do
      {extractor, {:ok, frame}} ->
        case Connection.handle_frame(frame, socket, connection) do
          {:continue, connection} ->
            pop_frame(extractor, socket, connection, state)

          {:close, connection} ->
            {:close, %{state | extractor: extractor, connection: connection}}

          {:error, reason, connection} ->
            {:error, reason, %{state | extractor: extractor, connection: connection}}
        end

      {extractor, {:error, reason}} ->
        error = {:deserializing, reason}
        {:error, _reason, connection} = Connection.handle_error(error, socket, connection)
        Bandit.Logger.maybe_log_websocket_protocol_error(error, connection)
        {:error, {:shutdown, error}, %{state | extractor: extractor, connection: connection}}

      {extractor, :more} ->
        {:continue, %{state | extractor: extractor, connection: connection}}
    end
  end

  @impl ThousandIsland.Handler
  def handle_close(socket, %{connection: connection}),
    do: Connection.handle_close(socket, connection)

  def handle_close(_socket, _state), do: :ok

  @impl ThousandIsland.Handler
  def handle_shutdown(socket, state), do: Connection.handle_shutdown(socket, state.connection)

  @impl ThousandIsland.Handler
  def handle_error(reason, socket, state),
    do: Connection.handle_error(reason, socket, state.connection)

  @impl ThousandIsland.Handler
  def handle_timeout(socket, state), do: Connection.handle_timeout(socket, state.connection)

  def handle_info({:plug_conn, :sent}, {socket, state}), do: {:noreply, {socket, state}}

  # Sent by Bandit.WebSocket.Connection when the peer did not complete the close handshake in time
  def handle_info(
        {:bandit_websocket_close_timeout, ref},
        {socket, %{connection: %{close_timer_ref: ref}} = state}
      )
      when is_reference(ref),
      do: {:stop, {:shutdown, :local_closed}, {socket, state}}

  def handle_info(msg, {socket, state}) do
    case Connection.handle_info(msg, socket, state.connection) do
      {:continue, connection_state} ->
        {:noreply, {socket, %{state | connection: connection_state}}}

      {:error, reason, connection_state} ->
        {:stop, reason, {socket, %{state | connection: connection_state}}}
    end
  end
end
