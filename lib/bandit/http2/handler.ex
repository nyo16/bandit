defmodule Bandit.HTTP2.Handler do
  @moduledoc false
  # An HTTP/2 handler, this module comprises the primary interface between Thousand Island and an
  # HTTP connection. It is responsible for:
  #
  # * All socket-level sending and receiving from the client
  # * Coordinating the parsing of frames & attendant error handling
  # * Tracking connection state as represented by a `Bandit.HTTP2.Connection` struct

  use ThousandIsland.Handler

  @impl ThousandIsland.Handler
  def handle_connection(socket, state) do
    connection = Bandit.HTTP2.Connection.init(socket, state.plug, state.opts)
    {:continue, Map.merge(state, %{buffer: <<>>, connection: connection})}
  rescue
    error -> rescue_connection_error(error, __STACKTRACE__, socket, state)
  end

  @impl ThousandIsland.Handler
  def handle_data(data, socket, state) do
    # Any inbound data (including PING keepalives that would otherwise defeat the transport-level
    # read timeout) is an opportunity to release sends that have been queued too long waiting on
    # the connection send window.
    connection = Bandit.HTTP2.Connection.expire_pending_sends(state.connection)
    buffer = if state.buffer == <<>>, do: data, else: state.buffer <> data
    max_frame_size = connection.local_settings.max_frame_size

    case process_frames(buffer, max_frame_size, socket, connection) do
      {:ok, connection, rest} ->
        {:continue, %{state | connection: connection, buffer: rest}}

      {:error, error, stacktrace, connection} ->
        rescue_connection_error(error, stacktrace, socket, %{state | connection: connection})
    end
  rescue
    error -> rescue_connection_error(error, __STACKTRACE__, socket, state)
  end

  defp process_frames(<<>>, _max_frame_size, _socket, connection),
    do: {:ok, connection, <<>>}

  defp process_frames(buffer, max_frame_size, socket, connection) do
    case Bandit.HTTP2.Frame.deserialize(buffer, max_frame_size) do
      {{:ok, frame}, rest} ->
        case handle_frame(frame, socket, connection) do
          {:ok, connection} ->
            process_frames(rest, max_frame_size, socket, connection)

          {:error, error, stacktrace} ->
            {:error, error, stacktrace, connection}
        end

      {{:more, rest}, <<>>} ->
        {:ok, connection, rest}

      {{:error, error_code, message}, _rest} ->
        error = %Bandit.HTTP2.Errors.ConnectionError{message: message, error_code: error_code}
        {:error, error, [], connection}
    end
  end

  # Errors are rescued per frame, so that the connection state produced by the frames already
  # handled is kept rather than reverted to what it was before this data arrived. A stream error
  # only affects its own stream. Any other error closes the connection, and the GOAWAY we send
  # must then report the streams which those earlier frames started (RFC9113§6.8)
  defp handle_frame(frame, socket, connection) do
    {:ok, Bandit.HTTP2.Connection.handle_frame(frame, socket, connection)}
  rescue
    error in Bandit.HTTP2.Errors.StreamError ->
      Bandit.HTTP2.Connection.send_rst_stream(
        error.stream_id,
        error.error_code,
        socket,
        connection
      )

      {:ok, connection}

    error ->
      {:error, error, __STACKTRACE__}
  end

  @impl ThousandIsland.Handler
  def handle_shutdown(socket, state) do
    Bandit.HTTP2.Connection.close_connection(
      Bandit.HTTP2.Errors.no_error(),
      "Server shutdown",
      socket,
      state.connection
    )
  end

  @impl ThousandIsland.Handler
  def handle_timeout(socket, state) do
    Bandit.HTTP2.Connection.close_connection(
      Bandit.HTTP2.Errors.no_error(),
      "Client timeout",
      socket,
      state.connection
    )
  end

  def handle_call({:peer_data, _stream_id}, _from, {socket, state}) do
    {:reply, Bandit.SocketHelpers.peer_data(socket), {socket, state}}
  end

  def handle_call({:sock_data, _stream_id}, _from, {socket, state}) do
    {:reply, Bandit.SocketHelpers.sock_data(socket), {socket, state}}
  end

  def handle_call({:ssl_data, _stream_id}, _from, {socket, state}) do
    {:reply, Bandit.SocketHelpers.ssl_data(socket), {socket, state}}
  end

  def handle_call({{:messages_consumed, count}, stream_id}, _from, {socket, state}) do
    connection =
      Bandit.HTTP2.Connection.stream_messages_consumed(stream_id, count, socket, state.connection)

    {:reply, :ok, {socket, %{state | connection: connection}}}
  rescue
    error -> rescue_error_handle_info(error, __STACKTRACE__, socket, state)
  end

  # Coalesce small/medium multiplexed responses (up to 64KB / 32 frames per batch) into a single
  # socket write while letting large single-stream payloads (>= 16KB) flush immediately without
  # delaying replies or inbound WINDOW_UPDATE processing.
  @max_outbound_batch_frames 32
  @max_outbound_batch_bytes 65_536
  @max_single_batch_payload 16_384

  def handle_call({{:send_data, headers, data, end_stream}, stream_id}, from, {socket, state}) do
    {iodata, bytes_sent, status, connection} =
      Bandit.HTTP2.Connection.prepare_send_data(
        stream_id,
        headers,
        data,
        end_stream,
        from,
        nil,
        state.connection
      )

    case status do
      :ok when bytes_sent >= @max_single_batch_payload ->
        if iodata != [], do: ThousandIsland.Socket.send(socket, iodata)
        {:reply, :ok, {socket, %{state | connection: connection}}}

      :ok ->
        rev_iodata = if iodata == [], do: [], else: [iodata]

        {rev_iodata, extra_replies, connection} =
          drain_outbound_batch(connection, rev_iodata, [], bytes_sent, 1)

        flush_outbound_batch(socket, rev_iodata, extra_replies)
        {:reply, :ok, {socket, %{state | connection: connection}}}

      :pending ->
        if iodata != [], do: ThousandIsland.Socket.send(socket, iodata)
        {:noreply, {socket, %{state | connection: connection}}}
    end
  rescue
    error -> rescue_error_handle_info(error, __STACKTRACE__, socket, state)
  end

  def handle_info({{:send_headers, headers, end_stream}, stream_id}, {socket, state}) do
    {iodata, connection} =
      Bandit.HTTP2.Connection.prepare_send_headers(
        stream_id,
        headers,
        end_stream,
        state.connection
      )

    {rev_iodata, extra_replies, connection} =
      drain_outbound_batch(connection, [iodata], [], 0, 1)

    flush_outbound_batch(socket, rev_iodata, extra_replies)
    {:noreply, {socket, %{state | connection: connection}}}
  rescue
    error -> rescue_error_handle_info(error, __STACKTRACE__, socket, state)
  end

  def handle_info({{:send_recv_window_update, size_increment}, stream_id}, {socket, state}) do
    connection =
      Bandit.HTTP2.Connection.send_recv_window_update(
        stream_id,
        size_increment,
        socket,
        state.connection
      )

    {:noreply, {socket, %{state | connection: connection}}}
  rescue
    error -> rescue_error_handle_info(error, __STACKTRACE__, socket, state)
  end

  def handle_info({{:messages_consumed, count}, stream_id}, {socket, state}) do
    connection =
      Bandit.HTTP2.Connection.stream_messages_consumed(stream_id, count, socket, state.connection)

    {:noreply, {socket, %{state | connection: connection}}}
  rescue
    error -> rescue_error_handle_info(error, __STACKTRACE__, socket, state)
  end

  def handle_info({{:send_rst_stream, error_code}, stream_id}, {socket, state}) do
    Bandit.HTTP2.Connection.send_rst_stream(stream_id, error_code, socket, state.connection)
    {:noreply, {socket, state}}
  rescue
    error -> rescue_error_handle_info(error, __STACKTRACE__, socket, state)
  end

  def handle_info({{:close_connection, error_code, msg}, _stream_id}, {socket, state}) do
    Bandit.HTTP2.Connection.close_connection(error_code, msg, socket, state.connection)
    {:stop, :normal, {socket, state}}
  end

  def handle_info({:EXIT, pid, reason}, {socket, state}) do
    connection = Bandit.HTTP2.Connection.stream_terminated(pid, reason, socket, state.connection)
    {:noreply, {socket, %{state | connection: connection}}}
  rescue
    error -> rescue_error_handle_info(error, __STACKTRACE__, socket, state)
  end

  # Coalesces already-queued outbound HTTP/2 sends from sibling stream processes into a single
  # ThousandIsland.Socket.send/2 write, dramatically cutting TCP syscalls, TLS record overhead,
  # and socket telemetry overhead under multiplexed concurrency without adding any wait latency.
  defp drain_outbound_batch(connection, rev_iodata, extra_replies, bytes_acc, count)
       when count >= @max_outbound_batch_frames or bytes_acc >= @max_outbound_batch_bytes do
    {rev_iodata, extra_replies, connection}
  end

  defp drain_outbound_batch(connection, rev_iodata, extra_replies, bytes_acc, count) do
    receive do
      {:"$gen_call", next_from, {{:send_data, headers, data, end_stream}, stream_id}}
      when is_binary(data) and byte_size(data) < @max_single_batch_payload ->
        {iodata, bytes_sent, status, connection} =
          Bandit.HTTP2.Connection.prepare_send_data(
            stream_id,
            headers,
            data,
            end_stream,
            next_from,
            nil,
            connection
          )

        rev_iodata = if iodata == [], do: rev_iodata, else: [iodata | rev_iodata]

        case status do
          :ok ->
            drain_outbound_batch(
              connection,
              rev_iodata,
              [next_from | extra_replies],
              bytes_acc + bytes_sent,
              count + 1
            )

          :pending ->
            {rev_iodata, extra_replies, connection}
        end

      {{:send_headers, headers, end_stream}, stream_id} ->
        {iodata, connection} =
          Bandit.HTTP2.Connection.prepare_send_headers(stream_id, headers, end_stream, connection)

        drain_outbound_batch(
          connection,
          [iodata | rev_iodata],
          extra_replies,
          bytes_acc,
          count + 1
        )
    after
      0 ->
        {rev_iodata, extra_replies, connection}
    end
  end

  defp flush_outbound_batch(_socket, [], extra_replies), do: reply_batch(extra_replies)

  defp flush_outbound_batch(socket, [single], extra_replies) do
    ThousandIsland.Socket.send(socket, single)
    reply_batch(extra_replies)
  end

  defp flush_outbound_batch(socket, rev_iodata, extra_replies) do
    ThousandIsland.Socket.send(socket, :lists.reverse(rev_iodata))
    reply_batch(extra_replies)
  end

  defp reply_batch([]), do: :ok

  defp reply_batch([from | rest]) do
    GenServer.reply(from, :ok)
    reply_batch(rest)
  end

  defp rescue_connection_error(error, stacktrace, socket, state) do
    do_rescue_error(error, stacktrace, socket, state)
    {:close, state}
  end

  # The connection has been closed on our side (do_rescue_error sends the GOAWAY), so stop for the
  # same reason Thousand Island uses when handle_data returns {:close, state}. GenServer callbacks
  # must stop with a three element tuple; a bare {:stop, reason} is a bad return value, which
  # terminates the process with a crash report that dumps the whole connection state into the log
  defp rescue_error_handle_info(error, stacktrace, socket, state) do
    do_rescue_error(error, stacktrace, socket, state)
    {:stop, {:shutdown, :local_closed}, {socket, state}}
  end

  defp do_rescue_error(error, stacktrace, socket, state) do
    {error_code, message} = error_code_and_message(error)

    if state[:connection] do
      Bandit.HTTP2.Connection.close_connection(
        error_code,
        message,
        socket,
        state[:connection]
      )
    end

    Bandit.Logger.maybe_log_protocol_error(error, stacktrace, state.opts, plug: state.plug)
  end

  # Errors we raise ourselves (ConnectionError, StreamError) carry an explicit error_code.
  # Anything else (a bug elsewhere in the stack, a dependency raising unexpectedly, etc.) has
  # no such notion, so fall back to a generic error_code rather than crashing this rescue path
  # itself and leaving the connection to die ungracefully
  defp error_code_and_message(%{error_code: error_code} = error) do
    {error_code, Exception.message(error)}
  end

  defp error_code_and_message(error) do
    {Bandit.HTTP2.Errors.internal_error(), Exception.message(error)}
  end
end
