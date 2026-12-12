defmodule Bandit.HTTP1.Handler do
  @moduledoc false
  # An HTTP 1.0 & 1.1 Thousand Island Handler

  use ThousandIsland.Handler

  @impl ThousandIsland.Handler
  def handle_connection(socket, state) do
    {:continue, Map.put(state, :conn_data, Bandit.SocketHelpers.conn_data(socket))}
  end

  @impl ThousandIsland.Handler
  def handle_data(data, socket, state) do
    transport = %Bandit.HTTP1.Socket{
      socket: socket,
      buffer: data,
      opts: state.opts,
      close_after_response: request_limit_reached?(state)
    }

    connection_span = ThousandIsland.Socket.telemetry_span(socket)

    case Bandit.Pipeline.run(
           transport,
           state.plug,
           connection_span,
           state.conn_data,
           state.opts
         ) do
      {:ok, transport} -> maybe_keepalive(transport, state)
      {:error, _reason} -> {:close, state}
      {:upgrade, _transport, :websocket, opts} -> do_websocket_upgrade(opts, state)
    end
  end

  defp maybe_keepalive(transport, state) do
    # Sent notifications belong to the completed request, not the next request
    # (which may already be buffered and processed without returning to the mailbox).
    discard_sent_notifications()

    if !transport.close_after_response && transport.keepalive do
      http_1_opts = state.opts.http_1
      if opt(http_1_opts, :clear_process_dict, true), do: clear_process_dict()
      requests_processed = Map.get(state, :requests_processed, 0) + 1
      gc_every_n_requests = opt(http_1_opts, :gc_every_n_keepalive_requests, 5)
      if rem(requests_processed, gc_every_n_requests) == 0, do: :erlang.garbage_collect()

      state = Map.put(state, :requests_processed, requests_processed)

      # We have bytes that we've read but haven't yet processed, tail call handle_data to start
      # reading the next request
      if transport.buffer == <<>> or Bandit.SocketHelpers.iodata_empty?(transport.buffer) do
        {:continue, state}
      else
        handle_data(transport.buffer, transport.socket, state)
      end
    else
      {:close, state}
    end
  end

  defp discard_sent_notifications do
    receive do
      {:plug_conn, :sent} -> discard_sent_notifications()
    after
      0 -> :ok
    end
  end

  defp request_limit_reached?(state) do
    request_limit = opt(state.opts.http_1, :max_requests, 0)
    request_limit != 0 && Map.get(state, :requests_processed, 0) + 1 >= request_limit
  end

  @compile {:inline, opt: 3}
  defp opt([], _key, default), do: default
  defp opt(opts, key, default), do: Keyword.get(opts, key, default)

  defp clear_process_dict do
    delete_non_internal_keys(Process.get_keys())
  end

  defp delete_non_internal_keys([]), do: :ok

  defp delete_non_internal_keys([key | rest])
       when key in ~w[$ancestors $initial_call $process_label]a,
       do: delete_non_internal_keys(rest)

  defp delete_non_internal_keys([key | rest]) do
    Process.delete(key)
    delete_non_internal_keys(rest)
  end

  defp do_websocket_upgrade(upgrade_opts, state) do
    :erlang.garbage_collect()
    {:switch, Bandit.WebSocket.Handler, Map.put(state, :upgrade_opts, upgrade_opts)}
  end

  def handle_info({:plug_conn, :sent}, {socket, state}), do: {:noreply, {socket, state}}

  def handle_info({:EXIT, _pid, :normal}, {socket, state}), do: {:noreply, {socket, state}}

  def handle_info(msg, {socket, state}) do
    if Keyword.get(state.opts.http_1, :log_unknown_messages, false), do: log_no_handle_info(msg)
    {:noreply, {socket, state}}
  end

  defp log_no_handle_info(msg) do
    # Copied verbatim from lib/elixir/lib/gen_server.ex
    proc =
      case Process.info(self(), :registered_name) do
        {_, []} -> self()
        {_, name} -> name
      end

    :logger.error(
      %{
        label: {GenServer, :no_handle_info},
        report: %{
          module: __MODULE__,
          message: msg,
          name: proc
        }
      },
      %{
        domain: [:otp, :elixir],
        error_logger: %{tag: :error_msg},
        report_cb: &GenServer.format_report/1
      }
    )
  end
end
