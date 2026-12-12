defmodule Bandit.HTTP2.StreamProcess do
  @moduledoc false
  # This process runs the lifecycle of an HTTP/2 stream, which is modeled by a
  # `Bandit.HTTP2.Stream` struct that this process maintains in its state.
  #
  # Spawns via `:proc_lib.spawn_link/3` rather than `GenServer.start_link/2` so that the
  # connection process does not block on a synchronous init handshake for every stream, while
  # remaining OTP-compliant (with `$ancestors` and `$initial_call` set).

  @spec start_link(
          Bandit.HTTP2.Stream.t(),
          Bandit.Pipeline.plug_def(),
          ThousandIsland.Telemetry.t()
          | Bandit.Telemetry.t()
          | %{telemetry_span_context: reference()},
          Bandit.Pipeline.conn_data(),
          map()
        ) :: {:ok, pid()}
  def start_link(stream, plug, connection_span, conn_data, opts) do
    pid = :proc_lib.spawn_link(__MODULE__, :run, [stream, plug, connection_span, conn_data, opts])
    {:ok, pid}
  end

  @doc false
  def run(stream, plug, connection_span, conn_data, opts) do
    Bandit.Pipeline.run(stream, plug, connection_span, conn_data, opts)
    :ok
  end
end
