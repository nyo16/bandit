defmodule Bandit.InitialHandler do
  @moduledoc false
  # The initial protocol implementation used for all connections. Switches to a
  # specific protocol implementation based on configuration, ALPN negotiation, and
  # line heuristics.

  use ThousandIsland.Handler

  require Logger

  @type on_switch_handler ::
          {:switch, bandit_http_handler(), data :: term(), state :: term()}
          | {:switch, bandit_http_handler(), state :: term()}

  @type bandit_http_handler :: Bandit.HTTP1.Handler | Bandit.HTTP2.Handler

  # Attempts to guess the protocol in use, returning the applicable next handler and any
  # data consumed in the course of guessing which must be processed by the actual protocol handler
  @impl ThousandIsland.Handler
  @spec handle_connection(ThousandIsland.Socket.t(), state :: term()) ::
          ThousandIsland.Handler.handler_result() | on_switch_handler()
  def handle_connection(socket, state) do
    case {state.http_1_enabled, state.http_2_enabled, alpn_protocol(socket), sniff_wire(socket)} do
      {_, _, _, :likely_tls} ->
        Logger.warning("Connection that looks like TLS received on a clear channel",
          domain: [:bandit],
          plug: state.plug
        )

        {:close, state}

      {_, true, Bandit.HTTP2.Handler, {Bandit.HTTP2.Handler, <<>>}} ->
        {:switch, Bandit.HTTP2.Handler, state}

      {_, true, Bandit.HTTP2.Handler, {Bandit.HTTP2.Handler, data}} ->
        {:switch, Bandit.HTTP2.Handler, data, state}

      {true, _, Bandit.HTTP1.Handler, {:no_match, data}} ->
        {:switch, Bandit.HTTP1.Handler, data, state}

      {_, true, :no_match, {Bandit.HTTP2.Handler, <<>>}} ->
        {:switch, Bandit.HTTP2.Handler, state}

      {_, true, :no_match, {Bandit.HTTP2.Handler, data}} ->
        {:switch, Bandit.HTTP2.Handler, data, state}

      {true, _, :no_match, {:no_match, data}} ->
        {:switch, Bandit.HTTP1.Handler, data, state}

      {_, _, _, :idle_timeout} ->
        # The connection sent no bytes at all within the read timeout (an idle probe, port
        # scan or similar). Close silently rather than handing an empty buffer to the HTTP/1
        # handler, which would block for a second read timeout and then answer with an
        # unsolicited 408
        {:close, state}

      _other ->
        {:close, state}
    end
  end

  # Returns the protocol as negotiated via ALPN, if applicable
  @spec alpn_protocol(ThousandIsland.Socket.t()) ::
          Bandit.HTTP2.Handler | Bandit.HTTP1.Handler | :no_match
  defp alpn_protocol(socket) do
    case ThousandIsland.Socket.negotiated_protocol(socket) do
      {:ok, "h2"} -> Bandit.HTTP2.Handler
      {:ok, "http/1.1"} -> Bandit.HTTP1.Handler
      _ -> :no_match
    end
  end

  # Returns the protocol as suggested by received data, if possible.
  # Reads whatever bytes are already available in a single recv(socket, 0) call so that
  # HTTP/1.1 connections get the full initial request without an extra syscall and copy,
  # while still falling back to bounded reads if fewer than 3 bytes arrive in the first packet.
  @h2_preface "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

  @spec sniff_wire(ThousandIsland.Socket.t()) ::
          {Bandit.HTTP2.Handler, binary()}
          | :likely_tls
          | :idle_timeout
          | {:no_match, binary()}
          | {:error, :closed | :timeout | :inet.posix()}
  defp sniff_wire(socket) do
    case ThousandIsland.Socket.recv(socket, 0) do
      {:ok, data} -> classify_initial_bytes(socket, data)
      {:error, :timeout} -> :idle_timeout
      {:error, error} -> {:error, error}
    end
  end

  defp classify_initial_bytes(_socket, <<@h2_preface, rest::binary>>),
    do: {Bandit.HTTP2.Handler, rest}

  defp classify_initial_bytes(socket, <<"PRI", _::binary>> = buffer)
       when byte_size(buffer) < 24 do
    case ThousandIsland.Socket.recv(socket, 24 - byte_size(buffer)) do
      {:ok, more} ->
        case buffer <> more do
          <<@h2_preface, rest::binary>> -> {Bandit.HTTP2.Handler, rest}
          combined -> {:no_match, combined}
        end

      {:error, :timeout} ->
        {:no_match, buffer}

      {:error, error} ->
        {:error, error}
    end
  end

  defp classify_initial_bytes(_socket, <<22::8, 3::8, minor::8, _::binary>>)
       when minor in [1, 3],
       do: :likely_tls

  defp classify_initial_bytes(socket, buffer) when byte_size(buffer) < 3 do
    case ThousandIsland.Socket.recv(socket, 3 - byte_size(buffer)) do
      {:ok, more} -> classify_initial_bytes(socket, buffer <> more)
      {:error, :timeout} -> :idle_timeout
      {:error, error} -> {:error, error}
    end
  end

  defp classify_initial_bytes(_socket, data), do: {:no_match, data}
end
