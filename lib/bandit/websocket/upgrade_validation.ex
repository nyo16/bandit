defmodule Bandit.WebSocket.UpgradeValidation do
  @moduledoc false
  # Provides validation of WebSocket upgrade requests as described in RFC6455§4.2

  # Validates that the request satisfies the requirements to issue a WebSocket upgrade response.
  # Validations are performed based on the clauses laid out in RFC6455§4.2
  #
  # This function does not actually perform an upgrade or change the connection in any way
  #
  # Returns `:ok` if the connection satisfies the requirements for a WebSocket upgrade, and
  # `{:error, reason}` if not
  #
  @spec validate_upgrade(Plug.Conn.t()) :: :ok | {:error, String.t()}
  def validate_upgrade(conn) do
    case validate_and_extract_upgrade(conn) do
      {:ok, _client_key, _extensions} -> :ok
      {:error, reason} -> {:error, reason}
    end
  end

  # Single-pass upgrade validation & header extraction per RFC6455§4.2.1.
  # Avoids 7 separate req_headers scans and Plug.Conn.Utils.list / String.downcase allocations.
  @doc false
  @spec validate_and_extract_upgrade(Plug.Conn.t()) ::
          {:ok, binary(), [binary()]} | {:error, String.t()}
  def validate_and_extract_upgrade(conn) do
    case Plug.Conn.get_http_protocol(conn) do
      :"HTTP/1.1" ->
        if conn.method == "GET" do
          validate_upgrade_headers(conn.req_headers)
        else
          {:error, "HTTP method #{conn.method} unsupported"}
        end

      other ->
        {:error, "HTTP version #{other} unsupported"}
    end
  end

  defp validate_upgrade_headers(req_headers) do
    {has_host?, has_conn_upgrade?, has_ws_upgrade?, keys, versions, extensions} =
      scan_upgrade_headers(req_headers, false, false, false, [], [], [])

    cond do
      not has_host? ->
        {:error, "'host' header is absent"}

      not has_conn_upgrade? ->
        haystack = for {"connection", v} <- req_headers, do: v
        {:error, "'connection' header must contain 'upgrade', got #{inspect(haystack)}"}

      not has_ws_upgrade? ->
        haystack = for {"upgrade", v} <- req_headers, do: v
        {:error, "'upgrade' header must contain 'websocket', got #{inspect(haystack)}"}

      true ->
        validate_key_and_version(keys, versions, extensions)
    end
  end

  defp validate_key_and_version([], _versions, _extensions),
    do: {:error, "'sec-websocket-key' header is absent"}

  defp validate_key_and_version([key], ["13"], extensions) do
    case Base.decode64(key) do
      {:ok, decoded} when byte_size(decoded) == 16 -> {:ok, key, :lists.reverse(extensions)}
      _ -> {:error, "'sec-websocket-key' header must decode to 16 bytes"}
    end
  end

  defp validate_key_and_version([key], versions, extensions) do
    case Base.decode64(key) do
      {:ok, decoded} when byte_size(decoded) == 16 ->
        downcased = Enum.map(:lists.reverse(versions), &String.downcase(&1, :ascii))

        case downcased do
          ["13"] ->
            {:ok, key, :lists.reverse(extensions)}

          value ->
            {:error, "'sec-websocket-version' header must equal '13', got #{inspect(value)}"}
        end

      _ ->
        {:error, "'sec-websocket-key' header must decode to 16 bytes"}
    end
  end

  defp validate_key_and_version(keys, _versions, _extensions) do
    {:error, "'sec-websocket-key' header must occur exactly once, got #{length(keys)} values"}
  end

  defp scan_upgrade_headers([], host?, conn?, upg?, keys, vers, exts) do
    {host?, conn?, upg?, keys, vers, exts}
  end

  defp scan_upgrade_headers([{"host", _} | rest], _host?, conn?, upg?, keys, vers, exts) do
    scan_upgrade_headers(rest, true, conn?, upg?, keys, vers, exts)
  end

  defp scan_upgrade_headers([{"connection", val} | rest], host?, conn?, upg?, keys, vers, exts) do
    conn? = conn? or Bandit.Headers.token_list_member?(val, "upgrade")
    scan_upgrade_headers(rest, host?, conn?, upg?, keys, vers, exts)
  end

  defp scan_upgrade_headers([{"upgrade", val} | rest], host?, conn?, upg?, keys, vers, exts) do
    upg? = upg? or Bandit.Headers.token_list_member?(val, "websocket")
    scan_upgrade_headers(rest, host?, conn?, upg?, keys, vers, exts)
  end

  defp scan_upgrade_headers(
         [{"sec-websocket-key", val} | rest],
         host?,
         conn?,
         upg?,
         keys,
         vers,
         exts
       ) do
    scan_upgrade_headers(rest, host?, conn?, upg?, [val | keys], vers, exts)
  end

  defp scan_upgrade_headers(
         [{"sec-websocket-version", val} | rest],
         host?,
         conn?,
         upg?,
         keys,
         vers,
         exts
       ) do
    scan_upgrade_headers(rest, host?, conn?, upg?, keys, [val | vers], exts)
  end

  defp scan_upgrade_headers(
         [{"sec-websocket-extensions", val} | rest],
         host?,
         conn?,
         upg?,
         keys,
         vers,
         exts
       ) do
    scan_upgrade_headers(rest, host?, conn?, upg?, keys, vers, [val | exts])
  end

  defp scan_upgrade_headers([_ | rest], host?, conn?, upg?, keys, vers, exts) do
    scan_upgrade_headers(rest, host?, conn?, upg?, keys, vers, exts)
  end
end
