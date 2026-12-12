defprotocol Bandit.WebSocket.Socket do
  @moduledoc false
  #
  # A protocol defining the low-level functionality of a WebSocket
  #

  @type t :: term()
  @type frame_type :: :text | :binary | :ping | :pong
  @type send_frame_stats :: [
          send_binary_frame_bytes: non_neg_integer(),
          send_binary_frame_count: non_neg_integer(),
          send_ping_frame_bytes: non_neg_integer(),
          send_ping_frame_count: non_neg_integer(),
          send_pong_frame_bytes: non_neg_integer(),
          send_pong_frame_count: non_neg_integer(),
          send_text_frame_bytes: non_neg_integer(),
          send_text_frame_count: non_neg_integer()
        ]

  @spec send_frame(t(), {frame_type :: frame_type(), data :: iodata()}, boolean()) ::
          send_frame_stats()
  def send_frame(socket, data_and_frame_type, compressed)

  @spec close(t(), code :: WebSock.close_detail()) :: :ok | {:error, :inet.posix()}
  def close(socket, code)
end

defimpl Bandit.WebSocket.Socket, for: ThousandIsland.Socket do
  @moduledoc false
  #
  # An implementation of Bandit.WebSocket.Socket for use with ThousandIsland.Socket instances
  #

  alias Bandit.WebSocket.Frame

  @doc false
  def encode_frame_parts({:text, data}, compressed) do
    len = iodata_len(data)

    {encode_fin_frame(0x1, compressed, len, data), :send_text_frame_count, :send_text_frame_bytes,
     len}
  end

  def encode_frame_parts({:binary, data}, compressed) do
    len = iodata_len(data)

    {encode_fin_frame(0x2, compressed, len, data), :send_binary_frame_count,
     :send_binary_frame_bytes, len}
  end

  def encode_frame_parts({:ping, data}, false) do
    len = iodata_len(data)
    {encode_fin_frame(0x9, false, len, data), :send_ping_frame_count, :send_ping_frame_bytes, len}
  end

  def encode_frame_parts({:pong, data}, false) do
    len = iodata_len(data)
    {encode_fin_frame(0xA, false, len, data), :send_pong_frame_count, :send_pong_frame_bytes, len}
  end

  @doc false
  def send_frame_bytes(socket, {:text, data}, compressed) do
    len = iodata_len(data)
    @for.send(socket, encode_fin_frame(0x1, compressed, len, data))
    {:send_text_frame_count, :send_text_frame_bytes, len}
  end

  def send_frame_bytes(socket, {:binary, data}, compressed) do
    len = iodata_len(data)
    @for.send(socket, encode_fin_frame(0x2, compressed, len, data))
    {:send_binary_frame_count, :send_binary_frame_bytes, len}
  end

  def send_frame_bytes(socket, {:ping, data}, false) do
    len = iodata_len(data)
    @for.send(socket, encode_fin_frame(0x9, false, len, data))
    {:send_ping_frame_count, :send_ping_frame_bytes, len}
  end

  def send_frame_bytes(socket, {:pong, data}, false) do
    len = iodata_len(data)
    @for.send(socket, encode_fin_frame(0xA, false, len, data))
    {:send_pong_frame_count, :send_pong_frame_bytes, len}
  end

  @spec send_frame(@for.t(), {frame_type :: @protocol.frame_type(), data :: iodata()}, boolean()) ::
          @protocol.send_frame_stats()
  def send_frame(socket, {:text, data}, compressed) do
    len = iodata_len(data)
    @for.send(socket, encode_fin_frame(0x1, compressed, len, data))
    [send_text_frame_count: 1, send_text_frame_bytes: len]
  end

  def send_frame(socket, {:binary, data}, compressed) do
    len = iodata_len(data)
    @for.send(socket, encode_fin_frame(0x2, compressed, len, data))
    [send_binary_frame_count: 1, send_binary_frame_bytes: len]
  end

  def send_frame(socket, {:ping, data}, false) do
    len = iodata_len(data)
    @for.send(socket, encode_fin_frame(0x9, false, len, data))
    [send_ping_frame_count: 1, send_ping_frame_bytes: len]
  end

  def send_frame(socket, {:pong, data}, false) do
    len = iodata_len(data)
    @for.send(socket, encode_fin_frame(0xA, false, len, data))
    [send_pong_frame_count: 1, send_pong_frame_bytes: len]
  end

  defp iodata_len(data) when is_binary(data), do: byte_size(data)
  defp iodata_len(data), do: IO.iodata_length(data)

  defp encode_fin_frame(opcode, compressed, len, data) do
    comp_bit = if compressed, do: 0x1, else: 0x0

    header =
      cond do
        len <= 125 -> <<0x1::1, comp_bit::1, 0x0::2, opcode::4, 0::1, len::7>>
        len <= 65_535 -> <<0x1::1, comp_bit::1, 0x0::2, opcode::4, 0::1, 126::7, len::16>>
        true -> <<0x1::1, comp_bit::1, 0x0::2, opcode::4, 0::1, 127::7, len::64>>
      end

    [header | data]
  end

  @spec close(@for.t(), non_neg_integer() | {non_neg_integer(), binary()}) ::
          :ok | {:error, :inet.posix()}
  def close(socket, {code, detail}) when is_integer(code) do
    do_send_frame(socket, %Frame.ConnectionClose{code: code, reason: detail})
    @for.shutdown(socket, :write)
  end

  def close(socket, code) when is_integer(code) do
    do_send_frame(socket, %Frame.ConnectionClose{code: code})
    @for.shutdown(socket, :write)
  end

  @spec do_send_frame(@for.t(), Frame.frame()) ::
          :ok | {:error, :closed | :timeout | :inet.posix()}
  defp do_send_frame(socket, frame) do
    @for.send(socket, Frame.serialize(frame))
  end
end
