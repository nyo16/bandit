defmodule Bandit.WebSocket.Frame do
  @moduledoc false

  alias Bandit.WebSocket.Frame

  @behaviour Bandit.Extractor

  @typedoc "Indicates an opcode"
  @type opcode ::
          (binary :: 0x2)
          | (connection_close :: 0x8)
          | (continuation :: 0x0)
          | (ping :: 0x9)
          | (pong :: 0xA)
          | (text :: 0x1)

  @typedoc "A valid WebSocket frame"
  @type frame ::
          Frame.Continuation.t()
          | Frame.Text.t()
          | Frame.Binary.t()
          | Frame.ConnectionClose.t()
          | Frame.Ping.t()
          | Frame.Pong.t()

  @impl Bandit.Extractor
  @spec header_and_payload_length(binary(), non_neg_integer()) ::
          {:ok, {header_length :: integer(), payload_length :: integer()}}
          | {:error, :max_frame_size_exceeded | :client_frame_without_mask}
          | :more
  def header_and_payload_length(
        <<_fin::1, _compressed::1, _rsv::2, _opcode::4, 1::1, 127::7, length::64, _mask::32,
          _rest::binary>>,
        max_frame_size
      ) do
    validate_max_frame_size(14, length, max_frame_size)
  end

  def header_and_payload_length(
        <<_fin::1, _compressed::1, _rsv::2, _opcode::4, 1::1, 126::7, length::16, _mask::32,
          _rest::binary>>,
        max_frame_size
      ) do
    validate_max_frame_size(8, length, max_frame_size)
  end

  def header_and_payload_length(
        <<_fin::1, _compressed::1, _rsv::2, _opcode::4, 1::1, length::7, _mask::32,
          _rest::binary>>,
        max_frame_size
      )
      when length <= 125 do
    validate_max_frame_size(6, length, max_frame_size)
  end

  def header_and_payload_length(
        <<_fin::1, _compressed::1, _rsv::2, _opcode::4, 0::1, _len::7, _rest::binary>>,
        _max_frame_size
      ) do
    {:error, :client_frame_without_mask}
  end

  def header_and_payload_length(_msg, _max_frame_size) do
    :more
  end

  defp validate_max_frame_size(header_length, payload_length, max_frame_size) do
    if max_frame_size != 0 and header_length + payload_length > max_frame_size do
      {:error, :max_frame_size_exceeded}
    else
      {:ok, {header_length, payload_length}}
    end
  end

  # Zero-struct direct frame decoder for `Bandit.WebSocket.Handler` on single-packet frames.
  # Avoids allocating `%Frame.Text{}`, `%Frame.Binary{}`, `%Frame.Continuation{}`, and `{:ok, _}`
  # wrapper tuples for the hot data-frame opcodes while preserving exact RFC 6455/7692 validation.
  @doc false
  @spec decode_next(binary(), non_neg_integer(), module()) ::
          {:text, boolean(), boolean(), binary(), binary()}
          | {:binary, boolean(), boolean(), binary(), binary()}
          | {:continuation, boolean(), binary(), binary()}
          | {:frame, frame(), binary()}
          | {:error, term()}
          | :more
  def decode_next(
        <<fin::1, compressed::1, rsv::2, opcode::4, 1::1, length::7, mask::32,
          payload::binary-size(length), rest::binary>>,
        max_frame_size,
        primitive_ops_module
      )
      when length <= 125 and (max_frame_size == 0 or 6 + length <= max_frame_size) do
    to_direct_frame(fin, compressed, rsv, opcode, mask, payload, primitive_ops_module, rest)
  end

  def decode_next(
        <<fin::1, compressed::1, rsv::2, opcode::4, 1::1, 126::7, length::16, mask::32,
          payload::binary-size(length), rest::binary>>,
        max_frame_size,
        primitive_ops_module
      )
      when max_frame_size == 0 or 8 + length <= max_frame_size do
    to_direct_frame(fin, compressed, rsv, opcode, mask, payload, primitive_ops_module, rest)
  end

  def decode_next(
        <<fin::1, compressed::1, rsv::2, opcode::4, 1::1, 127::7, length::64, mask::32,
          payload::binary-size(length), rest::binary>>,
        max_frame_size,
        primitive_ops_module
      )
      when max_frame_size == 0 or 14 + length <= max_frame_size do
    to_direct_frame(fin, compressed, rsv, opcode, mask, payload, primitive_ops_module, rest)
  end

  def decode_next(
        <<_::8, 1::1, length::7, _::32, _::binary>>,
        max_frame_size,
        _primitive_ops_module
      )
      when length <= 125 and max_frame_size != 0 and 6 + length > max_frame_size do
    {:error, :max_frame_size_exceeded}
  end

  def decode_next(
        <<_::8, 1::1, 126::7, length::16, _::32, _::binary>>,
        max_frame_size,
        _primitive_ops_module
      )
      when max_frame_size != 0 and 8 + length > max_frame_size do
    {:error, :max_frame_size_exceeded}
  end

  def decode_next(
        <<_::8, 1::1, 127::7, length::64, _::32, _::binary>>,
        max_frame_size,
        _primitive_ops_module
      )
      when max_frame_size != 0 and 14 + length > max_frame_size do
    {:error, :max_frame_size_exceeded}
  end

  def decode_next(<<_::8, 0::1, _::7, _::binary>>, _max_frame_size, _primitive_ops_module) do
    {:error, :client_frame_without_mask}
  end

  def decode_next(_msg, _max_frame_size, _primitive_ops_module), do: :more

  defp to_direct_frame(_fin, _compressed, rsv, _opcode, _mask, _payload, _ops, _rest)
       when rsv != 0x0 do
    {:error, "Received unsupported RSV flags #{rsv}"}
  end

  defp to_direct_frame(fin, 0x0, 0x0, 0x1, mask, payload, ops, rest) do
    {:text, fin == 0x1, false, ops.ws_mask(payload, mask), rest}
  end

  defp to_direct_frame(fin, 0x1, 0x0, 0x1, mask, payload, ops, rest) do
    {:text, fin == 0x1, true, ops.ws_mask(payload, mask), rest}
  end

  defp to_direct_frame(fin, 0x0, 0x0, 0x2, mask, payload, ops, rest) do
    {:binary, fin == 0x1, false, ops.ws_mask(payload, mask), rest}
  end

  defp to_direct_frame(fin, 0x1, 0x0, 0x2, mask, payload, ops, rest) do
    {:binary, fin == 0x1, true, ops.ws_mask(payload, mask), rest}
  end

  defp to_direct_frame(fin, 0x0, 0x0, 0x0, mask, payload, ops, rest) do
    {:continuation, fin == 0x1, ops.ws_mask(payload, mask), rest}
  end

  defp to_direct_frame(_fin, 0x1, 0x0, 0x0, _mask, _payload, _ops, _rest) do
    {:error, "Cannot have a compressed continuation frame (RFC7692§6.1)"}
  end

  defp to_direct_frame(fin, compressed, 0x0, opcode, mask, payload, ops, rest) do
    case to_frame(fin, compressed, 0x0, opcode, mask, payload, ops) do
      {:ok, frame} -> {:frame, frame, rest}
      {:error, reason} -> {:error, reason}
    end
  end

  @doc false
  @spec deserialize_one(binary(), non_neg_integer(), module()) ::
          {:ok, frame(), binary()} | {:error, term()} | :more
  def deserialize_one(
        <<fin::1, compressed::1, rsv::2, opcode::4, 1::1, length::7, mask::32,
          payload::binary-size(length), rest::binary>>,
        max_frame_size,
        primitive_ops_module
      )
      when length <= 125 and (max_frame_size == 0 or 6 + length <= max_frame_size) do
    wrap_deserialize_one(
      to_frame(fin, compressed, rsv, opcode, mask, payload, primitive_ops_module),
      rest
    )
  end

  def deserialize_one(
        <<fin::1, compressed::1, rsv::2, opcode::4, 1::1, 126::7, length::16, mask::32,
          payload::binary-size(length), rest::binary>>,
        max_frame_size,
        primitive_ops_module
      )
      when max_frame_size == 0 or 8 + length <= max_frame_size do
    wrap_deserialize_one(
      to_frame(fin, compressed, rsv, opcode, mask, payload, primitive_ops_module),
      rest
    )
  end

  def deserialize_one(
        <<fin::1, compressed::1, rsv::2, opcode::4, 1::1, 127::7, length::64, mask::32,
          payload::binary-size(length), rest::binary>>,
        max_frame_size,
        primitive_ops_module
      )
      when max_frame_size == 0 or 14 + length <= max_frame_size do
    wrap_deserialize_one(
      to_frame(fin, compressed, rsv, opcode, mask, payload, primitive_ops_module),
      rest
    )
  end

  def deserialize_one(
        <<_::8, 1::1, length::7, _::32, _::binary>>,
        max_frame_size,
        _primitive_ops_module
      )
      when length <= 125 and max_frame_size != 0 and 6 + length > max_frame_size do
    {:error, :max_frame_size_exceeded}
  end

  def deserialize_one(
        <<_::8, 1::1, 126::7, length::16, _::32, _::binary>>,
        max_frame_size,
        _primitive_ops_module
      )
      when max_frame_size != 0 and 8 + length > max_frame_size do
    {:error, :max_frame_size_exceeded}
  end

  def deserialize_one(
        <<_::8, 1::1, 127::7, length::64, _::32, _::binary>>,
        max_frame_size,
        _primitive_ops_module
      )
      when max_frame_size != 0 and 14 + length > max_frame_size do
    {:error, :max_frame_size_exceeded}
  end

  def deserialize_one(
        <<_::8, 0::1, _::7, _::binary>>,
        _max_frame_size,
        _primitive_ops_module
      ) do
    {:error, :client_frame_without_mask}
  end

  def deserialize_one(_msg, _max_frame_size, _primitive_ops_module), do: :more

  defp wrap_deserialize_one({:ok, frame}, rest), do: {:ok, frame, rest}
  defp wrap_deserialize_one({:error, reason}, _rest), do: {:error, reason}

  @doc false
  @spec deserialize_parts(binary(), binary(), module()) :: {:ok, frame()} | {:error, term()}
  def deserialize_parts(
        <<fin::1, compressed::1, rsv::2, opcode::4, 1::1, 127::7, length::64, mask::32>>,
        payload,
        primitive_ops_module
      )
      when byte_size(payload) == length do
    to_frame(fin, compressed, rsv, opcode, mask, payload, primitive_ops_module)
  end

  def deserialize_parts(
        <<fin::1, compressed::1, rsv::2, opcode::4, 1::1, 126::7, length::16, mask::32>>,
        payload,
        primitive_ops_module
      )
      when byte_size(payload) == length do
    to_frame(fin, compressed, rsv, opcode, mask, payload, primitive_ops_module)
  end

  def deserialize_parts(
        <<fin::1, compressed::1, rsv::2, opcode::4, 1::1, length::7, mask::32>>,
        payload,
        primitive_ops_module
      )
      when byte_size(payload) == length do
    to_frame(fin, compressed, rsv, opcode, mask, payload, primitive_ops_module)
  end

  def deserialize_parts(_header, _payload, _primitive_ops_module) do
    {:error, :deserialization_failed}
  end

  @impl Bandit.Extractor
  @spec deserialize(binary(), module()) :: {:ok, frame()} | {:error, term()}
  def deserialize(
        <<fin::1, compressed::1, rsv::2, opcode::4, 1::1, 127::7, length::64, mask::32,
          payload::binary-size(length)>>,
        primitive_ops_module
      ) do
    to_frame(fin, compressed, rsv, opcode, mask, payload, primitive_ops_module)
  end

  def deserialize(
        <<fin::1, compressed::1, rsv::2, opcode::4, 1::1, 126::7, length::16, mask::32,
          payload::binary-size(length)>>,
        primitive_ops_module
      ) do
    to_frame(fin, compressed, rsv, opcode, mask, payload, primitive_ops_module)
  end

  def deserialize(
        <<fin::1, compressed::1, rsv::2, opcode::4, 1::1, length::7, mask::32,
          payload::binary-size(length)>>,
        primitive_ops_module
      ) do
    to_frame(fin, compressed, rsv, opcode, mask, payload, primitive_ops_module)
  end

  def deserialize(_msg, _primitive_ops_module) do
    {:error, :deserialization_failed}
  end

  def recv_metrics(%frame_type{} = frame) do
    case frame_type do
      Frame.Continuation ->
        [
          recv_continuation_frame_count: 1,
          recv_continuation_frame_bytes: IO.iodata_length(frame.data)
        ]

      Frame.Text ->
        [recv_text_frame_count: 1, recv_text_frame_bytes: IO.iodata_length(frame.data)]

      Frame.Binary ->
        [recv_binary_frame_count: 1, recv_binary_frame_bytes: IO.iodata_length(frame.data)]

      Frame.ConnectionClose ->
        [
          recv_connection_close_frame_count: 1,
          recv_connection_close_frame_bytes: IO.iodata_length(frame.reason)
        ]

      Frame.Ping ->
        [recv_ping_frame_count: 1, recv_ping_frame_bytes: IO.iodata_length(frame.data)]

      Frame.Pong ->
        [recv_pong_frame_count: 1, recv_pong_frame_bytes: IO.iodata_length(frame.data)]
    end
  end

  def send_metrics(%frame_type{} = frame) do
    case frame_type do
      Frame.Continuation ->
        [
          send_continuation_frame_count: 1,
          send_continuation_frame_bytes: IO.iodata_length(frame.data)
        ]

      Frame.Text ->
        [send_text_frame_count: 1, send_text_frame_bytes: IO.iodata_length(frame.data)]

      Frame.Binary ->
        [send_binary_frame_count: 1, send_binary_frame_bytes: IO.iodata_length(frame.data)]

      Frame.ConnectionClose ->
        [
          send_connection_close_frame_count: 1,
          send_connection_close_frame_bytes: IO.iodata_length(frame.reason)
        ]

      Frame.Ping ->
        [send_ping_frame_count: 1, send_ping_frame_bytes: IO.iodata_length(frame.data)]

      Frame.Pong ->
        [send_pong_frame_count: 1, send_pong_frame_bytes: IO.iodata_length(frame.data)]
    end
  end

  defp to_frame(_fin, _compressed, rsv, _opcode, _mask, _payload, _primitive_ops_module)
       when rsv != 0x0 do
    {:error, "Received unsupported RSV flags #{rsv}"}
  end

  defp to_frame(fin, compressed, 0x0, opcode, mask, payload, primitive_ops_module) do
    fin = fin == 0x1
    compressed = compressed == 0x1
    unmasked_payload = primitive_ops_module.ws_mask(payload, mask)

    opcode
    |> case do
      0x0 -> Frame.Continuation.deserialize(fin, compressed, unmasked_payload)
      0x1 -> Frame.Text.deserialize(fin, compressed, unmasked_payload)
      0x2 -> Frame.Binary.deserialize(fin, compressed, unmasked_payload)
      0x8 -> Frame.ConnectionClose.deserialize(fin, compressed, unmasked_payload)
      0x9 -> Frame.Ping.deserialize(fin, compressed, unmasked_payload)
      0xA -> Frame.Pong.deserialize(fin, compressed, unmasked_payload)
      unknown -> {:error, "unknown opcode #{unknown}"}
    end
  end

  defprotocol Serializable do
    @moduledoc false

    @spec serialize(any()) :: [{Frame.opcode(), boolean(), boolean(), iodata()}]
    def serialize(frame)
  end

  @spec serialize(frame()) :: iolist()
  def serialize(%Frame.Text{fin: fin, compressed: compressed, data: data}) do
    [encode_frame(0x1, fin, compressed, data)]
  end

  def serialize(%Frame.Binary{fin: fin, compressed: compressed, data: data}) do
    [encode_frame(0x2, fin, compressed, data)]
  end

  def serialize(%Frame.Continuation{fin: fin, data: data}) do
    [encode_frame(0x0, fin, false, data)]
  end

  def serialize(%Frame.Ping{data: data}) do
    [encode_frame(0x9, true, false, data)]
  end

  def serialize(%Frame.Pong{data: data}) do
    [encode_frame(0xA, true, false, data)]
  end

  def serialize(frame) do
    frame
    |> Serializable.serialize()
    |> Enum.map(fn {opcode, fin, compressed, payload} ->
      encode_frame(opcode, fin, compressed, payload)
    end)
  end

  defp encode_frame(opcode, fin, compressed, payload) do
    fin_bit = if fin, do: 0x1, else: 0x0
    comp_bit = if compressed, do: 0x1, else: 0x0
    length = if is_binary(payload), do: byte_size(payload), else: IO.iodata_length(payload)
    [<<fin_bit::1, comp_bit::1, 0x0::2, opcode::4>>, mask_and_length(length), payload]
  end

  defp mask_and_length(length) when length <= 125, do: <<0::1, length::7>>
  defp mask_and_length(length) when length <= 65_535, do: <<0::1, 126::7, length::16>>
  defp mask_and_length(length), do: <<0::1, 127::7, length::64>>
end
