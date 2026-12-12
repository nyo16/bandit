defmodule Bandit.PrimitiveOps.WebSocket do
  @moduledoc """
  WebSocket primitive operations behaviour and default implementation
  """

  @doc """
  WebSocket masking according to [RFC6455§5.3](https://www.rfc-editor.org/rfc/rfc6455#section-5.3)
  """
  @callback ws_mask(payload :: binary(), mask :: integer()) :: binary()

  @behaviour __MODULE__

  import Bitwise

  # Note that masking is an involution, so we don't need a separate unmask function
  @impl true
  def ws_mask(payload, 0) when is_binary(payload), do: payload

  def ws_mask(payload, mask)
      when is_binary(payload) and is_integer(mask) and mask >= 0x00000000 and mask <= 0xFFFFFFFF do
    case payload do
      <<a1::32, a2::32, a3::32, a4::32, a5::32, a6::32, a7::32, a8::32, b1::32, b2::32, b3::32,
        b4::32, b5::32, b6::32, b7::32, b8::32>> ->
        <<bxor(a1, mask)::32, bxor(a2, mask)::32, bxor(a3, mask)::32, bxor(a4, mask)::32,
          bxor(a5, mask)::32, bxor(a6, mask)::32, bxor(a7, mask)::32, bxor(a8, mask)::32,
          bxor(b1, mask)::32, bxor(b2, mask)::32, bxor(b3, mask)::32, bxor(b4, mask)::32,
          bxor(b5, mask)::32, bxor(b6, mask)::32, bxor(b7, mask)::32, bxor(b8, mask)::32>>

      _ when byte_size(payload) >= 128 ->
        ws_mask_large(payload, mask)

      <<a::32, b::32, c::32, d::32, e::32, f::32, g::32, h::32, rest::binary>> ->
        acc =
          <<bxor(a, mask)::32, bxor(b, mask)::32, bxor(c, mask)::32, bxor(d, mask)::32,
            bxor(e, mask)::32, bxor(f, mask)::32, bxor(g, mask)::32, bxor(h, mask)::32>>

        ws_mask(acc, rest, mask)

      <<a::32, b::32, c::32, d::32, rest::binary>> ->
        acc = <<bxor(a, mask)::32, bxor(b, mask)::32, bxor(c, mask)::32, bxor(d, mask)::32>>
        ws_mask(acc, rest, mask)

      _ ->
        ws_mask(<<>>, payload, mask)
    end
  end

  defp ws_mask_large(payload, mask) do
    # 64-byte (16 x 32-bit) binary comprehension preallocates the exact output size and is
    # power-of-2 aligned, avoiding a full second copy of the output binary on 128B/256B/1KB/4KB/64KB
    # frames while staying in a single 32-bit mask register on OTP JIT.
    rem_len = band(byte_size(payload), 63)

    if rem_len == 0 do
      for <<a1::32, a2::32, a3::32, a4::32, a5::32, a6::32, a7::32, a8::32, b1::32, b2::32,
            b3::32, b4::32, b5::32, b6::32, b7::32, b8::32 <- payload>>,
          into: <<>> do
        <<bxor(a1, mask)::32, bxor(a2, mask)::32, bxor(a3, mask)::32, bxor(a4, mask)::32,
          bxor(a5, mask)::32, bxor(a6, mask)::32, bxor(a7, mask)::32, bxor(a8, mask)::32,
          bxor(b1, mask)::32, bxor(b2, mask)::32, bxor(b3, mask)::32, bxor(b4, mask)::32,
          bxor(b5, mask)::32, bxor(b6, mask)::32, bxor(b7, mask)::32, bxor(b8, mask)::32>>
      end
    else
      main_len = byte_size(payload) - rem_len
      <<main::binary-size(^main_len), tail::binary>> = payload

      head =
        for <<a1::32, a2::32, a3::32, a4::32, a5::32, a6::32, a7::32, a8::32, b1::32, b2::32,
              b3::32, b4::32, b5::32, b6::32, b7::32, b8::32 <- main>>,
            into: <<>> do
          <<bxor(a1, mask)::32, bxor(a2, mask)::32, bxor(a3, mask)::32, bxor(a4, mask)::32,
            bxor(a5, mask)::32, bxor(a6, mask)::32, bxor(a7, mask)::32, bxor(a8, mask)::32,
            bxor(b1, mask)::32, bxor(b2, mask)::32, bxor(b3, mask)::32, bxor(b4, mask)::32,
            bxor(b5, mask)::32, bxor(b6, mask)::32, bxor(b7, mask)::32, bxor(b8, mask)::32>>
        end

      <<head::binary, ws_mask(<<>>, tail, mask)::binary>>
    end
  end

  defp ws_mask(
         acc,
         <<a::32, b::32, c::32, d::32, e::32, f::32, g::32, h::32, rest::binary>>,
         mask
       ) do
    ws_mask(
      <<acc::binary, bxor(a, mask)::32, bxor(b, mask)::32, bxor(c, mask)::32, bxor(d, mask)::32,
        bxor(e, mask)::32, bxor(f, mask)::32, bxor(g, mask)::32, bxor(h, mask)::32>>,
      rest,
      mask
    )
  end

  defp ws_mask(acc, <<a::32, b::32, c::32, d::32, rest::binary>>, mask) do
    ws_mask(
      <<acc::binary, bxor(a, mask)::32, bxor(b, mask)::32, bxor(c, mask)::32, bxor(d, mask)::32>>,
      rest,
      mask
    )
  end

  defp ws_mask(acc, <<h::32, rest::binary>>, mask) do
    ws_mask(<<acc::binary, bxor(h, mask)::32>>, rest, mask)
  end

  defp ws_mask(acc, <<h::24>>, mask), do: <<acc::binary, bxor(h, bsr(mask, 8))::24>>
  defp ws_mask(acc, <<h::16>>, mask), do: <<acc::binary, bxor(h, bsr(mask, 16))::16>>
  defp ws_mask(acc, <<h::8>>, mask), do: <<acc::binary, bxor(h, bsr(mask, 24))::8>>
  defp ws_mask(acc, <<>>, _mask), do: acc
end
