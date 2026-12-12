defmodule HTTP2HPACKTest do
  use ExUnit.Case, async: true

  alias Bandit.HTTP2.{HPACKDecoder, HPACKEncoder}

  defp expected_header_list_size(headers) do
    Enum.reduce(headers, 0, fn {name, value}, acc ->
      acc + byte_size(name) + byte_size(value) + 32
    end)
  end

  describe "encoder/decoder interoperability with HPAX" do
    test "encoder output decodes identically with HPAX and HPACKDecoder across evictions and resizes" do
      enc = HPACKEncoder.new(4_096)
      hpax_dec = HPAX.new(4_096)
      fast_dec = HPACKDecoder.new(4_096)

      blocks = [
        [
          {:store, ":status", "200"},
          {:store, "content-type", "application/json"},
          {:store_name, "content-length", "42"},
          {:store, "cache-control", "max-age=3600"},
          {:store, "x-custom-a", "value-1"}
        ],
        [
          {:store, ":status", "200"},
          {:store, "content-type", "application/json"},
          {:store_name, "content-length", "128"},
          {:store, "x-custom-a", "value-1"},
          {:store, "x-custom-a", "value-2"},
          {:store_name, "x-request-id", "req-999999"}
        ],
        [
          {:store, ":status", "404"},
          {:store, "x-large", String.duplicate("a", 2_000)},
          {:store, "x-large-2", String.duplicate("b", 2_500)},
          {:store, "x-after-evict", "small"}
        ]
      ]

      {enc, hpax_dec, fast_dec} =
        Enum.reduce(blocks, {enc, hpax_dec, fast_dec}, fn headers, {e, hd, fd} ->
          {encoded, e} = HPACKEncoder.encode(headers, e)
          bin = IO.iodata_to_binary(encoded)

          {:ok, hpax_out, hd} = HPAX.decode(bin, hd)
          {:ok, fast_out, size, fd} = HPACKDecoder.decode(bin, fd)

          expected = Enum.map(headers, fn {_, k, v} -> {k, v} end)
          assert hpax_out == expected
          assert fast_out == expected
          assert size == expected_header_list_size(expected)

          {e, hd, fd}
        end)

      # Exercise shrink -> grow resize sequence (RFC 7541 §4.2 minimum table size update)
      enc = enc |> HPACKEncoder.resize(128) |> HPACKEncoder.resize(512)
      headers = [{:store, ":status", "201"}, {:store, "x-after-resize", "ok"}]
      {encoded, _enc} = HPACKEncoder.encode(headers, enc)
      bin = IO.iodata_to_binary(encoded)

      {:ok, hpax_out, _hd} = HPAX.decode(bin, hpax_dec)
      {:ok, fast_out, size, _fd} = HPACKDecoder.decode(bin, fast_dec)
      assert hpax_out == [{":status", "201"}, {"x-after-resize", "ok"}]
      assert fast_out == hpax_out
      assert size == expected_header_list_size(fast_out)
    end

    test "decoder matches HPAX across plain and Huffman-encoded streams with evictions and resizes" do
      for huffman <- [:never, :always] do
        hpax_enc = HPAX.new(4_096, huffman_encoding: huffman)
        hpax_dec = HPAX.new(4_096)
        fast_dec = HPACKDecoder.new(4_096)

        Enum.reduce(1..200, {hpax_enc, hpax_dec, fast_dec}, fn i, {he, hd, fd} ->
          he =
            case rem(i, 40) do
              15 -> HPAX.resize(he, 256)
              25 -> HPAX.resize(he, 0)
              35 -> HPAX.resize(he, 4_096)
              _ -> he
            end

          headers = [
            {:store, ":method", if(rem(i, 2) == 0, do: "GET", else: "POST")},
            {:store, ":scheme", "https"},
            {:store, ":authority", "example.com"},
            {:store, ":path", "/items/#{rem(i, 17)}?q=#{String.duplicate("x", rem(i, 150))}"},
            {:store, "user-agent", "bandit-test/#{rem(i, 5)}"},
            {:store_name, "x-seq", Integer.to_string(i)},
            {:never_store, "authorization", "Bearer secret-#{i}"},
            {:store, "x-dyn-#{rem(i, 30)}", String.duplicate("v", rem(i * 13, 300))}
          ]

          {encoded, he} = HPAX.encode(headers, he)
          bin = IO.iodata_to_binary(encoded)

          {:ok, hpax_out, hd} = HPAX.decode(bin, hd)
          {:ok, fast_out, size, fd} = HPACKDecoder.decode(bin, fd)

          assert fast_out == hpax_out
          assert size == expected_header_list_size(hpax_out)

          {he, hd, fd}
        end)
      end
    end
  end

  describe "decoder error handling" do
    test "rejects invalid indices, truncated blocks, and oversize table updates" do
      dec = HPACKDecoder.new(4_096)

      # Index 0 is invalid (RFC 7541 §6.1)
      assert {:error, _} = HPACKDecoder.decode(<<0x80>>, dec)

      # Out-of-bounds dynamic index
      assert {:error, _} = HPACKDecoder.decode(<<0xBE>>, dec)

      # Table size update exceeding protocol max (4096)
      assert {:error, _} = HPACKDecoder.decode(<<0x3F, 0xE2, 0x1F>>, dec)

      # Table size update after a header field is forbidden (RFC 7541 §4.2)
      assert {:error, _} = HPACKDecoder.decode(<<0x82, 0x20>>, dec)

      # Truncated string literal
      assert {:error, _} = HPACKDecoder.decode(<<0x40, 0x05, "abc">>, dec)

      # Truncated integer continuation
      assert {:error, _} = HPACKDecoder.decode(<<0xFF, 0x80>>, dec)
    end
  end
end
