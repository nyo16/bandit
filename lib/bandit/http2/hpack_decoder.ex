defmodule Bandit.HTTP2.HPACKDecoder do
  @moduledoc false
  # Fast byte-aligned O(1) RFC 7541 HPACK decoder for HTTP/2 request headers.
  # Avoids bitstring-offset sub-binary allocations and O(N) linked-list dynamic table scans,
  # while accumulating RFC 9113 §6.5.2 header_list_size in the same pass.

  import Bitwise

  defstruct protocol_max_table_size: 4_096,
            max_table_size: 4_096,
            size: 0,
            head: 0,
            tail: 1,
            by_seq: %{},
            required_minimum_resize: nil

  @type t :: %__MODULE__{
          protocol_max_table_size: non_neg_integer(),
          max_table_size: non_neg_integer(),
          size: non_neg_integer(),
          head: non_neg_integer(),
          tail: pos_integer(),
          by_seq: %{pos_integer() => {binary(), binary(), non_neg_integer()}},
          required_minimum_resize: non_neg_integer() | nil
        }

  @static_table_list [
    {":authority", ""},
    {":method", "GET"},
    {":method", "POST"},
    {":path", "/"},
    {":path", "/index.html"},
    {":scheme", "http"},
    {":scheme", "https"},
    {":status", "200"},
    {":status", "204"},
    {":status", "206"},
    {":status", "304"},
    {":status", "400"},
    {":status", "404"},
    {":status", "500"},
    {"accept-charset", ""},
    {"accept-encoding", "gzip, deflate"},
    {"accept-language", ""},
    {"accept-ranges", ""},
    {"accept", ""},
    {"access-control-allow-origin", ""},
    {"age", ""},
    {"allow", ""},
    {"authorization", ""},
    {"cache-control", ""},
    {"content-disposition", ""},
    {"content-encoding", ""},
    {"content-language", ""},
    {"content-length", ""},
    {"content-location", ""},
    {"content-range", ""},
    {"content-type", ""},
    {"cookie", ""},
    {"date", ""},
    {"etag", ""},
    {"expect", ""},
    {"expires", ""},
    {"from", ""},
    {"host", ""},
    {"if-match", ""},
    {"if-modified-since", ""},
    {"if-none-match", ""},
    {"if-range", ""},
    {"if-unmodified-since", ""},
    {"last-modified", ""},
    {"link", ""},
    {"location", ""},
    {"max-forwards", ""},
    {"proxy-authenticate", ""},
    {"proxy-authorization", ""},
    {"range", ""},
    {"referer", ""},
    {"refresh", ""},
    {"retry-after", ""},
    {"server", ""},
    {"set-cookie", ""},
    {"strict-transport-security", ""},
    {"transfer-encoding", ""},
    {"user-agent", ""},
    {"vary", ""},
    {"via", ""},
    {"www-authenticate", ""}
  ]

  @static_table List.to_tuple(@static_table_list)
  @static_names @static_table_list |> Enum.map(&elem(&1, 0)) |> List.to_tuple()
  @static_sizes @static_table_list
                |> Enum.map(fn {k, v} -> byte_size(k) + byte_size(v) + 32 end)
                |> List.to_tuple()
  @static_table_size 61
  @dynamic_table_start 62

  @spec new(non_neg_integer()) :: t()
  def new(protocol_max_table_size \\ 4_096) do
    %__MODULE__{
      protocol_max_table_size: protocol_max_table_size,
      max_table_size: protocol_max_table_size
    }
  end

  @spec decode(binary(), t()) ::
          {:ok, [{binary(), binary()}], non_neg_integer(), t()} | {:error, term()}
  def decode(block, %__MODULE__{} = table) when is_binary(block) do
    decode_prefix(block, table)
  catch
    :throw, {:hpax, error} -> {:error, error}
  end

  # Dynamic table size updates (0x20..0x3F) may occur ONLY at the start of a header block
  defp decode_prefix(<<byte, rest::binary>>, table) when byte >= 0x20 and byte <= 0x3F do
    {new_max_size, rest} =
      if byte < 0x3F do
        {byte - 0x20, rest}
      else
        decode_varint(rest, 31, 0)
      end

    cond do
      new_max_size > table.protocol_max_table_size ->
        {:error, :protocol_error}

      is_integer(table.required_minimum_resize) and new_max_size > table.required_minimum_resize ->
        {:error, :missing_size_update}

      true ->
        table =
          table
          |> evict_to_size(new_max_size)
          |> Map.merge(%{max_table_size: new_max_size, required_minimum_resize: nil})

        decode_prefix(rest, table)
    end
  end

  defp decode_prefix(_block, %__MODULE__{required_minimum_resize: required})
       when is_integer(required) do
    {:error, :missing_size_update}
  end

  defp decode_prefix(block, table) do
    decode_headers(block, table, [], 0)
  end

  defp decode_headers(<<>>, table, acc, list_size) do
    {:ok, :lists.reverse(acc), list_size, table}
  end

  # Fast path 1: Static indexed header (RFC 7541 §6.1, indices 1..61 -> bytes 0x81..0xBD)
  defp decode_headers(<<byte, rest::binary>>, table, acc, list_size)
       when byte >= 0x81 and byte <= 0xBD do
    pos = byte - 0x81
    pair = elem(@static_table, pos)
    decode_headers(rest, table, [pair | acc], list_size + elem(@static_sizes, pos))
  end

  # Fast path 2: Dynamic indexed header (RFC 7541 §6.1, indices 62..126 -> bytes 0xBE..0xFE)
  defp decode_headers(<<byte, rest::binary>>, table, acc, list_size)
       when byte >= 0xBE and byte <= 0xFE do
    seq = table.head - (byte - 0xBE)

    case :maps.find(seq, table.by_seq) do
      {:ok, {name, value, entry_size}} ->
        decode_headers(rest, table, [{name, value} | acc], list_size + entry_size)

      :error ->
        throw({:hpax, {:index_not_found, byte - 0x80}})
    end
  end

  # Indexed header with multi-byte index (>= 127)
  defp decode_headers(<<0xFF, rest::binary>>, table, acc, list_size) do
    {index, rest} = decode_varint(rest, 127, 0)
    {name, value, entry_size} = lookup_entry!(table, index)
    decode_headers(rest, table, [{name, value} | acc], list_size + entry_size)
  end

  # Literal header field with incremental indexing — static name (0x41..0x7D)
  defp decode_headers(<<byte, rest::binary>>, table, acc, list_size)
       when byte >= 0x41 and byte <= 0x7D do
    name = elem(@static_names, byte - 0x41)
    {value, rest} = decode_string(rest)
    entry_size = byte_size(name) + byte_size(value) + 32
    table = add_entry(table, name, value, entry_size)
    decode_headers(rest, table, [{name, value} | acc], list_size + entry_size)
  end

  # Literal header field with incremental indexing — new name (0x40)
  defp decode_headers(<<0x40, rest::binary>>, table, acc, list_size) do
    {name, rest} = decode_string(rest)
    {value, rest} = decode_string(rest)
    entry_size = byte_size(name) + byte_size(value) + 32
    table = add_entry(table, name, value, entry_size)
    decode_headers(rest, table, [{name, value} | acc], list_size + entry_size)
  end

  # Literal header field with incremental indexing — dynamic index 62 (0x7E) or multi-byte (0x7F)
  defp decode_headers(<<byte, rest::binary>>, table, acc, list_size)
       when byte == 0x7E or byte == 0x7F do
    {index, rest} =
      if byte == 0x7E, do: {@dynamic_table_start, rest}, else: decode_varint(rest, 63, 0)

    name = lookup_name!(table, index)
    {value, rest} = decode_string(rest)
    entry_size = byte_size(name) + byte_size(value) + 32
    table = add_entry(table, name, value, entry_size)
    decode_headers(rest, table, [{name, value} | acc], list_size + entry_size)
  end

  # Literal header field without indexing (0x00..0x0F) or never indexed (0x10..0x1F)
  defp decode_headers(<<byte, rest::binary>>, table, acc, list_size) when byte <= 0x1F do
    nibble = band(byte, 0x0F)

    {name, rest} =
      cond do
        nibble == 0 ->
          decode_string(rest)

        nibble < 15 ->
          {elem(@static_names, nibble - 1), rest}

        true ->
          {index, rest} = decode_varint(rest, 15, 0)
          {lookup_name!(table, index), rest}
      end

    {value, rest} = decode_string(rest)
    entry_size = byte_size(name) + byte_size(value) + 32
    decode_headers(rest, table, [{name, value} | acc], list_size + entry_size)
  end

  # 0x80 (index 0) or 0x20..0x3F (misplaced size update) -> protocol error
  defp decode_headers(_other, _table, _acc, _list_size) do
    throw({:hpax, :protocol_error})
  end

  defp lookup_entry!(_table, index) when index >= 1 and index <= @static_table_size do
    pos = index - 1
    {name, value} = elem(@static_table, pos)
    {name, value, elem(@static_sizes, pos)}
  end

  defp lookup_entry!(table, index) when index >= @dynamic_table_start do
    seq = table.head - (index - @dynamic_table_start)

    case :maps.find(seq, table.by_seq) do
      {:ok, entry} -> entry
      :error -> throw({:hpax, {:index_not_found, index}})
    end
  end

  defp lookup_entry!(_table, index), do: throw({:hpax, {:index_not_found, index}})

  defp lookup_name!(_table, index) when index >= 1 and index <= @static_table_size do
    elem(@static_names, index - 1)
  end

  defp lookup_name!(table, index) when index >= @dynamic_table_start do
    seq = table.head - (index - @dynamic_table_start)

    case :maps.find(seq, table.by_seq) do
      {:ok, {name, _value, _size}} -> name
      :error -> throw({:hpax, {:index_not_found, index}})
    end
  end

  defp lookup_name!(_table, index), do: throw({:hpax, {:index_not_found, index}})

  # Byte-aligned string decoding (RFC 7541 §5.2)
  defp decode_string(<<len, str::binary-size(len), rest::binary>>) when len < 127 do
    {str, rest}
  end

  defp decode_string(<<0x7F, rest::binary>>) do
    {len, rest} = decode_varint(rest, 127, 0)
    slice_binary(rest, len)
  end

  defp decode_string(<<byte, rest::binary>>) when byte >= 0x80 and byte < 0xFF do
    len = byte - 0x80
    {raw, rest} = slice_binary(rest, len)
    {HPAX.Huffman.decode(raw), rest}
  end

  defp decode_string(<<0xFF, rest::binary>>) do
    {len, rest} = decode_varint(rest, 127, 0)
    {raw, rest} = slice_binary(rest, len)
    {HPAX.Huffman.decode(raw), rest}
  end

  defp decode_string(_other), do: throw({:hpax, :bad_binary_encoding})

  defp slice_binary(rest, len) when byte_size(rest) >= len do
    <<str::binary-size(^len), tail::binary>> = rest
    {str, tail}
  end

  defp slice_binary(_rest, _len), do: throw({:hpax, :bad_binary_encoding})

  # RFC 7541 §5.1 multi-byte integer decoding with shift bound against DoS
  defp decode_varint(_rest, _acc, shift) when shift > 28 do
    throw({:hpax, :bad_integer_encoding})
  end

  defp decode_varint(<<byte, rest::binary>>, acc, shift) when byte < 128 do
    {acc + bsl(byte, shift), rest}
  end

  defp decode_varint(<<byte, rest::binary>>, acc, shift) do
    decode_varint(rest, acc + bsl(band(byte, 0x7F), shift), shift + 7)
  end

  defp decode_varint(<<>>, _acc, _shift), do: throw({:hpax, :bad_integer_encoding})

  # Dynamic table insertion and O(1) amortized eviction using monotonic head/tail counters
  defp add_entry(%__MODULE__{max_table_size: max_table_size} = table, name, value, entry_size) do
    if entry_size > max_table_size do
      %{table | by_seq: %{}, size: 0, tail: table.head + 1}
    else
      table =
        if table.size + entry_size > max_table_size do
          evict_to_size(table, max_table_size - entry_size)
        else
          table
        end

      new_head = table.head + 1

      %{
        table
        | head: new_head,
          size: table.size + entry_size,
          by_seq: :maps.put(new_head, {name, value, entry_size}, table.by_seq)
      }
    end
  end

  defp evict_to_size(%__MODULE__{size: size} = table, target_size) when size <= target_size,
    do: table

  defp evict_to_size(table, target_size) do
    {size, tail, by_seq} = do_evict(table.size, target_size, table.tail, table.by_seq)
    %{table | size: size, tail: tail, by_seq: by_seq}
  end

  defp do_evict(size, target_size, tail, by_seq) when size <= target_size do
    {size, tail, by_seq}
  end

  defp do_evict(size, target_size, tail, by_seq) do
    case :maps.take(tail, by_seq) do
      {{_name, _value, entry_size}, by_seq} ->
        do_evict(size - entry_size, target_size, tail + 1, by_seq)

      :error ->
        {0, tail, %{}}
    end
  end
end
