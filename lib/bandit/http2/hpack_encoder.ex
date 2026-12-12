defmodule Bandit.HTTP2.HPACKEncoder do
  @moduledoc false
  # Fast O(1) RFC 7541 HPACK encoder for HTTP/2 response headers (without Huffman encoding).
  # Replaces linear dynamic-table scans and bitstring integer construction with:
  #   * Compile-time static table lookup returning pre-encoded prefix bytes
  #   * O(1) amortized FIFO dynamic table (:queue + by_pair + by_name maps)
  #   * Byte-aligned integer and string encoding with flat iolist output

  import Bitwise

  defstruct max_table_size: 4_096,
            size: 0,
            head: 0,
            entries: nil,
            by_pair: %{},
            by_name: %{},
            pending_minimum_resize: nil

  @type t :: %__MODULE__{
          max_table_size: non_neg_integer(),
          size: non_neg_integer(),
          head: non_neg_integer(),
          entries: :queue.queue({non_neg_integer(), binary(), binary(), non_neg_integer()}),
          by_pair: %{{binary(), binary()} => non_neg_integer()},
          by_name: %{binary() => non_neg_integer()},
          pending_minimum_resize: non_neg_integer() | nil
        }

  @type action :: :store | :store_name | :no_store | :never_store
  @type tagged_header :: {action(), binary(), binary()}

  @static_table [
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

  @dynamic_table_start 62

  @spec new(non_neg_integer()) :: t()
  def new(max_table_size \\ 4_096) do
    %__MODULE__{
      max_table_size: max_table_size,
      entries: :queue.new()
    }
  end

  @spec resize(t(), non_neg_integer()) :: t()
  def resize(%__MODULE__{} = table, new_max_size) do
    pending_min =
      case table.pending_minimum_resize do
        nil -> new_max_size
        current -> min(current, new_max_size)
      end

    table = evict_to_size(table, new_max_size)

    %{
      table
      | max_table_size: new_max_size,
        pending_minimum_resize: pending_min
    }
  end

  @spec encode([tagged_header()], t()) :: {iolist(), t()}
  def encode(headers, %__MODULE__{pending_minimum_resize: nil} = table) do
    encode_headers(headers, table)
  end

  def encode(headers, %__MODULE__{pending_minimum_resize: min_size} = table) do
    prefix =
      if table.max_table_size > min_size do
        [encode_size_update(min_size), encode_size_update(table.max_table_size)]
      else
        [encode_size_update(min_size)]
      end

    table = %{table | pending_minimum_resize: nil}
    {iodata, table} = encode_headers(headers, table)
    {[prefix | iodata], table}
  end

  defp encode_headers([], table), do: {[], table}

  defp encode_headers([{action, name, value} | rest], table) do
    {encoded, table} = encode_one(action, name, value, table)
    {tail, table} = encode_headers(rest, table)
    {[encoded | tail], table}
  end

  # Precomputed single-byte indexed representations for all static full matches (RFC 7541 Appendix A)
  for {{name, value}, idx} <- Enum.with_index(@static_table, 1) do
    indexed_byte = <<0x80 + idx>>

    defp encode_one(_action, unquote(name), unquote(value), table) do
      {unquote(indexed_byte), table}
    end
  end

  defp encode_one(action, name, value, table) do
    case :maps.find({name, value}, table.by_pair) do
      {:ok, seq} ->
        {encode_indexed(@dynamic_table_start + table.head - seq), table}

      :error ->
        encode_miss(action, name, value, table)
    end
  end

  defp encode_miss(action, name, value, table) do
    case static_name_prefixes(name) do
      {store_prefix, no_store_prefix, never_store_prefix} ->
        encode_static_name(
          action,
          name,
          value,
          store_prefix,
          no_store_prefix,
          never_store_prefix,
          table
        )

      nil ->
        encode_dynamic_or_literal_name(action, name, value, table)
    end
  end

  defp encode_static_name(:store, name, value, store_prefix, _no_store, _never, table) do
    {[store_prefix | encode_string(value)], add(table, name, value)}
  end

  defp encode_static_name(:never_store, _name, value, _store, _no_store, never_prefix, table) do
    {[never_prefix | encode_string(value)], table}
  end

  defp encode_static_name(_action, _name, value, _store, no_store_prefix, _never, table) do
    {[no_store_prefix | encode_string(value)], table}
  end

  defp encode_dynamic_or_literal_name(action, name, value, table) do
    case :maps.find(name, table.by_name) do
      {:ok, seq} ->
        idx = @dynamic_table_start + table.head - seq
        encode_dynamic_name(action, name, value, idx, table)

      :error ->
        encode_literal_name(action, name, value, table)
    end
  end

  defp encode_dynamic_name(:store, name, value, idx, table) do
    {[encode_lit_inc(idx) | encode_string(value)], add(table, name, value)}
  end

  defp encode_dynamic_name(:never_store, _name, value, idx, table) do
    {[encode_lit_never_idx(idx) | encode_string(value)], table}
  end

  defp encode_dynamic_name(_action, _name, value, idx, table) do
    {[encode_lit_no_idx(idx) | encode_string(value)], table}
  end

  defp encode_literal_name(action, name, value, table) when action in [:store, :store_name] do
    {[<<0x40>>, encode_string(name) | encode_string(value)], add(table, name, value)}
  end

  defp encode_literal_name(:never_store, name, value, table) do
    {[<<0x10>>, encode_string(name) | encode_string(value)], table}
  end

  defp encode_literal_name(:no_store, name, value, table) do
    {[<<0x00>>, encode_string(name) | encode_string(value)], table}
  end

  # Precomputed prefix bytes for every static table header name (indices 1..61):
  #   * store (6-bit prefix, 0x40): all 61 fit in 1 byte (idx < 63)
  #   * no_store (4-bit prefix, 0x00): 1 byte if idx < 15, else 2 bytes <<0x0F, idx - 15>>
  #   * never_store (4-bit prefix, 0x10): 1 byte if idx < 15, else 2 bytes <<0x1F, idx - 15>>
  static_names =
    @static_table
    |> Enum.with_index(1)
    |> Enum.uniq_by(fn {{name, _value}, _idx} -> name end)

  for {{name, _value}, idx} <- static_names do
    store_prefix = <<0x40 + idx>>
    no_store_prefix = if idx < 15, do: <<idx>>, else: <<0x0F, idx - 15>>
    never_store_prefix = if idx < 15, do: <<0x10 + idx>>, else: <<0x1F, idx - 15>>

    defp static_name_prefixes(unquote(name)) do
      {unquote(store_prefix), unquote(no_store_prefix), unquote(never_store_prefix)}
    end
  end

  defp static_name_prefixes(_name), do: nil

  # Dynamic table insertion and O(1) amortized eviction (RFC 7541 §4.1 / §4.4)
  defp add(%__MODULE__{max_table_size: max_table_size} = table, name, value) do
    entry_size = byte_size(name) + byte_size(value) + 32

    if entry_size > max_table_size do
      %{table | entries: :queue.new(), by_pair: %{}, by_name: %{}, size: 0}
    else
      table =
        if table.size + entry_size > max_table_size do
          evict_to_size(table, max_table_size - entry_size)
        else
          table
        end

      new_head = table.head + 1
      entries = :queue.in({new_head, name, value, entry_size}, table.entries)
      by_pair = Map.put(table.by_pair, {name, value}, new_head)
      by_name = Map.put(table.by_name, name, new_head)

      %{
        table
        | head: new_head,
          size: table.size + entry_size,
          entries: entries,
          by_pair: by_pair,
          by_name: by_name
      }
    end
  end

  defp evict_to_size(%__MODULE__{size: size} = table, target_size) when size <= target_size,
    do: table

  defp evict_to_size(table, target_size) do
    {size, entries, by_pair, by_name} =
      do_evict(table.size, target_size, table.entries, table.by_pair, table.by_name)

    %{table | size: size, entries: entries, by_pair: by_pair, by_name: by_name}
  end

  defp do_evict(size, target_size, entries, by_pair, by_name) when size <= target_size do
    {size, entries, by_pair, by_name}
  end

  defp do_evict(size, target_size, entries, by_pair, by_name) do
    case :queue.out(entries) do
      {{:value, {seq, name, value, entry_size}}, entries} ->
        pair = {name, value}

        by_pair =
          case :maps.find(pair, by_pair) do
            {:ok, ^seq} -> :maps.remove(pair, by_pair)
            _ -> by_pair
          end

        by_name =
          case :maps.find(name, by_name) do
            {:ok, ^seq} -> :maps.remove(name, by_name)
            _ -> by_name
          end

        do_evict(size - entry_size, target_size, entries, by_pair, by_name)

      {:empty, entries} ->
        {0, entries, %{}, %{}}
    end
  end

  # Byte-aligned HPACK integer & string encoders (RFC 7541 §5.1 / §5.2)
  @compile {:inline,
            encode_indexed: 1,
            encode_lit_inc: 1,
            encode_lit_no_idx: 1,
            encode_lit_never_idx: 1,
            encode_string: 1}

  defp encode_indexed(idx) when idx < 127, do: <<0x80 + idx>>
  defp encode_indexed(idx), do: encode_int_multi(0xFF, idx - 127)

  defp encode_lit_inc(idx) when idx < 63, do: <<0x40 + idx>>
  defp encode_lit_inc(idx), do: encode_int_multi(0x7F, idx - 63)

  defp encode_lit_no_idx(idx) when idx < 15, do: <<idx>>
  defp encode_lit_no_idx(idx), do: encode_int_multi(0x0F, idx - 15)

  defp encode_lit_never_idx(idx) when idx < 15, do: <<0x10 + idx>>
  defp encode_lit_never_idx(idx), do: encode_int_multi(0x1F, idx - 15)

  defp encode_size_update(size) when size < 31, do: <<0x20 + size>>
  defp encode_size_update(size), do: encode_int_multi(0x3F, size - 31)

  defp encode_string(bin) do
    len = byte_size(bin)

    if len < 127 do
      [<<len>>, bin]
    else
      [encode_int_multi(0x7F, len - 127), bin]
    end
  end

  defp encode_int_multi(first_byte, rem_val) when rem_val < 128 do
    <<first_byte, rem_val>>
  end

  defp encode_int_multi(first_byte, rem_val) do
    <<first_byte, encode_varint(rem_val)::binary>>
  end

  defp encode_varint(val) when val < 128, do: <<val>>

  defp encode_varint(val) do
    <<bor(band(val, 0x7F), 0x80), encode_varint(bsr(val, 7))::binary>>
  end
end
