defmodule Bandit.Headers do
  @moduledoc false
  # Conveniences for dealing with headers.

  @spec is_port_number(integer()) :: Macro.t()
  defguardp is_port_number(port) when Bitwise.band(port, 0xFFFF) === port

  # The most significant digits accepted in a port or a content-length. These are above the
  # largest value either can usefully hold, and they keep conversion cheap (see parse_integer/2)
  @max_port_digits 5
  @max_content_length_digits 19

  # 56-bit SWAR masks (fits in a 60-bit immediate small integer on 64-bit BEAM).
  # Checking 7 ASCII bytes per iteration gives a 4-6x speedup on header and target validation.
  @swar_high_bit 0x80808080808080
  @swar_space 0x20202020202020
  @swar_vchar_min 0x21212121212121
  @swar_one 0x01010101010101

  # RFC9110§5.5 defines field values in terms of VCHAR (0x21-0x7e), obs-text
  # (0x80-0xff), and internal SP / HTAB. All other control bytes and DEL are
  # outside the field-value grammar. HTTP/2 applies the additional edge-whitespace
  # prohibition from RFC9113§8.2.1 in its field-section validator.
  @spec field_value_valid?(binary()) :: boolean()
  def field_value_valid?(value) when is_binary(value), do: do_field_value_valid?(value)
  def field_value_valid?(_value), do: false

  defp do_field_value_valid?(<<w1::56, w2::56, w3::56, w4::56, rest::binary>>)
       when Bitwise.band(
              Bitwise.bor(
                Bitwise.bor(
                  Bitwise.bor(w1, Bitwise.bor(w1 - @swar_space, w1 + @swar_one)),
                  Bitwise.bor(w2, Bitwise.bor(w2 - @swar_space, w2 + @swar_one))
                ),
                Bitwise.bor(
                  Bitwise.bor(w3, Bitwise.bor(w3 - @swar_space, w3 + @swar_one)),
                  Bitwise.bor(w4, Bitwise.bor(w4 - @swar_space, w4 + @swar_one))
                )
              ),
              @swar_high_bit
            ) == 0,
       do: do_field_value_valid?(rest)

  defp do_field_value_valid?(<<w::56, rest::binary>>)
       when Bitwise.band(
              Bitwise.bor(w, Bitwise.bor(w - @swar_space, w + @swar_one)),
              @swar_high_bit
            ) == 0,
       do: do_field_value_valid?(rest)

  defp do_field_value_valid?(<<char, rest::binary>>)
       when (char >= 0x20 and char != 0x7F) or char == 0x09,
       do: do_field_value_valid?(rest)

  defp do_field_value_valid?(<<>>), do: true
  defp do_field_value_valid?(<<_, _::binary>>), do: false

  # RFC9110§5.6.2: tchar = "!" / "#" / "$" / "%" / "&" / "'" / "*" / "+" / "-" / "." /
  # "^" / "_" / "`" / "|" / "~" / DIGIT / ALPHA
  @spec is_tchar(integer()) :: Macro.t()
  defguard is_tchar(char)
           when char in ?a..?z or char in ?A..?Z or char in ?0..?9 or
                  char in ~c"!#$%&'*+-.^_`|~"

  # RFC9110§5.6.2: token = 1*tchar
  @spec token?(binary()) :: boolean()
  def token?(<<char, rest::binary>>) when is_tchar(char), do: do_token?(rest)
  def token?(_value), do: false

  defp do_token?(<<>>), do: true
  defp do_token?(<<char, rest::binary>>) when is_tchar(char), do: do_token?(rest)
  defp do_token?(_value), do: false

  # RFC9112§3.2 - the request-target may not contain CTLs or whitespace. Shared by the HTTP/1
  # request line and the HTTP/2 :path pseudo header. Non-ASCII bytes are accepted
  @spec request_line_component_valid?(term()) :: boolean()
  def request_line_component_valid?(component) when is_binary(component),
    do: do_request_line_component_valid?(component)

  # Request line components which are not binaries (ports, the :* path) cannot contain bytes
  def request_line_component_valid?(_component), do: true

  defp do_request_line_component_valid?(<<w1::56, w2::56, w3::56, w4::56, rest::binary>>)
       when Bitwise.band(
              Bitwise.bor(
                Bitwise.bor(
                  Bitwise.bor(w1, Bitwise.bor(w1 - @swar_vchar_min, w1 + @swar_one)),
                  Bitwise.bor(w2, Bitwise.bor(w2 - @swar_vchar_min, w2 + @swar_one))
                ),
                Bitwise.bor(
                  Bitwise.bor(w3, Bitwise.bor(w3 - @swar_vchar_min, w3 + @swar_one)),
                  Bitwise.bor(w4, Bitwise.bor(w4 - @swar_vchar_min, w4 + @swar_one))
                )
              ),
              @swar_high_bit
            ) == 0,
       do: do_request_line_component_valid?(rest)

  defp do_request_line_component_valid?(<<w::56, rest::binary>>)
       when Bitwise.band(
              Bitwise.bor(w, Bitwise.bor(w - @swar_vchar_min, w + @swar_one)),
              @swar_high_bit
            ) == 0,
       do: do_request_line_component_valid?(rest)

  defp do_request_line_component_valid?(<<char, rest::binary>>)
       when char > 0x20 and char != 0x7F,
       do: do_request_line_component_valid?(rest)

  defp do_request_line_component_valid?(<<>>), do: true
  defp do_request_line_component_valid?(<<_, _::binary>>), do: false

  @spec get_header(Plug.Conn.headers(), header :: binary()) :: binary() | nil
  def get_header(headers, header) do
    case :lists.keyfind(header, 1, headers) do
      {_, value} -> value
      false -> nil
    end
  end

  # A number of headers (Connection, Vary, Cache-Control, ...) are defined as a comma-separated
  # list of case-insensitive tokens (RFC9110§5.6.1), and field names are themselves
  # case-insensitive (RFC9110§5.1). These two helpers centralize that "is this token present"
  # check so each caller doesn't reimplement its own (subtly different) parsing.

  @doc """
  Returns whether `token` (expected to already be lowercase) appears as a comma-separated member
  of `header_value`, compared case-insensitively. `header_value` may be `nil`, in which case this
  always returns `false`.
  """
  @spec token_list_member?(header_value :: binary() | nil, token :: binary()) :: boolean()
  def token_list_member?(nil, _token), do: false
  def token_list_member?(_header_value, ""), do: false
  def token_list_member?(token, token), do: true

  def token_list_member?(header_value, token) do
    match_token_list(header_value, token)
  end

  defp match_token_list(<<char, rest::binary>>, token) when char in [?\s, ?\t, ?,],
    do: match_token_list(rest, token)

  defp match_token_list(<<>>, _token), do: false

  defp match_token_list(rest, token) do
    case match_token_prefix(rest, token) do
      {:ok, after_token} ->
        case skip_ows(after_token) do
          <<>> -> true
          <<?,, _::binary>> -> true
          other -> skip_to_comma(other, token)
        end

      :nomatch ->
        skip_to_comma(rest, token)
    end
  end

  defp match_token_prefix(rest, <<>>), do: {:ok, rest}

  defp match_token_prefix(<<c1, r1::binary>>, <<c2, r2::binary>>)
       when c1 == c2 or (c1 >= ?A and c1 <= ?Z and c1 + 32 == c2),
       do: match_token_prefix(r1, r2)

  defp match_token_prefix(_rest, _token), do: :nomatch

  defp skip_ows(<<char, rest::binary>>) when char in [?\s, ?\t], do: skip_ows(rest)
  defp skip_ows(rest), do: rest

  defp skip_to_comma(<<?,, rest::binary>>, token), do: match_token_list(rest, token)
  defp skip_to_comma(<<_, rest::binary>>, token), do: skip_to_comma(rest, token)
  defp skip_to_comma(<<>>, _token), do: false

  @doc """
  Returns whether any header named `header` (matched case-insensitively, and scanning every
  instance if the header appears more than once) contains `token` (expected to already be
  lowercase) as a comma-separated member of its value.
  """
  @spec header_contains_token?(Plug.Conn.headers(), header :: binary(), token :: binary()) ::
          boolean()
  def header_contains_token?([], _header, _token), do: false

  def header_contains_token?([{name, value} | rest], header, token) do
    if ascii_iequal_lower?(name, header) and token_list_member?(value, token) do
      true
    else
      header_contains_token?(rest, header, token)
    end
  end

  @doc false
  @spec ascii_iequal_lower?(binary(), binary()) :: boolean()
  def ascii_iequal_lower?(a, b) when a == b, do: true

  def ascii_iequal_lower?(a, b) when byte_size(a) == byte_size(b),
    do: do_ascii_iequal_lower?(a, b)

  def ascii_iequal_lower?(_a, _b), do: false

  defp do_ascii_iequal_lower?(<<c1, r1::binary>>, <<c2, r2::binary>>)
       when c1 == c2 or (c1 >= ?A and c1 <= ?Z and c1 + 32 == c2),
       do: do_ascii_iequal_lower?(r1, r2)

  defp do_ascii_iequal_lower?(<<>>, <<>>), do: true
  defp do_ascii_iequal_lower?(_, _), do: false

  # Host is special-cased (rather than using get_header/2) because, per RFC9112§3.2 /
  # RFC9110§7.2, a request MUST be rejected if it contains more than one host header,
  # even if the values are identical (unlike content-length, which tolerates duplicates
  # if they agree).
  @spec get_host_header(Plug.Conn.headers()) :: {:ok, binary() | nil} | {:error, String.t()}
  def get_host_header(headers) do
    case find_unique_header(headers, "host", nil) do
      :duplicate -> {:error, "multiple host headers (RFC9112§3.2, RFC9110§7.2)"}
      value -> {:ok, value}
    end
  end

  # Transfer-encoding is special-cased for the same reason content-length is:
  # it determines message framing, so resolving it with get_header/2 (which
  # returns the first match and ignores the rest) lets a request whose framing
  # is ambiguous be read as though it were not. Per RFC9112§6.1 repeated
  # transfer-encoding headers combine into one comma-separated value, and
  # RFC9112§6.3 requires rejecting a request whose final encoding is not
  # chunked. Since the only encoding accepted here is a bare 'chunked', any
  # repetition is either unsupported or has chunked in a non-final position,
  # and can be rejected outright.
  @spec get_transfer_encoding(Plug.Conn.headers()) ::
          {:ok, binary() | nil} | {:error, String.t()}
  def get_transfer_encoding(headers) do
    case find_unique_header(headers, "transfer-encoding", nil) do
      :duplicate -> {:error, "multiple transfer-encoding headers (RFC9112§6.1, RFC9112§6.3)"}
      value -> {:ok, value}
    end
  end

  defp find_unique_header([], _target, found), do: found

  defp find_unique_header([{target, value} | rest], target, nil),
    do: find_unique_header(rest, target, value)

  defp find_unique_header([{target, _value} | _rest], target, _found), do: :duplicate
  defp find_unique_header([_ | rest], target, found), do: find_unique_header(rest, target, found)

  # RFC9110§7.2 defines Host as uri-host [ ":" port ], importing uri-host from
  # RFC3986§3.2.2. Bracketed hosts therefore have to be IPv6 or IPvFuture literals, while
  # unbracketed hosts have to match reg-name (IPv4 addresses are also valid reg-names).
  @spec parse_hostlike_header!(host_header :: binary()) ::
          {Plug.Conn.host(), nil | Plug.Conn.port_number()}
  def parse_hostlike_header!("[" <> rest) do
    case :binary.split(rest, "]") do
      [literal, suffix] ->
        if valid_ip_literal?(literal) do
          {"[" <> literal <> "]", parse_port_suffix!(suffix)}
        else
          raise Bandit.HTTPError, "Header contains invalid host"
        end

      _ ->
        raise Bandit.HTTPError, "Header contains invalid host"
    end
  end

  def parse_hostlike_header!(host_header) do
    scan_reg_name_and_port!(host_header, host_header, 0)
  end

  defp scan_reg_name_and_port!(<<>>, host_header, _offset), do: {host_header, nil}

  defp scan_reg_name_and_port!(<<?:, port::binary>>, host_header, offset) do
    host = binary_part(host_header, 0, offset)

    case port do
      "" ->
        {host, nil}

      _ ->
        case parse_integer(port, @max_port_digits) do
          {port_num, ""} when is_port_number(port_num) ->
            {host, port_num}

          _ ->
            if :binary.match(port, ":") != :nomatch do
              raise Bandit.HTTPError, "Header contains invalid host"
            else
              raise Bandit.HTTPError, "Header contains invalid port"
            end
        end
    end
  end

  defp scan_reg_name_and_port!(
         <<c1, c2, c3, c4, rest::binary>>,
         host_header,
         offset
       )
       when (c1 in ?a..?z or c1 in ?0..?9 or c1 == ?. or c1 == ?-) and
              (c2 in ?a..?z or c2 in ?0..?9 or c2 == ?. or c2 == ?-) and
              (c3 in ?a..?z or c3 in ?0..?9 or c3 == ?. or c3 == ?-) and
              (c4 in ?a..?z or c4 in ?0..?9 or c4 == ?. or c4 == ?-),
       do: scan_reg_name_and_port!(rest, host_header, offset + 4)

  defp scan_reg_name_and_port!(<<"%", first, second, rest::binary>>, host_header, offset)
       when (first in ?0..?9 or first in ?a..?f or first in ?A..?F) and
              (second in ?0..?9 or second in ?a..?f or second in ?A..?F),
       do: scan_reg_name_and_port!(rest, host_header, offset + 3)

  defp scan_reg_name_and_port!(<<char, rest::binary>>, host_header, offset)
       when char in ?a..?z or char in ?A..?Z or char in ?0..?9 or
              char in ~c"-._~!$&'()*+,;=",
       do: scan_reg_name_and_port!(rest, host_header, offset + 1)

  defp scan_reg_name_and_port!(_rest, _host_header, _offset),
    do: raise(Bandit.HTTPError, "Header contains invalid host")

  defp parse_port_suffix!(""), do: nil
  defp parse_port_suffix!(":" <> port), do: parse_port!(port)
  defp parse_port_suffix!(_suffix), do: raise(Bandit.HTTPError, "Header contains invalid host")

  # RFC3986§3.2.3 permits an empty port. HTTP and HTTPS assign the scheme's default in that
  # case; callers that require an explicit port (such as CONNECT) enforce that separately.
  defp parse_port!(""), do: nil

  defp parse_port!(port) do
    case parse_integer(port, @max_port_digits) do
      {port, ""} when is_port_number(port) -> port
      _ -> raise Bandit.HTTPError, "Header contains invalid port"
    end
  end

  defp valid_ip_literal?(literal) do
    case :inet.parse_ipv6_address(:binary.bin_to_list(literal)) do
      {:ok, _address} -> true
      {:error, _reason} -> valid_ipvfuture?(literal)
    end
  end

  defp valid_ipvfuture?(<<prefix, rest::binary>>) when prefix in [?v, ?V] do
    case :binary.split(rest, ".") do
      [version, address] when byte_size(version) > 0 and byte_size(address) > 0 ->
        all_hexdigits?(version) and valid_ipvfuture_address?(address)

      _ ->
        false
    end
  end

  defp valid_ipvfuture?(_literal), do: false

  defp all_hexdigits?(<<>>), do: true

  defp all_hexdigits?(<<char, rest::binary>>)
       when char in ?0..?9 or char in ?a..?f or char in ?A..?F,
       do: all_hexdigits?(rest)

  defp all_hexdigits?(_value), do: false

  defp valid_ipvfuture_address?(<<>>), do: true

  defp valid_ipvfuture_address?(<<char, rest::binary>>)
       when char in ?a..?z or char in ?A..?Z or char in ?0..?9 or
              char in ~c"-._~!$&'()*+,;=:",
       do: valid_ipvfuture_address?(rest)

  defp valid_ipvfuture_address?(_address), do: false

  @spec get_content_length(Plug.Conn.headers()) ::
          {:ok, nil | non_neg_integer()} | {:error, String.t()}
  def get_content_length(headers) do
    # We need to special case this because we don't accept multiple content-length headers
    case find_unique_header(headers, "content-length", nil) do
      nil -> {:ok, nil}
      :duplicate -> {:error, "invalid content-length header (RFC9112§6.3)"}
      value -> parse_content_length(value)
    end
  end

  @doc false
  @spec parse_content_length(binary()) :: {:ok, non_neg_integer()} | {:error, String.t()}
  def parse_content_length(value) do
    case parse_integer(value, @max_content_length_digits) do
      {length, ""} ->
        {:ok, length}

      {length, _rest} ->
        if value |> Plug.Conn.Utils.list() |> Enum.all?(&(&1 == Integer.to_string(length))),
          do: {:ok, length},
          else: {:error, "invalid content-length header (RFC9112§6.3.5)"}

      :error ->
        {:error, "invalid content-length header (RFC9112§6.3.5)"}
    end
  end

  # Parses a non-negative integer from the start of a string. Returns the parsed value and the
  # remaining string as a tuple like `{123, ""}`, or `:error`. Leading zeros are skipped, and a
  # value with more than `max_digits` significant digits is an error: building an integer one
  # digit at a time allocates a new bignum at each step, so an unbounded run of digits takes
  # quadratic time to convert (GHSA-29cr-8477-rg6r)
  @spec parse_integer(String.t(), pos_integer()) ::
          {non_neg_integer(), rest :: String.t()} | :error
  defp parse_integer(<<digit::8, _rest::binary>> = value, max_digits)
       when digit >= ?0 and digit <= ?9 do
    value |> skip_leading_zeros() |> parse_digits(0, max_digits)
  end

  defp parse_integer(_, _max_digits), do: :error

  defp skip_leading_zeros(<<?0, rest::binary>>), do: skip_leading_zeros(rest)
  defp skip_leading_zeros(rest), do: rest

  @spec parse_digits(String.t(), non_neg_integer(), non_neg_integer()) ::
          {non_neg_integer(), String.t()} | :error
  defp parse_digits(<<digit::8, _rest::binary>>, _total, 0) when digit >= ?0 and digit <= ?9,
    do: :error

  defp parse_digits(<<digit::8, rest::binary>>, total, digits_left)
       when digit >= ?0 and digit <= ?9 do
    parse_digits(rest, total * 10 + digit - ?0, digits_left - 1)
  end

  defp parse_digits(rest, total, _digits_left), do: {total, rest}

  @spec add_content_length(
          headers :: Plug.Conn.headers(),
          length :: non_neg_integer(),
          status :: Plug.Conn.int_status(),
          method :: Plug.Conn.method()
        ) ::
          Plug.Conn.headers()

  # Per RFC9110§8.6, we use the following logic:
  #
  # * If the response is 1xx or 204, content-length is NEVER sent
  # * If the response is 304 or the method is HEAD AND the body length is zero, respect any
  #   content-length header the plug may have set on the assumption that it knows what it would
  #   have sent
  # * For all other responses, use the length of the provided response body as the content-length,
  #   overwriting any content-length the plug may have set
  def add_content_length(headers, _length, status, _method)
      when status in 100..199 or status == 204 do
    drop_content_length(headers)
  end

  def add_content_length(headers, 0, status, method) when status == 304 or method == "HEAD" do
    headers
  end

  def add_content_length(headers, length, _status, _method) do
    [{"content-length", Integer.to_string(length)} | drop_content_length(headers)]
  end

  @spec drop_content_length(Plug.Conn.headers()) :: Plug.Conn.headers()
  defp drop_content_length(headers) do
    if :lists.keymember("content-length", 1, headers) do
      do_drop_content_length(headers)
    else
      headers
    end
  end

  # Single-pass extraction of the three request headers needed during conn & adapter setup:
  # host (unique), first accept-encoding, and first expect. Avoids three separate walks over headers.
  @doc false
  @spec extract_request_headers(Plug.Conn.headers()) ::
          {:none | {:one, binary()} | :dup, binary() | nil, binary() | nil}
  def extract_request_headers(headers), do: do_extract_request_headers(headers, :none, nil, nil)

  defp do_extract_request_headers([], host, ae, expect), do: {host, ae, expect}

  defp do_extract_request_headers([{"host", value} | rest], :none, ae, expect),
    do: do_extract_request_headers(rest, {:one, value}, ae, expect)

  defp do_extract_request_headers([{"host", _value} | rest], _host, ae, expect),
    do: do_extract_request_headers(rest, :dup, ae, expect)

  defp do_extract_request_headers([{"accept-encoding", value} | rest], host, nil, expect),
    do: do_extract_request_headers(rest, host, value, expect)

  defp do_extract_request_headers([{"expect", value} | rest], host, ae, nil),
    do: do_extract_request_headers(rest, host, ae, value)

  defp do_extract_request_headers([_ | rest], host, ae, expect),
    do: do_extract_request_headers(rest, host, ae, expect)

  # Single-pass scan of response headers for content-length, date, and first connection header.
  @doc false
  @spec scan_resp_headers(Plug.Conn.headers()) :: {boolean(), boolean(), binary() | nil}
  def scan_resp_headers(headers), do: do_scan_resp_headers(headers, false, false, nil)

  defp do_scan_resp_headers([], has_cl?, has_date?, resp_conn),
    do: {has_cl?, has_date?, resp_conn}

  defp do_scan_resp_headers([{"content-length", _} | rest], _cl, has_date?, resp_conn),
    do: do_scan_resp_headers(rest, true, has_date?, resp_conn)

  defp do_scan_resp_headers([{"date", _} | rest], has_cl?, _date, resp_conn),
    do: do_scan_resp_headers(rest, has_cl?, true, resp_conn)

  defp do_scan_resp_headers([{"connection", value} | rest], has_cl?, has_date?, nil),
    do: do_scan_resp_headers(rest, has_cl?, has_date?, value)

  defp do_scan_resp_headers([_ | rest], has_cl?, has_date?, resp_conn),
    do: do_scan_resp_headers(rest, has_cl?, has_date?, resp_conn)

  @doc false
  @spec add_content_length_scanned(
          Plug.Conn.headers(),
          boolean(),
          non_neg_integer(),
          Plug.Conn.int_status(),
          Plug.Conn.method()
        ) :: Plug.Conn.headers()
  def add_content_length_scanned(headers, has_cl?, _length, status, _method)
      when status in 100..199 or status == 204 do
    if has_cl?, do: do_drop_content_length(headers), else: headers
  end

  def add_content_length_scanned(headers, _has_cl?, 0, status, method)
      when status == 304 or method == "HEAD" do
    headers
  end

  def add_content_length_scanned(headers, false, length, _status, _method) do
    [{"content-length", Integer.to_string(length)} | headers]
  end

  def add_content_length_scanned(headers, true, length, _status, _method) do
    [{"content-length", Integer.to_string(length)} | do_drop_content_length(headers)]
  end

  defp do_drop_content_length([]), do: []
  defp do_drop_content_length([{"content-length", _} | rest]), do: do_drop_content_length(rest)
  defp do_drop_content_length([header | rest]), do: [header | do_drop_content_length(rest)]
end
