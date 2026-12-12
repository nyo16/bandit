defmodule Bandit.HTTP2.Frame do
  @moduledoc false

  @typedoc "Indicates a frame type"
  @type frame_type :: non_neg_integer()

  @typedoc "The flags passed along with a frame"
  @type flags :: byte()

  @typedoc "A valid HTTP/2 frame"
  @type frame ::
          Bandit.HTTP2.Frame.Data.t()
          | Bandit.HTTP2.Frame.Headers.t()
          | Bandit.HTTP2.Frame.Priority.t()
          | Bandit.HTTP2.Frame.RstStream.t()
          | Bandit.HTTP2.Frame.Settings.t()
          | Bandit.HTTP2.Frame.Ping.t()
          | Bandit.HTTP2.Frame.Goaway.t()
          | Bandit.HTTP2.Frame.WindowUpdate.t()
          | Bandit.HTTP2.Frame.Continuation.t()
          | Bandit.HTTP2.Frame.Unknown.t()

  @spec deserialize(binary(), non_neg_integer()) ::
          {{:ok, frame()}, iodata()}
          | {{:more, iodata()}, <<>>}
          | {{:error, Bandit.HTTP2.Errors.error_code(), binary()}, iodata()}
          | nil
  def deserialize(
        <<length::24, type::8, flags::8, _reserved::1, stream_id::31,
          payload::binary-size(length), rest::binary>>,
        max_frame_size
      )
      when length <= max_frame_size do
    result =
      case type do
        0x0 -> Bandit.HTTP2.Frame.Data.deserialize(flags, stream_id, payload)
        0x1 -> Bandit.HTTP2.Frame.Headers.deserialize(flags, stream_id, payload)
        0x2 -> Bandit.HTTP2.Frame.Priority.deserialize(flags, stream_id, payload)
        0x3 -> Bandit.HTTP2.Frame.RstStream.deserialize(flags, stream_id, payload)
        0x4 -> Bandit.HTTP2.Frame.Settings.deserialize(flags, stream_id, payload)
        0x5 -> Bandit.HTTP2.Frame.PushPromise.deserialize(flags, stream_id, payload)
        0x6 -> Bandit.HTTP2.Frame.Ping.deserialize(flags, stream_id, payload)
        0x7 -> Bandit.HTTP2.Frame.Goaway.deserialize(flags, stream_id, payload)
        0x8 -> Bandit.HTTP2.Frame.WindowUpdate.deserialize(flags, stream_id, payload)
        0x9 -> Bandit.HTTP2.Frame.Continuation.deserialize(flags, stream_id, payload)
        unknown -> Bandit.HTTP2.Frame.Unknown.deserialize(unknown, flags, stream_id, payload)
      end

    {result, rest}
  end

  # This is a little more aggressive than necessary. RFC9113§4.2 says we only need
  # to treat frame size violations as connection level errors if the frame in
  # question would affect the connection as a whole, so we could be more surgical
  # here and send stream level errors in some cases. However, we are well within
  # our rights to consider such errors as connection errors
  def deserialize(
        <<length::24, _type::8, _flags::8, _reserved::1, _stream_id::31, rest::binary>>,
        max_frame_size
      )
      when length > max_frame_size do
    {{:error, Bandit.HTTP2.Errors.frame_size_error(), "Payload size too large (RFC9113§4.2)"},
     rest}
  end

  # nil is used to indicate for Stream.unfold/2 that the frame deserialization is finished
  def deserialize(<<>>, _max_frame_size) do
    nil
  end

  def deserialize(msg, _max_frame_size) do
    {{:more, msg}, <<>>}
  end

  defmodule Flags do
    @moduledoc false

    import Bitwise

    defguard set?(flags, bit) when band(flags, bsl(1, bit)) != 0
    defguard clear?(flags, bit) when band(flags, bsl(1, bit)) == 0

    @spec set([0..255]) :: 0..255
    def set([]), do: 0x0
    def set([bit | rest]), do: bor(bsl(1, bit), set(rest))
  end

  defprotocol Serializable do
    @moduledoc false

    @spec serialize(any(), non_neg_integer()) :: [
            {Bandit.HTTP2.Frame.frame_type(), Bandit.HTTP2.Frame.flags(),
             Bandit.HTTP2.Stream.stream_id(), iodata()}
          ]
    def serialize(frame, max_frame_size)
  end

  @spec serialize(frame(), non_neg_integer()) :: iolist()
  def serialize(
        %Bandit.HTTP2.Frame.Data{stream_id: stream_id, end_stream: end_stream, data: data},
        max_frame_size
      ) do
    serialize_data(stream_id, end_stream, data, max_frame_size)
  end

  def serialize(
        %Bandit.HTTP2.Frame.Headers{
          stream_id: stream_id,
          end_stream: end_stream,
          exclusive_dependency: false,
          stream_dependency: nil,
          weight: nil,
          fragment: fragment
        },
        max_frame_size
      ) do
    serialize_headers(stream_id, end_stream, fragment, max_frame_size)
  end

  def serialize(
        %Bandit.HTTP2.Frame.WindowUpdate{stream_id: stream_id, size_increment: size_increment},
        _max_frame_size
      ) do
    [[<<4::24, 0x8::8, 0::8, 0::1, stream_id::31>>, <<0::1, size_increment::31>>]]
  end

  def serialize(
        %Bandit.HTTP2.Frame.RstStream{stream_id: stream_id, error_code: error_code},
        _max_frame_size
      ) do
    [[<<4::24, 0x3::8, 0::8, 0::1, stream_id::31>>, <<error_code::32>>]]
  end

  def serialize(%Bandit.HTTP2.Frame.Ping{ack: ack, payload: payload}, _max_frame_size) do
    flags = if ack, do: 0x1, else: 0x0
    [[<<8::24, 0x6::8, flags::8, 0::32>>, payload]]
  end

  def serialize(frame, max_frame_size) do
    frame
    |> Serializable.serialize(max_frame_size)
    |> encode_serialized_frames()
  end

  @doc false
  def serialize_data(stream_id, end_stream, data, max_frame_size) do
    data_length = if is_binary(data), do: byte_size(data), else: IO.iodata_length(data)

    if data_length <= max_frame_size do
      flags = if end_stream, do: 0x1, else: 0x0
      [[<<data_length::24, 0x0::8, flags::8, 0::1, stream_id::31>>, data]]
    else
      serialize_data_chunks(stream_id, end_stream, IO.iodata_to_binary(data), max_frame_size)
    end
  end

  defp serialize_data_chunks(stream_id, end_stream, data, max_frame_size)
       when byte_size(data) <= max_frame_size do
    flags = if end_stream, do: 0x1, else: 0x0
    [[<<byte_size(data)::24, 0x0::8, flags::8, 0::1, stream_id::31>>, data]]
  end

  defp serialize_data_chunks(stream_id, end_stream, data, max_frame_size) do
    <<this_frame::binary-size(^max_frame_size), rest::binary>> = data

    [
      [<<max_frame_size::24, 0x0::8, 0x0::8, 0::1, stream_id::31>>, this_frame]
      | serialize_data_chunks(stream_id, end_stream, rest, max_frame_size)
    ]
  end

  @doc false
  def serialize_headers(stream_id, end_stream, fragment, max_frame_size) do
    fragment_length =
      if is_binary(fragment), do: byte_size(fragment), else: IO.iodata_length(fragment)

    if fragment_length <= max_frame_size do
      flags = if end_stream, do: 0x5, else: 0x4
      [[<<fragment_length::24, 0x1::8, flags::8, 0::1, stream_id::31>>, fragment]]
    else
      <<this_frame::binary-size(^max_frame_size), rest::binary>> = IO.iodata_to_binary(fragment)
      flags = if end_stream, do: 0x1, else: 0x0

      [
        [<<max_frame_size::24, 0x1::8, flags::8, 0::1, stream_id::31>>, this_frame]
        | serialize_continuation_chunks(stream_id, rest, max_frame_size)
      ]
    end
  end

  defp serialize_continuation_chunks(stream_id, fragment, max_frame_size)
       when byte_size(fragment) <= max_frame_size do
    [[<<byte_size(fragment)::24, 0x9::8, 0x4::8, 0::1, stream_id::31>>, fragment]]
  end

  defp serialize_continuation_chunks(stream_id, fragment, max_frame_size) do
    <<this_frame::binary-size(^max_frame_size), rest::binary>> = fragment

    [
      [<<max_frame_size::24, 0x9::8, 0x0::8, 0::1, stream_id::31>>, this_frame]
      | serialize_continuation_chunks(stream_id, rest, max_frame_size)
    ]
  end

  defp encode_serialized_frames([]), do: []

  defp encode_serialized_frames([{type, flags, stream_id, payload} | rest]) do
    len = if is_binary(payload), do: byte_size(payload), else: IO.iodata_length(payload)

    [
      [<<len::24, type::8, flags::8, 0::1, stream_id::31>>, payload]
      | encode_serialized_frames(rest)
    ]
  end
end
