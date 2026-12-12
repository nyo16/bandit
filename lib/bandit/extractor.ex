defmodule Bandit.Extractor do
  @moduledoc false
  # A state machine for efficiently extracting full frames from received packets

  @type deserialize_result :: any()

  @callback header_and_payload_length(binary(), max_frame_size :: integer()) ::
              {:ok, {header_length :: integer(), payload_length :: integer()}}
              | {:error, term()}
              | :more

  @callback deserialize(binary(), primitive_ops_module :: module()) :: deserialize_result()

  @type t :: %__MODULE__{
          header: binary(),
          payload: iodata(),
          payload_pending: iodata(),
          payload_pending_count: non_neg_integer(),
          payload_length: non_neg_integer(),
          required_length: non_neg_integer(),
          mode: :header_parsing | :payload_parsing,
          max_frame_size: non_neg_integer(),
          frame_parser: atom(),
          primitive_ops_module: module()
        }

  defstruct header: <<>>,
            payload: [],
            payload_pending: [],
            payload_pending_count: 0,
            payload_length: 0,
            required_length: 0,
            mode: :header_parsing,
            max_frame_size: 0,
            frame_parser: nil,
            primitive_ops_module: nil

  # The maximum number of received packets that are kept as separate binaries before they are
  # copied into one binary. A peer that sends a large frame as many 1 byte packets could otherwise
  # make us keep about 40 bytes of memory for each byte of payload. Each batch is copied one time
  # only, so the frame is put together in linear time
  @max_pending_packets 1024

  @spec new(module(), module(), Keyword.t()) :: t()
  def new(frame_parser, primitive_ops_module, opts) do
    max_frame_size = Keyword.get(opts, :max_frame_size, 8_000_000)

    %__MODULE__{
      max_frame_size: max_frame_size,
      frame_parser: frame_parser,
      primitive_ops_module: primitive_ops_module
    }
  end

  @spec push_data(t(), binary()) :: t()
  def push_data(%__MODULE__{mode: :header_parsing, header: <<>>} = state, data) do
    %{state | header: data}
  end

  def push_data(%__MODULE__{mode: :header_parsing} = state, data) do
    %{state | header: state.header <> data}
  end

  def push_data(%__MODULE__{mode: :payload_parsing} = state, data) do
    %{
      state
      | payload_pending: [state.payload_pending, data],
        payload_pending_count: state.payload_pending_count + 1,
        payload_length: state.payload_length + byte_size(data)
    }
    |> maybe_coalesce_payload()
  end

  defp maybe_coalesce_payload(%{payload_pending_count: count} = state)
       when count >= @max_pending_packets do
    chunk = IO.iodata_to_binary(state.payload_pending)
    %{state | payload: [state.payload, chunk], payload_pending: [], payload_pending_count: 0}
  end

  defp maybe_coalesce_payload(state), do: state

  @spec pop_frame(t()) :: {t(), :more | deserialize_result()}
  def pop_frame(state)

  def pop_frame(%__MODULE__{mode: :header_parsing, header: <<>>} = state) do
    {state, :more}
  end

  def pop_frame(%__MODULE__{mode: :header_parsing, header: buffer} = state) do
    case state.frame_parser.header_and_payload_length(buffer, state.max_frame_size) do
      {:ok, {header_length, required_length}} ->
        total_length = header_length + required_length

        if byte_size(buffer) >= total_length do
          <<frame_bin::binary-size(^total_length), rest::binary>> = buffer
          frame = state.frame_parser.deserialize(frame_bin, state.primitive_ops_module)
          {%{state | header: rest}, frame}
        else
          payload_length = byte_size(buffer) - header_length

          state = %{
            state
            | header: binary_part(buffer, 0, header_length),
              payload: binary_part(buffer, header_length, payload_length),
              payload_length: payload_length,
              required_length: required_length,
              mode: :payload_parsing
          }

          {state, :more}
        end

      {:error, message} ->
        {state, {:error, message}}

      :more ->
        {state, :more}
    end
  end

  def pop_frame(
        %__MODULE__{
          mode: :payload_parsing,
          payload_length: payload_length,
          required_length: required_length
        } = state
      ) do
    if payload_length >= required_length do
      # When nothing is pending, state.payload can be the binary from the packet that held the
      # header. Do not wrap it in a list, because IO.iodata_to_binary/1 returns a binary as is but
      # copies a list. A copy for each frame would make a packet of many small frames quadratic
      buffer =
        case state.payload_pending do
          [] when is_binary(state.payload) -> state.payload
          [] -> IO.iodata_to_binary(state.payload)
          pending -> IO.iodata_to_binary([state.payload, pending])
        end

      <<payload::binary-size(^required_length), rest::binary>> = buffer

      frame =
        if state.frame_parser == Bandit.WebSocket.Frame do
          Bandit.WebSocket.Frame.deserialize_parts(
            state.header,
            payload,
            state.primitive_ops_module
          )
        else
          state.frame_parser.deserialize(state.header <> payload, state.primitive_ops_module)
        end

      state = %{
        state
        | header: rest,
          payload: [],
          payload_pending: [],
          payload_pending_count: 0,
          payload_length: 0,
          required_length: 0,
          mode: :header_parsing
      }

      {state, frame}
    else
      {state, :more}
    end
  end
end
