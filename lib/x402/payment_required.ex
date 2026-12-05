defmodule X402.PaymentRequired do
  @moduledoc """
  Encodes and decodes the x402 `PAYMENT-REQUIRED` header value.

  The header value is Base64-encoded JSON. This module provides safe conversion
  functions that return tagged tuples instead of raising. x402 v2 payloads use
  `x402Version`, `resource`, `accepts`, and `extensions`; legacy standalone
  requirement maps remain supported for backwards compatibility.
  """

  alias X402.Telemetry
  alias X402.Utils

  # Single source of truth for the 8 KB decode guard — see X402.Header.
  @max_header_bytes X402.Header.max_header_bytes()

  @type scheme :: String.t()
  @type encode_error :: :invalid_payload | :invalid_json | :invalid_resource_url
  @type decode_error :: :invalid_base64 | :invalid_json | :payload_too_large

  @doc since: "0.1.0", group: :headers
  @doc """
  Returns the canonical x402 header name.

  ## Examples

      iex> X402.PaymentRequired.header_name()
      "PAYMENT-REQUIRED"
  """
  @spec header_name() :: String.t()
  def header_name, do: "PAYMENT-REQUIRED"

  @doc """
  Validates a resource URL for payment-required payloads.

  Accepts binaries whose URI scheme is `http` or `https` (case-insensitive)
  and that have a non-empty host. Rejects non-binaries, missing/empty hosts,
  and any other scheme.

  ## Examples

      iex> X402.PaymentRequired.validate_resource_url("https://example.com/data")
      {:ok, "https://example.com/data"}

      iex> X402.PaymentRequired.validate_resource_url("javascript:alert(1)")
      {:error, :invalid_resource_url}

      iex> X402.PaymentRequired.validate_resource_url("/relative")
      {:error, :invalid_resource_url}
  """
  @spec validate_resource_url(term()) :: {:ok, String.t()} | {:error, :invalid_resource_url}
  def validate_resource_url(url) when is_binary(url) do
    uri = URI.parse(url)

    if http_scheme?(uri.scheme) and non_empty_host?(uri.host) do
      {:ok, url}
    else
      {:error, :invalid_resource_url}
    end
  end

  def validate_resource_url(_url), do: {:error, :invalid_resource_url}

  @doc since: "0.1.0", group: :headers
  @doc """
  Encodes a payment requirement payload to a Base64 header value.

  When the payload includes a resource URL map (`"resource"` / `:resource`
  with a `"url"` / `:url` field), the URL is validated via
  `validate_resource_url/1` before JSON encoding.

  ## Examples

      iex> payload = %{"x402Version" => 2, "resource" => %{"url" => "https://example.com/data"}, "accepts" => [], "extensions" => %{}}
      iex> {:ok, value} = X402.PaymentRequired.encode(payload)
      iex> {:ok, decoded} = X402.PaymentRequired.decode(value)
      iex> decoded["x402Version"]
      2

      iex> X402.PaymentRequired.encode(nil)
      {:error, :invalid_payload}

      iex> X402.PaymentRequired.encode(%{"resource" => %{"url" => "javascript:alert(1)"}})
      {:error, :invalid_resource_url}
  """
  @spec encode(map()) :: {:ok, String.t()} | {:error, encode_error()}
  def encode(payload) when is_map(payload) do
    with :ok <- maybe_validate_resource_url(payload) do
      normalized_payload = normalize_payload(payload)

      case Jason.encode(normalized_payload) do
        {:ok, json} ->
          result = {:ok, Base.encode64(json)}
          Telemetry.emit(:payment_required, :encode, :ok, %{header: header_name()})
          result

        {:error, _reason} ->
          Telemetry.emit(:payment_required, :encode, :error, %{
            reason: :invalid_json,
            header: header_name()
          })

          {:error, :invalid_json}
      end
    end
  end

  def encode(_payload) do
    Telemetry.emit(:payment_required, :encode, :error, %{
      reason: :invalid_payload,
      header: header_name()
    })

    {:error, :invalid_payload}
  end

  @doc since: "0.1.0", group: :headers
  @doc """
  Decodes a Base64 `PAYMENT-REQUIRED` value to a map.

  Returns `{:error, :payload_too_large}` when the encoded value exceeds 8 KB.
  Returns `{:error, :invalid_base64}` when the value cannot be Base64-decoded.
  Returns `{:error, :invalid_json}` when JSON cannot be decoded to a map.

  ## Examples

      iex> {:ok, encoded} = X402.PaymentRequired.encode(%{"x402Version" => 2, "accepts" => []})
      iex> X402.PaymentRequired.decode(encoded)
      {:ok, %{"accepts" => [], "x402Version" => 2}}

      iex> X402.PaymentRequired.decode("%%%")
      {:error, :invalid_base64}
  """
  @spec decode(String.t()) :: {:ok, map()} | {:error, decode_error()}
  def decode(value) when is_binary(value) do
    if byte_size(value) > @max_header_bytes do
      Telemetry.emit(:payment_required, :decode, :error, %{
        reason: :payload_too_large,
        header: header_name()
      })

      {:error, :payload_too_large}
    else
      with {:ok, json} <- Utils.decode_base64(value),
           {:ok, decoded} <- Jason.decode(json),
           true <- is_map(decoded) do
        result = {:ok, normalize_payload(decoded)}
        Telemetry.emit(:payment_required, :decode, :ok, %{header: header_name()})
        result
      else
        {:error, :invalid_base64} = error ->
          Telemetry.emit(:payment_required, :decode, :error, %{
            reason: :invalid_base64,
            header: header_name()
          })

          error

        {:error, %Jason.DecodeError{}} ->
          Telemetry.emit(:payment_required, :decode, :error, %{
            reason: :invalid_json,
            header: header_name()
          })

          {:error, :invalid_json}

        false ->
          Telemetry.emit(:payment_required, :decode, :error, %{
            reason: :invalid_json,
            header: header_name()
          })

          {:error, :invalid_json}
      end
    end
  end

  def decode(_value) do
    Telemetry.emit(:payment_required, :decode, :error, %{
      reason: :invalid_base64,
      header: header_name()
    })

    {:error, :invalid_base64}
  end

  @spec maybe_validate_resource_url(map()) :: :ok | {:error, :invalid_resource_url}
  defp maybe_validate_resource_url(payload) do
    case resource_url(payload) do
      :absent ->
        :ok

      url ->
        case validate_resource_url(url) do
          {:ok, _url} ->
            :ok

          {:error, :invalid_resource_url} = error ->
            Telemetry.emit(:payment_required, :encode, :error, %{
              reason: :invalid_resource_url,
              header: header_name()
            })

            error
        end
    end
  end

  # Returns the resource URL when a resource map with a url key is present;
  # `:absent` when there is no resource URL map to validate.
  @spec resource_url(map()) :: term() | :absent
  defp resource_url(payload) do
    case Map.fetch(payload, "resource") do
      {:ok, %{"url" => url}} ->
        url

      :error ->
        case Map.fetch(payload, :resource) do
          {:ok, %{url: url}} -> url
          {:ok, %{"url" => url}} -> url
          _other -> :absent
        end

      _other ->
        :absent
    end
  end

  @spec http_scheme?(term()) :: boolean()
  defp http_scheme?(scheme) when is_binary(scheme) do
    String.downcase(scheme) in ["http", "https"]
  end

  defp http_scheme?(_scheme), do: false

  @spec non_empty_host?(term()) :: boolean()
  defp non_empty_host?(host) when is_binary(host), do: host != ""
  defp non_empty_host?(_host), do: false

  @spec normalize_payload(map()) :: map()
  defp normalize_payload(payload) do
    payload
    |> normalize_upto_entry()
    |> normalize_accepts_entries()
  end

  @spec normalize_upto_entry(map()) :: map()
  defp normalize_upto_entry(payload) do
    case scheme(payload) do
      "upto" -> replace_amount_key(payload)
      :upto -> replace_amount_key(payload)
      _scheme -> payload
    end
  end

  @spec normalize_accepts_entries(map()) :: map()
  defp normalize_accepts_entries(payload) do
    case Utils.map_value(payload, {"accepts", :accepts}) do
      accepts when is_list(accepts) ->
        normalized =
          Enum.map(accepts, fn
            %{} = entry -> normalize_upto_entry(entry)
            other -> other
          end)

        Utils.map_put(payload, {"accepts", :accepts}, normalized)

      _other ->
        payload
    end
  end

  @spec replace_amount_key(map()) :: map()
  defp replace_amount_key(payload) do
    case Utils.map_value(payload, {"maxPrice", :maxPrice}) do
      nil ->
        case Utils.map_value(payload, {"maxAmountRequired", :maxAmountRequired}) do
          nil ->
            payload

          legacy_max_amount ->
            payload
            |> Utils.map_put({"maxPrice", :maxPrice}, legacy_max_amount)
            |> Utils.map_delete({"maxAmountRequired", :maxAmountRequired})
        end

      _max_price ->
        payload
    end
  end

  @spec scheme(map()) :: scheme() | atom() | nil
  defp scheme(payload), do: Utils.map_value(payload, {"scheme", :scheme})
end
