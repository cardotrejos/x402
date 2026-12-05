defmodule X402.ConventionsTest do
  @moduledoc false
  use ExUnit.Case, async: true

  @forbidden_deps ~w(ecto ecto_sql phoenix phoenix_html phoenix_live_view phoenix_pubsub)a
  @must_be_optional ~w(finch plug ex_secp256k1 ex_keccak redix telemetry_metrics)a
  @anti_pattern_parents ~w(Utils Helpers Validators Shared Common)
  @header_codecs [X402.PaymentRequired, X402.PaymentSignature, X402.PaymentResponse]

  test "mix deps forbid Ecto/Phoenix and keep listed integrations optional" do
    deps = Mix.Project.config()[:deps]

    for name <- @forbidden_deps do
      assert is_nil(List.keyfind(deps, name, 0)),
             "#{name} must not be a dependency of this library"
    end

    for name <- @must_be_optional do
      {_app, _req, opts} = List.keyfind(deps, name, 0)
      assert opts[:optional] == true, "#{name} must be marked optional: true"
    end
  end

  test "no utility-nesting module names (flat naming)" do
    for module <- app_modules() do
      parts = Module.split(module)

      refute Enum.any?(@anti_pattern_parents, &(&1 in Enum.drop(parts, -1))),
             "anti-pattern nesting in #{inspect(module)}"
    end
  end

  test "documented public modules expose @doc on each public function's max arity" do
    otp_callbacks =
      MapSet.new([
        {:init, 1},
        {:terminate, 2},
        {:handle_call, 3},
        {:handle_cast, 2},
        {:handle_info, 2},
        {:code_change, 3},
        {:child_spec, 1},
        {:format_status, 1},
        {:format_status, 2},
        {:message, 1},
        {:exception, 1},
        {:handle_event, 4}
      ])

    missing =
      for module <- app_modules(),
          documented_module?(module),
          {name, arity} <- max_arity_exports(module),
          not MapSet.member?(otp_callbacks, {name, arity}),
          not String.starts_with?(Atom.to_string(name), "validate_"),
          not documented_function?(module, name, arity) do
        "#{inspect(module)}.#{name}/#{arity}"
      end

    assert missing == [], "missing @doc on: #{Enum.join(missing, ", ")}"
  end

  test "docs/architecture.md module map names resolve to loaded modules" do
    arch = File.read!("docs/architecture.md")

    # Table cells only — skip anti-pattern examples in prose ("not `X402.Utils…`").
    names =
      Regex.scan(~r/^\| `([A-Za-z0-9_.]+)` \|/m, arch, capture: :all_but_first)
      |> List.flatten()
      |> Enum.filter(&String.starts_with?(&1, "X402."))
      |> Enum.uniq()

    assert names != []

    missing =
      for name <- names,
          module = Module.concat(String.split(name, ".")),
          not Code.ensure_loaded?(module),
          do: name

    assert missing == [], "architecture.md names not loaded: #{Enum.join(missing, ", ")}"
  end

  test "header codecs and Wallet return errors instead of raising on garbage input" do
    garbage = ["%%%", "", <<255, 255>>, String.duplicate("A", 9_000)]

    for module <- @header_codecs, value <- garbage do
      assert match?({:error, _}, module.decode(value))
    end

    for value <- [nil, 123, %{}, "not-a-wallet", "0xzz"] do
      assert X402.Wallet.valid?(value) == false
      assert X402.Wallet.type(value) == :unknown
    end

    assert match?({:error, _}, X402.PaymentRequired.encode("nope"))
    assert match?({:error, _}, X402.PaymentResponse.encode([:list]))
  end

  test "ExUnit excludes live :smoke and :redis tags by default" do
    helper = File.read!("test/test_helper.exs")
    assert helper =~ ~r/ExUnit\.start\(exclude:\s*\[.*:smoke/
    assert helper =~ ~r/ExUnit\.start\(exclude:\s*\[.*:redis/
  end

  defp app_modules do
    {:ok, modules} = :application.get_key(:x402, :modules)
    Enum.reject(modules, &protocol_impl?/1)
  end

  defp protocol_impl?(module) do
    match?("Elixir.Inspect." <> _, Atom.to_string(module)) or
      match?("Elixir.Enumerable." <> _, Atom.to_string(module)) or
      match?("Elixir.Collectable." <> _, Atom.to_string(module)) or
      match?("Elixir.String.Chars." <> _, Atom.to_string(module)) or
      match?("Elixir.List.Chars." <> _, Atom.to_string(module))
  end

  defp documented_module?(module) do
    case Code.fetch_docs(module) do
      {:docs_v1, _, _, _, :none, _, _} -> false
      {:docs_v1, _, _, _, :hidden, _, _} -> false
      {:docs_v1, _, _, _, false, _, _} -> false
      {:docs_v1, _, _, _, doc, _, _} when is_map(doc) -> map_size(doc) > 0
      _ -> false
    end
  end

  defp max_arity_exports(module) do
    (module.__info__(:functions) ++ safe_macros(module))
    |> Enum.reject(fn {name, _} ->
      name |> Atom.to_string() |> String.starts_with?("__")
    end)
    |> Enum.group_by(&elem(&1, 0), &elem(&1, 1))
    |> Enum.map(fn {name, arities} -> {name, Enum.max(arities)} end)
  end

  defp safe_macros(module) do
    module.__info__(:macros)
  rescue
    _ -> []
  end

  defp documented_function?(module, name, arity) do
    {:docs_v1, _, _, _, _, _, docs} = Code.fetch_docs(module)

    Enum.any?(docs, fn
      {{kind, ^name, ^arity}, _, _, doc, _} when kind in [:function, :macro] ->
        # `@doc false` is stored as `:hidden` (or `false` on some Elixir versions).
        doc in [false, :hidden] or is_map(doc)

      _ ->
        false
    end)
  end
end
