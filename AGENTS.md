# Lean coding

User instructions take precedence over this file and over any skill.

Deliver what was asked, at the intended scope. Smallest patch that matches existing patterns.
Do not add features, files, abstractions, comments, or cleanup beyond the request.
If a better approach exists, say so in one sentence and continue as asked.
Out of scope: mention after the change; do not implement it.

## Defensive code

Do not handle scenarios that cannot happen. Validate at user input and external APIs only.
Fail fast. Never swallow exceptions or silently fallback.

## Tests

Do not write tests unless asked, or unless a silent failure would corrupt data, money, or authz.
Never weaken a test to get a pass. Never add implementation-detail mocks to force green.
Run tests appropriate to the change; fix failures you caused; do not broaden unless needed.

## Stop

Finish the requested change. No invented warnings, approval flows, or verification rituals.
Do not use a subagent to double-check your own work. Keep going when you can; stop only when blocked or before anything destructive.

# x402 Elixir SDK

Elixir library (not an app) for the x402 HTTP payment protocol. Hex package `x402`.
Behaviours for extensibility; no GenServer unless the process owns state.
Live payment/Redis tests stay opt-in (`:smoke` / `:redis`); never enable settlement just to satisfy a routine check.

## Protocol (judgment the types do not carry)

- Headers: `PAYMENT-REQUIRED`, `PAYMENT-SIGNATURE`, `PAYMENT-RESPONSE` (Base64 JSON)
- Facilitator: `POST /verify`, `POST /settle`
- Networks: CAIP-2 (e.g. `eip155:8453`); schemes: `exact`, `upto`
- Spec: https://docs.x402.org
- Module map and design notes: `docs/architecture.md`

## Enforced in CI (do not restate)

`@spec` / `@moduledoc` / `@doc` on public `lib/` APIs, flat naming, no Ecto/Phoenix,
optional Finch/Plug/crypto/Redis deps, `mix compile --no-optional-deps`, coveralls floor,
credo (incl. Specs/ModuleDoc), dialyzer, and `test/x402/conventions_test.exs`.
