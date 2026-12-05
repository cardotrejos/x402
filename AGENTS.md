# x402 Elixir SDK

Elixir library (not an app) for the x402 HTTP payment protocol. Hex package `x402`.
Behaviours for extensibility (`@callback`), not app-env config. No GenServer unless the process owns state.

## Protocol

- Headers: `PAYMENT-REQUIRED`, `PAYMENT-SIGNATURE`, `PAYMENT-RESPONSE` (Base64 JSON)
- Facilitator: `POST /verify`, `POST /settle`
- Networks: CAIP-2 (e.g. `eip155:8453`); schemes: `exact`, `upto`
- Spec: https://docs.x402.org

## Module map

```
lib/x402.ex                    — Top-level convenience API
lib/x402/payment_required.ex   — PAYMENT-REQUIRED header encode/decode
lib/x402/payment_signature.ex  — PAYMENT-SIGNATURE header decode/validate
lib/x402/payment_response.ex   — PAYMENT-RESPONSE header encode
lib/x402/facilitator.ex        — Facilitator GenServer (verify/settle)
lib/x402/facilitator/auth.ex   — Auth behaviour
lib/x402/facilitator/auth/cdp.ex — CDP JWT authentication
lib/x402/facilitator/http.ex   — HTTP transport
lib/x402/plug/payment_gate.ex  — Plug middleware
lib/x402/wallet.ex             — EVM + Solana address validation
lib/x402/telemetry.ex          — Telemetry events
```

Full map: `docs/architecture.md`. Coding standards are enforced by Credo, CI, and `test/x402/conventions_test.exs`.
