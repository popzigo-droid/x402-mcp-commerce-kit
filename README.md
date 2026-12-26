# `x402-mcp-commerce-kit`

> **Zero-dependency MIT reference toolkit for HTTP 402 (`x402 v2`) agent commerce and MCP tool monetization on Base (`eip155:8453`, USDC).**

Built to make Model Context Protocol (MCP) tools directly payable by autonomous AI agents using gasless off-chain **EIP-3009** authorizations — with zero API-key onboarding, strict fail-closed security, replay protection, client spending caps, and optional **Base Builder Codes** attribution metadata.

## Protocol Flow

```text
AI Agent (X402McpAgentClient)                MCP Server (createX402McpMiddleware)
  |                                              |
  |--- POST /mcp (tools/list) ------------------>|  (free discovery)
  |<-- 200 OK (tools + USDC prices) -------------|
  |                                              |
  |--- POST /mcp (tools/call) ------------------>|
  |<-- 402 Payment Required ---------------------|
  |    PAYMENT-REQUIRED: <base64 JSON x402 v2>   |
  |                                              |
  |  [Policy check: network, asset, payTo,       |
  |   per-call cap, session cap]                 |
  |  [Pluggable signer creates EIP-3009 proof]   |
  |                                              |
  |--- POST /mcp (tools/call) ------------------>|
  |    PAYMENT-SIGNATURE: <base64 JSON proof>    |  [Atomic replay reserve -> verify/settle]
  |<-- 200 OK (tool result) ---------------------|
  |    PAYMENT-RESPONSE: <base64 JSON receipt>   |
```

## Components

- `src/constants.mjs`: Base Mainnet (`eip155:8453`) & Base Sepolia (`eip155:84532`) CAIP-2 IDs and official USDC contract addresses.
- `src/protocol.mjs`: Exact `BigInt` USDC math, `PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE` codecs, EIP-3009 validation, and structured receipt builder.
- `src/replay-cache.mjs`: Bounded TTL replay-protection cache with atomic `reserve` / `commit` / `release` keyed by both header SHA-256 and EIP-3009 `(network, from, nonce)`.
- `src/facilitator.mjs`: SSRF-safe remote facilitator client (`POST /verify` + `POST /settle`, `redirect: "manual"`, bounded timeout) plus a clearly labeled `createLocalTestFacilitator` for CI/demo.
- `src/server-middleware.mjs`: Drop-in Web-standard `Request -> Response` middleware compatible with **Node.js 22+**, **Cloudflare Workers**, **Deno**, and **Bun**.
- `src/agent-client.mjs`: Autonomous client adapter enforcing `maxPerCallUsdcUnits`, `maxSessionUsdcUnits`, `allowedNetworks`, optional `allowedPayTo`, and single-retry protection.
- `src/security.mjs`: Public HTTPS SSRF guard + Base Builder Code attribution tag validator.

## Quickstart

```bash
# Run all unit & end-to-end tests (zero npm install needed)
npm test

# Run the offline end-to-end demo (simulated facilitator, $0 spent)
npm run demo
```

## Compatibility Note

The production EIP-3009 signing step is intentionally injected via a caller-supplied `signer(option, context)` callback so you can plug in viem, Coinbase CDP Agentic Wallets, or a hardware/MPC signer without adding dependencies or embedding keys in this toolkit.

## License

MIT — see [LICENSE](LICENSE).
