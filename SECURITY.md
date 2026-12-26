# Security Policy — `x402-mcp-commerce-kit`

- **Fail-closed pricing:** When `payTo` is unset or not a valid EVM address, paid MCP calls return `HTTP 503` instead of serving unauthenticated free access.
- **Exact `BigInt` math:** All USDC amounts are processed in integer base units (`10^-6` USDC), eliminating floating-point rounding exploits.
- **Atomic replay protection:** `ReplayProtectionCache` atomically reserves both the SHA-256 hash of the payment header and the EIP-3009 `(network, from, nonce)` tuple before calling the facilitator, preventing concurrent TOCTOU double-spend races.
- **SSRF protection:** Remote facilitator URLs must use HTTPS on port 443 without credentials and cannot target loopback, RFC 1918, link-local, or internal DNS suffixes. HTTP redirects are disabled (`redirect: "manual"`).
- **Client-side spending guards:** `X402McpAgentClient` enforces `maxPerCallUsdcUnits`, `maxSessionUsdcUnits`, `allowedNetworks`, optional `allowedPayTo`, and at most one automatic retry on HTTP 402.
- **Non-custodial:** No private keys are ever stored in this toolkit; signing is delegated to a caller-supplied `signer` callback.
- **Honest simulation labeling:** `createLocalTestFacilitator` is strictly for CI and offline demos and tags every receipt with `mode: "local_simulated_facilitator"`. Never enable it in production.
