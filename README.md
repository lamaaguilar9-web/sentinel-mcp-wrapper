# Sentinel Fleet — Multi-Chain MCP Wrapper (MIT)

[![mcptry](https://mcptry.com/badge/io.github.lamaaguilar9-web/sentinel-mcp-wrapper)](https://mcptry.com/servers/io.github.lamaaguilar9-web/sentinel-mcp-wrapper)
<a href="https://github.com/lamaaguilar9-web/sentinel-mcp-wrapper/actions/workflows/pqc-audit.yml"><img src="https://github.com/lamaaguilar9-web/sentinel-mcp-wrapper/actions/workflows/pqc-audit.yml/badge.svg" alt="PQC Readiness Audit"></a>

Lightweight public Model Context Protocol (MCP) wrapper for [Sentinel Fleet Technologies](https://sentinelfleet.tech) across **Base**, **Guardian**, **Solana**, **Ethereum**, and **Arbitrum**, ready for **Apify**, **MCPize**, and direct **x402** MCP clients.

- **Version:** `2.3.0`
- **Total Read-Only Tools Exposed:** `26` (`readOnlyHint=true`)
- **x402 Settlement Network:** Base Mainnet (`eip155:8453`, USDC `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`)
- **x402 Recipient (`payTo`):** `0x5236AB695CFF69D48b4B4bD5d838E8450BE11525` (settled via PayAI `https://facilitator.payai.network`)

## Margin & Authentication Policy

1. **Base Universal Gateway (`https://api.sentinelfleet.tech` — 4 tools):**
   Supports **both** platform `SENTINEL_API_KEY` (`Authorization: Bearer <key>` for flat-plan subscribers on MCPize/Apify) **and** direct `x402` headers.
2. **Guardian (`https://guardian.sentinelfleet.tech`), Solana (`https://solana.sentinelfleet.tech`), Ethereum (`https://eth.sentinelfleet.tech`), and Arbitrum (`https://arb.sentinelfleet.tech`) — 22 tools (`STRICT x402-only`):**
   **Never** send or accept `SENTINEL_API_KEY` / flat-plan subscription keys. Calls without `PAYMENT-SIGNATURE` (x402 v2), `X-PAYMENT` (x402 v1), or `X-Payment-Receipt` return a live **HTTP `402 Payment Required`** challenge (`PAYMENT-REQUIRED` header + `accepts[0]` JSON) for direct per-call USDC settlement (`$0.05` hooks / `$0.15` deep analyses).

## Tools Exposed (26 Read-Only Tools)

### 1. Base Universal Gateway (`https://api.sentinelfleet.tech` — Hybrid API Key / x402)
1. `invariant_shield_scan` (`$0.10 USDC`) — Constant-product `x * y = k` AMM invariant & drift audit.
2. `oracle_divergence_circuit_breaker` (`$0.05 USDC`) — Spot vs. oracle divergence circuit breaker (default `300` bps = `3.0%`).
3. `forensic_risk_scoring` (`$0.15 USDC`) — ERC-4626 / DeFi vault solvency & share-inflation scorer.
4. `dex_burst_volume_detector` (`$0.05 USDC`) — Flash-loan borrow burst & reentrancy telemetry detector.

### 2. Sentinel Guardian (`https://guardian.sentinelfleet.tech` — Strict `x402-only`)
5. `guardian_pause_signal` (`$0.05 USDC`) — Conservation-law pool state evaluation (`SAFE` vs `PAUSE_RECOMMENDED`).
6. `guardian_simulate_impact` (`$0.05 USDC`) — Pre-execution exploit & drain impact simulator.
7. `guardian_anomaly_scan` (`$0.05 USDC`) — Time-series pool/vault drain velocity (`%/min`) scanner.
8. `guardian_pause_calldata` (`$0.05 USDC`) — Unsigned EVM `pause()` / `pauseMarket()` calldata builder.

### 3. Sentinel Solana Guard (`https://solana.sentinelfleet.tech` — Strict `x402-only`)
9. `solana_mint_authority_check` (`$0.05 USDC`) — Live SPL / Token-2022 `mintAuthority` & `freezeAuthority` check.
10. `solana_token2022_extension_scan` (`$0.05 USDC`) — Dangerous Token-2022 TLV extension scanner (`PermanentDelegate`, `TransferHook`, etc.).
11. `solana_top_holders_concentration` (`$0.05 USDC`) — Whale concentration & HHI index on Solana Mainnet-Beta.
12. `solana_pool_liquidity_divergence` (`$0.15 USDC`) — Decimal(78) Solana DEX spot/vault vs. oracle divergence check.
13. `solana_tx_preflight_simulation` (`$0.15 USDC`) — Non-broadcasting `simulateTransaction` preflight analyzer.
14. `solana_program_upgrade_audit` (`$0.15 USDC`) — `BPFLoaderUpgradeable` mutability & upgrade-authority audit.

### 4. Sentinel Ethereum Guard (`https://eth.sentinelfleet.tech` — Strict `x402-only`)
15. `eth_eip7702_delegation_check` (`$0.05 USDC`) — EIP-7702 `0xef0100...` delegation & dangerous opcode detector.
16. `eth_proxy_implementation_audit` (`$0.05 USDC`) — EIP-1967 / Beacon / EIP-1167 proxy implementation & admin audit.
17. `eth_erc20_control_scan` (`$0.05 USDC`) — ERC-20 owner, pause, blacklist & mint selector scanner.
18. `eth_erc4626_vault_solvency` (`$0.15 USDC`) — Live Ethereum ERC-4626 solvency & share-inflation audit (`Decimal(78)`).
19. `eth_pool_oracle_divergence` (`$0.15 USDC`) — Live Ethereum `getReserves()` / spot vs. oracle divergence check.
20. `eth_tx_preflight_simulation` (`$0.15 USDC`) — Non-broadcasting `eth_call` & `eth_estimateGas` revert decoder.

### 5. Sentinel Arbitrum Guard (`https://arb.sentinelfleet.tech` — Strict `x402-only`)
21. `arb_sequencer_l1_fee_check` (`$0.05 USDC`) — Arbitrum Nitro `ArbGasInfo` + Chainlink Sequencer Uptime & grace monitor.
22. `arb_proxy_stylus_code_audit` (`$0.05 USDC`) — Arbitrum EIP-1967 proxy, Stylus WASM prefix & EIP-7702 code audit.
23. `arb_erc20_bridge_control_scan` (`$0.05 USDC`) — Arbitrum ERC-20 & L1/L2 gateway bridge control scanner.
24. `arb_erc4626_vault_solvency` (`$0.15 USDC`) — Live Arbitrum One ERC-4626 solvency & share-inflation audit (`Decimal(78)`).
25. `arb_pool_oracle_divergence` (`$0.15 USDC`) — Live Arbitrum DEX `getReserves()` / spot vs. oracle divergence check.
26. `arb_tx_preflight_simulation` (`$0.15 USDC`) — Non-broadcasting Arbitrum One `eth_call` & `eth_estimateGas` simulator.

## Environment Variables

- `SENTINEL_GATEWAY_URL` (default: `https://api.sentinelfleet.tech`)
- `SENTINEL_GUARDIAN_URL` (default: `https://guardian.sentinelfleet.tech`)
- `SENTINEL_SOLANA_URL` (default: `https://solana.sentinelfleet.tech`)
- `SENTINEL_ETH_URL` (default: `https://eth.sentinelfleet.tech`)
- `SENTINEL_ARB_URL` (default: `https://arb.sentinelfleet.tech`)
- `SENTINEL_API_KEY` (applies **only** to the 4 Base Gateway `:5061` tools; strictly ignored on all 22 `:5062`–`:5065` `x402-only` tools)
