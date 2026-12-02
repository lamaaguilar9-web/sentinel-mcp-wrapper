#!/usr/bin/env python3
"""
Sentinel Fleet Technologies — Multi-Chain Public MCP Wrapper (MIT)

Proxies read-only MCP tool calls across Sentinel Fleet microservices with strict margin isolation:
1. Base Universal Gateway (:5061 — https://api.sentinelfleet.tech):
   4 base tools supporting both platform Bearer auth (SENTINEL_API_KEY) and x402 v2/v1 headers.
2. Guardian (:5062), Solana (:5063), Ethereum (:5064), and Arbitrum (:5065):
   22 tools in STRICT `x402-only` mode — SENTINEL_API_KEY / flat-rate subscription keys are NEVER
   sent or accepted; execution requires direct x402 payment (PAYMENT-SIGNATURE, X-PAYMENT, or
   X-Payment-Receipt) settled in USDC on Base Mainnet via PayAI.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from typing import Any, Literal

import httpx
import uvicorn
from mcp.server.fastmcp import FastMCP
from mcp.server.lowlevel.server import request_ctx
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

WRAPPER_VERSION = "2.3.0"
X402_RECIPIENT = "0x5236AB695CFF69D48b4B4bD5d838E8450BE11525"

GATEWAY_URL = os.environ.get("SENTINEL_GATEWAY_URL", "https://api.sentinelfleet.tech").rstrip("/")
GUARDIAN_URL = os.environ.get(
    "SENTINEL_GUARDIAN_URL", "https://guardian.sentinelfleet.tech"
).rstrip("/")
SOLANA_URL = os.environ.get("SENTINEL_SOLANA_URL", "https://solana.sentinelfleet.tech").rstrip("/")
ETH_URL = os.environ.get("SENTINEL_ETH_URL", "https://eth.sentinelfleet.tech").rstrip("/")
ARB_URL = os.environ.get("SENTINEL_ARB_URL", "https://arb.sentinelfleet.tech").rstrip("/")

# Only used by the 4 legacy :5061 tools (_call_gateway). NEVER used by _call_x402_only (:5062-:5065).
API_KEY = os.environ.get("SENTINEL_API_KEY", "").strip()
PORT = int(os.environ.get("APIFY_CONTAINER_PORT") or os.environ.get("PORT") or "8080")

# Aligned with sentinelfleet.tech (3.0% max oracle divergence).
DEFAULT_ORACLE_TOLERANCE_BPS = 300
DEFAULT_SEQUENCER_GRACE_SECONDS = 3600

_X402_SCOPE_RESPONSE_HEADERS_KEY = "sentinel_x402_response_headers"

# Case-insensitive inbound lookup -> exact canonical upstream x402 payment header names.
# Authorization / X-API-Key / subscription headers are intentionally excluded here.
FORWARDED_X402_REQUEST_HEADERS: dict[str, str] = {
    "payment-signature": "PAYMENT-SIGNATURE",
    "x-payment": "X-PAYMENT",
    "x-payment-receipt": "X-Payment-Receipt",
}

# Auxiliary 402 challenge metadata headers propagated alongside PAYMENT-REQUIRED / X-PAYMENT-REQUIRED
_AUX_402_CHALLENGE_HEADERS: dict[str, str] = {
    "x-payment-address": "X-Payment-Address",
    "x-payment-amount": "X-Payment-Amount",
    "x-payment-currency": "X-Payment-Currency",
    "x-payment-chain": "X-Payment-Chain",
    "x-payment-accepted-headers": "X-Payment-Accepted-Headers",
    "x-payment-facilitator": "X-Payment-Facilitator",
    "x-payment-extensions": "X-Payment-Extensions",
}

# Canonical registry of tool pricing & payment mode for introspection and margin-policy enforcement
BASE_GATEWAY_TOOLS: tuple[str, ...] = (
    "invariant_shield_scan",
    "oracle_divergence_circuit_breaker",
    "forensic_risk_scoring",
    "dex_burst_volume_detector",
)

X402_ONLY_TOOLS_PRICING_USDC: dict[str, str] = {
    # :5062 Sentinel Guardian ($0.05 USDC)
    "guardian_pause_signal": "0.05",
    "guardian_simulate_impact": "0.05",
    "guardian_anomaly_scan": "0.05",
    "guardian_pause_calldata": "0.05",
    # :5063 Sentinel Solana Guard ($0.05 hooks / $0.15 deep analyses)
    "solana_mint_authority_check": "0.05",
    "solana_token2022_extension_scan": "0.05",
    "solana_top_holders_concentration": "0.05",
    "solana_pool_liquidity_divergence": "0.15",
    "solana_tx_preflight_simulation": "0.15",
    "solana_program_upgrade_audit": "0.15",
    # :5064 Sentinel Ethereum Guard ($0.05 hooks / $0.15 deep analyses)
    "eth_eip7702_delegation_check": "0.05",
    "eth_proxy_implementation_audit": "0.05",
    "eth_erc20_control_scan": "0.05",
    "eth_erc4626_vault_solvency": "0.15",
    "eth_pool_oracle_divergence": "0.15",
    "eth_tx_preflight_simulation": "0.15",
    # :5065 Sentinel Arbitrum Guard ($0.05 hooks / $0.15 deep analyses)
    "arb_sequencer_l1_fee_check": "0.05",
    "arb_proxy_stylus_code_audit": "0.05",
    "arb_erc20_bridge_control_scan": "0.05",
    "arb_erc4626_vault_solvency": "0.15",
    "arb_pool_oracle_divergence": "0.15",
    "arb_tx_preflight_simulation": "0.15",
}

READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=True,
)

mcp = FastMCP(
    "sentinel-fleet-defi-mcp",
    stateless_http=True,
    json_response=True,
    transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
)


def _compact_payload(fields: dict[str, Any]) -> dict[str, Any]:
    """Drops keys whose value is None so upstream StrictModel defaults apply cleanly."""
    return {k: v for k, v in fields.items() if v is not None}


def _get_active_mcp_http_request() -> Any:
    """Returns the active Starlette Request for the current MCP HTTP call, or None."""
    try:
        ctx = request_ctx.get()
    except LookupError:
        return None
    return getattr(ctx, "request", None)


def _extract_x402_request_headers(
    explicit_headers: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Extracts PAYMENT-SIGNATURE, X-PAYMENT, and X-Payment-Receipt case-insensitively."""
    extracted: dict[str, str] = {}
    sources = []

    req = _get_active_mcp_http_request()
    if req is not None and getattr(req, "headers", None) is not None:
        sources.append(req.headers)
    if explicit_headers is not None:
        sources.append(explicit_headers)

    for hdr_map in sources:
        for raw_key, raw_val in hdr_map.items():
            canonical = FORWARDED_X402_REQUEST_HEADERS.get(str(raw_key).strip().lower())
            if canonical is not None and isinstance(raw_val, str) and raw_val.strip():
                extracted[canonical] = raw_val.strip()

    return extracted


def _record_x402_response_headers(
    status_code: int,
    upstream_headers: Mapping[str, str],
    response_headers_out: dict[str, str] | None = None,
) -> dict[str, str]:
    """Extracts upstream 402/200 x402 headers and attaches them to the active ASGI response scope."""
    lowered: dict[str, str] = {
        str(k).strip().lower(): str(v).strip()
        for k, v in upstream_headers.items()
        if str(v).strip()
    }
    propagated: dict[str, str] = {}

    if status_code == 402:
        pay_req = lowered.get("payment-required")
        x_pay_req = lowered.get("x-payment-required")
        if pay_req:
            propagated["PAYMENT-REQUIRED"] = pay_req
        if x_pay_req:
            propagated["X-PAYMENT-REQUIRED"] = x_pay_req
        elif pay_req:
            propagated["X-PAYMENT-REQUIRED"] = "true"

        for low_key, canonical in _AUX_402_CHALLENGE_HEADERS.items():
            if low_key in lowered:
                propagated[canonical] = lowered[low_key]

    elif status_code == 200:
        pay_resp = lowered.get("payment-response")
        x_pay_resp = lowered.get("x-payment-response")
        if pay_resp:
            propagated["PAYMENT-RESPONSE"] = pay_resp
            propagated["X-PAYMENT-RESPONSE"] = x_pay_resp or pay_resp
        elif x_pay_resp:
            propagated["X-PAYMENT-RESPONSE"] = x_pay_resp
            propagated["PAYMENT-RESPONSE"] = x_pay_resp

    if propagated:
        req = _get_active_mcp_http_request()
        if req is not None and isinstance(getattr(req, "scope", None), dict):
            bucket = req.scope.setdefault(_X402_SCOPE_RESPONSE_HEADERS_KEY, {})
            if isinstance(bucket, dict):
                bucket.update(propagated)
        if response_headers_out is not None:
            response_headers_out.update(propagated)

    return propagated


class X402HeaderBridgeMiddleware:
    """ASGI middleware injecting upstream x402 challenge/settlement headers onto HTTP responses."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        scope[_X402_SCOPE_RESPONSE_HEADERS_KEY] = {}

        async def send_with_x402_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                extra: dict[str, str] = scope.get(_X402_SCOPE_RESPONSE_HEADERS_KEY) or {}
                if extra:
                    extra_lower = {k.lower() for k in extra}
                    raw_headers = [
                        (k, v)
                        for (k, v) in message.get("headers", [])
                        if k.decode("latin-1").lower() not in extra_lower
                    ]
                    for hdr_name, hdr_val in extra.items():
                        raw_headers.append((hdr_name.encode("latin-1"), hdr_val.encode("latin-1")))
                    message = {**message, "headers": raw_headers}
            await send(message)

        await self.app(scope, receive, send_with_x402_headers)


async def _call_gateway(
    tool_name: str,
    payload: dict[str, Any],
    request_headers: Mapping[str, str] | None = None,
    response_headers_out: dict[str, str] | None = None,
) -> str:
    """Calls Base Universal Gateway (:5061) — preserves SENTINEL_API_KEY + x402 hybrid behavior."""
    headers: dict[str, str] = {
        "Content-Type": "application/json",
        "User-Agent": f"SentinelFleet-MCP-Wrapper/{WRAPPER_VERSION}",
    }
    if API_KEY:
        headers["Authorization"] = f"Bearer {API_KEY}"

    headers.update(_extract_x402_request_headers(request_headers))

    url = f"{GATEWAY_URL}/api/v1/tools/{tool_name}"
    async with httpx.AsyncClient(timeout=20.0) as client:
        resp = await client.post(url, json=payload, headers=headers)
        _record_x402_response_headers(resp.status_code, resp.headers, response_headers_out)
        if resp.status_code == 402:
            try:
                details: Any = resp.json()
            except ValueError:
                details = {"raw": resp.text}
            return json.dumps(
                {
                    "error": "Upstream HTTP 402 Payment Required",
                    "hint": (
                        "Provide PAYMENT-SIGNATURE (x402 v2), X-PAYMENT (x402 v1), or X-Payment-Receipt, "
                        "or set SENTINEL_API_KEY in platform environment variables for pre-paid access."
                    ),
                    "details": details,
                },
                indent=2,
            )
        resp.raise_for_status()
        return json.dumps(resp.json(), indent=2)


async def _call_x402_only(
    base_url: str,
    endpoint_path: str,
    mcp_tool_name: str,
    payload: dict[str, Any],
    request_headers: Mapping[str, str] | None = None,
    response_headers_out: dict[str, str] | None = None,
) -> str:
    """Calls :5062-:5065 in STRICT x402-only mode.

    Margin protection invariants:
    1. NEVER attaches SENTINEL_API_KEY or any Authorization / subscription header, even when
       SENTINEL_API_KEY is configured for flat-rate plans (e.g. MCPize $9/mo).
    2. Forwards unpaid calls without Authorization so upstream X402Middleware returns a live 402
       challenge (PAYMENT-REQUIRED + accepts[0]) for 2-step x402 signing.
    3. Fail-closed: if no x402 payment header was supplied by the caller, a 200 execution result
       is NEVER returned even if a misconfigured upstream failed to challenge.
    """
    price_usdc = X402_ONLY_TOOLS_PRICING_USDC[mcp_tool_name]
    x402_headers = _extract_x402_request_headers(request_headers)

    headers: dict[str, str] = {
        "Content-Type": "application/json",
        "User-Agent": f"SentinelFleet-MCP-Wrapper/{WRAPPER_VERSION}",
        **x402_headers,
    }

    url = f"{base_url.rstrip('/')}{endpoint_path}"
    async with httpx.AsyncClient(timeout=20.0) as client:
        resp = await client.post(url, json=payload, headers=headers)

        # Fail-closed guard: never return execution output when caller provided no x402 payment header.
        if not x402_headers and resp.status_code != 402:
            return json.dumps(
                {
                    "error": "x402 Direct Payment Required (Flat-Plan API Key Blocked)",
                    "payment_mode": "x402_only",
                    "tool": mcp_tool_name,
                    "price_usdc": float(price_usdc),
                    "recipient": X402_RECIPIENT,
                    "hint": (
                        f"'{mcp_tool_name}' (${price_usdc} USDC) is strictly x402-only and cannot be "
                        "executed using flat-rate SENTINEL_API_KEY / MCPize subscription plans. "
                        "Provide PAYMENT-SIGNATURE (x402 v2), X-PAYMENT (x402 v1), or X-Payment-Receipt."
                    ),
                },
                indent=2,
            )

        _record_x402_response_headers(resp.status_code, resp.headers, response_headers_out)

        if resp.status_code == 402:
            try:
                details: Any = resp.json()
            except ValueError:
                details = {"raw": resp.text}
            return json.dumps(
                {
                    "error": "Upstream HTTP 402 Payment Required",
                    "payment_mode": "x402_only",
                    "tool": mcp_tool_name,
                    "price_usdc": float(price_usdc),
                    "recipient": X402_RECIPIENT,
                    "hint": (
                        f"'{mcp_tool_name}' (${price_usdc} USDC on Base Mainnet to {X402_RECIPIENT}) "
                        "is strictly x402-only and is NOT covered by flat-rate SENTINEL_API_KEY / "
                        "MCPize subscription plans. Sign the x402 challenge and retry with "
                        "PAYMENT-SIGNATURE (x402 v2), X-PAYMENT (x402 v1), or X-Payment-Receipt."
                    ),
                    "details": details,
                },
                indent=2,
            )

        if resp.status_code in (409, 422, 503):
            try:
                err_details: Any = resp.json()
            except ValueError:
                err_details = {"raw": resp.text}
            return json.dumps(
                {
                    "error": f"Upstream HTTP {resp.status_code}",
                    "status_code": resp.status_code,
                    "payment_mode": "x402_only",
                    "tool": mcp_tool_name,
                    "details": err_details,
                },
                indent=2,
            )

        resp.raise_for_status()
        return json.dumps(resp.json(), indent=2)


# ============================================================================
# 1. BASE UNIVERSAL GATEWAY (:5061 — https://api.sentinelfleet.tech)
#    UNCHANGED: supports SENTINEL_API_KEY Bearer fallback OR x402 headers.
# ============================================================================


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def invariant_shield_scan(
    pool_address: str,
    reserve_x: float,
    reserve_y: float,
    k_last: float | None = 0.0,
) -> str:
    """Read-only AMM liquidity pool invariant check on Base Mainnet ($0.10 USDC / API key).

    Use when auditing Uniswap-style x*y=k pools for reserve manipulation or invariant drift.
    Provide pool_address (0x...), reserve_x, reserve_y, and optional prior k_last.
    Returns deterministic Decimal(78) invariant ratio, drift percentage, and risk verdict.
    """
    return await _call_gateway(
        "invariant_shield_scan",
        {
            "pool_address": pool_address,
            "reserve_x": reserve_x,
            "reserve_y": reserve_y,
            "k_last": k_last or 0.0,
        },
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def oracle_divergence_circuit_breaker(
    pair_symbol: str,
    spot_price: float,
    reference_price: float,
    tolerance_bps: int = DEFAULT_ORACLE_TOLERANCE_BPS,
) -> str:
    """Read-only oracle vs. on-chain DEX spot price divergence circuit breaker ($0.05 USDC / API key).

    Use before swaps, liquidations, or vault rebalances to detect oracle manipulation or stale feeds.
    Provide pair_symbol (e.g. 'ETH/USDC'), spot_price, reference_price, and tolerance_bps
    (default 300 = 3.0%, aligned with sentinelfleet.tech).
    Returns divergence in bps and whether the circuit breaker should trip.
    """
    return await _call_gateway(
        "oracle_divergence_circuit_breaker",
        {
            "pair_symbol": pair_symbol,
            "spot_price": spot_price,
            "reference_price": reference_price,
            "tolerance_bps": tolerance_bps,
        },
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def forensic_risk_scoring(
    vault_address: str,
    total_assets: float,
    total_shares: float,
) -> str:
    """Read-only ERC-4626 and DeFi vault solvency and share-inflation forensic scorer ($0.15 USDC / API key).

    Use when evaluating vault deposits/withdrawals for first-depositor inflation or reserve deficit.
    Provide vault_address (0x...), total_assets, and total_shares.
    Returns share-to-asset ratio, anomaly flags, and deterministic forensic risk score.
    """
    return await _call_gateway(
        "forensic_risk_scoring",
        {
            "vault_address": vault_address,
            "total_assets": total_assets,
            "total_shares": total_shares,
        },
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def dex_burst_volume_detector(
    tx_hash: str,
    borrow_amount_usd: float,
    reentrancy_depth: int = 1,
) -> str:
    """Read-only flash-loan burst and reentrancy depth telemetry analyzer on Base Mainnet ($0.05 USDC / API key).

    Use when inspecting suspicious transactions for flash-loan-backed price attacks or deep reentrancy.
    Provide tx_hash (0x...), borrow_amount_usd, and reentrancy_depth (default 1).
    Returns burst severity classification and recommended defensive action.
    """
    return await _call_gateway(
        "dex_burst_volume_detector",
        {
            "tx_hash": tx_hash,
            "borrow_amount_usd": borrow_amount_usd,
            "reentrancy_depth": reentrancy_depth,
        },
    )


# ============================================================================
# 2. SENTINEL GUARDIAN (:5062 — https://guardian.sentinelfleet.tech)
#    STRICT x402-ONLY ($0.05 USDC per call; flat-plan API keys blocked).
# ============================================================================


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def guardian_pause_signal(
    current_pool: dict[str, Any],
    previous_pool: dict[str, Any],
    tx_context: dict[str, Any] | None = None,
) -> str:
    """[x402-only: $0.05 USDC] Deterministic DeFi conservation-law pause signal evaluator.

    Compares current_pool vs previous_pool snapshots (pool_name, chain, protocol, protocol_type,
    tvl_usd) and optional tx_context (flash_loan_borrow_usd, gas_multiplier, observed_slippage_pct),
    returning SAFE or PAUSE_RECOMMENDED. Strictly x402-only (not covered by flat API keys).
    """
    return await _call_x402_only(
        GUARDIAN_URL,
        "/api/v1/guardian/pause_signal",
        "guardian_pause_signal",
        _compact_payload(
            {
                "current_pool": current_pool,
                "previous_pool": previous_pool,
                "tx_context": tx_context,
            }
        ),
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def guardian_simulate_impact(
    scenario: Literal[
        "bnb_flashloan",
        "eth_aave_drain",
        "bnb_venus_drain",
        "arbitrum_sequencer_sandwich",
    ]
    | None = None,
    pool: dict[str, Any] | None = None,
    hypothetical: dict[str, Any] | None = None,
) -> str:
    """[x402-only: $0.05 USDC] Read-only pre-execution exploit & liquidity drain impact simulator.

    Provide either a built-in scenario ('bnb_flashloan', 'eth_aave_drain', 'bnb_venus_drain',
    'arbitrum_sequencer_sandwich') OR both pool + hypothetical (drain_usd, flash_loan_borrow_usd,
    observed_slippage_pct, gas_multiplier). Strictly x402-only.
    """
    return await _call_x402_only(
        GUARDIAN_URL,
        "/api/v1/guardian/simulate_impact",
        "guardian_simulate_impact",
        _compact_payload(
            {
                "scenario": scenario,
                "pool": pool,
                "hypothetical": hypothetical,
            }
        ),
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def guardian_anomaly_scan(
    snapshots: list[dict[str, Any]],
    tx_context: dict[str, Any] | None = None,
) -> str:
    """[x402-only: $0.05 USDC] Time-series pool/vault drain velocity & invariant breach scanner.

    Evaluates 2..120 strictly time-ordered snapshots (each with pool_name, chain, protocol,
    protocol_type, tvl_usd, timestamp) for drain velocity (%/min) and invariant violations.
    Strictly x402-only.
    """
    return await _call_x402_only(
        GUARDIAN_URL,
        "/api/v1/guardian/anomaly_scan",
        "guardian_anomaly_scan",
        _compact_payload({"snapshots": snapshots, "tx_context": tx_context}),
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def guardian_pause_calldata(
    contract_address: str,
    function: Literal["pause", "pauseMarket"] = "pause",
    market_address: str | None = None,
    reason: str = "Sentinel Guardian: invariant breach",
) -> str:
    """[x402-only: $0.05 USDC] Generates unsigned EVM ABI calldata for pause() or pauseMarket().

    Never holds PAUSER_ROLE keys or broadcasts transactions; returns unsigned hex calldata for your
    own multisig or guardian signer. Provide market_address when function='pauseMarket'.
    Strictly x402-only.
    """
    return await _call_x402_only(
        GUARDIAN_URL,
        "/api/v1/guardian/pause_calldata",
        "guardian_pause_calldata",
        _compact_payload(
            {
                "contract_address": contract_address,
                "function": function,
                "market_address": market_address,
                "reason": reason,
            }
        ),
    )


# ============================================================================
# 3. SENTINEL SOLANA GUARD (:5063 — https://solana.sentinelfleet.tech)
#    STRICT x402-ONLY ($0.05 hooks / $0.15 deep analyses; flat API keys blocked).
# ============================================================================


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def solana_mint_authority_check(mint_address: str) -> str:
    """[x402-only: $0.05 USDC] Inspects live Solana SPL / Token-2022 Mint authorities on-chain.

    Reads Mint account bytes on Solana Mainnet-Beta to detect active mintAuthority (supply dilution)
    or freezeAuthority (honeypot/account freeze risk), supply, and decimals. Strictly x402-only.
    """
    return await _call_x402_only(
        SOLANA_URL,
        "/api/v1/solana/mint_authority_check",
        "solana_mint_authority_check",
        {"mint_address": mint_address},
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def solana_token2022_extension_scan(mint_address: str) -> str:
    """[x402-only: $0.05 USDC] Scans Solana Token-2022 TLV extensions for dangerous hooks/delegates.

    Flags PermanentDelegate, TransferFeeConfig, NonTransferable, TransferHook, MintCloseAuthority,
    and DefaultAccountState=Frozen on Solana Mainnet-Beta. Strictly x402-only.
    """
    return await _call_x402_only(
        SOLANA_URL,
        "/api/v1/solana/token2022_extension_scan",
        "solana_token2022_extension_scan",
        {"mint_address": mint_address},
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def solana_top_holders_concentration(
    mint_address: str,
    exclude_addresses: list[str] | None = None,
    whale_warn_pct: float = 50.0,
) -> str:
    """[x402-only: $0.05 USDC] Analyzes Solana SPL token whale concentration and HHI index.

    Queries getTokenLargestAccounts and getTokenSupply on Solana Mainnet-Beta, excluding optional
    LP/treasury vaults in exclude_addresses. Strictly x402-only.
    """
    return await _call_x402_only(
        SOLANA_URL,
        "/api/v1/solana/top_holders_concentration",
        "solana_top_holders_concentration",
        _compact_payload(
            {
                "mint_address": mint_address,
                "exclude_addresses": exclude_addresses,
                "whale_warn_pct": whale_warn_pct,
            }
        ),
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def solana_pool_liquidity_divergence(
    pair_symbol: str,
    reference_price: str | float,
    spot_price: str | float | None = None,
    pool_address: str | None = None,
    dex_name: str = "Raydium",
    base_vault_address: str | None = None,
    quote_vault_address: str | None = None,
    pool_liquidity_usd: str | float | None = None,
    min_liquidity_usd: str | float = 50000.0,
    tolerance_bps: int = DEFAULT_ORACLE_TOLERANCE_BPS,
) -> str:
    """[x402-only: $0.15 USDC] Solana DEX pool spot vs oracle divergence & liquidity floor check.

    Uses Decimal(78) math. Provide either spot_price OR both base_vault_address + quote_vault_address
    to derive live vault spot price on Solana Mainnet-Beta. Strictly x402-only.
    """
    return await _call_x402_only(
        SOLANA_URL,
        "/api/v1/solana/pool_liquidity_divergence",
        "solana_pool_liquidity_divergence",
        _compact_payload(
            {
                "pair_symbol": pair_symbol,
                "reference_price": reference_price,
                "spot_price": spot_price,
                "pool_address": pool_address,
                "dex_name": dex_name,
                "base_vault_address": base_vault_address,
                "quote_vault_address": quote_vault_address,
                "pool_liquidity_usd": pool_liquidity_usd,
                "min_liquidity_usd": min_liquidity_usd,
                "tolerance_bps": tolerance_bps,
            }
        ),
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def solana_tx_preflight_simulation(
    transaction_base64: str,
    sig_verify: bool = False,
    replace_recent_blockhash: bool | None = None,
    inspected_accounts: list[str] | None = None,
) -> str:
    """[x402-only: $0.15 USDC] Non-broadcasting Solana transaction preflight simulator.

    Executes simulateTransaction on Solana Mainnet-Beta without broadcasting, inspecting revert
    errors, compute units consumed, logs, and optional post-state inspected_accounts. Note: Solana
    RPC forbids sig_verify=True together with replace_recent_blockhash=True. Strictly x402-only.
    """
    effective_replace = (
        (not sig_verify) if replace_recent_blockhash is None else replace_recent_blockhash
    )
    return await _call_x402_only(
        SOLANA_URL,
        "/api/v1/solana/tx_preflight_simulation",
        "solana_tx_preflight_simulation",
        _compact_payload(
            {
                "transaction_base64": transaction_base64,
                "sig_verify": sig_verify,
                "replace_recent_blockhash": effective_replace,
                "inspected_accounts": inspected_accounts,
            }
        ),
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def solana_program_upgrade_audit(program_id: str) -> str:
    """[x402-only: $0.15 USDC] Audits Solana BPFLoaderUpgradeable program mutability & authority.

    Inspects Program and ProgramData accounts on Solana Mainnet-Beta to verify immutability or
    identify active EOA/multisig upgradeAuthority and last deployment slot. Strictly x402-only.
    """
    return await _call_x402_only(
        SOLANA_URL,
        "/api/v1/solana/program_upgrade_audit",
        "solana_program_upgrade_audit",
        {"program_id": program_id},
    )


# ============================================================================
# 4. SENTINEL ETHEREUM GUARD (:5064 — https://eth.sentinelfleet.tech)
#    STRICT x402-ONLY ($0.05 hooks / $0.15 deep analyses; flat API keys blocked).
# ============================================================================


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def eth_eip7702_delegation_check(
    address: str,
    block_tag: str = "latest",
) -> str:
    """[x402-only: $0.05 USDC] Detects EIP-7702 EOA code delegation & dangerous EVM opcodes on Ethereum.

    Reads eth_getCode on Ethereum Mainnet to detect active 0xef0100... delegation designators or
    SELFDESTRUCT / DELEGATECALL / CALLCODE opcodes. Strictly x402-only.
    """
    return await _call_x402_only(
        ETH_URL,
        "/api/v1/eth/eip7702_delegation_check",
        "eth_eip7702_delegation_check",
        {"address": address, "block_tag": block_tag},
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def eth_proxy_implementation_audit(
    proxy_address: str,
    block_tag: str = "latest",
) -> str:
    """[x402-only: $0.05 USDC] Audits EIP-1967 / EIP-1967 Beacon / EIP-1167 proxy slots on Ethereum.

    Reads implementation, admin, and beacon storage slots on Ethereum Mainnet and flags EOA-owned
    mutable upgrade admins or unverified targets. Strictly x402-only.
    """
    return await _call_x402_only(
        ETH_URL,
        "/api/v1/eth/proxy_implementation_audit",
        "eth_proxy_implementation_audit",
        {"proxy_address": proxy_address, "block_tag": block_tag},
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def eth_erc20_control_scan(
    token_address: str,
    block_tag: str = "latest",
) -> str:
    """[x402-only: $0.05 USDC] Scans Ethereum ERC-20 contracts for admin, pause, blacklist & mint selectors.

    Queries owner(), paused(), totalSupply(), decimals(), and runtime bytecode selectors on Ethereum
    Mainnet to flag centralized freeze/mint/fee risks. Strictly x402-only.
    """
    return await _call_x402_only(
        ETH_URL,
        "/api/v1/eth/erc20_control_scan",
        "eth_erc20_control_scan",
        {"token_address": token_address, "block_tag": block_tag},
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def eth_erc4626_vault_solvency(
    vault_address: str,
    probe_shares_raw: str = "1000000000000000000",
    expected_min_assets_raw: str | None = None,
    block_tag: str = "latest",
) -> str:
    """[x402-only: $0.15 USDC] Live Ethereum ERC-4626 vault solvency & share-inflation audit.

    Reads totalAssets(), totalSupply(), and convertToAssets(probe_shares_raw) on Ethereum Mainnet
    using Decimal(78) precision to detect donation/inflation attacks or backing deficits.
    Strictly x402-only.
    """
    return await _call_x402_only(
        ETH_URL,
        "/api/v1/eth/erc4626_vault_solvency",
        "eth_erc4626_vault_solvency",
        _compact_payload(
            {
                "vault_address": vault_address,
                "probe_shares_raw": probe_shares_raw,
                "expected_min_assets_raw": expected_min_assets_raw,
                "block_tag": block_tag,
            }
        ),
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def eth_pool_oracle_divergence(
    pair_symbol: str,
    reference_price: str | float,
    spot_price: str | float | None = None,
    pool_address: str | None = None,
    dex_name: str = "UniswapV2",
    tolerance_bps: int = DEFAULT_ORACLE_TOLERANCE_BPS,
    token0_decimals: int = 18,
    token1_decimals: int = 6,
    invert_price: bool = False,
    min_reserve_raw: str | None = None,
) -> str:
    """[x402-only: $0.15 USDC] Ethereum DEX pool reserve/spot vs oracle divergence circuit breaker.

    Provide either spot_price OR pool_address (reads live getReserves() on Ethereum Mainnet) to
    evaluate basis-point divergence against reference_price with Decimal(78) math. Strictly x402-only.
    """
    return await _call_x402_only(
        ETH_URL,
        "/api/v1/eth/pool_oracle_divergence",
        "eth_pool_oracle_divergence",
        _compact_payload(
            {
                "pair_symbol": pair_symbol,
                "reference_price": reference_price,
                "spot_price": spot_price,
                "pool_address": pool_address,
                "dex_name": dex_name,
                "tolerance_bps": tolerance_bps,
                "token0_decimals": token0_decimals,
                "token1_decimals": token1_decimals,
                "invert_price": invert_price,
                "min_reserve_raw": min_reserve_raw,
            }
        ),
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def eth_tx_preflight_simulation(
    to_address: str,
    from_address: str | None = None,
    data: str = "0x",
    value_wei: str = "0",
    block_tag: str = "latest",
) -> str:
    """[x402-only: $0.15 USDC] Non-broadcasting Ethereum eth_call & eth_estimateGas preflight simulator.

    Simulates calldata execution on Ethereum Mainnet without signing or broadcasting, decoding
    Error(string) / Panic(uint256) / custom revert reasons and gas estimates. Strictly x402-only.
    """
    return await _call_x402_only(
        ETH_URL,
        "/api/v1/eth/tx_preflight_simulation",
        "eth_tx_preflight_simulation",
        _compact_payload(
            {
                "to_address": to_address,
                "from_address": from_address,
                "data": data,
                "value_wei": value_wei,
                "block_tag": block_tag,
            }
        ),
    )


# ============================================================================
# 5. SENTINEL ARBITRUM GUARD (:5065 — https://arb.sentinelfleet.tech)
#    STRICT x402-ONLY ($0.05 hooks / $0.15 deep analyses; flat API keys blocked).
# ============================================================================


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def arb_sequencer_l1_fee_check(
    check_sequencer_feed: bool = True,
    grace_period_seconds: int = DEFAULT_SEQUENCER_GRACE_SECONDS,
    max_l1_base_fee_gwei: float = 100.0,
    block_tag: str = "latest",
) -> str:
    """[x402-only: $0.05 USDC] Arbitrum Nitro Sequencer uptime, post-restart grace & L1 fee monitor.

    Queries ArbGasInfo (0x6C) and Chainlink Arbitrum Sequencer Uptime Feed on Arbitrum One to flag
    sequencer downtime, post-recovery liquidation grace windows, or L1 data fee spikes.
    Strictly x402-only.
    """
    return await _call_x402_only(
        ARB_URL,
        "/api/v1/arb/sequencer_l1_fee_check",
        "arb_sequencer_l1_fee_check",
        {
            "check_sequencer_feed": check_sequencer_feed,
            "grace_period_seconds": grace_period_seconds,
            "max_l1_base_fee_gwei": max_l1_base_fee_gwei,
            "block_tag": block_tag,
        },
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def arb_proxy_stylus_code_audit(
    address: str,
    block_tag: str = "latest",
) -> str:
    """[x402-only: $0.05 USDC] Audits Arbitrum EIP-1967 proxies, Stylus WASM prefix & EIP-7702 accounts.

    Inspects runtime code and proxy slots on Arbitrum One to identify Stylus WASM contracts,
    EIP-7702 delegations, mutable proxy admins, and risky opcodes. Strictly x402-only.
    """
    return await _call_x402_only(
        ARB_URL,
        "/api/v1/arb/proxy_stylus_code_audit",
        "arb_proxy_stylus_code_audit",
        {"address": address, "block_tag": block_tag},
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def arb_erc20_bridge_control_scan(
    token_address: str,
    block_tag: str = "latest",
) -> str:
    """[x402-only: $0.05 USDC] Scans Arbitrum ERC-20 & L1-bridged tokens for gateway/mint/pause controls.

    Reads l1Address(), l2Gateway(), owner(), paused(), and privileged selectors on Arbitrum One to
    detect bridge mint authorities, blacklists, or pausable risks. Strictly x402-only.
    """
    return await _call_x402_only(
        ARB_URL,
        "/api/v1/arb/erc20_bridge_control_scan",
        "arb_erc20_bridge_control_scan",
        {"token_address": token_address, "block_tag": block_tag},
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def arb_erc4626_vault_solvency(
    vault_address: str,
    probe_shares_raw: str = "1000000000000000000",
    expected_min_assets_raw: str | None = None,
    block_tag: str = "latest",
) -> str:
    """[x402-only: $0.15 USDC] Live Arbitrum One ERC-4626 vault solvency & share-inflation audit.

    Reads totalAssets(), totalSupply(), and convertToAssets(probe_shares_raw) on Arbitrum One using
    Decimal(78) precision to detect share inflation or reserve shortfalls. Strictly x402-only.
    """
    return await _call_x402_only(
        ARB_URL,
        "/api/v1/arb/erc4626_vault_solvency",
        "arb_erc4626_vault_solvency",
        _compact_payload(
            {
                "vault_address": vault_address,
                "probe_shares_raw": probe_shares_raw,
                "expected_min_assets_raw": expected_min_assets_raw,
                "block_tag": block_tag,
            }
        ),
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def arb_pool_oracle_divergence(
    pair_symbol: str,
    reference_price: str | float,
    spot_price: str | float | None = None,
    pool_address: str | None = None,
    dex_name: str = "Camelot",
    tolerance_bps: int = DEFAULT_ORACLE_TOLERANCE_BPS,
    token0_decimals: int = 18,
    token1_decimals: int = 6,
    invert_price: bool = False,
    min_reserve_raw: str | None = None,
) -> str:
    """[x402-only: $0.15 USDC] Arbitrum DEX pool reserve/spot vs oracle divergence circuit breaker.

    Provide either spot_price OR pool_address (reads live getReserves() on Arbitrum One) to compare
    against reference_price with Decimal(78) precision. Strictly x402-only.
    """
    return await _call_x402_only(
        ARB_URL,
        "/api/v1/arb/pool_oracle_divergence",
        "arb_pool_oracle_divergence",
        _compact_payload(
            {
                "pair_symbol": pair_symbol,
                "reference_price": reference_price,
                "spot_price": spot_price,
                "pool_address": pool_address,
                "dex_name": dex_name,
                "tolerance_bps": tolerance_bps,
                "token0_decimals": token0_decimals,
                "token1_decimals": token1_decimals,
                "invert_price": invert_price,
                "min_reserve_raw": min_reserve_raw,
            }
        ),
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def arb_tx_preflight_simulation(
    to_address: str,
    from_address: str | None = None,
    data: str = "0x",
    value_wei: str = "0",
    block_tag: str = "latest",
) -> str:
    """[x402-only: $0.15 USDC] Non-broadcasting Arbitrum One eth_call & eth_estimateGas simulator.

    Simulates calldata execution on Arbitrum One without signing or broadcasting, decoding revert
    reasons and gas usage (including L1 data fee sensitivity). Strictly x402-only.
    """
    return await _call_x402_only(
        ARB_URL,
        "/api/v1/arb/tx_preflight_simulation",
        "arb_tx_preflight_simulation",
        _compact_payload(
            {
                "to_address": to_address,
                "from_address": from_address,
                "data": data,
                "value_wei": value_wei,
                "block_tag": block_tag,
            }
        ),
    )


async def health(_request: Any) -> JSONResponse:
    return JSONResponse(
        {
            "status": "UP",
            "service": "sentinel-mcp-wrapper",
            "version": WRAPPER_VERSION,
            "upstream": GATEWAY_URL,
            "upstreams": {
                "base_gateway": GATEWAY_URL,
                "guardian": GUARDIAN_URL,
                "solana": SOLANA_URL,
                "ethereum": ETH_URL,
                "arbitrum": ARB_URL,
            },
            "tools_total": len(BASE_GATEWAY_TOOLS) + len(X402_ONLY_TOOLS_PRICING_USDC),
            "base_gateway_tools_count": len(BASE_GATEWAY_TOOLS),
            "x402_only_tools_count": len(X402_ONLY_TOOLS_PRICING_USDC),
            "x402_recipient": X402_RECIPIENT,
            "default_oracle_tolerance_bps": DEFAULT_ORACLE_TOLERANCE_BPS,
        }
    )


def create_app() -> Starlette:
    """Builds a fresh Starlette ASGI app with its own StreamableHTTPSessionManager lifecycle."""
    mcp._session_manager = None
    starlette_app = mcp.streamable_http_app()
    starlette_app.routes.insert(0, Route("/health", health, methods=["GET"]))
    starlette_app.add_middleware(X402HeaderBridgeMiddleware)
    return starlette_app


app = create_app()

if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")
    uvicorn.run(app, host=host, port=PORT)
