#!/usr/bin/env python3
"""
Sentinel Fleet Technologies — Lightweight Public MCP Wrapper (MIT)
Proxies MCP tool calls to https://api.sentinelfleet.tech supporting both:
1. Client-supplied x402 v2/v1 payment headers (PAYMENT-SIGNATURE, X-PAYMENT, X-Payment-Receipt), and
2. Optional platform Bearer authentication (SENTINEL_API_KEY) for Apify & MCPize deployments.
"""

import json
import os
from collections.abc import Mapping
from typing import Any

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

GATEWAY_URL = os.environ.get("SENTINEL_GATEWAY_URL", "https://api.sentinelfleet.tech").rstrip("/")
API_KEY = os.environ.get("SENTINEL_API_KEY", "").strip()
PORT = int(os.environ.get("APIFY_CONTAINER_PORT") or os.environ.get("PORT") or "8080")

# Aligned with sentinelfleet.tech (3.0% max oracle divergence).
# Note: raw direct calls to the upstream :5061 REST endpoint that omit tolerance_bps fall back to 1500 bps.
DEFAULT_ORACLE_TOLERANCE_BPS = 300

_X402_SCOPE_RESPONSE_HEADERS_KEY = "sentinel_x402_response_headers"

# Case-insensitive inbound lookup -> exact canonical upstream header names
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
    headers: dict[str, str] = {
        "Content-Type": "application/json",
        "User-Agent": "SentinelFleet-MCP-Wrapper/2.2.1",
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


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
async def invariant_shield_scan(
    pool_address: str,
    reserve_x: float,
    reserve_y: float,
    k_last: float | None = 0.0,
) -> str:
    """Read-only AMM liquidity pool invariant check on Base Mainnet.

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
    """Read-only oracle vs. on-chain DEX spot price divergence circuit breaker.

    Use before swaps, liquidations, or vault rebalances to detect oracle manipulation or stale feeds.
    Provide pair_symbol (e.g. 'ETH/USDC'), spot_price, reference_price, and tolerance_bps
    (default 300 = 3.0%, aligned with sentinelfleet.tech; raw calls to upstream :5061 that omit
    tolerance_bps fall back to 1500 bps = 15%).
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
    """Read-only ERC-4626 and DeFi vault solvency and share-inflation forensic scorer.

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
    """Read-only flash-loan burst and reentrancy depth telemetry analyzer on Base Mainnet.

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


async def health(_request: Any) -> JSONResponse:
    return JSONResponse(
        {
            "status": "UP",
            "service": "sentinel-mcp-wrapper",
            "version": "2.2.1",
            "upstream": GATEWAY_URL,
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
    host = os.environ.get("HOST", "0.0.0.0")  # nosec B104
    uvicorn.run(app, host=host, port=PORT)
