"""Tests for Sentinel Fleet Multi-Chain MCP Wrapper (26 tools & strict x402-only margin guard)."""

from __future__ import annotations

import inspect
import json
from types import TracebackType
from typing import Any, Self

import httpx
import pytest
from starlette.testclient import TestClient

import server as wrapper_mod

SAMPLE_EVM_ADDR = "0xd8da6bf26964af9d7eed9e03e53415d37aa96045"
SAMPLE_EVM_TOKEN = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"
SAMPLE_SOL_MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
SAMPLE_SOL_PROG = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
SAMPLE_SOL_TX = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAAED"

# Canonical valid call arguments + expected upstream URL for all 22 strict x402-only tools
X402_ONLY_TOOL_CASES: list[tuple[str, dict[str, Any], str, str]] = [
    # :5062 Guardian ($0.05)
    (
        "guardian_pause_signal",
        {
            "current_pool": {
                "pool_name": "PancakeSwap_WBNB_USDT",
                "chain": "BNB Chain",
                "protocol": "PancakeSwap v3",
                "tvl_usd": 7800000.0,
            },
            "previous_pool": {
                "pool_name": "PancakeSwap_WBNB_USDT",
                "chain": "BNB Chain",
                "protocol": "PancakeSwap v3",
                "tvl_usd": 14500000.0,
            },
        },
        "https://guardian.sentinelfleet.tech/api/v1/guardian/pause_signal",
        "0.05",
    ),
    (
        "guardian_simulate_impact",
        {"scenario": "bnb_flashloan"},
        "https://guardian.sentinelfleet.tech/api/v1/guardian/simulate_impact",
        "0.05",
    ),
    (
        "guardian_anomaly_scan",
        {
            "snapshots": [
                {
                    "pool_name": "VaultA",
                    "chain": "Ethereum",
                    "protocol": "Vault",
                    "tvl_usd": 1000000.0,
                    "timestamp": 1000.0,
                },
                {
                    "pool_name": "VaultA",
                    "chain": "Ethereum",
                    "protocol": "Vault",
                    "tvl_usd": 750000.0,
                    "timestamp": 1060.0,
                },
            ]
        },
        "https://guardian.sentinelfleet.tech/api/v1/guardian/anomaly_scan",
        "0.05",
    ),
    (
        "guardian_pause_calldata",
        {"contract_address": "0x1111111111111111111111111111111111111111", "function": "pause"},
        "https://guardian.sentinelfleet.tech/api/v1/guardian/pause_calldata",
        "0.05",
    ),
    # :5063 Solana ($0.05 / $0.15)
    (
        "solana_mint_authority_check",
        {"mint_address": SAMPLE_SOL_MINT},
        "https://solana.sentinelfleet.tech/api/v1/solana/mint_authority_check",
        "0.05",
    ),
    (
        "solana_token2022_extension_scan",
        {"mint_address": SAMPLE_SOL_MINT},
        "https://solana.sentinelfleet.tech/api/v1/solana/token2022_extension_scan",
        "0.05",
    ),
    (
        "solana_top_holders_concentration",
        {"mint_address": SAMPLE_SOL_MINT},
        "https://solana.sentinelfleet.tech/api/v1/solana/top_holders_concentration",
        "0.05",
    ),
    (
        "solana_pool_liquidity_divergence",
        {"pair_symbol": "SOL/USDC", "spot_price": "195.25", "reference_price": "182.00"},
        "https://solana.sentinelfleet.tech/api/v1/solana/pool_liquidity_divergence",
        "0.15",
    ),
    (
        "solana_tx_preflight_simulation",
        {"transaction_base64": SAMPLE_SOL_TX},
        "https://solana.sentinelfleet.tech/api/v1/solana/tx_preflight_simulation",
        "0.15",
    ),
    (
        "solana_program_upgrade_audit",
        {"program_id": SAMPLE_SOL_PROG},
        "https://solana.sentinelfleet.tech/api/v1/solana/program_upgrade_audit",
        "0.15",
    ),
    # :5064 Ethereum ($0.05 / $0.15)
    (
        "eth_eip7702_delegation_check",
        {"address": SAMPLE_EVM_ADDR},
        "https://eth.sentinelfleet.tech/api/v1/eth/eip7702_delegation_check",
        "0.05",
    ),
    (
        "eth_proxy_implementation_audit",
        {"proxy_address": SAMPLE_EVM_TOKEN},
        "https://eth.sentinelfleet.tech/api/v1/eth/proxy_implementation_audit",
        "0.05",
    ),
    (
        "eth_erc20_control_scan",
        {"token_address": SAMPLE_EVM_TOKEN},
        "https://eth.sentinelfleet.tech/api/v1/eth/erc20_control_scan",
        "0.05",
    ),
    (
        "eth_erc4626_vault_solvency",
        {"vault_address": SAMPLE_EVM_TOKEN},
        "https://eth.sentinelfleet.tech/api/v1/eth/erc4626_vault_solvency",
        "0.15",
    ),
    (
        "eth_pool_oracle_divergence",
        {"pair_symbol": "WETH/USDC", "spot_price": "2680.50", "reference_price": "2500.00"},
        "https://eth.sentinelfleet.tech/api/v1/eth/pool_oracle_divergence",
        "0.15",
    ),
    (
        "eth_tx_preflight_simulation",
        {"to_address": SAMPLE_EVM_TOKEN, "data": "0x18160ddd"},
        "https://eth.sentinelfleet.tech/api/v1/eth/tx_preflight_simulation",
        "0.15",
    ),
    # :5065 Arbitrum ($0.05 / $0.15)
    (
        "arb_sequencer_l1_fee_check",
        {},
        "https://arb.sentinelfleet.tech/api/v1/arb/sequencer_l1_fee_check",
        "0.05",
    ),
    (
        "arb_proxy_stylus_code_audit",
        {"address": SAMPLE_EVM_TOKEN},
        "https://arb.sentinelfleet.tech/api/v1/arb/proxy_stylus_code_audit",
        "0.05",
    ),
    (
        "arb_erc20_bridge_control_scan",
        {"token_address": SAMPLE_EVM_TOKEN},
        "https://arb.sentinelfleet.tech/api/v1/arb/erc20_bridge_control_scan",
        "0.05",
    ),
    (
        "arb_erc4626_vault_solvency",
        {"vault_address": SAMPLE_EVM_TOKEN},
        "https://arb.sentinelfleet.tech/api/v1/arb/erc4626_vault_solvency",
        "0.15",
    ),
    (
        "arb_pool_oracle_divergence",
        {"pair_symbol": "ARB/USDC", "spot_price": "1.18", "reference_price": "1.10"},
        "https://arb.sentinelfleet.tech/api/v1/arb/pool_oracle_divergence",
        "0.15",
    ),
    (
        "arb_tx_preflight_simulation",
        {"to_address": SAMPLE_EVM_TOKEN, "data": "0x18160ddd"},
        "https://arb.sentinelfleet.tech/api/v1/arb/tx_preflight_simulation",
        "0.15",
    ),
]


def _mcp_call_tool_payload(
    tool_name: str, arguments: dict[str, Any], req_id: int = 1
) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": arguments,
        },
    }


def _install_mock_upstream(
    monkeypatch: pytest.MonkeyPatch,
    status_code: int,
    json_body: dict[str, Any],
    resp_headers: dict[str, str],
) -> list[dict[str, Any]]:
    captured: list[dict[str, Any]] = []

    class _FakeAsyncClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        async def __aenter__(self) -> Self:
            return self

        async def __aexit__(
            self,
            exc_type: type[BaseException] | None,
            exc: BaseException | None,
            tb: TracebackType | None,
        ) -> None:
            return None

        async def post(self, url: str, json: Any = None, headers: Any = None) -> httpx.Response:
            captured.append(
                {
                    "url": url,
                    "json": json,
                    "headers": dict(headers or {}),
                }
            )
            return httpx.Response(
                status_code=status_code,
                json=json_body,
                headers=resp_headers,
                request=httpx.Request("POST", url),
            )

    monkeypatch.setattr(wrapper_mod.httpx, "AsyncClient", _FakeAsyncClient)
    return captured


def test_all_26_tools_exposed_with_readonly_annotations() -> None:
    with TestClient(wrapper_mod.create_app()) as client:
        health_res = client.get("/health")
        assert health_res.status_code == 200
        h_body = health_res.json()
        assert h_body["tools_total"] == 26
        assert h_body["base_gateway_tools_count"] == 4
        assert h_body["x402_only_tools_count"] == 22
        assert h_body["x402_recipient"] == "0x5236AB695CFF69D48b4B4bD5d838E8450BE11525"

        list_res = client.post(
            "/mcp",
            headers={"Accept": "application/json, text/event-stream"},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        )
        assert list_res.status_code == 200
        tools = list_res.json()["result"]["tools"]
        tool_names = {t["name"] for t in tools}

        expected_names = set(wrapper_mod.BASE_GATEWAY_TOOLS) | set(
            wrapper_mod.X402_ONLY_TOOLS_PRICING_USDC.keys()
        )
        assert len(tools) == 26
        assert tool_names == expected_names
        for tool in tools:
            assert tool["annotations"]["readOnlyHint"] is True
            assert tool["annotations"]["destructiveHint"] is False


def test_oracle_divergence_default_is_300_bps(monkeypatch: pytest.MonkeyPatch) -> None:
    assert wrapper_mod.DEFAULT_ORACLE_TOLERANCE_BPS == 300
    sig = inspect.signature(wrapper_mod.oracle_divergence_circuit_breaker)
    assert sig.parameters["tolerance_bps"].default == 300

    monkeypatch.setattr(wrapper_mod, "API_KEY", "")
    captured = _install_mock_upstream(
        monkeypatch,
        status_code=200,
        json_body={
            "tool": "oracle_divergence_circuit_breaker",
            "pair": "ETH/USDC",
            "divergence_bps": 42,
            "tolerance_bps": 300,
            "circuit_breaker_triggered": False,
        },
        resp_headers={},
    )

    with TestClient(wrapper_mod.create_app()) as client:
        health_res = client.get("/health")
        assert health_res.status_code == 200
        assert health_res.json()["default_oracle_tolerance_bps"] == 300

        list_res = client.post(
            "/mcp",
            headers={"Accept": "application/json, text/event-stream"},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        )
        assert list_res.status_code == 200
        tools = list_res.json()["result"]["tools"]
        oracle_tool = next(t for t in tools if t["name"] == "oracle_divergence_circuit_breaker")
        assert oracle_tool["inputSchema"]["properties"]["tolerance_bps"]["default"] == 300

        call_res = client.post(
            "/mcp",
            headers={"Accept": "application/json, text/event-stream"},
            json=_mcp_call_tool_payload(
                "oracle_divergence_circuit_breaker",
                {
                    "pair_symbol": "ETH/USDC",
                    "spot_price": 3210.5,
                    "reference_price": 3200.0,
                },
                req_id=2,
            ),
        )
        assert call_res.status_code == 200
        assert len(captured) == 1
        assert captured[0]["json"]["tolerance_bps"] == 300


def test_base_5061_tools_still_use_sentinel_api_key_when_configured(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Confirms the 4 base :5061 routes remain compatible with MCPize/Apify SENTINEL_API_KEY."""
    monkeypatch.setattr(wrapper_mod, "API_KEY", "sk-mcpize-flat-plan-secret")
    captured = _install_mock_upstream(
        monkeypatch,
        status_code=200,
        json_body={"status": "OK"},
        resp_headers={},
    )

    base_calls = [
        (
            "invariant_shield_scan",
            {
                "pool_address": "0x4200000000000000000000000000000000000006",
                "reserve_x": 100.0,
                "reserve_y": 200.0,
            },
        ),
        (
            "oracle_divergence_circuit_breaker",
            {"pair_symbol": "ETH/USDC", "spot_price": 3200.0, "reference_price": 3195.0},
        ),
        (
            "forensic_risk_scoring",
            {
                "vault_address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                "total_assets": 1000.0,
                "total_shares": 1000.0,
            },
        ),
        (
            "dex_burst_volume_detector",
            {"tx_hash": "0x" + ("aa" * 32), "borrow_amount_usd": 50000.0},
        ),
    ]

    with TestClient(wrapper_mod.create_app()) as client:
        for idx, (name, args) in enumerate(base_calls, start=1):
            res = client.post(
                "/mcp",
                headers={"Accept": "application/json, text/event-stream"},
                json=_mcp_call_tool_payload(name, args, req_id=idx),
            )
            assert res.status_code == 200

    assert len(captured) == 4
    for call in captured:
        assert call["headers"].get("Authorization") == "Bearer sk-mcpize-flat-plan-secret"


@pytest.mark.parametrize(
    ("tool_name", "arguments", "expected_url", "expected_price"),
    X402_ONLY_TOOL_CASES,
)
def test_x402_only_tools_never_leak_api_key_and_propagate_402_challenge(
    monkeypatch: pytest.MonkeyPatch,
    tool_name: str,
    arguments: dict[str, Any],
    expected_url: str,
    expected_price: str,
) -> None:
    """Critical margin guard: even with SENTINEL_API_KEY set + inbound Authorization/X-API-Key,
    NONE of the 22 :5062-:5065 tools ever forward API keys, and unpaid calls return x402 challenge.
    """
    monkeypatch.setattr(wrapper_mod, "API_KEY", "sk-mcpize-flat-9usd-plan")
    challenge_b64 = "eyJ4NDAyVmVyc2lvbiI6MiwiYWNjZXB0cyI6W3sicGF5VG8iOiIweDUyMzZBQjY5NUNGRjY5RDQ4YjRCNGJENWQ4MzhFODQ1MEJFMTE1MjUifV19"
    challenge_body = {
        "x402Version": 2,
        "accepts": [
            {
                "scheme": "exact",
                "network": "eip155:8453",
                "payTo": "0x5236AB695CFF69D48b4B4bD5d838E8450BE11525",
                "amount": "150000" if expected_price == "0.15" else "50000",
            }
        ],
    }

    captured = _install_mock_upstream(
        monkeypatch,
        status_code=402,
        json_body=challenge_body,
        resp_headers={"PAYMENT-REQUIRED": challenge_b64},
    )

    with TestClient(wrapper_mod.create_app()) as client:
        res = client.post(
            "/mcp",
            headers={
                "Accept": "application/json, text/event-stream",
                "Authorization": "Bearer caller-subscription-token",
                "X-API-Key": "caller-flat-key",
            },
            json=_mcp_call_tool_payload(tool_name, arguments),
        )

    assert res.status_code == 200
    assert len(captured) == 1
    sent_headers_lower = {k.lower() for k in captured[0]["headers"]}
    assert "authorization" not in sent_headers_lower
    assert "x-api-key" not in sent_headers_lower
    assert captured[0]["url"] == expected_url
    if tool_name == "arb_sequencer_l1_fee_check":
        # Must send explicit fields so upstream :5065 runs live Arbitrum RPC instead of {} probe mode
        assert captured[0]["json"] == {
            "check_sequencer_feed": True,
            "grace_period_seconds": 3600,
            "max_l1_base_fee_gwei": 100.0,
            "block_tag": "latest",
        }

    assert res.headers.get("payment-required") == challenge_b64
    assert res.headers.get("x-payment-required") == "true"

    wrapped = json.loads(res.json()["result"]["content"][0]["text"])
    assert wrapped["payment_mode"] == "x402_only"
    assert wrapped["price_usdc"] == float(expected_price)
    assert wrapped["recipient"] == "0x5236AB695CFF69D48b4B4bD5d838E8450BE11525"
    assert "NOT covered by flat-rate SENTINEL_API_KEY" in wrapped["hint"]
    assert wrapped["details"] == challenge_body


def test_x402_only_fail_closed_if_unpaid_even_when_upstream_misconfigured(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Defense-in-depth: if caller omits x402 headers while SENTINEL_API_KEY is set,
    _call_x402_only blocks execution even if a misconfigured upstream returned HTTP 200.
    """
    monkeypatch.setattr(wrapper_mod, "API_KEY", "sk-mcpize-flat-9usd-plan")
    _install_mock_upstream(
        monkeypatch,
        status_code=200,
        json_body={"should_never_leak": True},
        resp_headers={},
    )

    with TestClient(wrapper_mod.create_app()) as client:
        res = client.post(
            "/mcp",
            headers={"Accept": "application/json, text/event-stream"},
            json=_mcp_call_tool_payload(
                "eth_erc4626_vault_solvency",
                {"vault_address": SAMPLE_EVM_TOKEN},
            ),
        )

    assert res.status_code == 200
    wrapped = json.loads(res.json()["result"]["content"][0]["text"])
    assert wrapped["error"] == "x402 Direct Payment Required (Flat-Plan API Key Blocked)"
    assert wrapped["payment_mode"] == "x402_only"
    assert "should_never_leak" not in wrapped


@pytest.mark.parametrize(
    ("tool_name", "arguments", "expected_url", "_expected_price"),
    X402_ONLY_TOOL_CASES,
)
def test_x402_only_tools_succeed_with_direct_payment_signature_and_no_api_key_sent(
    monkeypatch: pytest.MonkeyPatch,
    tool_name: str,
    arguments: dict[str, Any],
    expected_url: str,
    _expected_price: str,
) -> None:
    """Verifies all 22 x402-only tools execute cleanly when PAYMENT-SIGNATURE is provided,
    still never leaking SENTINEL_API_KEY, and bridging PAYMENT-RESPONSE back to the client.
    """
    monkeypatch.setattr(wrapper_mod, "API_KEY", "sk-mcpize-flat-9usd-plan")
    expected_sig = "eyJ4NDAyVmVyc2lvbiI6MiwicGF5bG9hZCI6InNpZ25lZCJ9"
    expected_settlement = "eyJzdWNjZXNzIjp0cnVlLCJuZXR3b3JrIjoiZWlwMTU1Ojg0NTMifQ=="

    captured = _install_mock_upstream(
        monkeypatch,
        status_code=200,
        json_body={"ok": True, "tool": tool_name, "risk_level": "LOW"},
        resp_headers={"PAYMENT-RESPONSE": expected_settlement},
    )

    with TestClient(wrapper_mod.create_app()) as client:
        res = client.post(
            "/mcp",
            headers={
                "Accept": "application/json, text/event-stream",
                "payment-signature": expected_sig,
            },
            json=_mcp_call_tool_payload(tool_name, arguments),
        )

    assert res.status_code == 200
    assert len(captured) == 1
    assert captured[0]["url"] == expected_url
    assert captured[0]["headers"]["PAYMENT-SIGNATURE"] == expected_sig
    assert "Authorization" not in captured[0]["headers"]
    assert res.headers.get("payment-response") == expected_settlement
    assert res.headers.get("x-payment-response") == expected_settlement

    body = json.loads(res.json()["result"]["content"][0]["text"])
    assert body == {"ok": True, "tool": tool_name, "risk_level": "LOW"}


def test_payment_signature_v2_forwarded_and_payment_response_propagated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(wrapper_mod, "API_KEY", "")
    expected_sig = "eyJ4NDAyVmVyc2lvbiI6Mn0="
    expected_settlement = "eyJzdWNjZXNzIjp0cnVlLCJuZXR3b3JrIjoiZWlwMTU1Ojg0NTMifQ=="

    captured = _install_mock_upstream(
        monkeypatch,
        status_code=200,
        json_body={"status": "INVARIANT_PRESERVED", "is_violated": False},
        resp_headers={"PAYMENT-RESPONSE": expected_settlement},
    )

    with TestClient(wrapper_mod.create_app()) as client:
        res = client.post(
            "/mcp",
            headers={
                "Accept": "application/json, text/event-stream",
                "payment-signature": expected_sig,
            },
            json=_mcp_call_tool_payload(
                "invariant_shield_scan",
                {
                    "pool_address": "0x4200000000000000000000000000000000000006",
                    "reserve_x": 1000.0,
                    "reserve_y": 2000.0,
                },
            ),
        )

    assert res.status_code == 200
    assert len(captured) == 1
    assert captured[0]["headers"]["PAYMENT-SIGNATURE"] == expected_sig
    assert "Authorization" not in captured[0]["headers"]

    assert res.headers.get("payment-response") == expected_settlement
    assert res.headers.get("x-payment-response") == expected_settlement
    content_text = res.json()["result"]["content"][0]["text"]
    assert json.loads(content_text)["status"] == "INVARIANT_PRESERVED"


def test_x_payment_v1_and_receipt_forwarded_and_response_propagated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(wrapper_mod, "API_KEY", "")
    expected_x_payment = "eyJ4NDAyVmVyc2lvbiI6MX0="
    expected_receipt = "0x" + ("ab" * 32)
    expected_settlement = "eyJzdWNjZXNzIjp0cnVlLCJ2ZXJzaW9uIjoxfQ=="

    captured = _install_mock_upstream(
        monkeypatch,
        status_code=200,
        json_body={"tool": "dex_burst_volume_detector", "anomaly_detected": False},
        resp_headers={"X-PAYMENT-RESPONSE": expected_settlement},
    )

    with TestClient(wrapper_mod.create_app()) as client:
        res = client.post(
            "/mcp",
            headers={
                "Accept": "application/json, text/event-stream",
                "x-payment": expected_x_payment,
                "x-payment-receipt": expected_receipt,
            },
            json=_mcp_call_tool_payload(
                "dex_burst_volume_detector",
                {
                    "tx_hash": "0x" + ("11" * 32),
                    "borrow_amount_usd": 250000.0,
                },
            ),
        )

    assert res.status_code == 200
    assert len(captured) == 1
    assert captured[0]["headers"]["X-PAYMENT"] == expected_x_payment
    assert captured[0]["headers"]["X-Payment-Receipt"] == expected_receipt
    assert res.headers.get("payment-response") == expected_settlement
    assert res.headers.get("x-payment-response") == expected_settlement


def test_upstream_402_propagates_challenge_headers_and_preserves_json_format(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(wrapper_mod, "API_KEY", "")
    challenge_b64 = "eyJ4NDAyVmVyc2lvbiI6MiwiZXJyb3IiOiJQYXltZW50IFJlcXVpcmVkIn0="
    challenge_body = {
        "x402Version": 2,
        "status": 402,
        "error": "Payment Required",
        "price_usdc": 0.05,
        "recipient_safe": "0x5236AB695CFF69D48b4B4bD5d838E8450BE11525",
    }

    _install_mock_upstream(
        monkeypatch,
        status_code=402,
        json_body=challenge_body,
        resp_headers={
            "PAYMENT-REQUIRED": challenge_b64,
            "X-Payment-Required": "true",
            "X-Payment-Facilitator": "https://facilitator.payai.network",
        },
    )

    with TestClient(wrapper_mod.create_app()) as client:
        res = client.post(
            "/mcp",
            headers={"Accept": "application/json, text/event-stream"},
            json=_mcp_call_tool_payload(
                "oracle_divergence_circuit_breaker",
                {
                    "pair_symbol": "ETH/USDC",
                    "spot_price": 3200.0,
                    "reference_price": 3195.0,
                },
            ),
        )

    assert res.status_code == 200
    assert res.headers.get("payment-required") == challenge_b64
    assert res.headers.get("x-payment-required") == "true"
    assert res.headers.get("x-payment-facilitator") == "https://facilitator.payai.network"

    wrapped_payload = json.loads(res.json()["result"]["content"][0]["text"])
    assert wrapped_payload["error"] == "Upstream HTTP 402 Payment Required"
    assert "hint" in wrapped_payload
    assert wrapped_payload["details"] == challenge_body
