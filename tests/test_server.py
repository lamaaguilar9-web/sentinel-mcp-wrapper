"""Tests for Sentinel Fleet MCP Wrapper (x402 header forwarding & 300 bps default)."""

import inspect
import json
from types import TracebackType
from typing import Any, Self

import httpx
import pytest
from starlette.testclient import TestClient

import server as wrapper_mod


def _mcp_call_tool_payload(tool_name: str, arguments: dict[str, Any], req_id: int = 1) -> dict[str, Any]:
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
        # Verify /health exposes the 300 bps default
        health_res = client.get("/health")
        assert health_res.status_code == 200
        assert health_res.json()["default_oracle_tolerance_bps"] == 300

        # Verify tools/list schema advertises default 300
        list_res = client.post(
            "/mcp",
            headers={"Accept": "application/json, text/event-stream"},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        )
        assert list_res.status_code == 200
        tools = list_res.json()["result"]["tools"]
        oracle_tool = next(t for t in tools if t["name"] == "oracle_divergence_circuit_breaker")
        assert oracle_tool["inputSchema"]["properties"]["tolerance_bps"]["default"] == 300

        # Verify omitting tolerance_bps sends 300 to upstream gateway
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
        # Send lower-case 'payment-signature' to verify case-insensitive inbound extraction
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
        "recipient_safe": "0x680C4D7B6C729f87155dB1AF4F87BD17E1626D7F",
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
