# Copyright (c) 2026 Ms. Computer. All rights reserved.
# SPDX-License-Identifier: LicenseRef-MsComputer-Miner
"""The organic deploy route keeps the agent's refusal instead of a 500."""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path

import bittensor as bt
import httpx
import pytest

from mscomputer_subnet.auth import BridgeClient, SQLiteNonceStore, sign_service_binding
from mscomputer_subnet.chain import MockChain, MockPeer
from mscomputer_subnet.logging import JSONFormatter
from mscomputer_subnet.miner import MinerNeuron
from mscomputer_subnet.protocol import ServiceKeyBinding

VALIDATOR = bt.sp_core.Keypair.create_from_uri("//Validator")
MINER = bt.sp_core.Keypair.create_from_uri("//Miner1")
FIXTURES = Path(__file__).resolve().parents[2] / "contracts/fixtures"


async def deploy_through_agent(
    tmp_path: Path, handler: httpx.MockTransport
) -> tuple[httpx.Response, list[str]]:
    """Send one validator-signed organic deploy; the agent answers via ``handler``."""

    peers = (
        MockPeer("//Validator", 0, None, True, 2_000),
        MockPeer("//Miner1", 1, "http://miner.invalid", False, 10),
    )
    chain = MockChain(network="local", netuid=24, own_uri="//Miner1", peers=peers)
    agent_paths: list[str] = []

    async def agent(request: httpx.Request) -> httpx.Response:
        agent_paths.append(request.url.path)
        return await handler.handle_async_request(request)

    neuron = MinerNeuron(
        chain=chain,
        hotkey_signer=chain.hotkey_signer,
        network="local",
        netuid=24,
        configured_uid=1,
        bridge=BridgeClient(
            "http://127.0.0.1:9101",
            b"x" * 32,
            retries=0,
            transport=httpx.MockTransport(agent),
        ),
        nonce_store=SQLiteNonceStore(str(tmp_path / "deploy.db")),
        min_validator_stake=1_000,
        operator_hotkeys=(VALIDATOR.ss58_address,),
        sync_interval=10,
        max_concurrency=1,
        mock_http=True,
        tls_config=None,
    )
    snapshot = await chain.sync()
    await neuron.state.set(snapshot)
    neuron.ready.set()
    block = snapshot.block
    service_key = "11" * 32
    binding = sign_service_binding(
        ServiceKeyBinding(
            role="validator",
            transport="local",
            transport_certificate_sha256=None,
            network="local",
            netuid=24,
            hotkey=VALIDATOR.ss58_address,
            uid=0,
            service_public_key=service_key,
            generation=block // snapshot.tempo + 1,
            valid_from_block=block,
            expires_at_block=block + 24,
            challenge="validator-service:" + service_key,
        ),
        VALIDATOR,
    )
    ticket = json.loads((FIXTURES / "deploy.v3.json").read_text())["ticket"]
    ticket["miner_id"] = MINER.ss58_address
    ticket["subnet"].update(
        {
            "network": "local",
            "netuid": 24,
            "miner_axon_url": "http://127.0.0.1:8091",
            "validator_hotkey": VALIDATOR.ss58_address,
            "miner_hotkey": MINER.ss58_address,
            "miner_uid": 1,
            "miner_transport": "http",
            "miner_tls_certificate_sha256": None,
            "chain_block": block,
            "epoch": block // snapshot.tempo,
            "expires_at_block": block + 12,
            "validator_service_public_key": service_key,
            "miner_service_public_key": "22" * 32,
        }
    )
    value = {
        "protocol": "subnet-synapse.v3",
        "request_id": "deploy-refusal",
        "current_block": block,
        "caller_hotkey": VALIDATOR.ss58_address,
        "validator_binding": binding.model_dump(mode="json"),
        "ticket": ticket,
    }
    body = json.dumps(value, separators=(",", ":")).encode()
    headers = bt.http_auth.sign(
        VALIDATOR,
        method="POST",
        path="/api/v1/deploy",
        body=body,
        receiver_ss58=MINER.ss58_address,
    )
    transport = httpx.ASGITransport(app=neuron.app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://miner") as client:
        response = await client.post("/api/v1/deploy", content=body, headers=headers)
    return response, agent_paths


def agent_error(status: int, code: str, retryable: bool) -> httpx.MockTransport:
    return httpx.MockTransport(
        lambda request: httpx.Response(
            status,
            json={"error": {"code": code, "message": "refused", "retryable": retryable}},
        )
    )


@pytest.mark.parametrize(
    ("status", "code", "retryable"),
    [
        (409, "replayed_assignment", False),
        (422, "assignment_failed", False),
        (503, "app_budget_exhausted", True),
    ],
)
async def test_agent_refusal_keeps_status_and_code(
    tmp_path: Path, status: int, code: str, retryable: bool
) -> None:
    response, paths = await deploy_through_agent(tmp_path, agent_error(status, code, retryable))
    assert paths == ["/v1/assignments"]
    assert response.status_code == status
    assert response.json() == {"detail": code}
    if status == 503:
        assert int(response.headers["retry-after"]) >= 1
    else:
        assert "retry-after" not in response.headers


async def test_lost_agent_connection_is_a_stable_502(tmp_path: Path) -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    response, paths = await deploy_through_agent(tmp_path, httpx.MockTransport(refuse))
    assert paths == ["/v1/assignments"]
    assert response.status_code == 502
    assert response.json() == {"detail": "agent_unavailable"}
    assert "connection refused" not in response.text


def _fail_after_long_context() -> None:
    try:
        raise RuntimeError("context " * 1000)
    except RuntimeError:
        raise ValueError("innermost failure")  # noqa: B904 (keep the long context)


def test_log_keeps_last_frame_and_exception_fields() -> None:
    try:
        _fail_after_long_context()
    except ValueError:
        exc_info = sys.exc_info()
    record = logging.LogRecord("t", logging.ERROR, __file__, 1, "boom", None, exc_info)
    formatter = JSONFormatter()
    full = formatter.formatException(exc_info)
    assert len(full) > 4096
    line = json.loads(formatter.format(record))
    assert len(line["exception"]) <= 4096
    assert line["exception"].startswith("Traceback (most recent call last):")
    assert line["exception"].endswith(full[-1000:])
    assert line["exception"].rstrip().endswith("ValueError: innermost failure")
    assert line["exc_type"] == "ValueError"
    assert line["exc_message"] == "innermost failure"
