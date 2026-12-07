"""anonymous measurements retain their caller's cancellation and cleanup."""

import asyncio
import json
from dataclasses import FrozenInstanceError
from datetime import UTC, datetime
from pathlib import Path

import pytest

import tnl
from tnl import _ingress


def payload() -> str:
    value = json.loads(
        (Path(__file__).parents[3] / "pkg/protocol/ingressv1/testdata/measurement.json").read_text()
    )
    value["measured_at"] = datetime.now(UTC).isoformat()
    return json.dumps(value)


def test_wire_result_and_public_export() -> None:
    result = _ingress._measurement("https://ingress.example.test:8443", payload())
    assert isinstance(result, tnl.IngressMeasurement)
    assert result.rtt_ms == 12.5
    assert result.ingress_run_id == "ir_" + "a" * 22
    with pytest.raises(FrozenInstanceError):
        result.rtt_ms = 0  # type: ignore[misc]


@pytest.mark.parametrize(
    "origin",
    [
        "http://ingress.example.test",
        "https://ingress.example.test/",
        "https://user@ingress.example.test",
        "https://127.0.0.1",
        "https://ingress.example.test:0",
        "https://INGRESS.example.test",
    ],
)
def test_origin_validation(origin: str) -> None:
    with pytest.raises(tnl.TnlError):
        _ingress._origin(origin)


def test_invalid_results() -> None:
    for key, value in [
        ("rtt_ms", True),
        ("rtt_ms", 0),
        ("rtt_ms", 2001),
        ("ingress_run_id", "old-run"),
        ("measured_at", "2000-01-01T00:00:00Z"),
        ("region", "not a region"),
    ]:
        data = json.loads(payload())
        data[key] = value
        with pytest.raises(tnl.TnlError):
            _ingress._measurement("https://ingress.example.test", json.dumps(data))


def test_stalled_origins_leave_time_for_queued_candidate(monkeypatch: pytest.MonkeyPatch) -> None:
    async def run() -> None:
        urls = [f"https://ingress-{i}.example.test" for i in range(5)]
        opened: list[str] = []

        async def discover(_: str) -> list[str]:
            return urls

        async def probe(origin: str, budget: float) -> tnl.IngressMeasurement:
            opened.append(origin)
            if origin != urls[-1]:
                async with asyncio.timeout(budget):
                    await asyncio.Event().wait()
            return _ingress._measurement(origin, payload())

        monkeypatch.setattr(_ingress, "_operation_seconds", 0.1)
        monkeypatch.setattr(_ingress, "_discover", discover)
        monkeypatch.setattr(_ingress, "_probe", probe)
        result = await tnl.ingress()
        assert result.url == urls[-1] and opened == urls

    asyncio.run(run())


def test_cleanup_failure_stops_admission(monkeypatch: pytest.MonkeyPatch) -> None:
    async def run() -> None:
        opened = 0

        async def discover(_: str) -> list[str]:
            return [f"https://ingress-{i}.example.test" for i in range(16)]

        async def probe(origin: str, budget: float) -> tnl.IngressMeasurement:
            nonlocal opened
            opened += 1
            await asyncio.sleep(0)
            raise _ingress._cleanup_error()

        monkeypatch.setattr(_ingress, "_discover", discover)
        monkeypatch.setattr(_ingress, "_probe", probe)
        with pytest.raises((tnl.TnlError, BaseExceptionGroup)) as failure:
            await tnl.ingress()
        assert _ingress._failed_cleanup(failure.value)
        assert opened == 4

    asyncio.run(run())


def test_stalled_close_aborts_and_joins_the_physical_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def run() -> None:
        closed = asyncio.Event()

        class Transport:
            def abort(self) -> None:
                closed.set()

        class Socket:
            subprotocol = _ingress._protocol
            transport = Transport()

            async def recv(self) -> str:
                return payload()

            async def close(self) -> None:
                await asyncio.Event().wait()

            async def wait_closed(self) -> None:
                await closed.wait()

        async def connect(*args: object, **kwargs: object) -> Socket:
            return Socket()

        monkeypatch.setattr(_ingress, "_ExactOriginConnect", connect)
        monkeypatch.setattr(_ingress, "_cleanup_seconds", 0.01)
        with pytest.raises(tnl.TnlError) as failure:
            await _ingress._probe("https://ingress.example.test", 1)
        assert failure.value.code == "sdk.ingress_cleanup_failed"
        assert closed.is_set()

    asyncio.run(run())


@pytest.mark.parametrize("stall", [False, True])
def test_cancellation_keeps_discovery_cleanup_failure(
    monkeypatch: pytest.MonkeyPatch,
    stall: bool,
) -> None:
    async def run() -> None:
        started = asyncio.Event()

        async def close() -> None:
            if stall:
                await asyncio.Event().wait()
            raise OSError("independent failure")

        async def discover(_: str) -> list[str]:
            started.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError as primary:
                try:
                    await _ingress._cleanup(close())
                except Exception as cleanup:
                    raise BaseExceptionGroup("discovery cleanup", [primary, cleanup]) from None
                raise
            return []

        monkeypatch.setattr(_ingress, "_cleanup_seconds", 0.01)
        monkeypatch.setattr(_ingress, "_discover", discover)
        work = asyncio.create_task(tnl.ingress())
        await started.wait()
        work.cancel()
        with pytest.raises(BaseExceptionGroup) as failure:
            await work
        assert _ingress._failed_cleanup(failure.value)
        assert any(isinstance(error, asyncio.CancelledError) for error in failure.value.exceptions)

    asyncio.run(run())
