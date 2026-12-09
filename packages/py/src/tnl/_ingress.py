"""measure advertised ingress origins without a publisher or native process."""

from __future__ import annotations

import asyncio
import json
import math
import re
import ssl
from collections.abc import Awaitable
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urlsplit

import httpx
from websockets.asyncio.client import connect
from websockets.typing import Subprotocol

from ._native import _join_cleanup
from ._protocol import TnlError

_protocol = Subprotocol("tnl-ingress-v1")
_operation_seconds = 10.0
_cleanup_seconds = 2.0


@dataclass(frozen=True, slots=True)
class IngressMeasurement:
    url: str
    region: str | None
    rtt_ms: float
    ingress_id: str
    ingress_run_id: str
    measured_at: datetime


def _unavailable() -> TnlError:
    return TnlError("sdk.ingress_unavailable", "no ingress could be measured")


def _cleanup_error() -> TnlError:
    return TnlError("sdk.ingress_cleanup_failed", "ingress measurement cleanup failed")


def _origin(value: object) -> str:
    if not isinstance(value, str) or len(value) > 2048:
        raise _unavailable()
    try:
        parts = urlsplit(value)
        host = parts.hostname or ""
        port = parts.port
        if (
            parts.scheme != "https"
            or not host
            or len(host) > 253
            or any(
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) is None
                for label in host.split(".")
            )
            or re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host)
            or port is not None
            and not 1 <= port <= 65535
            or value != "https://" + host + (f":{port}" if port is not None else "")
        ):
            raise _unavailable()
    except ValueError:
        raise _unavailable() from None
    return value


def _region(value: object) -> bool:
    return value is None or (
        isinstance(value, str)
        and len(value) <= 63
        and re.fullmatch(r"(?:local|[a-z][a-z0-9-]*:[a-z0-9][a-z0-9-]*)", value) is not None
    )


def _origins(data: bytes) -> list[str]:
    facts: object = json.loads(data)
    if not isinstance(facts, dict):
        raise _unavailable()
    entries = facts.get("ingress_entrypoints", [])
    if not isinstance(entries, list) or len(entries) > 16:
        raise _unavailable()
    origins = []
    for entry in entries:
        if (
            not isinstance(entry, dict)
            or set(entry) != {"url", "region"}
            or not _region(entry["region"])
        ):
            raise _unavailable()
        origin = _origin(entry["url"])
        if origin not in origins:
            origins.append(origin)
    return origins


def _measurement(origin: str, raw: str | bytes) -> IngressMeasurement:
    if not isinstance(raw, str) or len(raw.encode()) > 4096:
        raise _unavailable()
    value: object = json.loads(raw)
    if not isinstance(value, dict) or set(value) != {
        "schema",
        "ingress_id",
        "ingress_run_id",
        "region",
        "rtt_ms",
        "measured_at",
    }:
        raise _unavailable()
    identity, run, rtt, region, stamp = (
        value["ingress_id"],
        value["ingress_run_id"],
        value["rtt_ms"],
        value["region"],
        value["measured_at"],
    )
    if (
        type(value["schema"]) is not int
        or value["schema"] != 1
        or not isinstance(identity, str)
        or not 1 <= len(identity) <= 256
        or any(char.isspace() for char in identity)
        or not isinstance(run, str)
        or re.fullmatch(r"ir_[A-Za-z0-9]{22}", run) is None
        or type(rtt) not in (int, float)
        or not math.isfinite(rtt)
        or not 0 < rtt <= 2000
        or not _region(region)
        or not isinstance(stamp, str)
        or re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)", stamp)
        is None
    ):
        raise _unavailable()
    measured = datetime.fromisoformat(stamp)
    if not -5 <= (datetime.now(UTC) - measured).total_seconds() <= 60:
        raise _unavailable()
    return IngressMeasurement(origin, region, float(rtt), identity, run, measured)


async def _cleanup(work: Awaitable[None]) -> None:
    async def bounded() -> None:
        try:
            async with asyncio.timeout(_cleanup_seconds):
                await work
        except Exception:
            raise _cleanup_error() from None

    await _join_cleanup(asyncio.create_task(bounded()))


async def _discover(control_url: str) -> list[str]:
    client = httpx.AsyncClient(
        timeout=_operation_seconds,
        trust_env=False,
        follow_redirects=False,
        verify=ssl.create_default_context(),
    )
    primary: BaseException | None = None
    response: httpx.Response | None = None
    try:
        response = await client.send(
            client.build_request(
                "GET", control_url + "/v1/discovery", headers={"Cache-Control": "no-store"}
            ),
            stream=True,
        )
        if response.status_code != 200:
            raise _unavailable()
        data = bytearray()
        async for chunk in response.aiter_bytes():
            if len(data) + len(chunk) > 64 * 1024:
                raise _unavailable()
            data.extend(chunk)
        return _origins(bytes(data))
    except BaseException as cause:
        primary = (
            cause
            if not isinstance(cause, Exception) or isinstance(cause, TnlError)
            else _unavailable()
        )
        raise primary from None
    finally:

        async def close() -> None:
            try:
                if response is not None:
                    await response.aclose()
            finally:
                await client.aclose()

        try:
            await _cleanup(close())
        except BaseException as cleanup:
            if primary is not None:
                raise BaseExceptionGroup(
                    "ingress discovery and cleanup failed", [primary, cleanup]
                ) from None
            raise


class _ExactOriginConnect(connect):
    def process_redirect(self, exc: Exception) -> Exception:
        return exc


async def _probe(origin: str, budget: float) -> IngressMeasurement:
    socket = None
    primary: BaseException | None = None
    try:
        async with asyncio.timeout(budget):
            socket = await _ExactOriginConnect(
                origin.replace("https:", "wss:", 1) + "/tnl/v1/ingress",
                subprotocols=[_protocol],
                compression=None,
                ping_interval=None,
                open_timeout=budget,
                close_timeout=_cleanup_seconds,
                max_size=4096,
                max_queue=1,
            )
            if socket.subprotocol != _protocol:
                raise _unavailable()
            return _measurement(origin, await socket.recv())
    except BaseException as cause:
        primary = (
            cause
            if not isinstance(cause, Exception) or isinstance(cause, TnlError)
            else _unavailable()
        )
        raise primary from None
    finally:
        if socket is not None:

            async def close() -> None:
                assert socket is not None
                try:
                    await socket.close()
                finally:
                    # cancellation of the handshake must also release the
                    # physical transport before this worker slot is reused.
                    socket.transport.abort()
                    await socket.wait_closed()

            try:
                await _cleanup(close())
            except BaseException as cleanup:
                if primary is not None:
                    raise BaseExceptionGroup(
                        "ingress probe and cleanup failed", [primary, cleanup]
                    ) from None
                raise


def _failed_cleanup(error: BaseException) -> bool:
    return (
        isinstance(error, TnlError)
        and error.code == "sdk.ingress_cleanup_failed"
        or isinstance(error, BaseExceptionGroup)
        and any(_failed_cleanup(child) for child in error.exceptions)
    )


async def ingress(*, control_url: str = "https://control.tnl.dev") -> IngressMeasurement:
    """measure the lowest successful ingress RTT; experimental and opt-in."""
    try:
        _origin(control_url)
    except TnlError:
        raise TnlError(
            "sdk.configuration_invalid", "select an exact HTTPS control origin"
        ) from None
    results: list[IngressMeasurement] = []
    failures: list[BaseException] = []
    workers: list[asyncio.Task[None]] = []
    primary: BaseException | None = None
    try:
        async with asyncio.timeout(_operation_seconds) as operation:
            origins = await _discover(control_url)
            until = operation.when()
            assert until is not None
            batches = max(1, math.ceil(len(origins) / 4))
            budget = max(
                0.001,
                (until - asyncio.get_running_loop().time() - _cleanup_seconds * (batches - 1))
                / batches,
            )
            queued = iter(origins)
            stopped = False

            async def worker() -> None:
                nonlocal stopped
                while not stopped:
                    origin = next(queued, None)
                    if origin is None:
                        return
                    try:
                        results.append(await _probe(origin, budget))
                    except BaseException as cause:
                        if _failed_cleanup(cause):
                            failures.append(cause)
                            stopped = True
                            for sibling in workers:
                                if sibling is not asyncio.current_task():
                                    sibling.cancel()
                        elif isinstance(cause, asyncio.CancelledError):
                            if not stopped:
                                raise
                        elif not isinstance(cause, Exception):
                            raise

            workers = [asyncio.create_task(worker()) for _ in range(min(4, len(origins)))]
            await asyncio.gather(*workers)
    except BaseException as cause:
        primary = cause
    finally:
        for worker_task in workers:
            if not worker_task.done():
                worker_task.cancel()
        if workers:

            async def join() -> None:
                await asyncio.gather(*workers, return_exceptions=True)

            try:
                await _join_cleanup(asyncio.create_task(join()))
            except BaseException as cause:
                primary = (
                    cause
                    if primary is None
                    else BaseExceptionGroup(
                        "ingress operation and cancellation failed", [primary, cause]
                    )
                )
    if failures:
        if primary is None and len(failures) == 1:
            raise failures[0]
        raise BaseExceptionGroup(
            "ingress measurement cleanup failed",
            [
                *([] if primary is None else [primary]),
                *failures,
            ],
        ) from None
    if primary is not None and (
        not isinstance(primary, Exception)
        or isinstance(primary, BaseExceptionGroup)
        or _failed_cleanup(primary)
    ):
        raise primary
    if results:
        return min(results, key=lambda result: (result.rtt_ms, result.url))
    raise _unavailable() from None
