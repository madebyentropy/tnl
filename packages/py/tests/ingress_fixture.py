"""exercise the installed public binding against the shared TLS ingress fixture."""

import asyncio
import os
import ssl
import sys

import httpx

import tnl


async def main() -> None:
    # fixture trust belongs to the probe, never the dependency installer.
    os.environ["SSL_CERT_FILE"] = sys.argv[2]
    result = await tnl.ingress(control_url=sys.argv[1])
    assert result.url == sys.argv[1]
    assert result.ingress_id == "ingress-fixture"
    assert result.ingress_run_id == "ir_aaaaaaaaaaaaaaaaaaaaaa"
    assert result.region == "aws:us-west-1"
    assert 0 < result.rtt_ms <= 2000
    assert result.measured_at.tzinfo is not None
    async with httpx.AsyncClient(verify=ssl.create_default_context(), trust_env=False) as client:
        await client.get(sys.argv[1] + "/fixture/cancel")
        work = asyncio.create_task(tnl.ingress(control_url=sys.argv[1]))
        await client.get(sys.argv[1] + "/fixture/started")
        work.cancel()
        try:
            await work
        except asyncio.CancelledError:
            pass
        else:
            raise AssertionError("lost cancellation")
        await client.get(sys.argv[1] + "/fixture/normal")
        await client.get(sys.argv[1] + "/fixture/invalid")
        try:
            await tnl.ingress(control_url=sys.argv[1])
        except tnl.TnlError as error:
            assert error.code == "sdk.ingress_unavailable"
        else:
            raise AssertionError("accepted invalid measurement")
        await client.get(sys.argv[1] + "/fixture/normal")


asyncio.run(main())
