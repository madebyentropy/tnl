"""exercise the built native publisher through Python's async owner."""

import asyncio
import sys

from starlette.requests import Request
from starlette.responses import PlainTextResponse

import tnl


async def endpoint(_request: Request) -> PlainTextResponse:
    return PlainTextResponse("unused")


async def main() -> None:
    async with await tnl.publisher(
        project="acme/example",
        environment="production",
        integration="office",
        control_url=sys.argv[1],
    ) as first:
        try:
            await first.publish("unapproved", tnl.handler(endpoint))
        except tnl.TnlError as cause:
            assert cause.code == "sdk.request_rejected"
        else:
            raise AssertionError("an unapproved deployment service started")
    async with await tnl.publisher(project="acme/example", environment="production") as second:
        assert second.publisher_identity_id != first.publisher_identity_id
        assert second.environment_id == first.environment_id
        assert second.control_url == sys.argv[1]


asyncio.run(main())
