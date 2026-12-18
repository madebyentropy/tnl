"""publish over the native relay using a disposable control topology."""

import asyncio
import hashlib
import json
import ssl
import sys
from collections.abc import AsyncIterator

from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response, StreamingResponse

import tnl


async def main() -> None:
    origin, _sdk, instance, service, project, phase = sys.argv[1:7]

    released = asyncio.Event()

    async def chunks() -> AsyncIterator[bytes]:
        yield b"first\n"
        await released.wait()
        yield b"last\n"

    async def handler(request: Request) -> Response:
        if request.url.path == "/drain":
            return StreamingResponse(chunks())
        return PlainTextResponse(
            f"{instance}:{phase}",
            headers={
                "X-Observed-Headers": json.dumps(dict(request.headers)),
            },
        )

    async with await tnl.publisher(
        project=project,
        environment="production",
        control_url=origin if phase == "initial" else None,
        integration="office" if phase == "initial" else None,
    ) as owner:
        pub = await tnl.publish(owner, service, tnl.handler(handler))
        if service == "internal":
            assert pub.url is None and pub.publisher_url is None
        snapshot = await pub.export_certificate()
        end = "-----END CERTIFICATE-----"
        leaf = snapshot.certificate.certificate_pem.split(end, 1)[0] + end
        print(
            json.dumps(
                {
                    "identity": owner.publisher_identity_id,
                    "url": pub.url,
                    "publisher_url": pub.publisher_url,
                    "certificate_sha256": hashlib.sha256(
                        ssl.PEM_cert_to_DER_cert(leaf)
                    ).hexdigest(),
                }
            ),
            flush=True,
        )
        closing: asyncio.Task[None] | None = None
        while command := await asyncio.to_thread(sys.stdin.readline):
            if command.strip() == "drain":
                if closing is None:
                    closing = asyncio.create_task(pub.aclose())
            elif command.strip() == "release":
                released.set()
            else:
                raise AssertionError("unknown fixture command")
        released.set()
        if closing is not None:
            await closing
        else:
            await pub.aclose()
        try:
            await pub.export_certificate()
        except tnl.TnlError as error:
            assert error.code == "sdk.certificate_unavailable"
        else:
            raise AssertionError("a closed publication exported its certificate")


asyncio.run(main())
