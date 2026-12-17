# tnldev

Give a Python ASGI app a public URL with tnl. Install the [tnl CLI](https://tnl.dev/docs/installation#standalone-cli) first, then:

```sh
uv add tnldev
tnl auth login
```

Python imports remain `tnl`.

With an ASGI app named `app` in `myapp.py`, run this script with `uv run python preview.py`:

```python
import asyncio
import tnl
from myapp import app

async def main():
    client = tnl.create_client(project="my-team/my-project")
    async with client.deployment("local") as local:
        async with await local.publish(app) as publication:
            print(publication.url)
            await publication.wait()

asyncio.run(main())
```

Stop the script to remove the temporary URL. `publish("web", app)` uses a configured local service or an approved saved remote URL. Remote publication requires a registered deployment credential; connection-only sources cannot publish. The returned `Publication` is routable, supports `wait()` and retryable `aclose()`, and is an async context manager.

An explicit publication can take a `ServiceCertificate` or a callback as `certificate=`.
Use `await publication.export_certificate()` to read its installed chain, private
key, and expiry. Treat the result as a secret.

See the [Python app setup](https://tnl.dev/docs/python), [quickstart](https://tnl.dev/docs), and [SDK guides](https://tnl.dev/docs/sdks).
