"""run the generated local helper against the disposable PostgreSQL listener."""

import asyncio
import json
import sys
from importlib import import_module
from pathlib import Path

import psycopg

import tnl
from tnl import _connections

_connections.native_binary = lambda: Path(sys.argv[1])


async def main() -> None:
    inputs = json.load(sys.stdin)
    generated = import_module("tnl_project")
    for name in ("missing", "production"):
        try:
            generated.environment(name)
        except tnl.TnlError as error:
            assert error.code == "sdk.configuration_invalid"
        else:
            raise AssertionError("selected an unknown or unbound remote environment")

    async with generated.environment("local") as local:
        try:
            await local.connect("reports")
        except tnl.TnlError as error:
            assert error.code == "sdk.configuration_invalid"
        else:
            raise AssertionError("selected a service absent from local")
        db = await local.connect("db")
        assert isinstance(db, tnl.LocalPostgresConnection) and db.ssl is False
        async with await psycopg.AsyncConnection.connect(
            host=db.host,
            port=db.port,
            user=inputs["user"],
            password=inputs["password"],
            dbname=inputs["database"],
            sslmode="disable",
        ) as connection:
            cursor = await connection.execute("select 42::int")
            assert await cursor.fetchone() == (42,)
    print("local PostgreSQL query passed")


asyncio.run(main())
