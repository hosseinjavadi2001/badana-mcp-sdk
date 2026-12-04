import asyncio
import base64
import sqlite3

import httpx
import pytest
from badana_mcp import AuthenticationError, InvalidInput, Mutation
from badana_mcp.asgi import ASGIApplication
from badana_mcp.idempotency import SQLiteIdempotency
from badana_mcp.jsonutil import canonical


async def test_duplicate_jwt_claims(demo):
    sdk,_,_,token=demo
    parts=token().split(".")
    raw=base64.urlsafe_b64decode(parts[1]+"="*(-len(parts[1])%4))
    duplicate=raw[:-1]+b',"sub":"another"}'
    parts[1]=base64.urlsafe_b64encode(duplicate).decode().rstrip("=")
    with pytest.raises(AuthenticationError):
        await sdk.authenticate(".".join(parts))


def test_json_and_transaction_rollback():
    for value in ({1:"not string"},float("inf"),(1,2),{"x":object()}):
        with pytest.raises(ValueError):
            canonical(value)
    conn=sqlite3.connect(":memory:")
    SQLiteIdempotency.install(conn)
    conn.execute("CREATE TABLE business (name TEXT)")
    conn.commit()
    with pytest.raises(RuntimeError):
        with SQLiteIdempotency.transaction(conn) as tx:
            tx.execute("INSERT INTO business VALUES ('project')")
            raise RuntimeError("abort")
    assert conn.execute("SELECT COUNT(*) FROM business").fetchone()[0]==0
    conn.close()


async def test_asgi_timeout_and_admission(demo, signing_key):
    sdk,adapter,_,_=demo
    entered=asyncio.Event()
    release=asyncio.Event()
    async def ready():
        entered.set()
        await release.wait()
        return True
    adapter.ready=ready
    from test_asgi import verifier
    app=ASGIApplication(sdk,allowed_hosts=["product.example"],request_timeout=0.1,max_concurrency=1,gateway_proof=verifier(signing_key))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="https://product.example") as client:
        first=asyncio.create_task(client.get("/health/ready"))
        await entered.wait()
        assert (await client.get("/health/live")).status_code==503
        assert (await first).status_code==503
        assert (await client.get("/health/live")).json()=={"status":"ok"}
