import sqlite3

import pytest
from badana_mcp import Conflict, Mutation
from badana_mcp.idempotency import SQLiteIdempotency


def test_transaction_atomicity_and_conflict(tmp_path):
    db = tmp_path / "test.sqlite3"
    conn = sqlite3.connect(db)
    SQLiteIdempotency.install(conn)
    conn.execute("CREATE TABLE business (name TEXT)")
    conn.commit()
    mutation = Mutation("namespace","key","fingerprint")

    def change(tx):
        tx.execute("INSERT INTO business VALUES ('project')")
        return {"name":"project"}
    conn.execute("BEGIN IMMEDIATE")
    SQLiteIdempotency.execute(conn,mutation,change)
    conn.rollback()
    assert conn.execute("SELECT COUNT(*) FROM business").fetchone()[0] == 0
    conn.execute("BEGIN IMMEDIATE")
    assert SQLiteIdempotency.execute(conn,mutation,change) == {"name":"project"}
    conn.commit()
    conn.close()
    conn=sqlite3.connect(db)
    conn.execute("BEGIN IMMEDIATE")
    assert SQLiteIdempotency.execute(conn,mutation,change) == {"name":"project"}
    assert conn.execute("SELECT COUNT(*) FROM business").fetchone()[0] == 1
    with pytest.raises(Conflict):
        SQLiteIdempotency.execute(conn,Mutation("namespace","key","other"),change)
    conn.rollback()
    conn.close()
