"""Optional SQLite reference helper; use only with the product's own transaction.

There is intentionally no in-memory production fallback. A cache or separate DB
cannot guarantee atomicity with business changes in another database.
"""
import sqlite3
from contextlib import contextmanager

from .adapters import Mutation
from .errors import Conflict, InvalidInput
from .jsonutil import canonical, strict_loads


class SQLiteIdempotency:
    @staticmethod
    @contextmanager
    def transaction(connection: sqlite3.Connection):
        """Own an immediate write transaction; never nest or commit inside callbacks."""
        if connection.in_transaction:
            raise InvalidInput()
        connection.execute("BEGIN IMMEDIATE")
        try:
            yield connection
            if not connection.in_transaction:
                raise RuntimeError("Callback ended the transaction")
            connection.commit()
        except BaseException:
            connection.rollback()
            raise

    @staticmethod
    def install(connection: sqlite3.Connection):
        connection.execute("""
            CREATE TABLE IF NOT EXISTS badana_idempotency (
                namespace TEXT NOT NULL, mutation_key TEXT NOT NULL,
                fingerprint TEXT NOT NULL, result BLOB NOT NULL,
                PRIMARY KEY (namespace, mutation_key)
            )
        """)

    @staticmethod
    def execute(connection: sqlite3.Connection, mutation: Mutation, callback):
        """Caller MUST hold BEGIN IMMEDIATE and own rollback/commit.

        callback(connection) must only mutate through the supplied connection;
        it must not commit, use a second connection or perform external effects.
        Validate current user/permissions inside the caller transaction, including
        before replay. Do not purge keys until the entire replay window has passed.
        """
        if not connection.in_transaction:
            raise InvalidInput()
        row = connection.execute(
            "SELECT fingerprint, result FROM badana_idempotency WHERE namespace=? AND mutation_key=?",
            (mutation.namespace, mutation.key)).fetchone()
        if row is not None:
            if row[0] != mutation.fingerprint:
                raise Conflict()
            return strict_loads(row[1])
        result = callback(connection)
        data = canonical(result)
        connection.execute("INSERT INTO badana_idempotency VALUES (?,?,?,?)",
                           (mutation.namespace,mutation.key,mutation.fingerprint,data))
        return result
