"""Transactional control plane. Keep this database outside the protected data plane."""

from contextlib import contextmanager
from typing import Protocol

import psycopg
from psycopg.types.json import Jsonb
from recovery import digest, require

DDL = """
CREATE TABLE IF NOT EXISTS recovery_heads(scope text PRIMARY KEY,revision bigint NOT NULL, state jsonb NOT NULL);
CREATE TABLE IF NOT EXISTS recovery_history(scope text,revision bigint, event jsonb NOT NULL,at timestamptz DEFAULT clock_timestamp(),PRIMARY KEY(scope,revision));
CREATE TABLE IF NOT EXISTS recovery_parts(scope text,job text,position int,sha text NOT NULL, sealed bytea, version text, PRIMARY KEY(scope,job,position));
"""


class Ledger(Protocol):
    def read(self, scope): ...
    def commit(
        self, scope, expected, state, event, *, stage=None, accept=None, erase=None
    ): ...
    def part(self, scope, job, position): ...


class PostgresLedger:
    def __init__(self, dsn):
        self.dsn = dsn

    def read(self, scope):
        with psycopg.connect(self.dsn) as db:
            return db.execute(
                "SELECT revision,state FROM recovery_heads WHERE scope=%s", (scope,)
            ).fetchone() or (0, {})

    def commit(
        self, scope, expected, state, event, *, stage=None, accept=None, erase=None
    ):
        with psycopg.connect(self.dsn) as db:
            if expected == 0:
                db.execute(
                    "INSERT INTO recovery_heads VALUES(%s,1,%s)", (scope, Jsonb(state))
                )
            else:
                require(
                    db.execute(
                        "UPDATE recovery_heads SET state=%s,revision=revision+1 WHERE scope=%s AND revision=%s",
                        (Jsonb(state), scope, expected),
                    ).rowcount
                    == 1
                )
            db.execute(
                "INSERT INTO recovery_history(scope,revision,event) VALUES(%s,%s,%s)",
                (scope, expected + 1, Jsonb(event)),
            )
            if stage:
                job, pos, data = stage
                db.execute(
                    "INSERT INTO recovery_parts(scope,job,position,sha,sealed) VALUES(%s,%s,%s,%s,%s)",
                    (scope, job, pos, digest(data), data),
                )
            if accept:
                job, pos, version = accept
                require(
                    db.execute(
                        "UPDATE recovery_parts SET version=%s WHERE scope=%s AND job=%s AND position=%s AND version IS NULL",
                        (version, scope, job, pos),
                    ).rowcount
                    == 1
                )
            if erase:
                db.execute(
                    "UPDATE recovery_parts SET sealed=NULL WHERE scope=%s AND job=%s",
                    (scope, erase),
                )

    def part(self, scope, job, position):
        with psycopg.connect(self.dsn) as db:
            sha, data, version = db.execute(
                "SELECT sha,sealed,version FROM recovery_parts WHERE scope=%s AND job=%s AND position=%s",
                (scope, job, position),
            ).fetchone()
            require(data and digest(data) == sha)
            return data, version


@contextmanager
def postgres_fence(dsn, resource, *, writer=False):
    """All writers take shared locks for their entire business transaction."""
    with psycopg.connect(dsn) as db:
        db.execute("SET LOCAL lock_timeout='30s'")
        query = (
            "SELECT pg_advisory_xact_lock_shared(hashtextextended(%s,0))"
            if writer
            else "SELECT pg_advisory_xact_lock(hashtextextended(%s,0))"
        )
        db.execute(query, (resource,))
        yield db
        db.execute("SELECT 1")
