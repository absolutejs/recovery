"""Authenticated control-plane boundary for Queue-owned recovery operations."""

import base64
import json
import re
import secrets
from copy import deepcopy

import psycopg
from jobs import stamp
from psycopg.types.json import Jsonb
from recovery import encode, require

ROLES = ("backup", "restore", "reconcile")
PHASES = {
    "capture": "backup",
    "verify": "restore",
    "exercise": "restore",
    "close": "reconcile",
    "inspect": "reconcile",
}
MAX_PACKET = 16384
DDL = """
CREATE TABLE IF NOT EXISTS recovery_dispatch(
    fleet text, scope text, job text, phase text, role text NOT NULL, request jsonb NOT NULL,
    state text NOT NULL, worker text, claim text, until_ms bigint, evidence text,
    PRIMARY KEY(scope,job,phase));
CREATE INDEX IF NOT EXISTS recovery_dispatch_ready ON recovery_dispatch(fleet,role) WHERE state='ready';
CREATE TABLE IF NOT EXISTS recovery_nonces(worker text, nonce text,keep_until bigint NOT NULL,PRIMARY KEY(worker,nonce));
CREATE TABLE IF NOT EXISTS recovery_dispatch_review(scope text,job text,phase text,details jsonb NOT NULL, at timestamptz DEFAULT now());
"""


def identifier(x):
    return isinstance(x, str) and re.fullmatch("[a-f0-9]{64}", x)


def exact(task):
    require(set(task) == {"fleet", "scope", "job", "phase", "due", "deadline"})
    require(
        all(identifier(task[k]) for k in ("fleet", "scope", "job"))
        and task["phase"] in PHASES
    )
    require(
        type(task["due"]) is int
        and type(task["deadline"]) is int
        and 0 < task["due"] < task["deadline"] <= task["due"] + 86400000
    )
    return task["scope"], task["job"], task["phase"]


def seal(payload, signer):
    body = encode(payload)
    raw = encode(
        [base64.b64encode(body).decode(), base64.b64encode(signer.sign(body)).decode()]
    )
    require(len(raw) <= MAX_PACKET)
    return raw


def unseal(raw, verifier):
    require(isinstance(raw, bytes) and len(raw) <= MAX_PACKET)
    packet = json.loads(raw)
    require(isinstance(packet, list) and len(packet) == 2)
    body, sig = [base64.b64decode(p, validate=True) for p in packet]
    verifier.verify(sig, body)
    data = json.loads(body)
    require(isinstance(data, dict) and encode(data) == body)
    return data


class Dispatch:
    """Host callbacks bind live Queue, Agency and the independent recovery ledger."""

    def __init__(self, dsn, fleet, workers, signer, permit, confirm):
        require(identifier(fleet) and set(workers) == set(ROLES))
        require(
            len(
                {k.public_bytes_raw() for k in [*workers.values(), signer.public_key()]}
            )
            == 4
        )
        self.dsn, self.fleet, self.workers, self.signer = (
            dsn,
            fleet,
            dict(workers),
            signer,
        )
        self.permit, self.confirm = permit, confirm

    def offer(self, task):
        task = deepcopy(task)
        key = exact(task)
        require(
            task["fleet"] == self.fleet and task["due"] <= stamp() < task["deadline"]
        )
        require(self.permit("offer", deepcopy(task)) is True)
        with psycopg.connect(self.dsn) as db:
            db.execute(
                "INSERT INTO recovery_dispatch(fleet,scope,job,phase,role,request,state) VALUES(%s,%s,%s,%s,%s,%s,'ready') ON CONFLICT DO NOTHING",
                (self.fleet, *key, PHASES[task["phase"]], Jsonb(task)),
            )
            row = db.execute(
                "SELECT request,state FROM recovery_dispatch WHERE scope=%s AND job=%s AND phase=%s",
                key,
            ).fetchone()
            require(row[0] == task)
            if row[1] == "abandoned":
                return "abandoned"
            return row[1]

    def lookup(self, task):
        key = exact(task)
        require(
            task["fleet"] == self.fleet
            and self.permit("lookup", deepcopy(task)) is True
        )
        with psycopg.connect(self.dsn) as db:
            row = db.execute(
                "SELECT request,state,evidence FROM recovery_dispatch WHERE scope=%s AND job=%s AND phase=%s",
                key,
            ).fetchone()
            if row is None:
                return "unknown"
            require(row[0] == task)
            if row[1] == "abandoned":
                return "abandoned"
            return "complete" if row[1] == "complete" and row[2] else "unknown"

    def review(self, task, claim, decision, review):
        from managed import review_ok

        review_ok(review)
        key = exact(task)
        require(task["fleet"] == self.fleet and decision in ("confirmed", "abandoned"))
        with psycopg.connect(self.dsn) as db:
            row = db.execute(
                "SELECT request,claim,state FROM recovery_dispatch WHERE scope=%s AND job=%s AND phase=%s FOR UPDATE",
                key,
            ).fetchone()
            require(
                row
                and row[0] == task
                and row[1] == claim
                and row[2] in ("running", "ready")
            )
            detail = {
                "decision": decision,
                "review": review,
                "claim": claim,
                "task": task,
            }
            require(
                self.permit("review", deepcopy(detail)) is True
                and self.confirm("stopped", deepcopy(detail)) is True
            )
            require(self.confirm(decision, deepcopy(detail)) is True)
            db.execute(
                "UPDATE recovery_dispatch SET state=%s,evidence=%s WHERE scope=%s AND job=%s AND phase=%s",
                (
                    "complete" if decision == "confirmed" else "abandoned",
                    review["evidence"],
                    *key,
                ),
            )
            db.execute(
                "INSERT INTO recovery_dispatch_review(scope,job,phase,details) VALUES(%s,%s,%s,%s)",
                (*key, Jsonb(detail)),
            )

    def handle(self, role, raw):
        """Expose on a fixed private HTTPS POST endpoint. Return only generic errors."""
        require(role in ROLES)
        packet = unseal(raw, self.workers[role])
        require(
            set(packet) == {"fleet", "role", "at", "nonce", "action", "work"}
            and packet["role"] == role
            and packet["fleet"] == self.fleet
        )
        at, nonce, action, work = map(packet.get, ["at", "nonce", "action", "work"])
        require(identifier(nonce) and type(at) is int and abs(stamp() - at) <= 30000)
        worker = self.fleet + ":" + role
        with psycopg.connect(self.dsn, connect_timeout=5) as db:
            db.execute("SET LOCAL lock_timeout='3s'")
            db.execute(
                "DELETE FROM recovery_nonces WHERE worker=%s AND keep_until<%s",
                (worker, stamp()),
            )
            db.execute(
                "INSERT INTO recovery_nonces VALUES(%s,%s,%s)",
                (worker, nonce, at + 60000),
            )
            if action == "poll":
                require(
                    work is None
                    and self.permit("poll", {"fleet": self.fleet, "role": role}) is True
                )
                row = db.execute(
                    "SELECT request FROM recovery_dispatch WHERE fleet=%s AND role=%s AND state='ready' AND (request->>'deadline')::bigint>%s ORDER BY (request->>'due')::bigint FOR UPDATE SKIP LOCKED LIMIT 1",
                    (self.fleet, role, stamp()),
                ).fetchone()
                if row:
                    task = row[0]
                    require(self.permit("claim", deepcopy(task)) is True)
                    claim = secrets.token_hex(32)
                    until = min(stamp() + 90000, task["deadline"])
                    db.execute(
                        "UPDATE recovery_dispatch SET state='running',worker=%s,claim=%s,until_ms=%s WHERE scope=%s AND job=%s AND phase=%s",
                        (worker, claim, until, *exact(task)),
                    )
                    work = {"task": task, "claim": claim, "until": until}
            else:
                require(
                    action in ("renew", "complete")
                    and set(work) == {"task", "claim", "until"}
                )
                task = work["task"]
                key = exact(task)
                row = db.execute(
                    "SELECT request,worker,claim,until_ms FROM recovery_dispatch WHERE scope=%s AND job=%s AND phase=%s AND state='running' FOR UPDATE",
                    key,
                ).fetchone()
                require(
                    row == (task, worker, work["claim"], work["until"])
                    and stamp() < row[3]
                )
                require(self.permit(action, deepcopy(task)) is True)
                if action == "complete":
                    evidence = self.confirm("complete", deepcopy(task))
                    require(identifier(evidence) and stamp() < row[3])
                    db.execute(
                        "UPDATE recovery_dispatch SET state='complete',evidence=%s WHERE scope=%s AND job=%s AND phase=%s",
                        (evidence, *key),
                    )
                    work = None
                else:
                    require(stamp() < row[3])
                    work["until"] = min(stamp() + 90000, task["deadline"])
                    db.execute(
                        "UPDATE recovery_dispatch SET until_ms=%s WHERE scope=%s AND job=%s AND phase=%s",
                        (work["until"], *key),
                    )
            require(abs(stamp() - at) <= 30000)
        return seal(
            {"fleet": self.fleet, "role": role, "nonce": nonce, "work": work},
            self.signer,
        )
