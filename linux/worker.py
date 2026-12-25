"""Outbound-only systemd worker. One reviewed image supplies recovery_host.py."""

import http.client
import json
import re
import secrets
import ssl
import sys
import threading
from copy import deepcopy
from pathlib import Path

import boto3
from broker import MAX_PACKET, PHASES, ROLES, exact, identifier, seal, unseal
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from jobs import stamp
from keys import ONE, read_secret
from recovery import require


def post(host, role, raw):
    require(
        role in ROLES and re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,250}\.[a-z]{2,24}", host)
    )
    conn = http.client.HTTPSConnection(
        host, 443, timeout=10, context=ssl.create_default_context()
    )
    try:
        conn.request(
            "POST",
            "/recovery/v1/" + role,
            raw,
            {"Content-Type": "application/json", "Accept-Encoding": "identity"},
        )
        response = conn.getresponse()
        require(
            response.status == 200
            and response.getheader("Content-Encoding", "identity") == "identity"
        )
        body = response.read(MAX_PACKET + 1)
        require(len(body) <= MAX_PACKET)
        return body
    finally:
        conn.close()


class Worker:
    def __init__(self, config, private, transport):
        self.role = config["role"]
        self.fleet = config["fleet"]
        require(self.role in ROLES and identifier(self.fleet))
        self.key = Ed25519PrivateKey.from_private_bytes(
            bytes.fromhex(private["transport"])
        )
        self.server = Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(config["public"]["control"])
        )
        self.transport = transport
        self.lock = threading.Lock()

    def call(self, action, work):
        now = stamp()
        nonce = secrets.token_hex(32)
        base = {"nonce": nonce, "fleet": self.fleet, "role": self.role}
        msg = seal({**base, "at": now, "action": action, "work": work}, self.key)
        response = unseal(self.transport(self.role, msg), self.server)
        updated = response.pop("work")
        require(response == base and 0 <= stamp() - now <= 30000)
        if updated is not None:
            require(action != "complete" and set(updated) == {"task", "claim", "until"})
            task = updated["task"]
            exact(task)
            require(
                identifier(updated["claim"])
                and task["fleet"] == self.fleet
                and PHASES[task["phase"]] == self.role
            )
            require(
                task["due"]
                <= stamp()
                < updated["until"]
                <= min(task["deadline"], stamp() + 90000)
            )
            if work is not None:
                require(task == work["task"] and work["claim"] == updated["claim"])
        else:
            require(action != "renew")
        return updated

    def once(self, run):
        work = self.call("poll", None)
        if work is None:
            return False
        stopped = threading.Event()

        def guard():
            nonlocal work
            with self.lock:
                require(not stopped.is_set() and stamp() < work["until"])
                try:
                    work = self.call("renew", work)
                except Exception:
                    stopped.set()
                    raise
            return True

        def monitor():
            while not stopped.wait(25):
                try:
                    guard()
                except Exception:  # noqa: BLE001
                    stopped.set()
                    return

        guard()
        thread = threading.Thread(target=monitor, daemon=True)
        thread.start()
        try:
            run(deepcopy(work["task"]), guard)
            guard()
            with self.lock:
                require(not stopped.is_set() and stamp() < work["until"])
                self.call("complete", work)
                stopped.set()
            return True
        finally:
            stopped.set()
            thread.join(timeout=12)


def perform(task, guard, host, config, private, s3):
    """Resolve only trusted bindings. No command, connection or file path is taken from the task."""
    from managed import Controller

    scope, job, phase = exact(task)
    require(PHASES[phase] == config["role"])
    guard()
    ctx = host.bind(deepcopy(task), guard)

    def authorize(s, a, j):
        return s == scope and guard() and ctx.authorize(s, a, j) is True

    def pub(name):
        return Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(config["public"][name + "Signing"])
        )

    c = Controller(
        ctx.plan,
        ctx.ledger,
        {"ExpectedBucketOwner": config["account"], "Bucket": config["bucket"]},
        authorize,
        ctx.verify,
        pub("backup"),
        pub("restore"),
    )
    require(c.scope == scope)
    if phase == "capture":
        key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private["signing"]))
        c.prepare(
            job,
            task["due"],
            ctx.fence,
            ctx.pin,
            ctx.source,
            ctx.read_chunks,
            config["recipients"],
            key,
            ctx.workspace,
        )
        c.publish(job, s3, ctx.reconciliation, config["recipients"], key)
    elif phase in ("verify", "exercise"):
        key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private["signing"]))
        c.drill(
            job,
            s3,
            private["identity"].encode(),
            key,
            ctx.workspace,
            ctx.capacity,
            ctx.image,
            weekly=phase == "exercise",
        )
    elif phase == "close":
        c.close(job, s3, ctx.release)
    else:
        ctx.record(job, c.evidence(s3))


def main():
    import recovery_host as host

    config = json.loads(Path("/etc/absolute-recovery/worker.json").read_bytes())
    role = config["role"]
    require(role in ROLES and host.attest(deepcopy(config)) is True)
    session = boto3.Session(region_name=config["region"])
    require(session.get_credentials().method == "iam-role")
    private = read_secret(session.client("secretsmanager", config=ONE), config, role)
    s3 = session.client("s3", config=ONE)
    worker = Worker(config, private, lambda role, msg: post(config["host"], role, msg))
    for _ in range(16):
        if not worker.once(
            lambda task, guard: perform(task, guard, host, config, private, s3)
        ):
            break


if __name__ == "__main__":
    try:
        main()
    except Exception:  # noqa: BLE001
        sys.exit("Recovery worker unavailable. Inspect durable claims and host health.")
