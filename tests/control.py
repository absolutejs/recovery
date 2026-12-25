import json
import os
import secrets
import sqlite3
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

from jobs import capture, sqlite, stamp
from ledger import DDL, PostgresLedger, postgres_fence
from managed import Controller, heartbeat
from migration import historical_drill, prepare_history, reference
from recovery import digest
from test_drill import Fixture, ed25519, fmt, psycopg, run


class Vault(Fixture):
    def __init__(self):
        self.objects = {}
        self.lost = False
        self.days = 31

    def put_object(self, **args):
        assert args["Key"] not in self.objects
        r = super().put_object(**args)
        obj = Path(d) / digest(args["Key"].encode())
        obj.write_bytes(args.pop("Body"))
        self.objects[args["Key"]] = {**args, "path": obj}
        if self.lost:
            self.lost = False
            raise TimeoutError()
        return r

    def get_object(self, **args):
        obj = self.objects[args["Key"]]
        self.item = {**obj, "Body": obj["path"].read_bytes()}
        return super().get_object(**args)


class Reconciler(Fixture):
    def list_object_versions(self, Prefix, **kw):
        return {
            "IsTruncated": False,
            "Versions": [{"Key": Prefix, "VersionId": "one", "IsLatest": True}]
            if Prefix in vault.objects
            else [],
        }

    def head_object(self, Key, **kw):
        return {
            "VersionId": "one",
            "ChecksumSHA256": vault.objects[Key]["ChecksumSHA256"],
        }

    def get_object_retention(self, **kw):
        return {
            "Retention": {
                "Mode": "GOVERNANCE",
                "RetainUntilDate": datetime.now(UTC) + timedelta(days=vault.days),
            }
        }


class Metrics:
    def put_metric_data(self, **args):
        self.values = args["MetricData"]


def denied(fn):
    try:
        fn()
    except (ValueError, KeyError, TimeoutError):
        return
    raise AssertionError("accepted")


dsn = os.environ["DATABASE_URL"]
with psycopg.connect(dsn) as db:
    db.execute(DDL)
store = PostgresLedger(dsn)
vault = Vault()
recon = Reconciler()
plan = {
    "tenant": "t",
    "project": "p",
    "environment": "prod",
    "target": "host",
    "engine": "sqlite",
    "revision": "1",
    "vault": "123456789012/fixture",
}
target = {"ExpectedBucketOwner": "123456789012", "Bucket": "fixture"}
ids = [run(["age-keygen"]) for _ in range(2)]
recipients = [run(["age-keygen", "-y"], data=k).decode().strip() for k in ids]
writer = ed25519.Ed25519PrivateKey.generate()
reader = ed25519.Ed25519PrivateKey.generate()
review = {"actor": "ops", "reason": "fixture", "evidence": "verified"}


def control():
    return Controller(
        plan,
        store,
        target,
        lambda *_: True,
        lambda scope, action, detail: (
            action != "fence" or detail.execute("select 1").fetchone() == (1,)
        ),
        writer.public_key(),
        reader.public_key(),
    )


c = control()
job = secrets.token_hex(32)
weekly = secrets.token_hex(32)


def fence():
    return postgres_fence(dsn, c.scope)


def pin(j):
    sha = digest(b"asset")
    return {
        "pin": j,
        "digest": digest(
            json.dumps(
                ["t", "p", "prod", j, [["asset", "v", 1, 5, sha]]],
                separators=(",", ":"),
            ).encode()
        ),
        "files": [
            {"key": "asset", "version": "v", "revision": 1, "size": 5, "sha256": sha}
        ],
    }


def content(key, version, pin):
    assert key == "asset" and version == "v"
    yield b"asset"


with tempfile.TemporaryDirectory() as d:
    path = Path(d) / "db"
    with closing(sqlite3.connect(path)) as db:
        db.execute("create table t(x int)")
    workspace = (d, 2 * 1024**3, lambda *_: True)
    old = capture(
        plan, vault, target, recipients, writer, lambda: sqlite(path), [], None
    )
    historical = historical_drill(plan, target, writer.public_key(), ids[0], reader)
    from archive_set import capture_set

    older = capture_set(
        plan,
        vault,
        target,
        recipients,
        writer,
        lambda: sqlite(path),
        pin("old"),
        content,
    )
    c.enroll([reference(old), reference(older)], review)
    denied(lambda: c.begin(job, stamp()))
    legacy = secrets.token_hex(32)
    prepare_history(c, legacy, old, vault, historical, recipients, writer)
    c.publish(legacy, vault, recon, recipients, writer)
    c.drill(legacy, vault, ids[0], reader, workspace, 1024**3, historical=historical)
    assert json.loads(old["body"])["key"] in vault.objects
    denied(lambda: c.begin(job, stamp()))
    new = secrets.token_hex(32)
    prepare_history(c, new, older, vault, historical, recipients, writer)
    c.publish(new, vault, recon, recipients, writer)
    c.drill(new, vault, ids[0], reader, workspace, 1024**3, historical=historical)
    assert json.loads(older["body"])["key"] in vault.objects
    print("reviewed re-archive and legacy restore verified")
    large = os.getenv("RECOVERY_LARGE") == "1"
    if large:
        with closing(sqlite3.connect(path)) as db:
            db.executemany("insert into t values(zeroblob(1048576))", [()] * 1025)
            db.commit()
        assert path.stat().st_size > 2**30
        print("Streaming", path.stat().st_size, "database bytes")
    barrier = threading.Barrier(2)
    due = stamp()

    def worker(_):
        barrier.wait()
        try:
            c.prepare(
                job, due, fence, pin, path, content, recipients, writer, workspace
            )
            return 1
        except ValueError:
            return 0

    with ThreadPoolExecutor(2) as pool:
        assert sum(pool.map(worker, range(2))) == 1
    before = len(vault.objects)
    vault.lost = True
    denied(lambda: c.publish(job, vault, recon, recipients, writer))
    c = control()
    denied(lambda: c.publish(job, vault, recon, recipients, writer))
    rev, s = store.read(c.scope)
    stopped = control()
    stopped.verify = lambda scope, op, data: op != "stopped"
    denied(lambda: stopped.resume(job, rev, review))
    denied(lambda: c.resume(job, rev - 1, review))
    c.resume(job, rev, review)
    c.publish(job, vault, recon, recipients, writer)
    assert len(vault.objects) == before + store.read(c.scope)[1]["count"]
    denied(lambda: c.close(job, recon, lambda *_: True))
    c.drill(job, vault, ids[0], reader, workspace, 1024**3)
    vault.days = 1
    denied(lambda: c.close(job, recon, lambda *_: True))
    vault.days = 31
    closed = set()

    def lost(j, *_):
        closed.add(j)
        raise TimeoutError()

    denied(lambda: c.close(job, recon, lost))
    denied(lambda: c.close(job, recon, lost))
    c.resume(job, store.read(c.scope)[0], review)
    c.close(job, recon, lambda j, *_: j in closed)
    assert c.lookup(job) == "complete"
    denied(lambda: c.evidence(recon))
    if not large:
        c.check_archive(
            store.read(c.scope)[1]["backup"], vault, ids[1], workspace, 1024**3
        )
    c.drill(weekly, vault, ids[0], reader, workspace, 1024**3, weekly=True)
    denied(lambda: c.evidence(recon))
    c.attest(stamp(), review)
    data = c.evidence(recon)
    vault.days = 0
    denied(lambda: c.evidence(recon))
    metrics = Metrics()
    assert not heartbeat(metrics, "fixture", "restore", [c.scope], {})
    assert metrics.values[1]["Value"] == 1

    def pem(k):
        return (
            k.public_key()
            .public_bytes(fmt.Encoding.PEM, fmt.PublicFormat.SubjectPublicKeyInfo)
            .decode()
        )

    if "CONTROL_EVIDENCE" in os.environ:
        Path(os.environ["CONTROL_EVIDENCE"]).write_text(
            json.dumps(
                {
                    "plan": plan,
                    "writerPublicKey": pem(writer),
                    "drillPublicKey": pem(reader),
                    "data": data,
                }
            )
        )
    print(
        "PostgreSQL claims, lost PUT, lost closure, exercise, alert and retention verified"
    )
