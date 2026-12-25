import json
import os
import secrets
import sqlite3
import tempfile
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

from jobs import stamp
from ledger import DDL, PostgresLedger, postgres_fence
from managed import Controller
from recovery import digest
from test_drill import Fixture, ed25519, psycopg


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
review = {"actor": "ops", "reason": "fixture", "evidence": "verified"}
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


from types import SimpleNamespace

from broker import DDL as BROKER
from broker import PHASES, ROLES, Dispatch
from fleet import validate
from fleet_fixture import Secrets, config
from keys import read_secret
from recovery import encode
from worker import Worker, perform

secret = Secrets()
cfg = config(secret)
fleet = validate(cfg)
private = {r: read_secret(secret, cfg, r) for r in (*ROLES, "control")}


def pub(r):
    return ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(cfg["public"][r]))


allowed = True


def confirm(action, t):
    if action != "complete":
        return action in ("stopped", "abandoned")
    _, s = store.read(c.scope)
    if t["phase"] in ("capture", "verify"):
        assert (
            s["job"] == t["job"]
            and s["phase"] == {"capture": "uploaded", "verify": "verified"}[t["phase"]]
        )
    else:
        assert c.lookup(t["job"]) == "complete"
    return digest(encode(t))


service = Dispatch(
    dsn,
    fleet,
    {r: pub(r) for r in ROLES},
    ed25519.Ed25519PrivateKey.from_private_bytes(
        bytes.fromhex(private["control"]["transport"])
    ),
    lambda a, t: allowed or a != "renew",
    confirm,
)
with psycopg.connect(dsn) as db:
    db.execute(BROKER)
c = Controller(
    plan,
    store,
    target,
    lambda *_: True,
    lambda *_: True,
    pub("backupSigning"),
    pub("restoreSigning"),
)
c.enroll([], review)
with tempfile.TemporaryDirectory() as d:
    path = Path(d) / "db"
    with closing(sqlite3.connect(path)) as db:
        db.execute("create table t(x int)")
    ctx = SimpleNamespace(
        plan=plan,
        ledger=store,
        authorize=lambda *_: True,
        verify=lambda *_: True,
        fence=fence,
        pin=pin,
        source=path,
        workspace=(d, 2 * 1024**3, lambda *_: True),
        read_chunks=content,
        reconciliation=recon,
        capacity=1024**3,
        image=None,
        release=lambda *_: True,
    )
    host = SimpleNamespace(bind=lambda *_: ctx)
    due = stamp()
    packets = []

    def transport(r, m):
        packets.append(m)
        return service.handle(r, m)

    for phase in ("capture", "verify", "close", "exercise"):
        t = {
            "scope": c.scope,
            "job": weekly if phase == "exercise" else job,
            "phase": phase,
            "fleet": fleet,
            "due": due,
            "deadline": due + 300000,
        }
        assert service.offer(t) == "ready"
        denied(lambda t=t: service.offer({**t, "deadline": due + 400000}))
        r = PHASES[phase]
        settings = {**cfg, "role": r, "fleet": fleet, "bucket": "fixture"}
        w = Worker(settings, private[r], transport)
        assert w.once(
            lambda task, guard, r=r, settings=settings: perform(
                task,
                guard,
                host,
                settings,
                private[r],
                recon if r == "reconcile" else vault,
            )
        )
        assert service.lookup(t) == service.offer(t) == "complete"
        assert not w.once(lambda *_: None)
    c.attest(stamp(), review)
    c.evidence(recon)
    from cutover_drill import drill

    drill(c, d, vault, private["restore"]["identity"].encode(), ctx.workspace)
    try:
        service.handle(r, packets[-1])
    except psycopg.errors.UniqueViolation:
        pass
    else:
        raise AssertionError("replayed request")
    t = {**t, "job": secrets.token_hex(32)}
    service.offer(t)
    allowed = False
    denied(lambda: w.once(lambda *_: 1 / 0))
    allowed = True
    assert not w.once(lambda *_: 1 / 0)
    with psycopg.connect(dsn) as db:
        claim = db.execute(
            "SELECT claim FROM recovery_dispatch WHERE job=%s", (t["job"],)
        ).fetchone()[0]
    denied(lambda: service.review(t, "wrong", "abandoned", review))
    service.review(t, claim, "abandoned", review)
    assert service.lookup(t) == "abandoned"
print(
    "Authenticated worker capture, independent restore, closure, exercise and interrupted claim verified"
)
