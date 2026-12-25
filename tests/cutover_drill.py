import sqlite3
from contextlib import closing
from pathlib import Path

from aws_drill import DNS, denied
from cloud import Routes
from cutover import Cutover, fingerprint, reconcile
from jobs import stamp
from replacement import Replacement


class Host:
    deny = ""
    releases = 0

    def verify(self, k, s, d):
        return self.deny != k

    def bind_target(self, s, d):
        return d.root.name == "replacement"

    def approver(self, h, a):
        return a[1] if h == a[0] else None

    def release(self, s, d):
        self.releases += 1
        return True


def drill(c, root, client, identity, workspace):
    backup = c.store.read(c.scope)[1]["backup"]
    dns = DNS()
    routes = Routes(dns, "Z123456", "app.example.com.", 30)
    host = Host()
    cut = Cutover(c, host, routes)
    old, new = "old.example.com.", "new.example.com."
    dns.rows = routes.records(old, 1)
    a, b = "a" * 64, "b" * 64
    plan = {
        "operation": a,
        "target": b,
        "artifact": a,
        "originalArtifact": b,
        "originalTarget": a,
        "original": old,
        "replacement": new,
        "incident": stamp(),
        "revision": 1,
    }
    dest = Replacement(Path(root) / "replacement", lambda _: True)
    rev = cut.stage(
        0,
        plan,
        backup,
        dest,
        client=client,
        identity=identity,
        workspace=workspace,
        capacity=1024**3,
    )
    denied(dest.begin)
    with closing(sqlite3.connect(dest.root / "database")) as db:
        assert db.execute("select count(*) from t").fetchone() == (0,)
    assert (dest.root / next(iter(dest.files))).read_bytes() == b"asset"
    x = {"schema": {a: b}, "rows": {a: b}, "files": dest.files}
    report = {
        "complete": True,
        "evidence": a,
        "fence": b,
        "original": x,
        "replacement": {**x, "rows": {}},
        "pending": {a: b},
        "reviews": {},
    }
    denied(lambda: reconcile(report))
    for k, action in [
        (["rows", a, b, None], "accept-gap"),
        (["pending", a, b], "quarantine"),
    ]:
        report["reviews"][fingerprint(k)] = {
            "actor": a,
            "evidence": b,
            "action": action,
        }
    denied(lambda: reconcile({**report, "complete": False}))
    rev = cut.compare(rev, report)
    expires = stamp() + 300000

    def approvals(action, *args):
        h = cut.challenge(rev, action, expires, *args)
        return [(h, a), (h, b)]

    first = approvals("switch")
    denied(lambda: cut.execute(rev, "switch", expires, first[:1] * 2))
    denied(lambda: cut.execute(rev, "switch", expires - 1, first))
    host.deny = "frozen"
    denied(lambda: cut.execute(rev, "switch", expires, first))
    host.deny = ""
    try:
        cut.execute(rev, "switch", expires, first)
    except TimeoutError:
        pass
    else:
        raise AssertionError()
    denied(lambda: cut.execute(rev, "switch", expires, first))
    assert dns.sent == 1 and host.releases == 0
    rev += 1
    dns.synced = True
    confirmation = approvals("routed", a, "/change/C1")
    denied(lambda: cut.resolve(rev, "routed", b, expires, confirmation, "/change/C1"))
    rev = cut.resolve(rev, "routed", a, expires, confirmation, "/change/C1")
    dns.synced = False
    denied(lambda: cut.verify(rev))
    dns.synced = True
    host.deny = "application"
    denied(lambda: cut.verify(rev))
    host.deny = ""
    rev = cut.verify(rev)
    denied(lambda: cut.execute(rev, "release", expires, first))
    rev = cut.execute(rev, "release", expires, approvals("release"))
    assert cut.report(rev)["direction"] == "forward"
    with closing(sqlite3.connect(dest.root / "database")) as changed:
        changed.execute("insert into t values(11)")
        changed.commit()
    denied(lambda: cut.compare(rev, report, rollback=True))
    dns.lose = False
    newer = {**report, "fence": a, "original": {**x, "rows": {a: fingerprint([11])}}}
    denied(lambda: cut.compare(rev, newer, rollback=True))
    newer["reviews"].pop(fingerprint(["rows", a, b, None]))
    newer["reviews"][fingerprint(["rows", a, fingerprint([11]), None])] = {
        "action": "accept-gap",
        "actor": a,
        "evidence": b,
    }
    rev = cut.compare(rev, newer, rollback=True)
    denied(lambda: cut.execute(rev, "switch", expires, first))
    rev = cut.execute(rev, "switch", expires, approvals("switch"))
    rev = cut.verify(rev)
    rev = cut.execute(rev, "release", expires, approvals("release"))
    assert cut.report(rev)["direction"] == "rollback" and dns.rows == routes.records(
        old, 3
    )
    assert dns.sent == host.releases == 2
    print(
        "Verified staged bytes, frozen comparison, lost DNS response, separate write release and reviewed rollback"
    )
