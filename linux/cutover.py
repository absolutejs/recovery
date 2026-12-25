"""Durable restore and return to service. Trusted host owns the independent write fence."""

from copy import deepcopy

from cloud import check_name, token
from jobs import stamp
from managed import proof
from recovery import digest, encode, require


def fingerprint(data):
    return digest(encode(data))


def reconcile(report):
    """Full independent inventories keyed by opaque item digests. Quarantine every pending effect."""
    require(
        set(report)
        == {
            "original",
            "replacement",
            "pending",
            "reviews",
            "fence",
            "evidence",
            "complete",
        }
        and report["complete"] is True
        and token(report["fence"])
        and token(report["evidence"])
    )
    gaps = {}
    a, b = report["original"], report["replacement"]
    require(set(a) == set(b) == {"rows", "files", "schema"})
    for category in a:
        x, y = a[category], b[category]
        require(
            isinstance(x, dict)
            and isinstance(y, dict)
            and (category != "schema" or (x and y))
        )
        for key in x.keys() | y.keys():
            require(
                token(key)
                and (key not in x or token(x[key]))
                and (key not in y or token(y[key]))
            )
            if x.get(key) != y.get(key):
                gaps[fingerprint([category, key, x.get(key), y.get(key)])] = (
                    "accept-gap"
                )
    require(isinstance(report["pending"], dict))
    for key, val in report["pending"].items():
        require(token(key) and token(val))
        gaps[fingerprint(["pending", key, val])] = "quarantine"
    reviews = report["reviews"]
    require(isinstance(reviews, dict) and reviews.keys() == gaps.keys())
    for key, decision in gaps.items():
        r = reviews[key]
        require(
            set(r) == {"action", "actor", "evidence"}
            and r["action"] == decision
            and token(r["actor"])
            and token(r["evidence"])
        )
    return fingerprint(report)


class Cutover:
    """One durable head per stable route, independent of the backup or plan revision."""

    def __init__(self, controller, host, routes):
        self.c, self.host, self.routes = controller, host, routes
        self.key = fingerprint(["return-v1", routes.zone, routes.name])
        self.route = [routes.zone, routes.name, routes.ttl]

    def check(self, kind, s, detail=None):
        require(self.host.verify(kind, deepcopy(s), deepcopy(detail)) is True)

    def read(self, expected):
        rev, s = self.c.store.read(self.key)
        require(
            type(expected) is int
            and rev == expected
            and s["scope"] == self.c.scope
            and s["route"] == self.route
        )
        self.check("access", s)
        return s

    def save(self, rev, s, state, detail=None):
        s["state"] = state
        self.c.store.commit(
            self.key, rev, s, {"phase": state, "at": stamp(), "detail": detail}
        )
        return rev + 1

    def stage(self, expected, plan, backup, destination, **source):
        plan = deepcopy(plan)
        backup = deepcopy(backup)
        b = proof(backup, self.c.writer, self.c.scope, "backup")
        require(
            not b["legacy"]
            and set(plan)
            == {
                "operation",
                "incident",
                "original",
                "replacement",
                "revision",
                "target",
                "artifact",
                "originalArtifact",
                "originalTarget",
            }
        )
        require(
            all(
                token(plan[k])
                for k in (
                    "operation",
                    "target",
                    "artifact",
                    "originalArtifact",
                    "originalTarget",
                )
            )
        )
        for k in ("original", "replacement"):
            check_name(plan[k])
        require(
            plan["target"] != plan["originalTarget"]
            and plan["original"] != plan["replacement"]
            and type(plan["incident"]) is int
            and b["at"] <= plan["incident"] <= stamp()
        )
        rev, old = self.c.store.read(self.key)
        require(
            type(expected) is int
            and rev == expected
            and plan["operation"] not in old.get("used", [])
            and (
                rev == 0
                or (
                    old["state"] in ("active", "abandoned")
                    and old["operation"] != plan["operation"]
                )
            )
        )
        s = {
            **plan,
            "used": [*old.get("used", []), plan["operation"]],
            "scope": self.c.scope,
            "route": self.route,
            "archive": fingerprint(backup),
            "backupAt": b["at"],
            "direction": "forward",
            "started": stamp(),
        }
        self.routes.inspect(s["original"], s["revision"])
        if destination.rds is not None:
            cfg = destination.rds[1]
            require(cfg["scope"] == s["scope"] and cfg["operation"] == s["operation"])
        self.check("isolated", s, old)
        rev = self.save(rev, s, "staging")
        self.check("isolated", s, old)
        require(self.host.bind_target(deepcopy(s), destination) is True)
        s["inventory"] = self.c.check_archive(backup, replacement=destination, **source)
        require(token(s["inventory"]))
        self.check("readback", s)
        return self.save(rev, s, "staged")

    def compare(self, rev, report, rollback=False):
        s = self.read(rev)
        require(type(rollback) is bool)
        if rollback:
            require(
                s["direction"] == "forward"
                and s["state"] in ("active", "routed", "ready")
            )
            s.update(
                direction="rollback",
                target=s["originalTarget"],
                originalTarget=s["target"],
                artifact=s["originalArtifact"],
                originalArtifact=s["artifact"],
                original=s["replacement"],
                replacement=s["original"],
            )
            for k in ("change", "restoredAt", "probe"):
                s.pop(k, None)
        else:
            require(s["state"] in ("staged", "prepared"))
        self.routes.inspect(s["original"], s["revision"])
        report = deepcopy(report)
        if rollback:
            require(report["fence"] != s["fence"])
        s["comparison"] = reconcile(report)
        s["fence"] = report["fence"]
        self.check("frozen", s)
        self.check("complete-inventory", s, report)
        return self.save(rev, s, "prepared", s["comparison"])

    def challenge(self, rev, action, expires, evidence=None, change=None):
        s = self.read(rev)
        require(type(expires) is int and 0 < expires - stamp() <= 600000)
        require(
            action
            in {
                "prepared": ["switch"],
                "ready": ["release"],
                "switching": ["routed", "no-effect"],
                "releasing": ["active", "still-held"],
                "staging": ["abandon"],
                "staged": ["abandon"],
            }.get(s["state"], [])
        )
        require(
            (evidence is None if action in ("switch", "release") else token(evidence))
            and (isinstance(change, str) if action == "routed" else change is None)
        )
        return fingerprint([self.key, rev, s, action, expires, evidence, change])

    def approve(self, rev, s, action, expires, approvals, evidence=None, change=None):
        h = self.challenge(rev, action, expires, evidence, change)
        require(len(approvals) == 2)
        actors = [self.host.approver(h, deepcopy(a)) for a in approvals]
        require(
            all(token(a) for a in actors)
            and len(set(actors)) == 2
            and stamp() < expires
        )
        return {
            "challenge": h,
            "operators": actors,
            "expires": expires,
            "action": action,
        }

    def live(self, s):
        self.check("frozen", s)
        self.check("current-comparison", s)
        self.check("approved-release", s)

    def execute(self, rev, action, expires, approvals):
        s = self.read(rev)
        require(action in ("switch", "release"))
        self.live(s)
        if action == "release":
            self.probe(s)
        else:
            self.routes.inspect(s["original"], s["revision"])
        detail = self.approve(rev, s, action, expires, approvals)
        rev = self.save(
            rev, s, "switching" if action == "switch" else "releasing", detail
        )
        self.live(s)
        if action == "release":
            self.probe(s)

        def guard():
            self.check("dispatch", s, detail)
            require(self.c.store.read(self.key)[0] == rev and stamp() < expires)
            return True

        guard()
        if action == "switch":
            s["change"] = self.routes.switch(
                s["original"], s["replacement"], s["revision"], guard
            )
            s["revision"] += 1
            return self.save(rev, s, "routed")
        require(self.host.release(deepcopy(s), deepcopy(detail)) is True)
        return self.active(rev, s)

    def probe(self, s):
        self.routes.confirmed(s["change"], s["replacement"], s["revision"])
        for check in ("old-fenced", "traffic", "application", "quarantine"):
            self.check(check, s)

    def verify(self, rev):
        s = self.read(rev)
        require(s["state"] == "routed")
        self.live(s)
        self.probe(s)
        s["probe"] = stamp()
        return self.save(rev, s, "ready")

    def active(self, rev, s):
        self.probe(s)
        self.check("single-writer", s)
        s["restoredAt"] = stamp()
        return self.save(rev, s, "active")

    def resolve(self, rev, action, evidence, expires, approvals, change=None):
        s = self.read(rev)
        require(
            token(evidence)
            and action in ("routed", "no-effect", "active", "still-held", "abandon")
        )
        self.check("stopped", s, evidence)
        detail = self.approve(rev, s, action, expires, approvals, evidence, change)
        detail.update(evidence=evidence, change=change)
        self.check("independent-outcome", s, detail)
        require(stamp() < expires)
        if action == "routed":
            self.routes.confirmed(change, s["replacement"], s["revision"] + 1)
            s.update(change=change, revision=s["revision"] + 1)
        elif action == "active":
            self.probe(s)
            self.check("single-writer", s)
            s["restoredAt"] = stamp()
        elif action == "still-held":
            self.live(s)
            action = "routed"
        else:
            self.routes.inspect(s["original"], s["revision"])
            action = "abandoned" if action == "abandon" else "staged"
        return self.save(rev, s, action, detail)

    def report(self, rev):
        s = self.read(rev)
        require(s["state"] == "active")
        self.probe(s)
        self.check("single-writer", s)
        return {
            "package": "@absolutejs/recovery",
            "kind": "recovery-cutover",
            "contract": 1,
            "scope": s["scope"],
            "operation": s["operation"],
            "revision": rev,
            "direction": s["direction"],
            "observedAt": stamp(),
            "incident": s["incident"],
            "backupAt": s["backupAt"],
            "restoredAt": s["restoredAt"],
            "recoveryMs": s["restoredAt"] - s["incident"],
            "backupAgeMs": s["incident"] - s["backupAt"],
            "comparison": s["comparison"],
            "singleWriter": True,
        }
