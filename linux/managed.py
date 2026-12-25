"""Daily capture, reviewed resume, independent verification and pin closure."""

import base64
import hashlib
import json
import re
import secrets
from copy import deepcopy
from datetime import UTC

from archive_set import CHUNK, MAX_PARTS, fingerprint
from jobs import check_target, receipt, stamp
from recovery import digest, encode, pack, require, unpack
from stream import file_hash, restore, scratch, snapshot
from vault import checksum, download, locked

DAY = 86400000


def key(scope, job, n):
    return f"backups/{scope}/{digest(encode([job, n]))[:48]}.age"


def proof(r, public, scope, kind):
    body = r["body"].encode()
    public.verify(base64.b64decode(r["signature"], validate=True), body)
    b = json.loads(body)
    require(
        b["scope"] == scope
        and b["contract"] == 1
        and b["kind"] == kind
        and 0 < b["at"] <= stamp()
    )
    return b


def locate(client, target, k, sha, at, expected=None):
    page = client.list_object_versions(**target, Prefix=k, MaxKeys=2)
    require(page["IsTruncated"] is False and not page.get("DeleteMarkers"))
    rows = page.get("Versions", [])
    if not rows:
        require(expected is None)
        return None
    require(len(rows) == 1 and rows[0]["Key"] == k and rows[0]["IsLatest"] is True)
    v = rows[0]["VersionId"]
    require(v and v != "null" and (expected is None or expected == v))
    args = {**target, "Key": k, "VersionId": v}
    meta = client.head_object(**args, ChecksumMode="ENABLED")
    require(
        meta["VersionId"] == v
        and meta["ChecksumSHA256"] == base64.b64encode(bytes.fromhex(sha)).decode()
    )
    r = client.get_object_retention(**args)["Retention"]
    until = r["RetainUntilDate"]
    require(
        until.tzinfo
        and r["Mode"] in ("GOVERNANCE", "COMPLIANCE")
        and int(until.astimezone(UTC).timestamp() * 1000) >= at + 30 * DAY
        and until.timestamp() * 1000 > stamp()
    )
    return v


def review_ok(review):
    require(
        all(
            isinstance(review.get(k), str) and 0 < len(review[k].strip()) <= 256
            for k in ("actor", "reason", "evidence")
        )
    )


class Controller:
    def __init__(
        self, plan, ledger, target, authorize, verify, writer_key, restore_key
    ):
        self.plan = deepcopy(plan)
        self.target = deepcopy(target)
        require(
            set(target) == {"Bucket", "ExpectedBucketOwner"}
            and writer_key != restore_key
        )
        self.scope = check_target(plan, target)
        self.store = ledger
        self.authorize = authorize
        self.verify = verify
        self.writer = writer_key
        self.reader = restore_key

    def require_access(self, action, job):
        require(self.authorize(self.scope, action, job) is True)

    def load(self, action):
        self.require_access(action, None)
        return self.store.read(self.scope)

    def save(self, rev, s, action, details=None, **kwargs):
        self.require_access(action, s.get("job"))
        self.store.commit(
            self.scope,
            rev,
            s,
            {"action": action, "job": s.get("job"), "details": details},
            **kwargs,
        )
        return rev + 1

    def enroll(self, inventory, review, interval=90):
        review_ok(review)
        require(
            type(interval) is int
            and 1 <= interval <= 90
            and len(inventory) == len(set(inventory))
            and all(re.fullmatch("[0-9a-f]{64}", h) for h in inventory)
        )
        require(
            self.verify(self.scope, "inventory", [inventory, review, interval]) is True
        )
        self.save(
            0,
            {
                "phase": "idle",
                "interval": interval,
                "legacy": list(inventory),
                "migrated": [],
                "done": {},
                "through": 0,
            },
            "enroll",
            [inventory, review],
        )

    def begin(self, job, due, legacy=None):
        rev, s = self.load("claim")
        require(
            s["phase"] == "idle"
            and re.fullmatch("[a-f0-9]{64}", job)
            and job not in s["done"]
        )
        if legacy:
            require(legacy in s["legacy"] and legacy not in s["migrated"])
        else:
            require(
                set(s["legacy"]) == set(s["migrated"])
                and type(due) is int
                and s["through"] < due <= stamp()
            )
            s["through"] = due
        s.update(
            job=job,
            legacyId=legacy,
            phase="preparing",
            at=stamp(),
            count=0,
            cursor=0,
            bytes=0,
            pin=None,
            root=False,
            nonce=secrets.token_hex(24),
        )
        return self.save(rev, s, "claim", [due, legacy]), s

    def stage(self, rev, s, data, recipients, writer, root=False):
        require(
            writer.public_key() == self.writer
            and 0 < len(data) <= CHUNK
            and s["count"] < MAX_PARTS + 2
        )
        i = s["count"]
        sealed = pack(
            {"files": []},
            [data],
            recipients,
            writer,
            [self.scope, s["nonce"], i],
            s["at"],
        )
        s["count"] += 1
        s["bytes"] += len(sealed)
        if root:
            s["root"] = True
        return self.save(rev, s, "stage", i, stage=(s["job"], i, sealed))

    def prepare(
        self, job, due, fence, pin, source, read_chunks, recipients, writer, workspace
    ):
        rev, s = self.begin(job, due)
        with scratch(*workspace) as path:
            with fence() as guard:
                self.require_access("pin", job)
                require(self.verify(self.scope, "fence", guard) is True)
                inv = deepcopy(pin(job))
                require(inv["pin"] == job)
                s["pin"] = fingerprint(self.plan, inv)
                self.require_access("snapshot", job)
                db = snapshot(self.plan["engine"], source, path, workspace[1])
                require(self.verify(self.scope, "fence", guard) is True)
                rev = self.save(rev, s, "snapshot", s["pin"])
            size = path.stat().st_size
            require(0 < size <= workspace[1])
            with path.open("rb") as stream:
                while part := stream.read(CHUNK):
                    rev = self.stage(rev, s, part, recipients, writer)
            meta = {"db": db, "size": size, "sha": file_hash(path), "inventory": inv}
            for f in inv["files"]:
                self.require_access("backup", job)
                h = hashlib.sha256()
                total = 0
                for part in read_chunks(f["key"], f["version"], job):
                    total += len(part)
                    require(total <= f["size"])
                    h.update(part)
                    rev = self.stage(rev, s, part, recipients, writer)
                require(total == f["size"] and h.hexdigest() == f["sha256"])
            s["files"] = len(inv["files"])
            rev = self.stage(rev, s, encode(meta), recipients, writer)
            s["phase"] = "ready"
            self.save(rev, s, "ready")

    def resume(self, job, expected, review, abandon=False):
        review_ok(review)
        rev, s = self.load("review")
        require(
            rev == expected
            and s["job"] == job
            and s["phase"]
            in ("sending", "preparing", "restoring", "releasing", "exercising")
        )
        require(
            self.verify(self.scope, "stopped", [job, rev, s["phase"], review]) is True
        )
        decision = "abandon" if abandon else "resume"
        require(
            self.verify(self.scope, decision, [job, rev, s["phase"], review]) is True
        )
        if abandon:
            require(
                s["phase"] in ("preparing", "sending")
                and self.verify(
                    self.scope, "pinClosedOrAbsent", [job, s["pin"], review]
                )
                is True
            )
            s["phase"] = "idle"
            s["done"][job] = "abandoned"
            s["failed"] = True
        else:
            require(s["phase"] != "preparing")
            s["phase"] = {
                "sending": "ready",
                "restoring": "uploaded",
                "releasing": "verified",
                "exercising": "idle",
            }[s["phase"]]
        self.save(rev, s, decision, review, erase=job if abandon else None)

    def publish(self, job, writer_client, reconciler, recipients, writer):
        rev, s = self.load("publish")
        require(
            s["job"] == job
            and s["phase"] == "ready"
            and self.writer == writer.public_key()
        )
        require(writer_client is not reconciler)
        locked(writer_client, self.target)
        require(not s["legacyId"] or s["pin"] == s["legacyId"])
        s["phase"] = "sending"
        rev = self.save(rev, s, "sending")
        refs = []
        for i in range(s["count"] + 1):
            if i == s["count"]:
                if s["root"]:
                    break
                rev = self.stage(rev, s, encode(refs), recipients, writer, True)
            self.require_access("reconcile", job)
            data, version = self.store.part(self.scope, job, i)
            k = key(self.scope, job, i)
            sha = digest(data)
            found = locate(reconciler, self.target, k, sha, s["at"], version)
            if found is None:
                require(i == s["cursor"])
                self.require_access("send", job)
                require(self.store.read(self.scope)[0] == rev)
                result = writer_client.put_object(
                    **self.target,
                    Key=k,
                    Body=data,
                    IfNoneMatch="*",
                    ServerSideEncryption="AES256",
                    ChecksumSHA256=checksum(data),
                )
                require(
                    result["ChecksumSHA256"] == checksum(data) and result["VersionId"]
                )
                found = locate(
                    reconciler, self.target, k, sha, s["at"], result["VersionId"]
                )
            if version is None:
                require(i == s["cursor"])
                s["cursor"] += 1
                rev = self.save(rev, s, "accepted", i, accept=(job, i, found))
            refs.append([k, found, len(data), sha])
        require(s["root"] and s["cursor"] == s["count"])
        k, v, _, sha = refs[-1]
        backup = receipt(
            writer,
            self.scope,
            "backup",
            s["at"],
            sha,
            key=k,
            version=v,
            bytes=s["bytes"],
            files=s["files"],
            archiveSet=s["nonce"],
            pin=s["pin"],
            job=job,
            segments=len(refs),
            rootBytes=refs[-1][2],
            inventoryHash=digest(encode(refs)),
            legacy=s["legacyId"],
        )
        retained = [r for r in s.get("retained", []) if r["until"] > stamp()]
        if s.get("backup"):
            retained.append(
                {
                    "backup": s["backup"],
                    "refs": s["refs"],
                    "until": json.loads(s["backup"]["body"])["at"] + 30 * DAY,
                }
            )
        s.update(phase="uploaded", backup=backup, refs=refs, retained=retained)
        self.save(rev, s, "uploaded", backup, erase=job)
        return backup

    def verify_versions(self, s, reconciler):
        b = proof(s["backup"], self.writer, self.scope, "backup")
        require(
            len(s["refs"]) == b["segments"]
            and s["refs"][-1] == [b["key"], b["version"], b["rootBytes"], b["hash"]]
        )
        require(digest(encode(s["refs"])) == b["inventoryHash"])
        from concurrent.futures import ThreadPoolExecutor

        def check_one(row):
            k, v, _, sha = row
            self.require_access("retention", b["job"])
            locate(reconciler, self.target, k, sha, b["at"], v)

        with ThreadPoolExecutor(max_workers=8) as pool:
            for _ in pool.map(check_one, s["refs"]):
                pass

    def drill(
        self,
        job,
        client,
        identity,
        signer,
        workspace,
        capacity,
        image=None,
        weekly=False,
        stage=None,
        historical=None,
    ):
        rev, s = self.load("exercise" if weekly else "restore")
        require(
            s["phase"] == ("idle" if weekly else "uploaded")
            and signer.public_key() == self.reader
        )
        if weekly:
            require(
                job not in s["done"]
                and re.fullmatch("[0-9a-f]{64}", job)
                and s.get("drill")
                and not s.get("failed")
            )
            s["job"] = job
        else:
            require(job == s["job"])
        if weekly:
            s["exercisePending"] = True
        s["phase"] = "exercising" if weekly else "restoring"
        rev = self.save(rev, s, s["phase"])
        self.check_archive(
            s["backup"],
            client,
            identity,
            workspace,
            capacity,
            image,
            stage,
            historical,
            s["refs"],
        )
        b = proof(s["backup"], self.writer, self.scope, "backup")
        require(b["at"] <= stamp())
        kind = "exercise" if weekly else "drill"
        result = receipt(
            signer,
            self.scope,
            kind,
            stamp(),
            digest(s["backup"]["body"].encode()),
            archiveSet=b["archiveSet"],
            pin=b["pin"],
            job=job,
        )
        if weekly:
            s["exercisePending"] = False
            s["exercise"] = result
            s["exercised"] = s["backup"]
            s["phase"] = "idle"
            s["done"][job] = "complete"
        elif b["legacy"]:
            s["migrated"].append(b["legacy"])
            s["phase"] = "idle"
            s["done"][job] = "complete"
        else:
            s["drill"] = result
            s["phase"] = "verified"
        self.save(rev, s, kind, result)
        return result

    def check_archive(
        self,
        backup,
        client,
        identity,
        workspace,
        capacity,
        image=None,
        stage=None,
        historical=None,
        expected=None,
        replacement=None,
    ):
        """Read-only isolated restore from an independent signed receipt, even after loss of the ledger."""
        b = proof(backup, self.writer, self.scope, "backup")
        if replacement is not None:
            require(not b["legacy"] and stage is None)
            replacement.begin()
        job = b["job"]
        self.require_access("archive", job)
        require(2 <= b["segments"] <= MAX_PARTS + 2)

        def load(i, ref):
            self.require_access("read", job)
            k, v, n, sha = ref
            require(k == key(self.scope, b["job"], i))
            raw = download(client, self.target, self.scope, k, v, limit=CHUNK * 2)
            require(len(raw) == n and digest(raw) == sha)
            _, parts = unpack(
                raw,
                identity,
                self.writer,
                [self.scope, b["archiveSet"], i],
                earliest=b["at"],
                now=b["at"],
            )
            require(len(parts) == 1 and 0 < len(parts[0]) <= CHUNK)
            return parts[0]

        root = [b["key"], b["version"], b["rootBytes"], b["hash"]]
        refs = json.loads(load(b["segments"] - 1, root))
        require(
            (expected is None or refs + [root] == expected)
            and digest(encode(refs + [root])) == b["inventoryHash"]
            and len(refs) + 1 == b["segments"]
            and sum(x[2] for x in refs + [root]) == b["bytes"]
        )
        meta = json.loads(load(len(refs) - 1, refs.pop()))
        pos = 0

        def recover(stream, size, sha):
            nonlocal pos
            h = hashlib.sha256()
            while size:
                data = load(pos, refs[pos])
                require(len(data) <= size)
                pos += 1
                stream.write(data)
                size -= len(data)
                h.update(data)
            require(h.hexdigest() == sha)

        with scratch(*workspace) as path:
            if b["legacy"]:
                from migration import restore_history

                restore_history(
                    meta, path, workspace[1], recover, historical, b["legacy"]
                )
            else:
                inv = meta["inventory"]
                require(
                    fingerprint(self.plan, inv) == b["pin"]
                    and inv["pin"] == b["job"]
                    and len(inv["files"]) == b["files"]
                )
                require(0 < meta["size"] <= workspace[1])
                with path.open("xb") as f:
                    recover(f, meta["size"], meta["sha"])
                require(file_hash(path) == meta["sha"])
                restore(self.plan["engine"], meta["db"], path, image, capacity)
                if replacement is not None:
                    self.require_access("stage", job)
                    replacement.load(self.plan["engine"], path, meta["db"], meta["sha"])
                path.unlink()
                for f in inv["files"]:
                    require(f["size"] <= workspace[1])
                    with path.open("xb") as out:
                        recover(out, f["size"], f["sha256"])
                    require(file_hash(path) == f["sha256"])
                    if replacement is not None:
                        self.require_access("stage", job)
                        replacement.file(f, path)
                    if stage:
                        require(stage(f["version"], path) == f["sha256"])
                    path.unlink()
        require(pos == len(refs))
        if replacement is not None:
            return replacement.finish()

    def close(self, job, reconciler, release):
        rev, s = self.load("close")
        require(s["phase"] == "verified" and s["job"] == job)
        self.verify_versions(s, reconciler)
        b = proof(s["backup"], self.writer, self.scope, "backup")
        d = proof(s["drill"], self.reader, self.scope, "drill")
        require(
            d["hash"] == digest(s["backup"]["body"].encode())
            and b["pin"] == s["pin"] == d["pin"]
            and job == b["job"] == d["job"]
            and b["archiveSet"] == d["archiveSet"]
            and b["at"] <= d["at"]
        )
        s["phase"] = "releasing"
        rev = self.save(rev, s, "releasing")
        self.require_access("release", job)
        require(
            release(job, b["pin"], deepcopy(s["backup"]), deepcopy(s["drill"])) is True
        )
        s["done"][job] = "complete"
        s.update(phase="idle", failed=False)
        self.save(rev, s, "closed", job)

    def attest(self, at, review):
        review_ok(review)
        rev, s = self.load("attest")
        require(s["phase"] == "idle" and s.get("drill") and not s.get("failed"))
        require(
            type(at) is int
            and s.get("offlineAt", 0) < at <= stamp()
            and at >= json.loads(s["backup"]["body"])["at"]
        )
        detail = [at, s["backup"], review]
        require(self.verify(self.scope, "offline", detail) is True)
        s["offlineAt"] = at
        self.save(rev, s, "attest", detail)

    def lookup(self, job):
        _, s = self.load("lookup")
        return "complete" if s.get("done", {}).get(job) == "complete" else "unknown"

    def evidence(self, reconciler):
        rev, s = self.load("inspect")
        require(
            s["phase"] == "idle"
            and not s.get("failed")
            and not s.get("exercisePending")
            and set(s["legacy"]) == set(s["migrated"])
        )
        now = stamp()
        locked(reconciler, self.target)
        self.verify_versions(s, reconciler)
        for old in s.get("retained", []):
            if old["until"] > now:
                self.verify_versions(old, reconciler)
        require(self.store.read(self.scope)[0] == rev and stamp() - now < 60000)
        return {
            "scope": self.scope,
            "revision": rev,
            "backup": s["backup"],
            "drill": s["drill"],
            "exercise": s["exercise"],
            "exercised": s["exercised"],
            "offlineAt": s["offlineAt"],
            "offlineDue": s["offlineAt"] + s["interval"] * DAY,
            "retentionAt": now,
        }


def heartbeat(cloudwatch, bucket, role, roster, reports):
    """Emit one aggregate heartbeat per bucket and role from the authoritative roster."""
    require(role in ("backup", "restore") and bucket)
    now = stamp()
    ok = (
        bool(roster)
        and len(set(roster)) == len(roster)
        and sorted(roster) == sorted(reports)
    )
    warning = False
    for scope, r in reports.items():
        ok = (
            ok
            and r.get("scope") == scope
            and r.get("healthy") is True
            and 0 <= now - r.get("observedAt", 0) < 60000
            and now < r.get("expiresAt", 0)
        )
        warning = warning or r.get("offlineDue", 0) <= now + 7 * DAY
    cloudwatch.put_metric_data(
        Namespace="AbsoluteJS/Recovery",
        MetricData=[
            {
                "MetricName": name,
                "Value": int(value),
                "Dimensions": [
                    {"Name": "Job", "Value": role},
                    {"Name": "Bucket", "Value": bucket},
                ],
            }
            for name, value in [("Healthy", ok), ("Failed", not ok or warning)]
        ],
    )
    return ok
