"""Offline adoption. Re-encrypt exact old signed receipts and ciphertext without changing originals."""

import io
import json

from archive_set import CHUNK, drill_set
from jobs import drill
from recovery import digest, encode, require
from vault import checksum


def reference(backup):
    return digest(encode(backup))


class Replay:
    def __init__(self, entries):
        self.entries = entries

    def get_bucket_versioning(self, **kwargs):
        return {"Status": "Enabled"}

    def get_object_lock_configuration(self, **kwargs):
        return {
            "ObjectLockConfiguration": {
                "ObjectLockEnabled": "Enabled",
                "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 30}},
            }
        }

    def get_object(self, **kwargs):
        path = self.entries.pop((kwargs["Key"], kwargs["VersionId"]))
        with path.open("rb") as f:
            import base64
            import hashlib

            sha = base64.b64encode(hashlib.file_digest(f, "sha256").digest()).decode()
        return {
            "Body": path.open("rb"),
            "ContentLength": path.stat().st_size,
            "ChecksumSHA256": sha,
            "VersionId": kwargs["VersionId"],
        }


def historical_drill(plan, target, writer, identity, signer, image=None):
    def run(client, backup):
        fn = drill_set if "archiveSet" in json.loads(backup["body"]) else drill
        return fn(plan, client, target, backup, writer, identity, signer, image)

    return run


def prepare_history(controller, job, backup, client, historical, recipients, writer):
    ref = reference(backup)
    rev, s = controller.begin(job, None, ref)
    entries = []

    class Capture:
        def __getattr__(self, name):
            return getattr(client, name)

        def get_object(self, **kwargs):
            nonlocal rev
            controller.require_access("historical", job)
            result = client.get_object(**kwargs)
            with result["Body"] as stream:
                require(0 < result["ContentLength"] <= 1024**3 + 16 * 1024**2)
                data = stream.read(result["ContentLength"] + 1)
            require(
                len(data) == result["ContentLength"]
                and checksum(data) == result["ChecksumSHA256"]
            )
            for i in range(0, len(data), CHUNK):
                rev = controller.stage(rev, s, data[i : i + CHUNK], recipients, writer)
            entries.append(
                [kwargs["Key"], kwargs["VersionId"], len(data), digest(data)]
            )
            return {**result, "Body": io.BytesIO(data)}

    proof = historical(Capture(), backup)
    require(
        entries
        and controller.verify(controller.scope, "historical", [ref, proof]) is True
    )
    rev = controller.stage(
        rev, s, encode({"backup": backup, "entries": entries}), recipients, writer
    )
    s.update(phase="ready", pin=ref, files=len(entries))
    controller.save(rev, s, "historical", proof)


def restore_history(meta, path, limit, recover, historical, ref):
    require(
        reference(meta["backup"]) == ref
        and sum(row[2] for row in meta["entries"]) <= limit
    )
    entries = {}
    for i, (k, v, n, h) in enumerate(meta["entries"]):
        p = path.with_suffix(f".{i}")
        with p.open("xb") as f:
            recover(f, n, h)
        require((k, v) not in entries)
        entries[k, v] = p
    require(entries and historical(Replay(entries), meta["backup"]) and not entries)
