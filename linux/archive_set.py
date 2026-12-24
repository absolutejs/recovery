"""Encrypted streaming file sets linked to an independently restorable database."""

import base64
import hashlib
import json
import re
import secrets

from jobs import capture, check_target, drill, receipt, stamp
from recovery import HEADER, digest, encode, memory, pack, require, unpack
from vault import download, upload

CHUNK = 8 * 1024 * 1024
MAX_PARTS = 16384


def fingerprint(plan, inventory):
    files = inventory["files"]
    require(len(files) <= 10000 and len({f["key"] for f in files}) == len(files))
    rows = []
    for f in files:
        require(
            isinstance(f["key"], str)
            and 0 < len(f["key"]) <= 512
            and isinstance(f["version"], str)
            and len(f["version"]) <= 128
            and type(f["revision"]) is int
            and 0 < f["revision"] < 2**53
            and type(f["size"]) is int
            and 0 <= f["size"] <= 64 * 1024**3
            and re.fullmatch("[a-f0-9]{64}", f["sha256"])
        )
        rows.append([f[k] for k in ["key", "version", "revision", "size", "sha256"]])
    value = [
        plan["tenant"],
        plan["project"],
        plan["environment"],
        inventory["pin"],
        rows,
    ]
    result = digest(
        json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()
    )
    require(result == inventory["digest"])
    return result


def capture_set(plan, s3, target, recipients, writer, snapshot, inventory, read_chunks):
    scope = check_target(plan, target)
    inventory = json.loads(encode(inventory))
    pin = fingerprint(plan, inventory)
    at = stamp()
    nonce = secrets.token_hex(24)
    db = capture(plan, s3, target, recipients, writer, snapshot, [], None)
    rows = []
    total = json.loads(db["body"])["bytes"]

    def store(data, position):
        sealed = pack(
            {"files": []}, [data], recipients, writer, [scope, nonce, position], at
        )
        key, version = upload(s3, target, scope, sealed)
        return [key, version, len(sealed), digest(sealed)]

    for f in inventory["files"]:
        h = hashlib.sha256()
        n = 0
        for data in read_chunks(f["key"], f["version"], inventory["pin"]):
            require(
                isinstance(data, bytes)
                and 0 < len(data) <= CHUNK
                and len(rows) < MAX_PARTS
            )
            n += len(data)
            require(n <= f["size"])
            h.update(data)
            part = store(data, len(rows))
            total += part[2]
            rows.append(part)
        require(n == f["size"] and h.hexdigest() == f["sha256"])
    index = encode({"db": db, "inventory": inventory, "parts": rows})
    require(len(index) <= HEADER)
    key, version, size, sha = store(index, "index")
    return receipt(
        writer,
        scope,
        "backup",
        at,
        sha,
        key=key,
        version=version,
        bytes=total + size,
        files=len(inventory["files"]),
        archiveSet=nonce,
        pin=pin,
    )


def drill_set(
    plan, s3, target, backup, verification, identity, signer, image=None, stage=None
):
    """stage receives only verified segments in an isolated, unpublished staging area."""
    scope = check_target(plan, target)
    require(signer.public_key() != verification)
    body = backup["body"].encode()
    verification.verify(base64.b64decode(backup["signature"], validate=True), body)
    b = json.loads(body)
    require(
        b["contract"] == 1
        and b["kind"] == "backup"
        and b["scope"] == scope
        and 0 < b["at"] <= stamp()
    )

    def load(key, version, size, sha, position):
        sealed = download(s3, target, scope, key, version, limit=CHUNK * 2)
        require((size is None or size == len(sealed)) and digest(sealed) == sha)
        _, parts = unpack(
            sealed,
            identity,
            verification,
            [scope, b["archiveSet"], position],
            earliest=b["at"],
            now=b["at"],
        )
        require(len(parts) == 1 and len(parts[0]) <= CHUNK)
        return parts[0], len(sealed)

    raw, total = load(b["key"], b["version"], None, b["hash"], "index")
    index = json.loads(raw)
    inv = index["inventory"]
    require(
        fingerprint(plan, inv) == b["pin"]
        and len(inv["files"]) == b["files"]
        and len(index["parts"]) <= MAX_PARTS
    )
    drill(plan, s3, target, index["db"], verification, identity, signer, image)
    total += json.loads(index["db"]["body"])["bytes"]
    pos = 0
    for f in inv["files"]:
        h = hashlib.sha256()
        n = 0
        if f["size"] == 0 and stage is not None:
            require(stage(f["version"], 0, b"") == digest(b""))
        while n < f["size"]:
            chunk, size = load(*index["parts"][pos], pos)
            require(0 < len(chunk) <= f["size"] - n)
            if stage is None:
                with memory(chunk) as fd:
                    require(digest(fd.read()) == digest(chunk))
            else:
                require(stage(f["version"], n, chunk) == digest(chunk))
            h.update(chunk)
            total += size
            n += len(chunk)
            pos += 1
        require(h.hexdigest() == f["sha256"])
    require(pos == len(index["parts"]) and total == b["bytes"])
    return receipt(
        signer,
        scope,
        "drill",
        stamp(),
        digest(body),
        pin=b["pin"],
        archiveSet=b["archiveSet"],
    )
