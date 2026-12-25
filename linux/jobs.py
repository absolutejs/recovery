"""Run under a tenant-scoped worker. The host owns scheduling and durable receipt commits."""

import base64
import hashlib
import json
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from recovery import MAX, check_postgres, digest, encode, memory, pack, require, unpack
from vault import download, upload


def binding(plan):
    values = [
        plan[k]
        for k in (
            "tenant",
            "project",
            "environment",
            "target",
            "revision",
            "engine",
            "vault",
        )
    ]
    require(
        plan["engine"] in ("postgres", "mysql", "sqlite")
        and all(re.fullmatch("[a-zA-Z0-9._:/-]{1,180}", v) for v in values)
    )
    return digest(encode(values))


def receipt(signer, scope, kind, at, sha, **extra):
    body = encode(
        {"scope": scope, "contract": 1, "kind": kind, "at": at, "hash": sha, **extra}
    )
    return {
        "body": body.decode(),
        "signature": base64.b64encode(signer.sign(body)).decode(),
    }


def stamp():
    return time.time_ns() // 1000000


def check_target(plan, target):
    require(plan["vault"] == target["ExpectedBucketOwner"] + "/" + target["Bucket"])
    return binding(plan)


def capture(plan, s3, target, recipients, signer, snapshot, registered, read_file):
    """Hold the host's consistent snapshot / writer fence for this call."""
    scope = check_target(plan, target)
    at = stamp()
    inventory, dump = snapshot()
    require(0 < len(dump) <= MAX)
    parts = [dump]
    remaining = MAX - len(dump)
    files = []
    seen = set()
    for ref, size, sha in registered:
        require(
            isinstance(ref, str)
            and 0 < len(ref) <= 512
            and ref not in seen
            and len(files) < 10000
        )
        require(
            type(size) is int
            and 0 <= size <= remaining
            and re.fullmatch("[0-9a-f]{64}", sha)
        )
        seen.add(ref)
        data = bytes(read_file(ref, size))
        require(len(data) == size and digest(data) == sha)
        parts.append(data)
        files.append([ref, size, sha])
        remaining -= size
    blob = pack(
        {"inventory": inventory, "files": files}, parts, recipients, signer, scope, at
    )
    key, version = upload(s3, target, scope, blob)
    return receipt(
        signer,
        scope,
        "backup",
        at,
        digest(blob),
        key=key,
        version=version,
        bytes=len(blob),
        files=len(files),
    )


def drill(plan, s3, target, backup, verification, identity, signer, image=None):
    scope = check_target(plan, target)
    require(signer.public_key() != verification)
    body = backup["body"].encode()
    verification.verify(base64.b64decode(backup["signature"], validate=True), body)
    b = json.loads(body)
    require("archiveSet" not in b and "pin" not in b)
    require(b["contract"] == 1 and b["scope"] == scope and b["kind"] == "backup")
    blob = download(s3, target, scope, b["key"], b["version"])
    require(digest(blob) == b["hash"] and len(blob) == b["bytes"])
    expected, parts = unpack(
        blob, identity, verification, scope, earliest=b["at"], now=b["at"]
    )
    require(b["files"] == len(expected["files"]))
    for (_, size, sha), data in zip(expected["files"], parts[1:], strict=True):
        with memory(data) as restored:
            require(size == len(data) and digest(restored.read()) == sha)
    inv = expected["inventory"]
    if plan["engine"] == "postgres":
        check_postgres(inv, parts[0], image)
    elif plan["engine"] == "sqlite":
        with closing(sqlite3.connect(":memory:")) as db:
            db.execute("pragma trusted_schema=OFF")
            db.deserialize(parts[0])
            require(sqlite_inventory(db) == inv)
    else:
        from mysql8 import check_mysql

        check_mysql(inv, parts[0], image)
    now = stamp()
    require(now >= b["at"])
    return receipt(signer, scope, "drill", now, digest(body))


def sqlite_inventory(db):
    require(
        db.execute("pragma integrity_check").fetchall() == [("ok",)]
        and db.execute("pragma foreign_key_check").fetchone() is None
    )
    h = hashlib.sha256()
    for i, line in enumerate(db.iterdump()):
        if i:
            h.update(b"\n")
        h.update(line.encode())
    return h.hexdigest()


def sqlite(path):
    with (
        closing(
            sqlite3.connect(
                Path(path).resolve(strict=True).as_uri() + "?mode=ro", uri=True
            )
        ) as src,
        closing(sqlite3.connect(":memory:")) as dst,
    ):
        src.execute("pragma trusted_schema=OFF")
        dst.execute("pragma trusted_schema=OFF")
        require(
            src.execute("pragma page_count").fetchone()[0]
            * src.execute("pragma page_size").fetchone()[0]
            <= MAX
        )
        src.backup(dst)
        data = dst.serialize()
        # The independent backup has no WAL sidecars. Mark it as rollback-journal format.
        return sqlite_inventory(dst), data[:18] + b"\x01\x01" + data[20:]
