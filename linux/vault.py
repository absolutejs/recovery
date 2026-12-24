"""Timer entry point. There is deliberately no production restore destination."""

import base64
import contextlib
import secrets

from recovery import HEADER, MAX, digest, require


def checksum(blob):
    return base64.b64encode(bytes.fromhex(digest(blob))).decode()


def locked(s3, target):
    require(s3.get_bucket_versioning(**target).get("Status") == "Enabled")
    lock = s3.get_object_lock_configuration(**target)["ObjectLockConfiguration"]
    require(
        lock["ObjectLockEnabled"] == "Enabled"
        and lock["Rule"]["DefaultRetention"] == {"Mode": "GOVERNANCE", "Days": 30}
    )


def upload(s3, target, scope, blob):
    locked(s3, target)
    key = "backups/" + scope + "/" + secrets.token_hex(24) + ".age"
    sha = checksum(blob)
    result = s3.put_object(
        **target,
        Key=key,
        Body=blob,
        IfNoneMatch="*",
        ServerSideEncryption="AES256",
        ChecksumSHA256=sha,
    )
    require(
        result.get("VersionId") not in (None, "", "null")
        and result.get("ChecksumSHA256") == sha
    )
    return key, result["VersionId"]


def download(s3, target, scope, key, version):
    locked(s3, target)
    require(key.startswith("backups/" + scope + "/") and version and version != "null")
    result = s3.get_object(
        **target,
        Key=key,
        VersionId=version,
        ChecksumMode="ENABLED",
    )
    with contextlib.closing(result["Body"]) as stream:
        require(
            result["VersionId"] == version
            and result["ContentLength"] <= MAX + 2 * HEADER
        )
        blob = stream.read(result["ContentLength"] + 1)
    require(
        0 < len(blob) == result["ContentLength"]
        and checksum(blob) == result["ChecksumSHA256"]
    )
    return blob
