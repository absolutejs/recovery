"""Offline operator tool. Generates automated identities only. No private output."""

import argparse
import json
import re
import secrets
import sys
from pathlib import Path

import boto3
from botocore.config import Config
from broker import ROLES
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from recovery import encode, require, run

ONE = Config(
    retries={"total_max_attempts": 1},
    connect_timeout=5,
    read_timeout=15,
    ignore_configured_endpoint_urls=True,
)


def new_key():
    return Ed25519PrivateKey.generate().private_bytes_raw().hex()


def public(secret):
    return (
        Ed25519PrivateKey.from_private_bytes(bytes.fromhex(secret))
        .public_key()
        .public_bytes_raw()
        .hex()
    )


def generate(client, prefix, emergency):
    require(
        re.fullmatch("[a-zA-Z0-9-]{3,50}", prefix)
        and re.fullmatch("age1[a-z0-9]{58}", emergency)
    )
    run(["age", "-r", emergency], data=b"probe")
    identity = run(["age-keygen"])
    recipient = run(["age-keygen", "-y"], data=identity).decode().strip()
    require(recipient != emergency)
    result = {"recipients": [recipient, emergency], "secrets": {}, "public": {}}
    for role in (*ROLES, "control"):
        secret = {"role": role, "transport": new_key()}
        result["public"][role] = public(secret["transport"])
        if role in ("backup", "restore"):
            secret["signing"] = new_key()
            result["public"][role + "Signing"] = public(secret["signing"])
        if role == "restore":
            secret["identity"] = identity.decode()
        version = secrets.token_hex(32)
        name = prefix + "/" + role
        response = client.create_secret(
            Name=name, ClientRequestToken=version, SecretString=encode(secret).decode()
        )
        require(response["VersionId"] == version and response["Name"] == name)
        result["secrets"][role] = {"arn": response["ARN"], "version": version}
    return result


def read_secret(client, config, role):
    ref = config["secrets"][role]
    data = client.get_secret_value(SecretId=ref["arn"], VersionId=ref["version"])
    require(data["ARN"] == ref["arn"] and data["VersionId"] == ref["version"])
    payload = json.loads(data["SecretString"])
    require(
        payload["role"] == role
        and public(payload["transport"]) == config["public"][role]
    )
    if role in ("backup", "restore"):
        require(public(payload["signing"]) == config["public"][role + "Signing"])
    if role == "restore":
        require(
            run(["age-keygen", "-y"], data=payload["identity"].encode())
            .decode()
            .strip()
            == config["recipients"][0]
        )
    return payload


def main():
    parser = argparse.ArgumentParser()
    for name in ("account", "region", "prefix", "recipient", "output", "approval"):
        parser.add_argument("--" + name, required=True)
    a = parser.parse_args()
    require(
        re.fullmatch("[0-9]{12}", a.account)
        and re.fullmatch("[a-z]{2}-[a-z]+-[0-9]", a.region)
    )
    require(a.approval == f"CREATE/{a.account}/{a.region}/{a.prefix}")
    session = boto3.Session(region_name=a.region)
    require(
        session.client("sts", config=ONE).get_caller_identity()["Account"] == a.account
    )
    with Path(a.output).open("x") as f:
        result = generate(
            session.client("secretsmanager", config=ONE), a.prefix, a.recipient
        )
        json.dump(result, f, indent=2)


if __name__ == "__main__":
    try:
        main()
    except Exception:  # noqa: BLE001
        sys.exit(
            "Provisioning incomplete. Inventory the approved prefix before proceeding."
        )
