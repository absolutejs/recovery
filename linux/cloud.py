"""Operator-only AWS integration. No automatic provisioning, retry or DNS polling."""

import argparse
import json
import re
import sys
from pathlib import Path

import boto3
from jobs import stamp
from keys import ONE
from recovery import digest, encode, require


def token(x):
    return isinstance(x, str) and bool(re.fullmatch("[0-9a-f]{64}", x))


def check_name(x):
    require(
        isinstance(x, str)
        and len(x) <= 251
        and re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\.", x)
    )


class Routes:
    """Simple CNAME plus an existing monotone TXT record. Use exclusive delegation."""

    def __init__(self, client, zone, name, ttl):
        check_name(name)
        require(
            re.fullmatch("Z[A-Z0-9]{5,32}", zone)
            and type(ttl) is int
            and 1 <= ttl <= 300
            and len(name) <= 240
        )
        self.client, self.zone, self.name, self.ttl = client, zone, name, ttl

    def records(self, value, revision):
        check_name(value)
        require(value != self.name and type(revision) is int and 0 < revision < 2**53)
        return [
            {"Name": n, "Type": t, "TTL": self.ttl, "ResourceRecords": [{"Value": v}]}
            for n, t, v in [
                (self.name, "CNAME", value),
                ("_recovery." + self.name, "TXT", f'"{revision}"'),
            ]
        ]

    def inspect(self, value, revision):
        for wanted in self.records(value, revision):
            result = self.client.list_resource_record_sets(
                HostedZoneId=self.zone,
                StartRecordName=wanted["Name"],
                StartRecordType=wanted["Type"],
                MaxItems="1",
            )
            require(result["ResourceRecordSets"] == [wanted])
        return True

    def switch(self, old, new, revision, guard):
        require(new != old)
        self.inspect(old, revision)
        changes = [
            {"Action": op, "ResourceRecordSet": r}
            for op, rows in [
                ("DELETE", self.records(old, revision)),
                ("CREATE", self.records(new, revision + 1)),
            ]
            for r in rows
        ]
        require(guard() is True)
        info = self.client.change_resource_record_sets(
            HostedZoneId=self.zone, ChangeBatch={"Changes": changes}
        )["ChangeInfo"]
        require(
            info["Status"] in ("PENDING", "INSYNC")
            and re.fullmatch("/change/[A-Z0-9]+", info["Id"])
        )
        return info["Id"]

    def confirmed(self, change, new, revision):
        require(re.fullmatch("/change/[A-Z0-9]+", change))
        info = self.client.get_change(Id=change)["ChangeInfo"]
        require(info["Id"] == change and info["Status"] == "INSYNC")
        return self.inspect(new, revision)


def request(config):
    c = config
    require(
        set(c)
        == {
            "account",
            "region",
            "scope",
            "operation",
            "engine",
            "version",
            "instance",
            "database",
            "size",
            "class",
            "group",
            "subnets",
            "vpc",
            "kms",
            "expires",
        }
    )
    require(
        token(c["scope"])
        and token(c["operation"])
        and re.fullmatch("[0-9]{12}", c["account"])
        and re.fullmatch("[a-z]{2}-[a-z]+-[0-9]", c["region"])
    )
    require(
        c["engine"] in ("mysql", "postgres")
        and re.fullmatch(
            r"8\.[0-9]+\.[0-9]+" if c["engine"] == "mysql" else r"18\.[0-9]+",
            c["version"],
        )
    )
    require(
        re.fullmatch("recovery-[a-z0-9]{8,48}", c["instance"])
        and re.fullmatch("[a-z][a-z0-9]{0,61}", c["database"])
    )
    require(
        type(c["size"]) is int
        and 20 <= c["size"] <= 4096
        and re.fullmatch(r"db\.[mr][67][gi]\.(?:large|xlarge|[24]xlarge)", c["class"])
    )
    require(
        re.fullmatch("sg-[a-f0-9]{17}", c["group"])
        and re.fullmatch("vpc-[a-f0-9]{17}", c["vpc"])
        and re.fullmatch("[a-z][a-z0-9-]{2,62}", c["subnets"])
    )
    require(
        re.fullmatch(
            f"arn:aws:kms:{c['region']}:{c['account']}:key/[a-f0-9-]{{36}}", c["kms"]
        )
        and type(c["expires"]) is int
    )
    return {
        "DBInstanceIdentifier": c["instance"],
        "Engine": c["engine"],
        "EngineVersion": c["version"],
        "DBName": c["database"],
        "MasterUsername": "recoveryadmin",
        "ManageMasterUserPassword": True,
        "MasterUserSecretKmsKeyId": c["kms"],
        "AllocatedStorage": c["size"],
        "DBInstanceClass": c["class"],
        "StorageType": "gp3",
        "StorageEncrypted": True,
        "KmsKeyId": c["kms"],
        "PubliclyAccessible": False,
        "DeletionProtection": True,
        "AutoMinorVersionUpgrade": False,
        "BackupRetentionPeriod": 7,
        "DBSubnetGroupName": c["subnets"],
        "VpcSecurityGroupIds": [c["group"]],
        "Tags": [
            {"Key": "RecoveryOperation", "Value": c["operation"]},
            {"Key": "RecoveryScope", "Value": c["scope"]},
        ],
    }


def instance(client, c, resource):
    wanted = request(c)
    require(re.fullmatch("db-[A-Z0-9]{20,40}", resource))
    (row,) = client.describe_db_instances(DBInstanceIdentifier=c["instance"])[
        "DBInstances"
    ]
    require(
        row["DBInstanceArn"]
        == f"arn:aws:rds:{c['region']}:{c['account']}:db:{c['instance']}"
        and row["DbiResourceId"] == resource
        and row["DBInstanceStatus"] == "available"
        and not row.get("PendingModifiedValues")
    )
    require(
        all(
            row[k] == wanted[k]
            for k in (
                "DBInstanceIdentifier",
                "DBName",
                "Engine",
                "EngineVersion",
                "KmsKeyId",
                "DBInstanceClass",
                "AllocatedStorage",
            )
        )
        and row["StorageEncrypted"] is True
        and row["PubliclyAccessible"] is False
        and row["DeletionProtection"] is True
    )
    require(
        row["DBSubnetGroup"]["VpcId"] == c["vpc"]
        and row["DBSubnetGroup"]["DBSubnetGroupName"] == c["subnets"]
        and row["VpcSecurityGroups"]
        == [{"VpcSecurityGroupId": c["group"], "Status": "active"}]
    )
    require(all(t in row["TagList"] for t in wanted["Tags"]))
    endpoint = row["Endpoint"]
    check_name(endpoint["Address"] + ".")
    require(
        endpoint["Address"].endswith("." + c["region"] + ".rds.amazonaws.com")
        and endpoint["Port"] == (5432 if c["engine"] == "postgres" else 3306)
    )
    return endpoint["Address"]


def provision(client, c, approval, host):
    body = request(c)
    exact = digest(encode([c, body]))
    require(exact == approval and 0 < c["expires"] - stamp() <= 900000)
    (network,) = client.describe_db_subnet_groups(DBSubnetGroupName=c["subnets"])[
        "DBSubnetGroups"
    ]
    require(
        network["VpcId"] == c["vpc"]
        and network["SubnetGroupStatus"] == "Complete"
        and network["DBSubnetGroupName"] == c["subnets"]
    )
    require(host.claim_provision(encode(c), exact) is True and stamp() < c["expires"])
    row = client.create_db_instance(**body)["DBInstance"]
    require(
        row["DBInstanceIdentifier"] == c["instance"]
        and row["PubliclyAccessible"] is False
        and row["StorageEncrypted"] is True
    )
    return {"approval": exact, "resource": row["DbiResourceId"]}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("config")
    p.add_argument("--create")
    a = p.parse_args()
    c = json.loads(Path(a.config).read_bytes())
    body = request(c)
    if not a.create:
        print(json.dumps({"request": body, "approval": digest(encode([c, body]))}))
        return
    import recovery_operator

    session = boto3.Session(region_name=c["region"])
    require(
        session.client("sts", config=ONE).get_caller_identity()["Account"]
        == c["account"]
    )
    print(
        json.dumps(
            provision(session.client("rds", config=ONE), c, a.create, recovery_operator)
        )
    )


if __name__ == "__main__":
    try:
        main()
    except Exception:  # noqa: BLE001
        sys.exit(
            "Provisioning blocked or uncertain. Inspect the claimed operation before taking further action."
        )
