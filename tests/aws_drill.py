"""Offline provider contract drills. No credentials or network."""

from cloud import instance, provision, request
from jobs import stamp
from recovery import digest, encode


def denied(fn):
    try:
        fn()
    except (ValueError, FileExistsError):
        return
    raise AssertionError("allowed")


class AWS:
    claimed = False
    public = False
    resource = "db-" + "A" * 26

    def claim_provision(self, raw, h):
        if self.claimed:
            return False
        self.claimed = True
        return True

    def describe_db_subnet_groups(self, DBSubnetGroupName):
        return {
            "DBSubnetGroups": [
                {
                    "DBSubnetGroupName": DBSubnetGroupName,
                    "VpcId": c["vpc"],
                    "SubnetGroupStatus": "Complete",
                }
            ]
        }

    def create_db_instance(self, **kw):
        assert kw["ManageMasterUserPassword"] and "MasterUserPassword" not in kw
        self.row = {
            **kw,
            "DBInstanceArn": "arn:aws:rds:us-east-1:123456789012:db:" + c["instance"],
            "DbiResourceId": self.resource,
            "DBInstanceStatus": "available",
            "DBSubnetGroup": self.describe_db_subnet_groups(c["subnets"])[
                "DBSubnetGroups"
            ][0],
            "VpcSecurityGroups": [
                {"VpcSecurityGroupId": c["group"], "Status": "active"}
            ],
            "TagList": kw["Tags"],
            "Endpoint": {
                "Address": "db.fixture.us-east-1.rds.amazonaws.com",
                "Port": 5432 if kw["Engine"] == "postgres" else 3306,
            },
        }
        return {"DBInstance": self.row}

    def describe_db_instances(self, **kw):
        return {"DBInstances": [{**self.row, "PubliclyAccessible": self.public}]}


class DNS:
    sent = 0
    synced = False
    lose = True

    def list_resource_record_sets(self, **kw):
        return {
            "ResourceRecordSets": [
                r for r in self.rows if r["Name"] == kw["StartRecordName"]
            ]
        }

    def change_resource_record_sets(self, HostedZoneId, ChangeBatch):
        changes = ChangeBatch["Changes"]
        assert [x["Action"] for x in changes] == [
            "DELETE",
            "DELETE",
            "CREATE",
            "CREATE",
        ]
        assert [x["ResourceRecordSet"] for x in changes[:2]] == self.rows
        self.rows = [x["ResourceRecordSet"] for x in changes[2:]]
        self.sent += 1
        if self.lose:
            raise TimeoutError()
        return {"ChangeInfo": {"Id": "/change/C2", "Status": "PENDING"}}

    def get_change(self, Id):
        return {
            "ChangeInfo": {"Id": Id, "Status": "INSYNC" if self.synced else "PENDING"}
        }


def exercise(engine, version):
    global c
    aws = AWS()
    c = {
        "account": "123456789012",
        "region": "us-east-1",
        "scope": "a" * 64,
        "operation": "b" * 64,
        "engine": engine,
        "version": version,
        "instance": "recovery-12345678",
        "database": "testdb",
        "size": 100,
        "class": "db.m6i.large",
        "group": "sg-" + "1" * 17,
        "subnets": "recovery",
        "vpc": "vpc-" + "2" * 17,
        "kms": "arn:aws:kms:us-east-1:123456789012:key/01234567-0123-0123-0123-0123456789ab",
        "expires": stamp() + 300000,
    }
    approval = digest(encode([c, request(c)]))
    denied(lambda: provision(aws, {**c, "size": 200}, approval, aws))
    result = provision(aws, c, approval, aws)
    denied(lambda: provision(aws, c, approval, aws))
    assert instance(aws, c, result["resource"]) == aws.row["Endpoint"]["Address"]
    aws.public = True
    denied(lambda: instance(aws, c, result["resource"]))


if __name__ == "__main__":
    exercise("postgres", "18.2")
    exercise("mysql", "8.4.6")
    print("Pinned RDS provisioning and refusal checks passed")
