"""CloudFormation review and activation. The host owns durable approvals and a fail-closed drain."""

import argparse
import json
import re
import secrets
import sys
from copy import deepcopy
from pathlib import Path

import boto3
from fleet import LABELS, template, validate
from jobs import stamp
from keys import ONE
from recovery import digest, encode, require


class Operator:
    def __init__(self, config, session, host):
        self.c = c = deepcopy(config)
        self.fleet = validate(c)
        self.host = host
        require(session.region_name == c["region"])

        def client(service):
            return session.client(service, config=ONE)

        require(client("sts").get_caller_identity()["Account"] == c["account"])
        self.cf = client("cloudformation")
        self.ec2 = client("ec2")
        self.sns = client("sns")
        self.cw = client("cloudwatch")
        self.stack = c["stack"]
        self.body = template(c)

    def preflight(self):
        c = self.c
        for role, pin in c["images"].items():
            (image,) = self.ec2.describe_images(
                ImageIds=[pin["id"]], Owners=[pin["owner"]]
            )["Images"]
            require(
                image["ImageId"] == pin["id"]
                and image["OwnerId"] == pin["owner"]
                and image["State"] == "available"
                and image["RootDeviceName"] == pin["root"]
                and image["Architecture"] == "x86_64"
                and image["RootDeviceType"] == "ebs"
            )
            require(
                len(image["BlockDeviceMappings"]) == 1
                and self.host.verify("image", self.fleet, [role, image]) is True
            )
        (prefix,) = self.ec2.describe_prefix_lists(PrefixListIds=[c["prefixList"]])[
            "PrefixLists"
        ]
        require(prefix["PrefixListName"] == "com.amazonaws." + c["region"] + ".s3")
        dns = set()
        for name in ("controlService", "sourceService"):
            (service,) = self.ec2.describe_vpc_endpoint_services(
                ServiceNames=[c[name]]
            )["ServiceDetails"]
            require(
                service["ServiceName"] == c[name]
                and c["zone"] in service["AvailabilityZones"]
                and service.get("PrivateDnsName")
                and service["PrivateDnsName"] not in dns
                and (name != "controlService" or service["PrivateDnsName"] == c["host"])
            )
            require(
                self.host.verify("privateService", self.fleet, [name, service]) is True
            )
            dns.add(service["PrivateDnsName"])

    def plan(self, mode):
        require(mode in ("CREATE", "UPDATE"))
        self.preflight()
        result = self.cf.create_change_set(
            StackName=self.stack,
            ChangeSetName="recovery-" + self.fleet[:16] + "-" + secrets.token_hex(8),
            ChangeSetType=mode,
            Capabilities=["CAPABILITY_IAM"],
            TemplateBody=encode(self.body).decode(),
            Parameters=[{"ParameterKey": "Zone", "ParameterValue": self.c["zone"]}],
        )
        return {"changeSet": result["Id"], "fleet": self.fleet}

    def review(self, change):
        require(
            change.startswith(
                "arn:aws:cloudformation:"
                + self.c["region"]
                + ":"
                + self.c["account"]
                + ":changeSet/recovery-"
                + self.fleet[:16]
                + "-"
            )
        )
        record = self.cf.describe_change_set(StackName=self.stack, ChangeSetName=change)
        require(
            record["ChangeSetId"] == change
            and record["StackName"] == self.stack
            and record["Status"] == "CREATE_COMPLETE"
            and record["ExecutionStatus"] == "AVAILABLE"
            and not record.get("NextToken")
        )
        require(
            record["Parameters"]
            == [{"ParameterKey": "Zone", "ParameterValue": self.c["zone"]}]
        )
        current = self.cf.get_template(
            StackName=self.stack, ChangeSetName=change, TemplateStage="Original"
        )["TemplateBody"]
        require(
            (json.loads(current) if isinstance(current, str) else current) == self.body
        )
        changes = record["Changes"]
        require(changes)
        for row in changes:
            r = row["ResourceChange"]
            if r["LogicalResourceId"] in ("Vault", "Guard"):
                require(
                    r["Action"] == "Add"
                    or (r["Action"] == "Modify" and r.get("Replacement") == "False")
                )
        exact = {
            "fleet": self.fleet,
            "stack": record["StackId"],
            "changeSet": change,
            "changes": changes,
            "template": digest(encode(self.body)),
        }
        return {**exact, "approval": digest(encode(exact))}

    def apply(self, change, approval):
        self.preflight()
        record = self.review(change)
        require(record["approval"] == approval)
        # Host must keep admission closed even if this process exits before the reply.
        require(self.host.hold(deepcopy(record)) is True)
        require(self.host.verify("drained", self.fleet, record["stack"]) is True)
        require(self.review(change) == record)
        self.cf.execute_change_set(
            StackName=self.stack,
            ChangeSetName=change,
            ClientRequestToken="execute-" + approval,
        )
        return {"state": "held", "fleet": self.fleet}

    def installed(self):
        (stack,) = self.cf.describe_stacks(StackName=self.stack)["Stacks"]
        require(stack["StackStatus"] in ("CREATE_COMPLETE", "UPDATE_COMPLETE"))
        outputs = {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}
        require(
            outputs["Fleet"] == self.fleet
            and self.host.verify("executed", self.fleet, stack["StackId"]) is True
        )
        require(
            outputs["AlertsArn"].startswith(
                "arn:aws:sns:" + self.c["region"] + ":" + self.c["account"] + ":"
            )
        )
        page = self.sns.list_subscriptions_by_topic(TopicArn=outputs["AlertsArn"])
        require(not page.get("NextToken"))
        (sub,) = page["Subscriptions"]
        require(
            sub["Protocol"] == "email"
            and sub["Endpoint"] == self.c["operator"]
            and sub["SubscriptionArn"].startswith(outputs["AlertsArn"] + ":")
        )
        return outputs

    def challenge(self):
        outputs = self.installed()
        nonce = secrets.token_hex(24)
        name = self.stack + "-test-" + nonce
        self.host.record(self.fleet, digest(nonce.encode()), stamp())
        self.cw.put_metric_alarm(
            AlarmName=name,
            ActionsEnabled=True,
            AlarmActions=[outputs["AlertsArn"]],
            MetricName="Probe",
            Namespace="AbsoluteJS/Recovery",
            Dimensions=[{"Name": "Challenge", "Value": nonce}],
            Statistic="Maximum",
            Period=60,
            EvaluationPeriods=1,
            Threshold=0.5,
            ComparisonOperator="GreaterThanThreshold",
            TreatMissingData="notBreaching",
        )
        self.cw.put_metric_data(
            Namespace="AbsoluteJS/Recovery",
            MetricData=[
                {
                    "MetricName": "Probe",
                    "Dimensions": [{"Name": "Challenge", "Value": nonce}],
                    "Value": 1,
                }
            ],
        )
        return {"state": "awaiting independent confirmation", "fleet": self.fleet}

    def inspect(self, nonce):
        require(re.fullmatch("[0-9a-f]{48}", nonce))
        outputs = self.installed()
        name = self.stack + "-test-" + nonce
        (alarm,) = self.cw.describe_alarms(AlarmNames=[name])["MetricAlarms"]
        require(
            alarm["AlarmName"] == name
            and alarm["AlarmActions"] == [outputs["AlertsArn"]]
            and alarm["ActionsEnabled"] is True
        )
        history = self.cw.describe_alarm_history(
            AlarmName=name, HistoryItemType="Action"
        )["AlarmHistoryItems"]
        require(
            any(
                json.loads(x["HistoryData"]).get("actionState") == "Succeeded"
                and json.loads(x["HistoryData"]).get("notificationResource")
                == outputs["AlertsArn"]
                for x in history
            )
        )
        challenge = digest(nonce.encode())
        at = self.host.confirmed(self.fleet, challenge)
        require(type(at) is int and 0 <= stamp() - at <= 1800000)
        roles = {}
        for role, label in LABELS.items():
            uid = outputs[label + "Instance"]
            (reservation,) = self.ec2.describe_instances(InstanceIds=[uid])[
                "Reservations"
            ]
            (instance,) = reservation["Instances"]
            require(
                instance["InstanceId"] == uid
                and instance["State"]["Name"] == "running"
                and instance["ImageId"] == self.c["images"][role]["id"]
                and instance["MetadataOptions"]["HttpTokens"] == "required"
            )
            require(
                len(instance["NetworkInterfaces"]) == 1
                and not instance.get("PublicIpAddress")
                and all(
                    not e.get("Association") and not e.get("Ipv6Addresses")
                    for e in instance["NetworkInterfaces"]
                )
            )
            (volume,) = instance["BlockDeviceMappings"]
            (disk,) = self.ec2.describe_volumes(VolumeIds=[volume["Ebs"]["VolumeId"]])[
                "Volumes"
            ]
            require(
                disk["Encrypted"] is True
                and disk["Size"] >= self.c["images"][role]["disk"]
            )
            require(self.host.verify("worker", self.fleet, [role, instance]) is True)
            roles[role] = uid
        require(
            len(set(roles.values())) == 3
            and self.host.verify("canary", self.fleet, deepcopy(roles)) is True
        )
        now = stamp()
        require(0 <= now - at <= 1800000)
        return {
            "package": "@absolutejs/recovery",
            "kind": "recovery-fleet",
            "contract": 1,
            "observedAt": now,
            "fleet": self.fleet,
            "workers": roles,
            "challenge": challenge,
            "confirmedAt": at,
            "isolatedRestore": True,
            "private": True,
            "encrypted": True,
        }

    def activate(self, nonce):
        report = self.inspect(nonce)
        require(self.host.activate(deepcopy(report)) is True)
        return report


def main():
    import recovery_operator as host

    p = argparse.ArgumentParser()
    p.add_argument("config")
    p.add_argument(
        "action",
        choices=[
            "create",
            "update",
            "review",
            "apply",
            "challenge",
            "inspect",
            "activate",
        ],
    )
    p.add_argument("--change")
    p.add_argument("--approval")
    p.add_argument("--challenge")
    a = p.parse_args()
    config = json.loads(Path(a.config).read_bytes())
    op = Operator(config, boto3.Session(region_name=config["region"]), host)
    commands = {
        "create": lambda: op.plan("CREATE"),
        "update": lambda: op.plan("UPDATE"),
        "review": lambda: op.review(a.change),
        "apply": lambda: op.apply(a.change, a.approval),
        "challenge": op.challenge,
        "inspect": lambda: op.inspect(a.challenge),
        "activate": lambda: op.activate(a.challenge),
    }
    print(json.dumps(commands[a.action]()))


if __name__ == "__main__":
    try:
        main()
    except Exception:  # noqa: BLE001
        sys.exit(
            "Recovery rollout blocked. Inspect the durable operator record and stack before retry."
        )
