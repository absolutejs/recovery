"""Offline AWS control-plane contract and negative rollout drills."""

import json
from pathlib import Path

from cfnlint.decode import decode
from fleet import LABELS
from fleet_fixture import Secrets, config
from jobs import stamp
from keys import generate, read_secret
from operator_fleet import Operator
from recovery import digest, encode


def denied(fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError("unexpected approval")


class Aws:
    region_name = "us-east-1"
    block = "drained"
    executed = False
    public = False
    ack = False
    subscription = "PendingConfirmation"
    topic = "arn:aws:sns:us-east-1:123456789012:alerts"

    def client(self, *a, **kw):
        return self

    def get_caller_identity(self):
        return {"Account": c["account"]}

    def describe_images(self, ImageIds, Owners):
        return {
            "Images": [
                {
                    "ImageId": ImageIds[0],
                    "OwnerId": Owners[0],
                    "State": "available",
                    "RootDeviceName": "/dev/xvda",
                    "Architecture": "x86_64",
                    "RootDeviceType": "ebs",
                    "BlockDeviceMappings": [{}],
                }
            ]
        }

    def describe_prefix_lists(self, **kw):
        return {"PrefixLists": [{"PrefixListName": "com.amazonaws.us-east-1.s3"}]}

    def describe_vpc_endpoint_services(self, ServiceNames):
        return {
            "ServiceDetails": [
                {
                    "ServiceName": ServiceNames[0],
                    "AvailabilityZones": [c["zone"]],
                    "PrivateDnsName": c["host"]
                    if ServiceNames[0] == c["controlService"]
                    else "source.example.com",
                }
            ]
        }

    def verify(self, op, fleet, detail):
        return op != self.block

    def create_change_set(self, **kw):
        self.plan = kw
        return {
            "Id": "arn:aws:cloudformation:us-east-1:123456789012:changeSet/"
            + kw["ChangeSetName"]
            + "/id"
        }

    def describe_change_set(self, StackName, ChangeSetName):
        return {
            "StackId": "stack-id",
            "StackName": StackName,
            "ChangeSetId": ChangeSetName,
            "Status": "CREATE_COMPLETE",
            "ExecutionStatus": "AVAILABLE",
            "Parameters": self.plan["Parameters"],
            "Changes": [
                {"ResourceChange": {"LogicalResourceId": "Vault", "Action": "Add"}}
            ],
        }

    def get_template(self, **kw):
        return self.plan

    def hold(self, r):
        return r["approval"] == approval

    def execute_change_set(self, **kw):
        self.executed = True

    def describe_stacks(self, **kw):
        outputs = {
            "AlertsArn": self.topic,
            "Fleet": op.fleet,
            **{
                label + "Instance": "i-" + c["images"][r]["id"][4:]
                for r, label in LABELS.items()
            },
        }
        return {
            "Stacks": [
                {
                    "StackStatus": "CREATE_COMPLETE",
                    "StackId": "stack-id",
                    "Outputs": [
                        {"OutputKey": k, "OutputValue": v} for k, v in outputs.items()
                    ],
                }
            ]
        }

    def list_subscriptions_by_topic(self, **kw):
        return {
            "Subscriptions": [
                {
                    "Protocol": "email",
                    "Endpoint": c["operator"],
                    "SubscriptionArn": self.subscription,
                }
            ]
        }

    def record(self, f, h, t):
        self.challenge = h

    def put_metric_alarm(self, **kw):
        self.alarm = kw

    def put_metric_data(self, **kw):
        self.nonce = kw["MetricData"][0]["Dimensions"][0]["Value"]

    def describe_alarms(self, **kw):
        return {"MetricAlarms": [self.alarm]}

    def describe_alarm_history(self, **kw):
        return {
            "AlarmHistoryItems": [
                {
                    "HistoryData": json.dumps(
                        {"actionState": "Succeeded", "notificationResource": self.topic}
                    )
                }
            ]
        }

    def confirmed(self, f, h):
        return stamp() if self.ack and h == self.challenge else None

    def describe_instances(self, InstanceIds):
        uid = InstanceIds[0]
        return {
            "Reservations": [
                {
                    "Instances": [
                        {
                            "InstanceId": uid,
                            "ImageId": "ami-" + uid[2:],
                            "State": {"Name": "running"},
                            "MetadataOptions": {"HttpTokens": "required"},
                            "PublicIpAddress": self.public,
                            "NetworkInterfaces": [{}],
                            "BlockDeviceMappings": [{"Ebs": {"VolumeId": "v"}}],
                        }
                    ]
                }
            ]
        }

    def describe_volumes(self, **kw):
        return {"Volumes": [{"Encrypted": True, "Size": 64}]}

    def activate(self, r):
        return r["challenge"] == self.challenge


path = Path(__file__).resolve().parents[1] / "linux"
original, errors = decode(str(path / "stack.yaml"))
assert not errors and original == json.loads((path / "vault.json").read_bytes())
s = Secrets()
denied(lambda: generate(s, "sample", "AGE-SECRET-KEY-invalid"))
assert not s.data
c = config(s)
aws = Aws()
op = Operator(c, aws, aws)
body = encode(op.body)
assert len(body) < 51200
for role in c["secrets"]:
    p = read_secret(s, c, role)
    assert p["transport"].encode() not in body and ("identity" in p) == (
        role == "restore"
    )
assert b"AGE-SECRET-KEY" not in body and b"InternetGateway" not in body
assert body.count(b'"AWS::EC2::Instance"') == 3
assert body.count(b'"AWS::EC2::VPCEndpoint"') == 5
change = op.plan("CREATE")["changeSet"]
approval = op.review(change)["approval"]
denied(lambda: op.apply(change, "wrong"))
denied(lambda: op.apply(change, approval))
assert not aws.executed
aws.block = None
assert op.apply(change, approval)["state"] == "held" and aws.executed
denied(op.challenge)
aws.subscription = aws.topic + ":confirmed"
op.challenge()
assert aws.challenge == digest(aws.nonce.encode())
denied(lambda: op.activate(aws.nonce))
aws.ack = True
aws.public = True
denied(lambda: op.activate(aws.nonce))
aws.public = False
aws.block = "canary"
denied(lambda: op.activate(aws.nonce))
aws.block = None
assert op.activate(aws.nonce)["kind"] == "recovery-fleet"
print(
    "Offline stack, key separation, drain, alarm, instance checks and activation verified"
)
