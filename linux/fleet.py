"""Generate a private worker stack around the retained recovery vault."""

import ipaddress
import json
import re
from pathlib import Path

from broker import ROLES, identifier
from recovery import digest, encode, require

LABELS = {"backup": "Writer", "restore": "Restore", "reconcile": "Reconciler"}


def ref(name):
    return {"Ref": name}


def attr(name, field):
    return {"Fn::GetAtt": [name, field]}


def validate(c):
    require(
        set(c)
        == {
            "account",
            "region",
            "stack",
            "zone",
            "cidr",
            "prefixList",
            "operator",
            "host",
            "controlService",
            "sourceService",
            "images",
            "secrets",
            "recipients",
            "public",
        }
    )
    require(
        re.fullmatch("[0-9]{12}", c["account"])
        and re.fullmatch("[a-z]{2}-[a-z]+-[0-9]", c["region"])
    )
    require(
        re.fullmatch("[A-Za-z][A-Za-z0-9-]{2,45}", c["stack"])
        and re.fullmatch(c["region"] + "[a-z]", c["zone"])
    )
    net = ipaddress.ip_network(c["cidr"])
    require(
        net.version == 4
        and net.prefixlen == 24
        and any(
            net.subnet_of(ipaddress.ip_network(n))
            for n in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
        )
    )
    require(re.fullmatch("pl-[a-f0-9]{8,17}", c["prefixList"]))
    require(re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,250}\.[a-z]{2,24}", c["host"]))
    require(
        re.fullmatch(r"[A-Za-z0-9+_.-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}", c["operator"])
    )
    require(c["controlService"] != c["sourceService"])
    for service in ["controlService", "sourceService"]:
        require(
            re.fullmatch(
                "com.amazonaws.vpce." + c["region"] + r"\.vpce-svc-[a-f0-9]{17}",
                c[service],
            )
        )
    require(set(c["images"]) == set(ROLES))
    require(
        set(c["secrets"]) == {*ROLES, "control"}
        and len({x["arn"] for x in c["secrets"].values()}) == 4
    )
    require(
        set(c["public"]) == {*ROLES, "control", "backupSigning", "restoreSigning"}
        and len(set(c["public"].values())) == 6
        and all(identifier(x) for x in c["public"].values())
    )
    require(
        len(c["recipients"]) == len(set(c["recipients"])) == 2
        and all(re.fullmatch("age1[a-z0-9]{58}", x) for x in c["recipients"])
    )
    for secret in c["secrets"].values():
        require(
            set(secret) == {"arn", "version"}
            and identifier(secret["version"])
            and re.fullmatch(
                f"arn:aws:secretsmanager:{c['region']}:{c['account']}:secret:[a-zA-Z0-9_/-]+",
                secret["arn"],
            )
        )
    for image in c["images"].values():
        require(
            set(image) == {"id", "owner", "root", "type", "disk"}
            and re.fullmatch("ami-[a-f0-9]{17}", image["id"])
            and re.fullmatch("[0-9]{12}", image["owner"])
        )
        require(
            image["root"] in ("/dev/xvda", "/dev/sda1")
            and re.fullmatch("[mrc][67]i[.](?:large|xlarge|[248]xlarge)", image["type"])
        )
        require(type(image["disk"]) is int and 32 <= image["disk"] <= 4096)
    return digest(encode(c))


def template(c):
    fleet = validate(c)
    stack = json.loads(Path(__file__).with_name("vault.json").read_bytes())
    del stack["Rules"]
    stack["Parameters"] = {
        "Zone": {
            "Type": "AWS::EC2::AvailabilityZone::Name",
            "Default": c["zone"],
            "AllowedValues": [c["zone"]],
        }
    }
    res = stack["Resources"]
    res["Alerts"]["Properties"]["Subscription"][0]["Endpoint"] = c["operator"]

    def add(name, kind, **props):
        res[name] = {"Type": "AWS::" + kind, "Properties": props}
        return ref(name)

    vpc = add(
        "Network",
        "EC2::VPC",
        CidrBlock=c["cidr"],
        EnableDnsHostnames=True,
        EnableDnsSupport=True,
    )
    subnet = add(
        "Private",
        "EC2::Subnet",
        AvailabilityZone=ref("Zone"),
        CidrBlock=c["cidr"],
        VpcId=vpc,
        MapPublicIpOnLaunch=False,
    )
    route = add("Routes", "EC2::RouteTable", VpcId=vpc)
    add(
        "Routing",
        "EC2::SubnetRouteTableAssociation",
        SubnetId=subnet,
        RouteTableId=route,
    )
    region = c["region"]
    aws = "com.amazonaws." + region + "."
    add(
        "Storage",
        "EC2::VPCEndpoint",
        VpcId=vpc,
        ServiceName=aws + "s3",
        RouteTableIds=[route],
        VpcEndpointType="Gateway",
        PolicyDocument={
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:*",
                    "Resource": [attr("Vault", "Arn"), {"Fn::Sub": "${Vault.Arn}/*"}],
                }
            ],
        },
    )

    def group(name, rules):
        return add(
            name,
            "EC2::SecurityGroup",
            GroupDescription=name,
            VpcId=vpc,
            SecurityGroupEgress=rules,
        )

    sink = [{"IpProtocol": "tcp", "FromPort": 1, "ToPort": 1, "CidrIp": "127.0.0.1/32"}]
    general = group("Interfaces", sink)
    source = group("DataSource", sink)
    endpoints = []
    for name, service in [
        ("Secrets", aws + "secretsmanager"),
        ("Monitoring", aws + "monitoring"),
        ("Control", c["controlService"]),
        ("Source", c["sourceService"]),
    ]:
        endpoints.append(name)
        add(
            name,
            "EC2::VPCEndpoint",
            VpcId=vpc,
            ServiceName=service,
            SubnetIds=[subnet],
            VpcEndpointType="Interface",
            PrivateDnsEnabled=True,
            SecurityGroupIds=[source if name == "Source" else general],
        )
    https = {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443}
    for role, label in LABELS.items():
        secret = c["secrets"][role]
        image = c["images"][role]
        role_name = label + "Role" + fleet[:20]
        policy = label + "Access" if role != "reconcile" else "ReconciliationAccess"
        res[policy]["Properties"]["Roles"] = [ref(role_name)]
        iam = add(
            role_name,
            "IAM::Role",
            AssumeRolePolicyDocument={
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "sts:AssumeRole",
                        "Principal": {"Service": "ec2.amazonaws.com"},
                    }
                ],
            },
            Policies=[
                {
                    "PolicyName": "PinnedSecret",
                    "PolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Action": "secretsmanager:GetSecretValue",
                                "Resource": secret["arn"],
                                "Condition": {
                                    "StringEquals": {
                                        "secretsmanager:VersionId": secret["version"]
                                    }
                                },
                            }
                        ],
                    },
                }
            ],
        )
        profile = add(
            label + "Profile" + fleet[:20], "IAM::InstanceProfile", Roles=[iam]
        )
        groups = [general, source] if role == "backup" else [general]
        sg = group(
            label + "Egress",
            [{**https, "DestinationSecurityGroupId": g} for g in groups]
            + [{**https, "DestinationPrefixListId": c["prefixList"]}],
        )
        for g in groups:
            add(
                label + g["Ref"] + "Access",
                "EC2::SecurityGroupIngress",
                GroupId=g,
                SourceSecurityGroupId=sg,
                **https,
            )
        config = {
            k: c[k] for k in ("account", "region", "host", "public", "recipients")
        }
        config.update(role=role, fleet=fleet, image=image["id"], secrets={role: secret})
        cloud = (
            "#cloud-config\nwrite_files:\n  - path: /etc/absolute-recovery/worker.json\n    permissions: '0644'\n    content: |\n      "
            + encode({**config, "bucket": "${Vault}"}).decode()
            + "\nruncmd:\n  - [systemctl, enable, --now, absolute-recovery.timer]\n"
        )
        name = label + "Host" + fleet[:20]
        add(
            name,
            "EC2::Instance",
            ImageId=image["id"],
            InstanceType=image["type"],
            IamInstanceProfile=profile,
            MetadataOptions={
                "HttpTokens": "required",
                "HttpPutResponseHopLimit": 1,
                "HttpEndpoint": "enabled",
            },
            NetworkInterfaces=[
                {
                    "DeviceIndex": "0",
                    "SubnetId": subnet,
                    "AssociatePublicIpAddress": False,
                    "GroupSet": [sg],
                    "DeleteOnTermination": True,
                }
            ],
            BlockDeviceMappings=[
                {
                    "DeviceName": image["root"],
                    "Ebs": {
                        "Encrypted": True,
                        "VolumeSize": image["disk"],
                        "VolumeType": "gp3",
                        "DeleteOnTermination": True,
                    },
                }
            ],
            Tags=[
                {"Key": "RecoveryFleet", "Value": fleet},
                {"Key": "RecoveryRole", "Value": role},
            ],
            UserData={"Fn::Base64": {"Fn::Sub": cloud}},
        )
        res[name]["DependsOn"] = [
            *endpoints,
            "Storage",
            "Routing",
            label + "Access" if role != "reconcile" else "ReconciliationAccess",
        ]
        stack["Outputs"][label + "Instance"] = {"Value": ref(name)}
    stack["Outputs"]["Fleet"] = {"Value": fleet}
    require(len(encode(stack)) <= 51200)
    return stack
