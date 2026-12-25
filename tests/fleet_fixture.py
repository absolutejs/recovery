from broker import ROLES
from fleet import template
from keys import generate
from recovery import encode, run


class Secrets:
    def __init__(self):
        self.data = {}

    def create_secret(self, Name, ClientRequestToken, SecretString):
        arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:" + Name + "-ab1234"
        response = {"Name": Name, "ARN": arn, "VersionId": ClientRequestToken}
        self.data[arn] = {**response, "SecretString": SecretString}
        return response

    def get_secret_value(self, SecretId, VersionId):
        return self.data[SecretId]


def config(secret):
    c = generate(
        secret,
        "sample",
        run(["age-keygen", "-y"], data=run(["age-keygen"])).decode().strip(),
    )
    c.update(
        account="123456789012",
        region="us-east-1",
        zone="us-east-1a",
        stack="recovery-test",
        cidr="10.20.0.0/24",
        prefixList="pl-12345678",
        operator="ops@example.com",
        host="private.example.com",
        controlService="com.amazonaws.vpce.us-east-1.vpce-svc-" + "1" * 17,
        sourceService="com.amazonaws.vpce.us-east-1.vpce-svc-" + "2" * 17,
        images={
            role: {
                "owner": "123456789012",
                "id": "ami-" + str(i) * 17,
                "root": "/dev/xvda",
                "type": "m6i.large",
                "disk": 64,
            }
            for i, role in enumerate(ROLES)
        },
    )
    return c


if __name__ == "__main__":
    print(encode(template(config(Secrets()))).decode())
