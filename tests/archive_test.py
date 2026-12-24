from archive_set import capture_set, drill_set
from test_drill import Fixture, run, ed25519, fmt, sqlite, digest
import os, tempfile, sqlite3, json
from pathlib import Path


class Store(Fixture):
    def __init__(self):
        self.objects = {}

    def put_object(self, **args):
        result = super().put_object(**args)
        self.objects[args["Key"]] = self.item
        return result

    def get_object(self, **args):
        self.item = self.objects[args["Key"]]
        return super().get_object(**args)


def main():
    ids = [run(["age-keygen"]) for _ in range(2)]
    recipients = [run(["age-keygen", "-y"], data=k).decode().strip() for k in ids]
    writer, reader = (ed25519.Ed25519PrivateKey.generate() for _ in range(2))
    plan = dict(
        tenant="t",
        project="p",
        environment="prod",
        target="host",
        engine="sqlite",
        revision="1",
        vault="123456789012/fixture",
    )
    store = Store()
    target = dict(ExpectedBucketOwner="123456789012", Bucket="fixture")
    chunks = [b"x" * (8 * 1024 * 1024), b"end"]
    size = sum(map(len, chunks))
    sha = digest(b"".join(chunks))
    pin = digest(
        json.dumps(
            ["t", "p", "prod", "pin", [["file", "v", 1, size, sha]]],
            separators=(",", ":"),
        ).encode()
    )
    inv = {
        "pin": "pin",
        "digest": pin,
        "files": [dict(key="file", version="v", revision=1, size=size, sha256=sha)],
    }
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "fixture"
        db = sqlite3.connect(path)
        db.execute("CREATE TABLE t(x int)")
        db.close()
        archive = capture_set(
            plan,
            store,
            target,
            recipients,
            writer,
            lambda: sqlite(path),
            inv,
            lambda *_: iter(chunks),
        )

    def verify(stage=None):
        return drill_set(
            plan,
            store,
            target,
            archive,
            writer.public_key(),
            ids[0],
            reader,
            stage=stage,
        )

    proof = verify()
    seen = []

    def stage(version, offset, data):
        seen.append((version, offset))
        return digest(data)

    verify(stage)
    assert seen == [("v", 0), ("v", len(chunks[0]))]
    try:
        verify(lambda *_: "wrong")
        raise AssertionError()
    except ValueError:
        pass
    if "EVIDENCE" in os.environ:

        def pub(k):
            return (
                k.public_key()
                .public_bytes(fmt.Encoding.PEM, fmt.PublicFormat.SubjectPublicKeyInfo)
                .decode()
            )

        Path(os.environ["EVIDENCE"]).write_text(
            json.dumps(
                dict(
                    plan=plan,
                    writerPublicKey=pub(writer),
                    drillPublicKey=pub(reader),
                    backup=archive,
                    drill=proof,
                    pin=pin,
                )
            )
        )
    del store.objects[list(store.objects)[1]]
    try:
        verify()
        raise AssertionError()
    except KeyError:
        pass
    print("streaming archive verified")


main()
