import os, io, json, sqlite3, time, subprocess, tempfile, secrets
from contextlib import contextmanager, closing
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization as fmt
from jobs import capture, drill, sqlite
from mysql8 import mysql
from recovery import run, postgres, digest
from vault import checksum
import psycopg


class Fixture:
    def get_bucket_versioning(self, **kwargs):
        return {"Status": "Enabled"}

    def get_object_lock_configuration(self, **kwargs):
        return {
            "ObjectLockConfiguration": {
                "ObjectLockEnabled": "Enabled",
                "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 30}},
            }
        }

    def put_object(self, **args):
        self.item = args
        assert args["IfNoneMatch"] == "*" and args["ChecksumSHA256"] == checksum(
            args["Body"]
        )
        return {"VersionId": "one", "ChecksumSHA256": args["ChecksumSHA256"]}

    def get_object(self, **args):
        assert args["Key"] == self.item["Key"] and args["VersionId"] == "one"
        data = self.item["Body"]
        return {
            "VersionId": "one",
            "Body": io.BytesIO(data),
            "ContentLength": len(data),
            "ChecksumSHA256": self.item["ChecksumSHA256"],
        }


def test(engine, snapshot, image=None):
    ids = [run(["age-keygen"]) for _ in range(2)]
    recipients = [run(["age-keygen", "-y"], data=k).decode().strip() for k in ids]
    writer, reader = (ed25519.Ed25519PrivateKey.generate() for _ in range(2))
    plan = dict(
        tenant="t",
        project="p",
        environment="prod",
        target="host",
        engine=engine,
        revision="1",
        vault="123456789012/fixture",
    )
    store = Fixture()
    target = dict(ExpectedBucketOwner="123456789012", Bucket="fixture")
    data = b"private fixture"
    snapshot_data = snapshot()

    def create(content):
        return capture(
            plan,
            store,
            target,
            recipients,
            writer,
            lambda: snapshot_data,
            [("opaque", len(data), digest(data))],
            lambda *_: content,
        )

    def restore(identity):
        return drill(
            plan, store, target, backup, writer.public_key(), identity, reader, image
        )

    try:
        create(b"wrong")
        raise AssertionError()
    except ValueError:
        pass
    backup = create(data)
    assert data not in store.item["Body"]
    proof = restore(ids[0])
    if engine == "sqlite":
        restore(ids[1])
        if "EVIDENCE" in os.environ:

            def pub(key):
                return (
                    key.public_key()
                    .public_bytes(
                        fmt.Encoding.PEM, fmt.PublicFormat.SubjectPublicKeyInfo
                    )
                    .decode()
                )

            Path(os.environ["EVIDENCE"]).write_text(
                json.dumps(
                    dict(
                        plan=plan,
                        writerPublicKey=pub(writer),
                        drillPublicKey=pub(reader),
                        backup=backup,
                        drill=proof,
                    )
                )
            )
    plan["tenant"] = "other"
    try:
        restore(ids[0])
        raise AssertionError()
    except ValueError:
        pass
    plan["tenant"] = "t"
    store.item["Body"] = store.item["Body"][:-1]
    try:
        restore(ids[0])
        raise AssertionError()
    except ValueError:
        pass
    print(engine, "verified", flush=True)


@contextmanager
def fixture(tag, *args):
    image = (
        run(["docker", "image", "inspect", tag, "--format", "{{.Id}}"]).decode().strip()
    )
    name = "recovery-fixture-" + secrets.token_hex(8)
    try:
        run(["docker", "run", "--pull=never", "--name", name, "-d", *args, image])
        yield name, image
    finally:
        run(["docker", "rm", "-fv", name])


def wait(cmd):
    for _ in range(60):
        try:
            if run(cmd).strip() == b"1":
                return
        except subprocess.CalledProcessError:
            pass
        time.sleep(1)
    raise RuntimeError("fixture failed")


def main():
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "fixture.db"
        with closing(sqlite3.connect(path)) as db:
            db.executescript(
                "pragma journal_mode=WAL; CREATE TABLE t(id INTEGER PRIMARY KEY); INSERT INTO t VALUES(1);"
            )
            test("sqlite", lambda: sqlite(path))
    with fixture(
        "mysql:8",
        "--network=none",
        "--tmpfs=/var/lib/mysql",
        "-e",
        "MYSQL_ALLOW_EMPTY_PASSWORD=yes",
        "-e",
        "MYSQL_DATABASE=fixture",
    ) as (name, image):
        cmd = ["docker", "exec", name]
        wait(cmd + ["mysql", "-Nse", "select 1", "fixture"])
        while run(cmd + ["cat", "/proc/1/comm"]).strip() != b"mysqld":
            time.sleep(1)
        wait(cmd + ["mysql", "-Nse", "select 1", "fixture"])
        run(
            cmd
            + [
                "mysql",
                "fixture",
                "-e",
                "create table t(id int primary key, b blob);insert into t values(1,0x0001);",
            ]
        )
        test(
            "mysql",
            lambda: mysql("fixture", lambda *args: run(cmd + list(args))),
            image,
        )
    password = secrets.token_hex(20)
    with fixture(
        "postgres:18",
        "--tmpfs=/var/lib/postgresql",
        "-p",
        "127.0.0.1::5432",
        "-e",
        "POSTGRES_PASSWORD=" + password,
    ) as (name, image):
        port = int(run(["docker", "port", name, "5432/tcp"]).split(b":")[-1])
        pg = dict(
            host="127.0.0.1",
            port=port,
            user="postgres",
            password=password,
            dbname="postgres",
        )
        for _ in range(60):
            try:
                with psycopg.connect(**pg) as conn:
                    conn.execute(
                        "create table t(id int primary key); insert into t values(1)"
                    )
                break
            except psycopg.OperationalError:
                time.sleep(1)
        test("postgres", lambda: postgres(pg), image)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as err:
        print(err.stderr.decode()[:350])
        raise
