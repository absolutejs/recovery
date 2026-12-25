"""Recovery archive and PostgreSQL. No production restore or overwrite operation."""

import hashlib
import io
import json
import os
import re
import resource
import secrets
import subprocess
import time
from contextlib import contextmanager, nullcontext
from pathlib import Path

import psycopg

HERE = Path(__file__).resolve().parent
MAX = 1024**3
HEADER = 8 * 1024**2
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
os.umask(0o077)


def require(ok, reason="invalid recovery evidence"):
    if not ok:
        raise ValueError(reason)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def run(command, *, data=None, timeout=300, env=None, **kwargs):
    # Do not propagate the DB password or UploadThing token to other tools.
    return subprocess.run(
        command,
        input=data,
        stdout=kwargs.pop("stdout", subprocess.PIPE),
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=True,
        env={"PATH": os.environ["PATH"], "LANG": "C.UTF-8", **(env or {})},
        **kwargs,
    ).stdout


@contextmanager
def memory(data=b""):
    with os.fdopen(os.memfd_create("recovery"), "w+b") as f:
        f.write(data)
        f.seek(0)
        yield f


TABLES = """SELECT coalesce(json_agg(json_build_array(n.nspname,c.relname)
 ORDER BY n.nspname COLLATE "C",c.relname COLLATE "C"),'[]')
 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
 AND c.relkind IN ('r','m')"""
SCHEMA = """SELECT encode(sha256(convert_to(string_agg(item,chr(10) ORDER BY item COLLATE "C"),'utf8')),'hex')
 FROM (
 SELECT jsonb_build_array('column',table_schema,table_name,column_name,ordinal_position,
 udt_name,is_nullable,column_default)::text item FROM information_schema.columns
 WHERE table_schema !~ '^pg_' AND table_schema <> 'information_schema'
 UNION ALL SELECT jsonb_build_array('trigger',pg_get_triggerdef(t.oid),t.tgenabled)::text
 FROM pg_trigger t WHERE NOT t.tgisinternal
 UNION ALL SELECT jsonb_build_array('index',indexdef)::text FROM pg_indexes
 WHERE schemaname !~ '^pg_' AND schemaname <> 'information_schema'
 UNION ALL SELECT jsonb_build_array('constraint',conrelid::regclass::text,conname,pg_get_constraintdef(oid),convalidated)::text
 FROM pg_constraint WHERE conrelid<>0 AND connamespace NOT IN ('pg_catalog'::regnamespace,'information_schema'::regnamespace)
 ) q"""


def inventory(query):
    tables = query(TABLES)
    require(0 < len(tables) <= 500)
    statements = []
    for schema, name in tables:
        require(all(re.fullmatch("[a-zA-Z0-9_]+", part) for part in (schema, name)))
        statements.append(f"""SELECT '{schema}.{name}' t,count(*) n,
        encode(sha256(convert_to(coalesce(string_agg(h,'' ORDER BY h COLLATE "C"),''),'utf8')),'hex') d
        FROM (SELECT encode(sha256(convert_to(to_jsonb(r)::text,'utf8')),'hex') h
        FROM ONLY "{schema}"."{name}" r LIMIT 1000001) a""")
    summary = query(
        "SELECT json_object_agg(t,json_build_array(n,d)) FROM ("
        + " UNION ALL ".join(statements)
        + ") x"
    )
    require(
        len(tables) == len(summary) and all(n <= 1000000 for n, _ in summary.values())
    )
    return {
        "schema": query("SELECT to_json(s) FROM (" + SCHEMA + ") a(s)"),
        "tables": summary,
    }


def postgres(pg, *, output=None, limit=MAX):
    # Keep one exported snapshot open for both the dump and the inventory.
    with psycopg.connect(**pg, connect_timeout=15) as conn:
        conn.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        conn.execute("SET LOCAL TIME ZONE 'UTC'")
        conn.execute("SET LOCAL row_security=off")
        conn.execute("SET LOCAL statement_timeout='120s'")
        require(conn.info.server_version // 10000 == 18)
        snap = conn.execute("SELECT pg_export_snapshot()").fetchone()[0]
        expected = inventory(lambda q: conn.execute(q).fetchone()[0])
        env = {"PG" + k.upper(): str(v) for k, v in pg.items()}
        env["PGDATABASE"] = env.pop("PGDBNAME")
        with memory() if output is None else open(output, "x+b") as dump:
            run(
                [
                    "/usr/lib/postgresql/18/bin/pg_dump",
                    "--no-password",
                    "--format=custom",
                    "--no-owner",
                    "--no-privileges",
                    "--no-subscriptions",
                    "--no-publications",
                    "--snapshot=" + snap,
                    "--file=/proc/self/fd/" + str(dump.fileno()),
                ],
                pass_fds=(dump.fileno(),),
                env=env,
                timeout=600,
                preexec_fn=lambda: resource.setrlimit(
                    resource.RLIMIT_FSIZE, (limit, limit)
                ),
            )
            dump.seek(0)
            payload = dump.read(MAX + 1 if output is None else 5)
            require(os.fstat(dump.fileno()).st_size <= limit)
    require(payload.startswith(b"PGDMP") and len(payload) <= MAX)
    return expected, payload


def pack(expected, chunks, recipients, signer, binding, now):
    require(
        len(recipients) == len(set(recipients)) == 2
        and all(re.fullmatch("age1[a-z0-9]{58}", r) for r in recipients)
    )
    manifest = encode(
        {"inventory": expected, "parts": [[len(c), digest(c)] for c in chunks]}
    )
    require(len(manifest) <= HEADER and sum(map(len, chunks)) <= MAX)
    with memory() as f:
        f.write(len(manifest).to_bytes(8, "big"))
        f.write(manifest)
        for c in chunks:
            f.write(c)
        f.seek(0)
        sealed = run(["age", "-r", recipients[0], "-r", recipients[1]], stdin=f)
    info = {
        "format": 1,
        "binding": binding,
        "created": now,
        "nonce": secrets.token_hex(16),
        "sha256": digest(sealed),
        "bytes": len(sealed),
    }
    header = encode(info)
    return header + b"\n" + signer.sign(header) + sealed


def unpack(blob, identity, verify_key, binding, *, earliest, now):
    header, sep, data = blob.partition(b"\n")
    require(sep and len(header) <= 2048)
    verify_key.verify(data[:64], header)
    info = json.loads(header)
    sealed = data[64:]
    require(
        info["format"] == 1
        and info["binding"] == binding
        and earliest <= info["created"] <= now
        and info["bytes"] == len(sealed)
        and digest(sealed) == info["sha256"]
    )
    with memory(identity) as f:
        raw = run(
            ["age", "-d", "-i", "/proc/self/fd/" + str(f.fileno())],
            pass_fds=(f.fileno(),),
            data=sealed,
        )
    stream = io.BytesIO(raw)
    length = int.from_bytes(stream.read(8), "big")
    require(0 < length <= HEADER)
    manifest = json.loads(stream.read(length))
    expected = manifest["inventory"]
    require(len(manifest["parts"]) == 1 + len(expected["files"]))
    chunks = []
    for size, sha in manifest["parts"]:
        require(0 <= size <= MAX)
        value = stream.read(size)
        require(len(value) == size and digest(value) == sha)
        chunks.append(value)
    require(not stream.read(1))
    return expected, chunks


def check_postgres(expected, payload, image, *, capacity=1536 * 1024**2):
    require(re.fullmatch(r"(?:[\w./:-]+@)?sha256:[a-f0-9]{64}", image))
    name = "recovery-drill-" + secrets.token_hex(10)
    marker = (
        Path(os.environ["STATE_DIRECTORY"]) / "guest"
        if "STATE_DIRECTORY" in os.environ
        else None
    )
    if marker:
        with marker.open("x") as f:
            f.write(name)
    docker_env = {
        k: os.environ[k]
        for k in ("HOME", "XDG_RUNTIME_DIR", "DOCKER_HOST")
        if k in os.environ
    }
    require(docker_env.get("DOCKER_HOST", "unix://").startswith("unix://"))

    def docker(*args, **kw):
        return run(["docker", *args], env=docker_env, **kw)

    def inside(*args, **kw):
        return docker("exec", "-i", "-u", "postgres", name, *args, **kw)

    try:
        docker(
            "run",
            "-d",
            "--pull=never",
            "--network=none",
            "--read-only",
            f"--memory={capacity + 512 * 1024**2}",
            f"--memory-swap={capacity + 512 * 1024**2}",
            "--cpus=2",
            "--pids-limit=128",
            "--security-opt=no-new-privileges",
            "--log-driver=none",
            f"--tmpfs=/var/lib/postgresql:rw,nosuid,nodev,size={capacity}",
            "--tmpfs=/var/run/postgresql:rw,nosuid,nodev,size=16m",
            "--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=1024m",
            "--name",
            name,
            "-e",
            "POSTGRES_HOST_AUTH_METHOD=trust",
            image,
            "postgres",
            "-c",
            "listen_addresses=",
        )
        for _ in range(60):
            try:
                inside("psql", "-XAt", "-d", "postgres", "-c", "select 1")
                if (
                    docker("inspect", "--format", "{{.State.Running}}", name).strip()
                    == b"true"
                ) and inside("cat", "/proc/1/comm").strip() == b"postgres":
                    break
            except subprocess.CalledProcessError:
                pass
            time.sleep(1)
        else:
            raise RuntimeError("sandbox not ready")
        with (
            open(payload, "rb") if isinstance(payload, Path) else nullcontext()
        ) as stream:
            inside(
                "pg_restore",
                "--exit-on-error",
                "--single-transaction",
                "--no-owner",
                "--no-privileges",
                "--dbname=postgres",
                **({"stdin": stream} if stream else {"data": payload}),
                timeout=600,
            )

        def query(q):
            raw = inside(
                "psql",
                "-XqAt",
                "-v",
                "ON_ERROR_STOP=1",
                "-d",
                "postgres",
                data=(
                    "BEGIN READ ONLY;SET LOCAL TIME ZONE 'UTC';" + q + ";ROLLBACK;"
                ).encode(),
            )
            return json.loads(raw)

        actual = inventory(query)
        require(expected == actual, "restored inventory mismatch")
    finally:
        docker("rm", "-f", "-v", name, timeout=60)
        if marker:
            marker.unlink()
