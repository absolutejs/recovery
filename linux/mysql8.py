"""MySQL 8. Use a fenced InnoDB source. Verify a complete deterministic re-export."""

import hashlib
import os
import re
import resource
import secrets
import subprocess
import time
from pathlib import Path

from recovery import MAX, digest, require, run


def mysql(database, execute, *, output=None, limit=MAX):
    require(re.fullmatch("[a-zA-Z0-9_]{1,64}", database))

    def query(sql):
        return execute(
            "mysql", "--batch", "--skip-column-names", "-e", sql, database
        ).strip()

    require(query("select version()").startswith(b"8."))
    require(
        query("""SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=database()
    AND (table_type<>'BASE TABLE' OR engine<>'InnoDB' OR NOT EXISTS
    (SELECT 1 FROM information_schema.statistics s WHERE s.table_schema=database()
    AND s.table_name=tables.table_name AND index_name='PRIMARY'))""")
        == b"0"
    )
    require(
        query("""SELECT (SELECT COUNT(*) FROM information_schema.routines WHERE routine_schema=database())
        +(SELECT COUNT(*) FROM information_schema.events WHERE event_schema=database())
        +(SELECT COUNT(*) FROM information_schema.triggers WHERE trigger_schema=database())""")
        == b"0"
    )
    args = (
        "mysqldump",
        "--single-transaction",
        "--no-tablespaces",
        "--set-gtid-purged=OFF",
        "--skip-comments",
        "--skip-extended-insert",
        "--order-by-primary",
        "--hex-blob",
        "--skip-add-locks",
        "--skip-lock-tables",
        database,
    )
    if output is not None:
        with open(output, "x+b") as f:
            execute(
                *args,
                stdout=f,
                preexec_fn=lambda: resource.setrlimit(
                    resource.RLIMIT_FSIZE, (limit, limit)
                ),
                timeout=600,
            )
            require(0 < f.tell() <= limit)
            f.seek(0)
            require(b"CREATE TABLE" in f.read(1024**2))
            f.seek(0)
            return {
                "sha256": hashlib.file_digest(f, "sha256").hexdigest(),
                "database": database,
            }, output
    dump = execute(*args)
    require(0 < len(dump) <= MAX and b"CREATE TABLE" in dump)
    return {"sha256": digest(dump), "database": database}, dump


def source(database, defaults, *, output=None, limit=MAX):
    require(Path(defaults).is_absolute())
    return mysql(
        database,
        lambda tool, *args, **kwargs: run(
            [
                tool,
                "--defaults-file=" + str(defaults),
                "--ssl-mode=VERIFY_IDENTITY",
                *args,
            ],
            **kwargs,
        ),
        output=output,
        limit=limit,
    )


def check_mysql(inventory, dump, image, *, capacity=2 * 1024**3):
    require(re.fullmatch(r"(?:[\w./:-]+@)?sha256:[a-f0-9]{64}", image))
    name = "recovery-drill-" + secrets.token_hex(10)
    password = secrets.token_hex(24)
    env = {
        k: os.environ[k]
        for k in ("HOME", "XDG_RUNTIME_DIR", "DOCKER_HOST")
        if k in os.environ
    }
    require(env.get("DOCKER_HOST", "unix://").startswith("unix://"))
    env.update(
        MYSQL_ROOT_PASSWORD=password,
        MYSQL_PWD=password,
        MYSQL_DATABASE=inventory["database"],
    )

    def docker(*args, **kw):
        return run(["docker", *args], env=env, **kw)

    def execute(*args, **kw):
        return docker("exec", "-i", "-e", "MYSQL_PWD", name, *args, **kw)

    marker = (
        Path(os.environ["STATE_DIRECTORY"]) / "guest"
        if "STATE_DIRECTORY" in os.environ
        else None
    )
    if marker:
        with marker.open("x") as f:
            f.write(name)
    try:
        docker(
            "run",
            "--pull=never",
            "--network=none",
            "--log-driver=none",
            "--read-only",
            "--security-opt=no-new-privileges",
            "--cpus=2",
            "--pids-limit=256",
            f"--memory={capacity + 1024**3}",
            f"--memory-swap={capacity + 1024**3}",
            f"--tmpfs=/var/lib/mysql:size={capacity}",
            "--tmpfs=/var/run/mysqld",
            "--tmpfs=/tmp",
            "--tmpfs=/var/lib/mysql-files",
            "--name",
            name,
            "-d",
            "-e",
            "MYSQL_ROOT_PASSWORD",
            "-e",
            "MYSQL_DATABASE",
            image,
            "--skip-networking",
            "--performance-schema=OFF",
            "--local-infile=OFF",
        )
        for _ in range(60):
            try:
                if (
                    execute("cat", "/proc/1/comm").strip() == b"mysqld"
                    and execute("mysql", "-Nse", "select 1").strip() == b"1"
                ):
                    break
            except subprocess.CalledProcessError:
                pass
            time.sleep(1)
        else:
            raise RuntimeError("Isolated database unavailable")
        if isinstance(dump, Path):
            with open(dump, "rb") as f:
                execute(
                    "mysql",
                    "--binary-mode",
                    inventory["database"],
                    stdin=f,
                    timeout=600,
                )
            require(
                mysql(
                    inventory["database"],
                    execute,
                    output=dump.with_suffix(".verified"),
                    limit=dump.stat().st_size,
                )[0]
                == inventory
            )
            return
        execute("mysql", "--binary-mode", inventory["database"], data=dump)
        require(mysql(inventory["database"], execute)[0] == inventory)
    finally:
        docker("rm", "-fv", name)
        if marker:
            marker.unlink()
