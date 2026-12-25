import secrets
import sqlite3
import tempfile
import time
from contextlib import closing
from pathlib import Path

from mysql8 import check_mysql, mysql
from replacement import load_mysql, load_pg
from stream import restore, scratch, snapshot
from test_drill import fixture, psycopg, run, wait

with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    limit = 2 * 1024**3

    def disk():
        return scratch(root, limit, lambda *_: True)

    path = root / "fixture"
    with closing(sqlite3.connect(path)) as db:
        db.executescript(
            "pragma journal_mode=WAL;create table f(id integer primary key,x text);insert into f values(1,'demo')"
        )
        with disk() as p:
            try:
                snapshot("sqlite", path, p, 1)
                raise AssertionError()
            except ValueError:
                pass
        with disk() as p:
            inv = snapshot("sqlite", path, p, limit)
            restore("sqlite", inv, p, None, limit)
            print("SQLite scratch verified")
    with (
        fixture(
            "mysql:8",
            "--network=none",
            "--tmpfs=/var/lib/mysql",
            "-e",
            "MYSQL_ALLOW_EMPTY_PASSWORD=yes",
            "-e",
            "MYSQL_DATABASE=fixture",
        ) as (name, image),
        disk() as p,
    ):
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
                "create table t(id int primary key,b blob);insert into t values(1,0x0002)",
            ]
        )
        inv, _ = mysql(
            "fixture", lambda *a, **kw: run(cmd + list(a), **kw), output=p, limit=limit
        )
        check_mysql(inv, p, image, capacity=limit)

        def execute(*args, **kw):
            return run(["docker", "exec", "-i", name, *args], **kw)

        execute("mysql", "-e", "CREATE DATABASE replacement")
        execute("mysql", "-e", "RENAME TABLE fixture.t TO replacement.t")
        load_mysql(execute, p, inv)
        print("MySQL replacement verified")
        print("MySQL scratch verified")
    pwd = secrets.token_hex(20)
    with (
        fixture(
            "postgres:18",
            "--tmpfs=/var/lib/postgresql",
            "-p",
            "127.0.0.1::5432",
            "-e",
            "POSTGRES_PASSWORD=" + pwd,
        ) as (name, image),
        disk() as p,
    ):
        port = int(run(["docker", "port", name, "5432/tcp"]).split(b":")[-1])
        pg = {
            "host": "127.0.0.1",
            "port": port,
            "user": "postgres",
            "password": pwd,
            "dbname": "postgres",
        }
        for _ in range(60):
            try:
                with psycopg.connect(**pg) as db:
                    db.execute(
                        "create table t(id int primary key);insert into t values(3)"
                    )
                break
            except psycopg.OperationalError:
                time.sleep(1)
        inv = snapshot("postgres", pg, p, limit)
        restore("postgres", inv, p, image, limit)
        with psycopg.connect(**pg, autocommit=True) as db:
            db.execute("CREATE DATABASE replacement")
        load_pg({**pg, "dbname": "replacement"}, p, inv)
        print("PostgreSQL replacement verified")
        print("PostgreSQL scratch verified")
