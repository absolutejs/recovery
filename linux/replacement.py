"""Restore only to host-attested fresh, fenced targets. Never overwrite an existing directory."""

import os
import re
import shutil
from pathlib import Path

import psycopg
from cloud import instance
from mysql8 import mysql
from recovery import digest, encode, inventory, memory, require, run
from stream import file_hash, restore


def copy_new(src, dest, sha):
    with src.open("rb") as reader, dest.open("xb") as f:
        shutil.copyfileobj(reader, f, 1024**2)
        f.flush()
        os.fsync(f.fileno())
    require(file_hash(dest) == sha)


def load_pg(pg, path, expected):
    with psycopg.connect(**pg, connect_timeout=10) as db:
        require(
            db.info.server_version // 10000 == 18
            and not db.execute(
                "SELECT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON c.relnamespace=n.oid WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema')"
            ).fetchone()[0]
        )
    env = {"PG" + k.upper(): str(v) for k, v in pg.items()}
    env["PGDATABASE"] = env.pop("PGDBNAME")
    with path.open("rb") as stream:
        run(
            [
                "/usr/lib/postgresql/18/bin/pg_restore",
                "--no-password",
                "--exit-on-error",
                "--single-transaction",
                "--no-owner",
                "--no-privileges",
                "--dbname=" + pg["dbname"],
            ],
            stdin=stream,
            env=env,
            timeout=600,
        )
    with psycopg.connect(**pg, connect_timeout=10) as db:
        db.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        db.execute("SET LOCAL TIME ZONE 'UTC'")
        db.execute("SET LOCAL row_security=off")
        require(inventory(lambda q: db.execute(q).fetchone()[0]) == expected)


def load_mysql(execute, path, expected):
    db = expected["database"]
    require(re.fullmatch("[a-z][a-z0-9]{0,61}", db))
    require(
        execute(
            "mysql",
            "-Nse",
            "SELECT count(*) FROM information_schema.tables WHERE table_schema=database()",
            db,
        ).strip()
        == b"0"
    )
    with path.open("rb") as stream:
        execute(
            "mysql", "--local-infile=0", "--binary-mode", db, stdin=stream, timeout=600
        )
    require(
        mysql(
            db,
            execute,
            output=path.with_suffix(".readback"),
            limit=path.stat().st_size + 1024,
        )[0]
        == expected
    )


class Replacement:
    def __init__(self, root, guard, rds=None):
        self.root = Path(root)
        self.guard = guard
        self.rds = rds
        self.files = {}
        self.database = None

    def begin(self):
        root = self.root
        require(
            self.guard("fresh") is True
            and root.is_absolute()
            and root.parent.resolve(strict=True) == root.parent
            and root.parent.stat().st_uid == os.getuid()
            and not root.parent.stat().st_mode & 0o077
        )
        root.mkdir(mode=0o700)

    def load(self, engine, path, expected, sha):
        require(
            self.database is None
            and file_hash(path) == sha
            and self.guard("database") is True
        )
        if engine == "sqlite":
            require(self.rds is None)
            out = self.root / "database"
            copy_new(path, out, sha)
            restore(engine, expected, out, None, out.stat().st_size)
        else:
            client, c, resource, user, password, ca = self.rds
            require(
                c["engine"] == engine
                and re.fullmatch("[a-zA-Z0-9_]{1,32}", user)
                and Path(ca).is_absolute()
            )
            host = instance(client, c, resource)
            require(self.guard("rds") is True)
            if engine == "postgres":
                load_pg(
                    {
                        "host": host,
                        "port": 5432,
                        "user": user,
                        "dbname": c["database"],
                        "password": password,
                        "sslmode": "verify-full",
                        "sslrootcert": ca,
                    },
                    path,
                    expected,
                )
            else:
                require(engine == "mysql" and expected["database"] == c["database"])

                require(password and all(ord(ch) >= 32 for ch in password))
                escaped = password.replace(chr(92), chr(92) * 2).replace(
                    '"', chr(92) + '"'
                )

                def execute(tool, *args, **kw):
                    with memory(
                        ('[client]\npassword="' + escaped + '"\n').encode()
                    ) as config:
                        return run(
                            [
                                tool,
                                "--defaults-file=/proc/self/fd/" + str(config.fileno()),
                                "--protocol=TCP",
                                "--host=" + host,
                                "--port=3306",
                                "--user=" + user,
                                "--ssl-mode=VERIFY_IDENTITY",
                                "--ssl-ca=" + str(ca),
                                *args,
                            ],
                            pass_fds=(config.fileno(),),
                            **kw,
                        )

                load_mysql(execute, path, expected)
            require(instance(client, c, resource) == host)
        self.database = digest(encode([engine, expected, sha]))

    def file(self, row, path):
        key = digest(encode([row["key"], row["version"], row["revision"]]))
        require(self.database and key not in self.files and self.guard("file") is True)
        copy_new(path, self.root / key, row["sha256"])
        self.files[key] = row["sha256"]

    def finish(self):
        require(self.database and self.guard("inventory") is True)
        fd = os.open(self.root, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        return digest(encode([self.database, self.files]))
