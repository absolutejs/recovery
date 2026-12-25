"""Bounded database preparation and isolated verification on operator-encrypted scratch."""

import hashlib
import os
import sqlite3
import stat
import tempfile
from contextlib import closing, contextmanager
from pathlib import Path

from jobs import sqlite_inventory
from mysql8 import check_mysql
from recovery import check_postgres, postgres, require


def file_hash(path):
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


@contextmanager
def scratch(root, limit, approved):
    root = Path(root)
    require(
        type(limit) is int
        and 0 < limit <= 64 * 1024**3
        and root.is_absolute()
        and root.resolve(strict=True) == root
    )
    st = root.stat()
    require(
        stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and not st.st_mode & 0o077
    )
    require(approved(root, limit) is True)
    with tempfile.TemporaryDirectory(dir=root) as directory:
        yield Path(directory) / "database"


def snapshot(engine, source, path, limit):
    if engine == "postgres":
        return postgres(source, output=path, limit=limit)[0]
    if engine == "mysql":
        from mysql8 import source as dump

        return dump(*source, output=path, limit=limit)[0]
    require(engine == "sqlite")
    with (
        closing(
            sqlite3.connect(
                Path(source).resolve(strict=True).as_uri() + "?mode=ro", uri=True
            )
        ) as src,
        closing(sqlite3.connect(path)) as db,
    ):
        src.execute("pragma trusted_schema=OFF")
        db.execute("pragma trusted_schema=OFF")
        page = src.execute("pragma page_size").fetchone()[0]
        require(0 < src.execute("pragma page_count").fetchone()[0] * page <= limit)
        src.backup(
            db,
            pages=128,
            progress=lambda _, left, total: require(total * page <= limit),
        )
        return sqlite_inventory(db)


def restore(engine, inventory, path, image, capacity):
    require(type(capacity) is int and 0 < capacity <= 256 * 1024**3)
    if engine == "postgres":
        check_postgres(inventory, path, image, capacity=capacity)
    elif engine == "mysql":
        check_mysql(inventory, path, image, capacity=capacity)
    else:
        require(engine == "sqlite")
        with closing(
            sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)
        ) as db:
            db.execute("pragma trusted_schema=OFF")
            require(sqlite_inventory(db) == inventory)
