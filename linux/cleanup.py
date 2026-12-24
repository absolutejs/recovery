"""Remove only the exact sandbox recorded by this restore service."""

import os
import re
from pathlib import Path

from recovery import require, run

path = Path(os.environ["STATE_DIRECTORY"]) / "guest"
if path.exists():
    name = path.read_text()
    require(re.fullmatch("recovery-drill-[0-9a-f]{20}", name))
    env = {"DOCKER_HOST": os.environ["DOCKER_HOST"]}
    require(env["DOCKER_HOST"].startswith("unix://"))
    if run(
        ["docker", "ps", "-aq", "--filter", "name=^/" + name + "$"], env=env
    ).strip():
        run(["docker", "rm", "-fv", name], env=env)
    path.unlink()
