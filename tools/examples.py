"""Run every command shown in docs/examples.md and README.md and write its real output below it.

python tools/examples.py          update the files
python tools/examples.py --check  fail if the shown output is not what the commands print
"""

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BLOCK = re.compile(r"(```console\n\$ ([^\n]+)\n).*?(```\n)", re.S)
ENV = os.environ | {"PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}"}


def output(match: re.Match) -> str:
    command = match[2]
    done = subprocess.run(command, shell=True, cwd=ROOT, env=ENV, capture_output=True, text=True)  # noqa: S602
    if done.returncode:
        raise SystemExit(f"{command}\n{done.stdout}{done.stderr}")
    lines = (line.rstrip() for line in done.stdout.strip("\n").split("\n"))
    return f"```console\n$ {command}\n\n" + "\n".join(lines) + "\n" + match[3]


def main() -> int:
    stale = 0
    for path in (ROOT / "docs" / "examples.md", ROOT / "README.md"):
        old = path.read_text()
        new = BLOCK.sub(output, old)
        print(f"  {path.name}: {len(BLOCK.findall(old))} commands, {'up to date' if new == old else 'changed'}")
        if new != old:
            stale = 1
            if "--check" not in sys.argv:
                path.write_text(new)
    return stale if "--check" in sys.argv else 0


if __name__ == "__main__":
    sys.exit(main())
