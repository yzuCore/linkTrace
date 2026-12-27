"""Copy the engine from this repository's last commit into an Actualic checkout.

    python tools/copy_to_actualic.py ../Actualic [--check]

They go in security/linktrace. The server, the command line and the tracer stay here, so the bot has no code that
opens a link. --check changes nothing: it says which files differ, and fails if any do.
"""

import argparse
import subprocess
import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
FILES = [f"{name}.py" for name in ("__init__", "engine", "links", "lookalikes", "phishtank", "store")]


def git(folder, *arguments):
    return subprocess.run(["git", *arguments], cwd=folder, capture_output=True, check=True, timeout=60).stdout


def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("--check", action="store_true")
    options = parser.parse_args(arguments)
    if not (options.checkout / "bot.py").is_file():
        sys.exit("That isn't an Actualic checkout.")
    wanted = {name: git(PROJECT, "show", f"HEAD:linktrace/{name}").replace(b"\r\n", b"\n") for name in FILES}
    here = {name: options.checkout / "security" / "linktrace" / name for name in FILES}
    different = [name for name, path in here.items()
                 if not path.is_file() or path.read_bytes().replace(b"\r\n", b"\n") != wanted[name]]
    if options.check or not different:
        print("\n".join(f"Different: {name}" for name in different) or "Every file matches.")
        sys.exit(bool(different))
    if git(options.checkout, "status", "--porcelain", "--", *(f"security/linktrace/{name}" for name in different)).strip():
        sys.exit("Those files have uncommitted changes, so nothing was copied.")
    for name in different:
        here[name].parent.mkdir(exist_ok=True)
        here[name].write_bytes(wanted[name])
    print(f"Copied {len(different)} files from {git(PROJECT, 'rev-parse', '--short', 'HEAD').decode().strip()}.")


if __name__ == "__main__":
    main()
