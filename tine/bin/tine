#!/usr/bin/env -S python3 -SIB

# SPDX-FileCopyrightText: Amutable GmbH <https://amutable.com/>
# SPDX-License-Identifier: MPL-2.0

"""Keep tine at the commit the project pins, then run it.

    bin/tine buck build //...

`tine init --bootstrap` copies this file into a project as `bin/tine`, and the project commits it.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# tine needs Python 3.12. On an older host, the annotations below would fail with a TypeError instead.
if sys.version_info < (3, 12):  # noqa: UP036
    raise SystemExit("tine: Python 3.12 or newer is required")

# git sets these variables when it runs a hook or a `git rebase --exec` command. `git -C` does not
# override them, so git would operate on the repository of the hook instead of the checkout.
GIT_LOCATION_VARS = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_NAMESPACE",
)

# This ref names the commit that this script last checked out. A checkout at another commit can contain
# commits of a developer. A checkout of another commit would detach HEAD from them, and the developer
# would have to find them in the reflog.
CHECKED_OUT = "refs/tine/bootstrap"


def run_git(
    args: tuple[str, ...], directory: Path, stderr: int | None = None, interruptible: bool = True
) -> tuple[int, str]:
    environment = {k: v for k, v in os.environ.items() if k not in GIT_LOCATION_VARS}
    with subprocess.Popen(
        ["git", "-C", str(directory), *args],
        env=environment,
        stdout=subprocess.PIPE,
        stderr=stderr,
        text=True,
        # git updates the work tree before it moves HEAD. A `git checkout` that stops halfway leaves
        # changed files at the old HEAD, and follow() then leaves the checkout alone on every later
        # run. Ctrl-C sends SIGINT to every process in the terminal's foreground process group. git in
        # a process group of its own does not get that SIGINT, and Popen lets it run to the end.
        # subprocess.run() would kill git after Ctrl-C.
        process_group=None if interruptible else 0,
    ) as process:
        stdout, _ = process.communicate()
    return process.wait(), stdout.strip()


def git(*args: str, directory: Path, interruptible: bool = True) -> str:
    status, stdout = run_git(args, directory, interruptible=interruptible)
    if status:
        raise SystemExit(status)
    return stdout


def query(*args: str, directory: Path) -> str | None:
    """Return the output of a git command that is expected to fail at times, or None if it does."""
    status, stdout = run_git(args, directory, stderr=subprocess.DEVNULL)
    return None if status else stdout


def check_out(checkout: Path, pin: dict[str, str]) -> None:
    if query("cat-file", "-e", f"{pin['commit']}^{{commit}}", directory=checkout) is None:
        # A project can move the pin to another repository, such as a fork.
        git("remote", "set-url", "origin", pin["repository"], directory=checkout)
        git("fetch", "--quiet", "origin", pin["ref"], directory=checkout)
    git(
        "-c",
        "advice.detachedHead=false",
        "checkout",
        "--quiet",
        "--detach",
        pin["commit"],
        directory=checkout,
        interruptible=False,
    )
    git("update-ref", CHECKED_OUT, pin["commit"], directory=checkout)


def clone(root: Path, checkout: Path, pin: dict[str, str]) -> None:
    # The clone is renamed to `checkout` only once it is at the pin. A run that is interrupted
    # earlier leaves no checkout behind, so the next run clones again. A run that is killed leaves
    # `staging` behind in `.buck`. `tine init` adds `.buck` to `.gitignore`, or prints that the project
    # has to add it.
    (root / ".buck").mkdir(exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix="tine.", suffix=".tmp", dir=root / ".buck"))
    try:
        git("clone", "--quiet", "--no-checkout", "--", pin["repository"], str(staging), directory=root)
        check_out(staging, pin)
        staging.rename(checkout)
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def follow(checkout: Path, pin: dict[str, str]) -> None:
    """Move the checkout to the pin, unless somebody works on tine in it."""
    head = git("rev-parse", "HEAD", directory=checkout)
    detached = query("symbolic-ref", "--quiet", "HEAD", directory=checkout) is None
    checked_out = query("rev-parse", "--quiet", "--verify", CHECKED_OUT, directory=checkout)
    if head == pin["commit"]:
        # A developer can move the checkout to the pin by hand, and a submodule or a clone of another
        # script has no CHECKED_OUT. CHECKED_OUT has to name the pin, or no later pin moves the checkout.
        if detached and checked_out != head:
            git("update-ref", CHECKED_OUT, head, directory=checkout)
        return
    # A branch, a commit of a developer or uncommitted changes stay as they are.
    if detached and checked_out == head and not git("status", "--porcelain", directory=checkout):
        try:
            check_out(checkout, pin)
            return
        except SystemExit:
            # git printed why it failed, for example when the machine is offline.
            pass
    print(
        f"tine: {checkout} is at {head[:12]}, but tine.lock.json pins {pin['commit'][:12]}", file=sys.stderr
    )


def main() -> None:
    # `__file__` can be a symlink. The project is the one that contains the file it points to.
    directory = Path(__file__).resolve().parent.parent
    # A project can keep this script, tine.toml and tine.lock.json in its tine/ directory. The first
    # run stages its clone in `.buck` of the project root, the directory that contains `.buckconfig`.
    # `tine init` adds that `.buck` to `.gitignore`.
    root = directory if (directory / ".buckconfig").exists() else directory.parent
    checkout = directory / "tine"
    pin = json.loads((directory / "tine.lock.json").read_text(encoding="utf-8"))["tine"]
    # `tine mount` creates an empty directory for a mount, and a rename replaces it.
    if not checkout.exists() or not any(checkout.iterdir()):
        clone(root, checkout, pin)
    elif (checkout / ".git").exists():
        follow(checkout, pin)
    command = checkout / "bin" / "tine"
    os.execv(command, [str(command), *sys.argv[1:]])


if __name__ == "__main__":
    main()
