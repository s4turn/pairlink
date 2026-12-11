#!/usr/bin/env python3
"""Build the current private Pairlink release without changing an existing installation."""

import argparse
import errno
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile

REPO = "s4turn/pairlink"
URL = f"https://github.com/{REPO}"
MARKER = ".pairlink-update.json"


def output(*args, cwd=None):
    return subprocess.check_output(args, cwd=cwd, text=True).strip()


def latest_tag():
    metadata = json.loads(output("gh", "release", "view", "--repo", f"github.com/{REPO}",
                                 "--json", "tagName,isDraft,isPrerelease"))
    tag = metadata["tagName"]
    if metadata["isDraft"] or metadata["isPrerelease"] or not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        raise ValueError("Expected a published Pairlink version tag such as v0.2.1.")
    ref = json.loads(output("gh", "api", "--hostname", "github.com", f"repos/{REPO}/git/ref/tags/{tag}"))
    obj = ref["object"]
    if (ref["ref"] != f"refs/tags/{tag}" or obj["type"] not in ("tag", "commit")
            or not re.fullmatch(r"[0-9a-f]{40}", obj["sha"])):
        raise ValueError("GitHub returned an invalid release tag.")
    return tag, obj["sha"]


def host():
    system = {"Darwin": "macos", "Linux": "linux", "Windows": "windows"}.get(platform.system())
    arch = {"aarch64": "arm64", "arm64": "arm64", "amd64": "x64",
            "x86_64": "x64"}.get(platform.machine().lower())
    if not system or not arch:
        raise ValueError("Source updates support macOS, Windows and Linux on ARM64 or x64.")
    return system, arch


def default_directory(system):
    if system == "windows":
        return Path(os.environ["LOCALAPPDATA"]) / "PairlinkBuilds"
    if system == "macos":
        return Path.home() / "Library/Developer/Pairlink/SourceBuilds"
    return Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local/share")) / "pairlink-builds"


def checkout(source, tag, expected):
    subprocess.run(["gh", "repo", "clone", URL, source, "--", "--depth", "1", "--branch", tag], check=True)
    ref = f"refs/tags/{tag}"
    if output("git", "rev-parse", "--verify", ref, cwd=source) != expected:
        raise ValueError("The release tag changed during download. Check the release before retrying.")
    commit = output("git", "rev-parse", "--verify", ref + "^{commit}", cwd=source)
    if output("git", "rev-parse", "HEAD", cwd=source) != commit:
        raise ValueError("The checkout does not match the published release.")
    return commit


def entrypoint(mode, system):
    if system == "windows":
        return Path("pairlink.exe")
    if mode == "desktop" and system == "macos":
        return Path("pairlink.app/Contents/MacOS/pairlink")
    return Path("pairlink")


def build(source, staged, mode, system, arch):
    # stage_native.py expects Cargo's output under the checkout's target directory.
    env = dict(os.environ, CARGO_TARGET_DIR=str(source / "target"))

    def run(*args, cwd=source):
        subprocess.run(args, cwd=cwd, env=env, check=True)

    if mode == "relay":
        run("cargo", "build", "--release", "--locked", "--bin", "pairlink")
        staged.mkdir()
        binary = entrypoint(mode, system)
        shutil.copy2(source / "target/release" / binary, staged / binary)
        return

    app = source / "app"
    flutter = shutil.which("flutter")
    if not flutter:
        raise ValueError("Install Flutter and put its bin directory on PATH to build the desktop app.")
    run(flutter, "pub", "get", "--enforce-lockfile", cwd=app)
    run(sys.executable, "scripts/stage_native.py", cwd=app)
    build_mode = "--debug" if system == "macos" else "--release"
    target_args = [f"--target-platform=linux-{arch}"] if system == "linux" else []
    run(flutter, "build", system, build_mode, "--no-pub", *target_args, cwd=app)
    products = app / "build" / system
    if system == "macos":
        staged.mkdir()
        bundle = products / "Build/Products/Debug/pairlink.app"
        run("ditto", "--norsrc", "--noextattr", "--noqtn", bundle, staged / "pairlink.app")
        run("codesign", "--verify", "--deep", "--strict", staged / "pairlink.app")
    else:
        bundle = products / arch / ("release/bundle" if system == "linux" else "runner/Release")
        shutil.copytree(bundle, staged, symlinks=True)


def verify_saved(directory, relative_exe, expected_tag):
    marker = json.loads((directory / MARKER).read_text(encoding="utf-8"))
    if marker["tag_object"] != expected_tag:
        raise ValueError(f"The published tag differs from the tag previously built in {directory}.")
    if not (directory / relative_exe).is_file():
        raise ValueError(f"The previous build is incomplete. Move {directory} aside before rebuilding.")
    return marker["commit"]


def update(mode, root, system, arch):
    tag, expected = latest_tag()
    parent = root.resolve() / tag
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    installed = parent / f"{system}-{arch}-{mode}"
    binary = entrypoint(mode, system)
    if not installed.exists():
        with tempfile.TemporaryDirectory(prefix=".building-", dir=parent) as work:
            source = Path(work) / "source"
            staged = Path(work) / "product"
            commit = checkout(source, tag, expected)
            print(f"Building {tag} from {commit}.", flush=True)
            build(source, staged, mode, system, arch)
            if not (staged / binary).is_file():
                raise ValueError("Build finished without the expected executable.")
            record = {"tag_object": expected, "commit": commit}
            (staged / MARKER).write_text(json.dumps(record) + "\n", encoding="utf-8")
            try:
                staged.rename(installed)
            except OSError as error:
                # Two builds can finish together. Validate the first one's result below.
                if error.errno not in (errno.EEXIST, errno.ENOTEMPTY) or not installed.is_dir():
                    raise
    commit = verify_saved(installed, binary, expected)
    launch = "pairlink.app" if mode == "desktop" and system == "macos" else binary
    print(f"Pairlink {tag} ({commit[:12]}) is ready.\n{installed / launch}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("desktop", "relay"))
    parser.add_argument("--directory", type=Path, help="directory for completed, versioned builds")
    args = parser.parse_args()
    try:
        system, arch = host()
        update(args.mode, args.directory or default_directory(system), system, arch)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Update failed: {error}\n")


if __name__ == "__main__":
    main()
