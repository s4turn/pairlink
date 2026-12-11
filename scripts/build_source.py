#!/usr/bin/env python3
"""Build and stage the desktop app or relay from this verified source checkout."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys


def build(source, staged, mode, system, arch):
    # stage_native.py expects Cargo's output under the checkout's target directory.
    env = dict(os.environ, CARGO_TARGET_DIR=str(source / "target"))

    def run(*args, cwd=source):
        subprocess.run(args, cwd=cwd, env=env, check=True)

    if mode == "relay":
        run("cargo", "build", "--release", "--locked", "--bin", "pairlink")
        staged.mkdir()
        binary = Path("pairlink.exe" if system == "windows" else "pairlink")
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("desktop", "relay"))
    parser.add_argument("staged", type=Path)
    parser.add_argument("system", choices=("macos", "windows", "linux"))
    parser.add_argument("arch", choices=("arm64", "x64"))
    args = parser.parse_args()
    build(Path.cwd(), args.staged, args.mode, args.system, args.arch)


if __name__ == "__main__":
    main()
