#!/usr/bin/env python3
"""Build or stage a Rust cdylib for one Flutter target."""

import argparse
from pathlib import Path
import platform
import shutil
import subprocess

APP = Path(__file__).resolve().parents[1]
PLATFORMS = {
    "macos-arm64": ("aarch64-apple-darwin", "libpairlink.dylib"),
    "macos-x64": ("x86_64-apple-darwin", "libpairlink.dylib"),
    "linux-arm64": ("aarch64-unknown-linux-gnu", "libpairlink.so"),
    "linux-x64": ("x86_64-unknown-linux-gnu", "libpairlink.so"),
    "windows-arm64": ("aarch64-pc-windows-msvc", "pairlink.dll"),
    "windows-x64": ("x86_64-pc-windows-msvc", "pairlink.dll"),
    "ios-arm64": ("aarch64-apple-ios", "libpairlink.dylib"),
    "ios-simulator-arm64": ("aarch64-apple-ios-sim", "libpairlink.dylib"),
    "ios-simulator-x64": ("x86_64-apple-ios", "libpairlink.dylib"),
    "android-arm64": ("aarch64-linux-android", "libpairlink.so"),
    "android-arm": ("armv7-linux-androideabi", "libpairlink.so"),
    "android-x64": ("x86_64-linux-android", "libpairlink.so"),
}


def stage(build, supplied):
    triple, filename = PLATFORMS[build]
    if supplied is None:
        subprocess.run(
            ["cargo", "build", "--release", "--locked", "--lib", "--target", triple],
            check=True,
            cwd=APP.parent,
        )
        supplied = APP.parent / "target" / triple / "release" / filename
    staged = APP / "native" / build / filename
    staged.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(supplied, staged)
    print(staged)


def main():
    machine = platform.machine().lower()
    architecture = {"aarch64": "arm64", "arm64": "arm64", "amd64": "x64", "x86_64": "x64"}.get(machine)
    system = {"Darwin": "macos", "Linux": "linux", "Windows": "windows"}.get(platform.system())
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", nargs="?", default=f"{system}-{architecture}", choices=PLATFORMS)
    parser.add_argument("--library", type=Path, help="stage a previously compiled dynamic library")
    options = parser.parse_args()
    stage(options.target, options.library)


if __name__ == "__main__":
    main()
