"""Build the Android pilot from a single Git commit in a fresh directory."""

import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
from tempfile import NamedTemporaryFile, TemporaryDirectory
from zipfile import ZipFile

from verify_apk import verify_core


RUST_TARGET = "aarch64-linux-android"
NDK_VERSION = "28.2.13676358"


def flutter_executable(root):
    override = os.environ.get("FLUTTER_ROOT")
    if override:
        executable = Path(override) / "bin/flutter"
    else:
        found = shutil.which("flutter")
        executable = Path(found) if found else root / "app/.tooling/flutter/bin/flutter"
    if not executable.is_file():
        raise ValueError("Set FLUTTER_ROOT to the Flutter SDK or put flutter on PATH.")
    return executable.resolve()


def build_tools(root):
    system = platform.system()
    if system not in ("Darwin", "Linux"):
        raise ValueError("The Android pilot publisher builds on macOS or Linux.")
    default_sdk = Path.home() / ("Library/Android/sdk" if system == "Darwin" else "Android/Sdk")
    sdk = Path(os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT") or default_sdk).resolve()
    host = "darwin-x86_64" if system == "Darwin" else "linux-x86_64"
    ndk = sdk / "ndk" / NDK_VERSION / "toolchains/llvm/prebuilt" / host / "bin"
    for name in ("aarch64-linux-android24-clang", "llvm-ar", "llvm-strip"):
        if not (ndk / name).is_file():
            raise ValueError(f"Install Android NDK {NDK_VERSION} under {sdk}; missing {name}.")
    return flutter_executable(root), sdk, ndk


def checkout_commit(repo, commit, source):
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("Supply the full Git commit SHA for the pilot build.")
    subprocess.run(["git", "init", "--quiet", source], check=True)
    subprocess.run(["git", "fetch", "--quiet", "--no-tags", "--depth=1", repo, commit],
                   cwd=source, check=True)
    subprocess.run(["git", "checkout", "--quiet", "--detach", "FETCH_HEAD"],
                   cwd=source, check=True)
    actual = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=source, text=True).strip()
    if actual != commit:
        raise ValueError("The build checkout differs from the requested commit.")


def build_android(root, commit, workspace, apk):
    """Produce a newly compiled APK at apk; release metadata/signing checks follow in the publisher."""
    root = Path(root).resolve()
    apk = Path(apk).resolve()
    flutter, sdk, ndk = build_tools(root)
    with TemporaryDirectory(prefix="android-build-", dir=workspace) as work:
        work = Path(work).resolve()
        source = work / "source"
        checkout_commit(root, commit, source)
        cargo_dir = work / "cargo-output"
        app = source / "app"
        clang = str(ndk / "aarch64-linux-android24-clang")
        env = dict(os.environ, ANDROID_HOME=str(sdk), ANDROID_SDK_ROOT=str(sdk),
                   CARGO_TARGET_DIR=str(cargo_dir), CC_aarch64_linux_android=clang,
                   AR_aarch64_linux_android=str(ndk / "llvm-ar"),
                   CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=clang)
        java = Path("/Applications/Android Studio.app/Contents/jbr/Contents/Home")
        if java.is_dir():
            env.setdefault("JAVA_HOME", str(java))

        def run(*args, cwd):
            subprocess.run(args, cwd=cwd, env=env, check=True)

        run("cargo", "build", "--release", "--locked", "--lib", "--target", RUST_TARGET, cwd=source)
        library = cargo_dir / RUST_TARGET / "release/libpairlink.so"
        run(sys.executable, "scripts/stage_native.py", "android-arm64", "--library", library, cwd=app)
        run(flutter, "pub", "get", "--enforce-lockfile", cwd=app)
        run(flutter, "build", "apk", "--debug", "--no-pub", "--target-platform=android-arm64", cwd=app)
        # Detect toolchain migrations that change committed sources or dependency locks during a build.
        run("git", "diff", "--exit-code", "HEAD", "--", cwd=source)
        built = app / "build/app/outputs/flutter-apk/app-debug.apk"
        with ZipFile(built) as archive:
            name = "lib/arm64-v8a/libpairlink.so"
            if archive.namelist().count(name) != 1:
                raise ValueError(f"Missing or duplicate {name}.")
            verify_core(archive.read(name), "arm64-v8a", cargo_dir, str(ndk / "llvm-strip"))
        # Keep an incomplete copy out of the publisher's inputs on interrupted or failed builds.
        with NamedTemporaryFile(dir=apk.parent, delete=False) as temporary:
            staged = Path(temporary.name)
        try:
            shutil.copyfile(built, staged)
            os.replace(staged, apk)
        finally:
            staged.unlink(missing_ok=True)
