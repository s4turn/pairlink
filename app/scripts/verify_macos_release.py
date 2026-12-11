#!/usr/bin/env python3
"""Verify an extracted Developer ID distribution build of Pairlink on macOS."""

import argparse
import os
from pathlib import Path
import plistlib
import re
import subprocess


MACH_MAGICS = {
    bytes.fromhex(hex_magic) for hex_magic in (
        "feedface", "cefaedfe", "feedfacf", "cffaedfe",
        "cafebabe", "bebafeca", "cafebabf", "bfbafeca",
    )
}


def run(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT)


def check_native_code(app, required_archs):
    contents = app / "Contents"
    for required in ("MacOS/pairlink", "Frameworks/App.framework/App", "Frameworks/pairlink.framework/pairlink"):
        if not (contents / required).is_file():
            raise ValueError(f"Missing {required} from the distribution bundle.")
    if any(contents.rglob("kernel_blob.bin")):
        raise ValueError("A macOS distribution package must use a Flutter Release/AOT build.")

    count = 0
    for path in contents.rglob("*"):
        if path.is_symlink() or not path.is_file():
            continue
        with path.open("rb") as binary:
            if binary.read(4) not in MACH_MAGICS:
                continue
        count += 1
        archs = set(run("lipo", "-archs", path).split())
        if not required_archs <= archs:
            raise ValueError(f"{path.relative_to(app)} lacks one of the required slices: {required_archs}.")
        commands = run("otool", "-arch", "all", "-l", path)
        for rpath in re.findall(r"cmd LC_RPATH\n\s+cmdsize \d+\n\s+path (.*?) \(offset \d+\)", commands):
            if rpath.startswith(("/usr/lib/", "/System/Library/")) and os.path.normpath(rpath) == rpath:
                continue
            anchor, _, suffix = rpath.partition("/")
            base = {"@loader_path": path.parent, "@executable_path": contents / "MacOS"}.get(anchor)
            if base is None or not (base / suffix).resolve().is_relative_to(app):
                raise ValueError(f"{path.relative_to(app)} contains an external library search path: {rpath}")
    if not count:
        raise ValueError("No Mach-O code found in the distribution bundle.")
    return count


def verify(app, team, version, build, archs):
    app = app.resolve()
    if not re.fullmatch(r"[A-Z0-9]{10}", team):
        raise ValueError("Supply the expected 10-character Apple Developer Team ID.")
    with (app / "Contents/Info.plist").open("rb") as source:
        info = plistlib.load(source)
    identity = (info.get("CFBundleIdentifier"), info.get("CFBundleShortVersionString"), info.get("CFBundleVersion"))
    if identity != ("org.pairlink.pairlink", version, build):
        raise ValueError(f"Bundle identifier, version, or build differs: {identity}.")
    count = check_native_code(app, archs)
    run("codesign", "--verify", "--deep", "--strict", "--all-architectures", app)
    # Apple's Developer ID Application leaf and intermediate certificate OIDs.
    requirement = (f'=anchor apple generic and certificate leaf[subject.OU] = "{team}" '
                   'and certificate 1[field.1.2.840.113635.100.6.2.6] exists '
                   'and certificate leaf[field.1.2.840.113635.100.6.1.13] exists')
    run("codesign", "--verify", "--strict", "--all-architectures", "-R" + requirement, app)
    for arch in archs:
        signature = run("codesign", "-dv", "--verbose=4", "--arch", arch, app)
        flags = re.search(r"\bflags=0x([\da-fA-F]+)", signature)
        if flags is None or not (int(flags[1], 16) & 0x10000):
            raise ValueError(f"The {arch} executable must enable the hardened runtime.")
    if run("spctl", "--status").strip() != "assessments enabled":
        raise ValueError("Run the distribution check on a Mac with Gatekeeper enabled.")
    run("xcrun", "stapler", "validate", app)
    run("spctl", "--assess", "--type", "execute", "--verbose=4", app)
    run("syspolicy_check", "distribution", app)
    print(f"Verified Pairlink {version} (build {build}), team {team}, {count} Mach-O binaries.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path, help="Pairlink.app extracted from the final distribution archive")
    parser.add_argument("--team", required=True, help="the publisher's expected Apple Developer Team ID")
    parser.add_argument("--version", required=True)
    parser.add_argument("--build", required=True)
    parser.add_argument("--arch", choices=("arm64", "x86_64"), nargs="+", default=["arm64"])
    args = parser.parse_args()
    try:
        verify(args.app, args.team, args.version, args.build, set(args.arch))
    except subprocess.CalledProcessError as error:
        parser.exit(1, f"{error.cmd[0]} failed ({error.returncode}): {error.output.strip()}\n")
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
