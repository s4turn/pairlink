#!/usr/bin/env python3
"""Build the current public Pairlink release without replacing a running installation."""

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import tempfile
from urllib.request import Request, urlopen

URL = "https://github.com/s4turn/pairlink"
REPO_ID = 1492152178
API = f"https://api.github.com/repositories/{REPO_ID}"
# The first pilot predates immutable releases and build manifests.
LEGACY_TAG = "v0.2.1"
LEGACY_COMMIT = "5060d864948d105bd1053bddbfdc4c51e1073fba"
MARKER = ".pairlink-update.json"


@dataclass(frozen=True)
class Release:
    tag: str
    commit: str
    tag_object: str


def read_url(url):
    request = Request(url, headers={"User-Agent": "Pairlink-source-updater"})
    with urlopen(request, timeout=30) as response:
        data = response.read(1024 * 1024 + 1)
    if len(data) > 1024 * 1024:
        raise ValueError("Release metadata exceeds 1 MiB.")
    return data


def output(*args, cwd=None):
    return subprocess.check_output(args, cwd=cwd, text=True).strip()


def validate_release(metadata):
    tag = metadata["tag_name"]
    commit = metadata["target_commitish"]
    if (metadata["draft"] or metadata["prerelease"] or not re.fullmatch(r"v\d+\.\d+\.\d+", tag)
            or not re.fullmatch(r"[0-9a-f]{40}", commit)
            or metadata["html_url"] != f"{URL}/releases/tag/{tag}"):
        raise ValueError("Expected a published Pairlink tag with an exact source commit.")

    if tag == LEGACY_TAG:
        if commit != LEGACY_COMMIT or metadata["id"] != 478597493:
            raise ValueError("The original pilot release identity or commit has changed.")
        return tag, commit
    if metadata.get("immutable") is not True:
        raise ValueError("The public release must be immutable before building it.")
    assets = [asset for asset in metadata["assets"] if asset["name"] == "release-manifest.json"]
    if len(assets) != 1 or assets[0]["state"] != "uploaded":
        raise ValueError("The immutable release must have one published release manifest.")
    manifest_url = f"{URL}/releases/download/{tag}/release-manifest.json"
    if assets[0]["browser_download_url"] != manifest_url:
        raise ValueError("Unexpected release manifest location.")
    data = read_url(manifest_url)
    if assets[0]["digest"] != "sha256:" + hashlib.sha256(data).hexdigest():
        raise ValueError("Downloaded manifest differs from the immutable release asset.")
    manifest = json.loads(data)
    if (manifest.get("schema") != 1 or manifest.get("repository_id") != REPO_ID
            or manifest.get("commit") != commit or manifest.get("version") != tag[1:]):
        raise ValueError("The immutable release manifest disagrees with the repository, version or source commit.")
    return tag, commit


def latest_release():
    tag, commit = validate_release(json.loads(read_url(f"{API}/releases/latest")))
    ref = f"refs/tags/{tag}"
    lines = output("git", "ls-remote", "--tags", URL, ref, ref + "^{}").splitlines()
    refs = {name: sha for sha, name in (line.split() for line in lines)}
    if (not re.fullmatch(r"[0-9a-f]{40}", refs.get(ref, ""))
            or refs.get(ref + "^{}", refs.get(ref)) != commit):
        raise ValueError("The Git tag differs from the commit published in the release.")
    return Release(tag, commit, refs[ref])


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


def checkout(source, release):
    subprocess.run(["git", "clone", "--depth", "1", "--branch", release.tag, "--", URL, source], check=True)
    ref = f"refs/tags/{release.tag}"
    if (output("git", "rev-parse", "--verify", ref, cwd=source) != release.tag_object
            or output("git", "rev-parse", "--verify", ref + "^{commit}", cwd=source) != release.commit
            or output("git", "rev-parse", "HEAD", cwd=source) != release.commit
            or output("git", "status", "--porcelain", cwd=source)):
        raise ValueError("The clean checkout and tag must both match the published source commit.")


def entrypoint(mode, system):
    if system == "windows":
        return Path("pairlink.exe")
    if mode == "desktop" and system == "macos":
        return Path("pairlink.app/Contents/MacOS/pairlink")
    return Path("pairlink")


def tree_digest(root):
    """Hash the complete payload, including relative names, modes and unexpanded links."""
    digest = hashlib.sha256()
    for directory, dirs, files in os.walk(root, followlinks=False, onerror=raise_io_error):
        dirs.sort()
        for name in sorted(dirs + files):
            item = Path(directory) / name
            rel = item.relative_to(root).as_posix()
            if rel == MARKER:
                continue
            info = item.lstat()
            record = [rel, stat.S_IMODE(info.st_mode)]
            if stat.S_ISLNK(info.st_mode):
                target = os.readlink(item)
                if os.path.isabs(target) or root not in item.resolve(strict=True).parents:
                    raise ValueError(f"Unexpected external or invalid product link: {rel}")
                record.extend(["link", target])
            elif stat.S_ISDIR(info.st_mode):
                record.append("directory")
            elif stat.S_ISREG(info.st_mode):
                file_digest = hashlib.sha256()
                with item.open("rb") as handle:
                    for block in iter(lambda: handle.read(1024 * 1024), b""):
                        file_digest.update(block)
                record.extend(["file", info.st_size, file_digest.hexdigest()])
            else:
                raise ValueError(f"Unexpected product file type: {rel}")
            digest.update(json.dumps(record, ensure_ascii=True).encode("ascii") + b"\n")
    return digest.hexdigest()


def raise_io_error(error):
    raise error


def verify_saved(directory, receipt, binary):
    if directory.is_symlink() or not directory.is_dir():
        return False
    marker = directory / MARKER
    try:
        if marker.is_symlink() or not marker.is_file() or not (directory / binary).is_file():
            return False
        stored = json.loads(marker.read_text(encoding="utf-8"))
        return stored == {**receipt, "tree_sha256": tree_digest(directory)}
    except (OSError, ValueError, RecursionError, RuntimeError):
        # Unreadable, partial and legacy cache entries are preserved beside their replacements.
        return False


def update(mode, root, system, arch):
    release = latest_release()
    parent = root.resolve() / release.tag
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    stem = f"{system}-{arch}-{mode}"
    binary = entrypoint(mode, system)
    receipt = {"schema": 2, "tag": release.tag, "commit": release.commit,
               "tag_object": release.tag_object, "product": stem}
    # Build at most once. Concurrent repairs can race to publish the same candidate.
    with tempfile.TemporaryDirectory(prefix=".building-", dir=parent) as work:
        source, staged = Path(work) / "source", Path(work) / "product"
        number = 0
        while True:
            installed = parent / (stem if number == 0 else f"{stem}-repair-{number}")
            if os.path.lexists(installed):
                if verify_saved(installed, receipt, binary):
                    break
                print(f"Preserving incomplete or older build at {installed}.", file=sys.stderr)
                number += 1
                continue
            if not staged.exists():
                checkout(source, release)
                print(f"Building {release.tag} from {release.commit}.", flush=True)
                helper = source / "scripts/build_source.py"
                if release.tag == LEGACY_TAG:
                    helper = Path(__file__).resolve().with_name("build_source.py")
                subprocess.run([sys.executable, "-I", helper, mode, staged, system, arch], cwd=source, check=True)
                if (not (staged / binary).is_file() or not os.access(staged / binary, os.X_OK)
                        or os.path.lexists(staged / MARKER)):
                    raise ValueError("Expected a fresh product containing an executable.")
                data = {**receipt, "tree_sha256": tree_digest(staged)}
                (staged / MARKER).write_text(json.dumps(data) + "\n", encoding="utf-8")
            try:
                staged.rename(installed)
                break
            except OSError:
                if not os.path.lexists(installed):
                    raise
    launch = "pairlink.app" if mode == "desktop" and system == "macos" else binary
    print(f"Pairlink {release.tag} ({release.commit[:12]}) is ready.\n{installed / launch}")
    return installed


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
