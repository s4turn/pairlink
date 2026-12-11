#!/usr/bin/env python3
"""Build and publish the public Android pilot from an exact Git commit."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import uuid
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
REPO = "s4turn/pairlink"
REPO_ID = 1492152178
URL = f"https://github.com/{REPO}"
LOCK = "heads/pairlink-release-lock"
MANIFEST = "release-manifest.json"
SUMS = "SHA256SUMS"
APP_ID = "org.pairlink.pairlink"
PILOT_CERT = "8510234566b5efc40384668dffa6c5ab31049d9977890046709e1d9da2cc43bd"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def version_info(commit):
    spec = run("git", "show", f"{commit}:app/pubspec.yaml")
    match = re.search(r"^version:\s*(\d+\.\d+\.\d+)\+([1-9]\d*)\s*$", spec, re.MULTILINE)
    require(match, "Set the Flutter package version to X.Y.Z+BUILD.")
    return match[1], int(match[2])


def verify_android(apk, version, build, tools):
    metadata = run(tools / "aapt", "dump", "badging", apk).splitlines()
    expected = f"package: name='{APP_ID}' versionCode='{build}' versionName='{version}'"
    require(metadata[0].startswith(expected + " "), "Android package ID, version or build differs.")
    require("application-debuggable" in metadata and "native-code: 'arm64-v8a'" in metadata,
            "Expected the ARM64 Android pilot debug build.")
    info = run(tools / "apksigner", "verify", "--print-certs", apk)
    signers = re.findall(r"^Signer #\d+ certificate SHA-256 digest: (\w+)$", info, re.MULTILINE)
    require(signers == [PILOT_CERT], "Android update signer differs from the installed pilot.")
    with ZipFile(apk) as archive:
        for library in ("libflutter.so", "libpairlink.so"):
            name = f"lib/arm64-v8a/{library}"
            require(archive.namelist().count(name) == 1, f"Missing or duplicate {name}.")
    run(tools / "zipalign", "-c", "-P", "16", "4", apk)


def apk_name(version):
    return f"Pairlink-{version}-Android-arm64-debug.apk"


def release_records(version, build, commit, apk_digest, apk_size):
    name = apk_name(version)
    require(re.fullmatch(r"[0-9a-f]{64}", apk_digest) and apk_size > 0, "Invalid APK digest or size.")
    details = {"schema": 1, "repository_id": REPO_ID, "version": version, "build": build,
               "commit": commit, "assets": {name: {"sha256": apk_digest, "size": apk_size}}}
    manifest = (json.dumps(details, sort_keys=True, indent=2) + "\n").encode()
    hashes = {name: apk_digest, MANIFEST: hashlib.sha256(manifest).hexdigest()}
    sums = "".join(f"{digest}  {key}\n" for key, digest in sorted(hashes.items())).encode()
    return {MANIFEST: manifest, SUMS: sums}, {**hashes, SUMS: hashlib.sha256(sums).hexdigest()}


def prepare(directory, version, build, commit, tools):
    from build_pilot import build_android
    name = apk_name(version)
    apk = directory / name
    build_android(ROOT, commit, directory, apk)
    verify_android(apk, version, build, tools)
    digest = hashlib.sha256()
    with apk.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    records, hashes = release_records(version, build, commit, digest.hexdigest(), apk.stat().st_size)
    for filename, contents in records.items():
        (directory / filename).write_bytes(contents)
    return hashes


def api(endpoint="", *, method="GET", data=None, optional=False):
    args = ["gh", "api", "--hostname", "github.com", "--method", method, f"repos/{REPO}{endpoint}"]
    if data is not None:
        args += ["--input", "-"]
    result = subprocess.run(args, input=json.dumps(data) if data is not None else None,
                            capture_output=True, text=True)
    if result.returncode:
        if optional and "(HTTP 404)" in result.stderr:
            return None
        raise RuntimeError(result.stderr.strip() or f"GitHub request failed: {endpoint}")
    return json.loads(result.stdout) if result.stdout else None


def check_destination():
    repo = api()
    require((repo["id"], repo["full_name"], repo["visibility"]) == (REPO_ID, REPO, "public"),
            f"Publishing requires the public github.com/{REPO} repository with ID {REPO_ID}.")
    require(api("/immutable-releases")["enabled"], "Enable immutable releases on the repository first.")


@contextmanager
def publication_lock(commit):
    # Creating a new ref is atomic. Each holder gets its own object so releasing
    # with an explicit Git lease cannot delete a different publisher's lock.
    source = api(f"/git/commits/{commit}")
    holder = api("/git/commits", method="POST", data={
        "message": f"Pairlink release lock {uuid.uuid4()}", "tree": source["tree"]["sha"], "parents": [commit],
    })["sha"]
    try:
        api("/git/refs", method="POST", data={"ref": "refs/" + LOCK, "sha": holder})
    except RuntimeError:
        current = api("/git/ref/" + LOCK, optional=True)
        if current and current["object"]["sha"] != holder:
            raise ValueError("Another publisher holds the release lock. Retry after it finishes.") from None
        if not current:
            raise
        # An ambiguous response may follow a successful ref creation.
    try:
        yield
    finally:
        run("git", "-c", "credential.helper=", "-c", "credential.helper=!gh auth git-credential",
            "push", "--quiet", f"--force-with-lease=refs/{LOCK}:{holder}", URL + ".git", f":refs/{LOCK}")


def verify_tag(tag, commit):
    ref = api(f"/git/ref/tags/{tag}", optional=True)
    require(ref and ref["object"]["type"] == "commit" and ref["object"]["sha"] == commit,
            f"Remote tag {tag} must point directly to {commit}.")


def release_for_tag(tag):
    # Authenticated release listings include unpublished drafts after interrupted uploads.
    page = 1
    while True:
        entries = api(f"/releases?per_page=100&page={page}")
        for release in entries:
            if release["tag_name"] == tag:
                return release
        if len(entries) < 100:
            return None
        page += 1


def release_notes(version, build, commit):
    downloads = f"{URL}/releases/download/v{version}"
    guide = f"{URL}/blob/{commit}/docs/updates.md"
    return f"""Pairlink {version}, build {build}. Source commit `{commit}`.

- **Android ARM64 pilot** — Download the APK and choose **Update** over a pilot signed by the same key. Keep Pairlink installed to preserve the vault. [Download the pilot APK]({downloads}/{apk_name(version)})
- **macOS, Windows and Linux** — This release provides the desktop source and a tagged-source updater. [Build or update the desktop app]({guide})
- **iPhone** — Installation requires an Apple-signed build from your existing distribution channel.

The release manifest binds the APK digest to the source commit. SHA256SUMS lists the APK and manifest digests. [Update instructions]({guide})
"""


def validate_release(release, tag, version, build, commit):
    require(release["tag_name"] == tag and release["name"] == f"Pairlink {version} (build {build})"
            and release["target_commitish"] == commit and not release["prerelease"],
            "Existing release identity differs from the requested version and commit.")


def verify_assets(release, hashes):
    assets = release["assets"]
    require(len(assets) == len(hashes) and {a["name"] for a in assets} == hashes.keys(),
            "Release asset set is incomplete or unexpected.")
    for asset in assets:
        require(asset["state"] == "uploaded" and asset["digest"] == "sha256:" + hashes[asset["name"]],
                f"GitHub asset bytes differ for {asset['name']}.")


def verify_published(release, version, build, commit):
    tag = "v" + version
    validate_release(release, tag, version, build, commit)
    require(not release["draft"] and release["immutable"], "GitHub did not report an immutable published release.")
    verify_tag(tag, commit)
    apk = next((a for a in release["assets"] if a["name"] == apk_name(version)), None)
    require(apk and (apk.get("digest") or "").startswith("sha256:"), "Missing immutable APK digest.")
    _, expected = release_records(version, build, commit, apk["digest"][7:], apk["size"])
    verify_assets(release, expected)
    return release["html_url"]


def check_newer(version, build):
    latest = api("/releases/latest", optional=True)
    if latest:
        title = re.fullmatch(r"Pairlink (\d+\.\d+\.\d+) \(build (\d+)\)", latest["name"])
        require(title, "Cannot determine the previous pilot build from the latest release.")
        require(tuple(map(int, version.split("."))) > tuple(map(int, title[1].split(".")))
                and build > int(title[2]), "The latest release already has an equal or newer version or build.")


def stage_assets(release, directory, hashes):
    tag = release["tag_name"]
    require(release["draft"], "Only unpublished draft assets may be updated.")
    require(all(a["name"] in hashes for a in release["assets"]), "Draft contains an unexpected asset.")
    present = set()
    for asset in release["assets"]:
        name = asset["name"]
        if asset["state"] == "uploaded" and asset.get("digest") == "sha256:" + hashes[name]:
            present.add(name)
        else:
            # A resumed build may have different debug paths or ZIP timestamps.
            # Bring every draft asset to one complete, freshly verified build.
            api(f"/releases/assets/{asset['id']}", method="DELETE")
    for name in sorted(hashes.keys() - present):
        run("gh", "release", "upload", tag, directory / name, "--repo", f"github.com/{REPO}")


def publish(directory, expected, version, build, commit):
    tag = "v" + version
    check_destination()
    with publication_lock(commit):
        check_destination()
        release = release_for_tag(tag)
        if release:
            validate_release(release, tag, version, build, commit)
            if not release["draft"]:
                return verify_published(release, version, build, commit)
        check_newer(version, build)
        if api(f"/git/ref/tags/{tag}", optional=True) is None:
            require(release is None, "The tag of an existing release was removed. Inspect its history.")
            api("/git/refs", method="POST", data={"ref": "refs/tags/" + tag, "sha": commit})
        verify_tag(tag, commit)
        metadata = {"name": f"Pairlink {version} (build {build})", "body": release_notes(version, build, commit)}
        if release is None:
            release = api("/releases", method="POST", data={
                **metadata, "tag_name": tag, "target_commitish": commit, "draft": True, "prerelease": False,
            })
        endpoint = f"/releases/{release['id']}"
        stage_assets(release, directory, expected)
        verify_assets(api(endpoint), expected)
        check_destination()
        verify_tag(tag, commit)
        check_newer(version, build)
        api(endpoint, method="PATCH", data={**metadata, "draft": False, "make_latest": "true"})
        final = api(endpoint)
        verify_assets(final, expected)
        url = verify_published(final, version, build, commit)
        require(api("/releases/latest")["id"] == final["id"], "GitHub did not mark the new release latest.")
        return url


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sdk = Path(os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
               or Path.home() / "Library/Android/sdk")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="build and verify locally without publishing")
    mode.add_argument("--preflight", action="store_true", help="check the destination and commit without writing")
    parser.add_argument("--output-dir", type=Path, help="save local --check outputs to a new directory")
    parser.add_argument("--android-build-tools", type=Path, default=sdk / "build-tools/36.0.0")
    args = parser.parse_args()
    require(args.check or not args.output_dir, "--output-dir is used with --check.")
    if args.output_dir:
        require(not args.output_dir.exists(), "Choose a new directory for verified local outputs.")
    studio = Path("/Applications/Android Studio.app/Contents/jbr/Contents/Home")
    if studio.is_dir():
        os.environ.setdefault("JAVA_HOME", str(studio))
    require(not run("git", "status", "--porcelain"), "Commit the release source before building a pilot update.")
    commit = run("git", "rev-parse", "HEAD")
    version, build = version_info(commit)
    if not args.check:
        check_destination()
        require(api(f"/commits/{commit}")["sha"] == commit, "Push the source commit to the public repository first.")
        existing = release_for_tag("v" + version)
        if existing and not existing["draft"]:
            print(verify_published(existing, version, build, commit))
            return
        check_newer(version, build)
        if args.preflight:
            print(f"Public release preflight passed for {version} (build {build}) at {commit}.")
            return
    with TemporaryDirectory(prefix="pairlink-publish-") as workspace:
        directory = Path(workspace)
        hashes = prepare(directory, version, build, commit, args.android_build_tools)
        if args.check:
            if args.output_dir:
                args.output_dir.mkdir(parents=True)
                for name in hashes:
                    shutil.copy2(directory / name, args.output_dir / name)
            print(f"Verified Pairlink {version} (build {build}) at {commit}.")
        else:
            print(publish(directory, hashes, version, build, commit))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, RuntimeError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
