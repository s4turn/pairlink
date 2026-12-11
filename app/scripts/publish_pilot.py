#!/usr/bin/env python3
"""Verify and publish the two installable Pairlink pilot packages from a Mac."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
REPO = "s4turn/pairlink"
APP_ID = "org.pairlink.pairlink"
# Public fingerprint of the existing private pilot's debug APK. Android checks
# the same signer when replacing an installed app while retaining its vault.
PILOT_CERT = "8510234566b5efc40384668dffa6c5ab31049d9977890046709e1d9da2cc43bd"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def version_info():
    spec = (ROOT / "app/pubspec.yaml").read_text()
    match = re.search(r"^version:\s*(\d+\.\d+\.\d+)\+(\d+)\s*$", spec, re.MULTILINE)
    require(match, "Set the Flutter package version to X.Y.Z+BUILD.")
    return match.groups()


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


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


def verify_macos(archive, version, build, temp):
    extracted = temp / "macos"
    run("ditto", "-x", "-k", archive, extracted)
    app = extracted / "pairlink.app"
    run("codesign", "--verify", "--deep", "--strict", app)
    contents = app / "Contents"
    kernel = contents / "Frameworks/App.framework/Versions/A/Resources/flutter_assets/kernel_blob.bin"
    require(kernel.is_file() and kernel.stat().st_size > 0,
            "Expected the macOS debug build that uses the pilot vault.")
    with (contents / "Info.plist").open("rb") as source:
        info = plistlib.load(source)
    actual = (info["CFBundleIdentifier"], info["CFBundleShortVersionString"], info["CFBundleVersion"])
    require(actual == (APP_ID, version, build), "macOS package ID, version or build differs.")
    for binary in (contents / "MacOS/pairlink", contents / "Frameworks/pairlink.framework/pairlink"):
        require(run("lipo", "-archs", binary) == "arm64", f"Unexpected architecture for {binary.name}.")


def prepare(artifacts, temp, version, build, tools):
    inputs = {}
    for name in ("Android-arm64-debug.apk", "macOS-arm64-debug.zip"):
        target = temp / f"Pairlink-{version}-{name}"
        shutil.copyfile(artifacts / f"Pairlink-{name}", target)
        inputs[name] = target
    verify_android(inputs["Android-arm64-debug.apk"], version, build, tools)
    verify_macos(inputs["macOS-arm64-debug.zip"], version, build, temp)
    sums = temp / "SHA256SUMS"
    binaries = {p.name: sha256(p) for p in inputs.values()}
    sums.write_text("".join(f"{digest}  {name}\n" for name, digest in sorted(binaries.items())))
    return {**binaries, sums.name: sha256(sums)}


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


def verify_tag(tag, commit):
    ref = api(f"/git/ref/tags/{tag}", optional=True)
    require(ref and ref["object"]["type"] == "commit" and ref["object"]["sha"] == commit,
            f"Remote tag {tag} must point directly to {commit}.")


def release_for_tag(tag):
    # Listing includes our unpublished draft after an interrupted upload.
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
    downloads = f"https://github.com/{REPO}/releases/download/v{version}/Pairlink-{version}"
    return f"""Pairlink {version}, build {build}, private pilot. Source commit `{commit}`.

- **Android ARM64** — Download the APK and choose **Update** over the existing pilot. Keep the installed app and its data. [Download APK]({downloads}-Android-arm64-debug.apk)
- **Apple Silicon Mac** — Quit Pairlink, unzip the download, and replace the old pilot app in the same location. Your vault and Keychain item stay in place. This is an ad-hoc-signed development build. [Download ZIP]({downloads}-macOS-arm64-debug.zip)
- **iPhone, Windows and Linux** — This release has source for those targets. iPhone installation requires a separately signed build.

Open **Device → Updates** in the new app to find the next release. Compare the version and build shown in the app with the release title. SHA256SUMS contains the two download checksums.

[Upgrade instructions for these builds, source-built desktops, and headless relays](https://github.com/{REPO}/blob/{commit}/docs/updates.md).
"""


def verify_assets(release, expected, *, resume=False):
    uploaded = set()
    for asset in release["assets"]:
        name = asset["name"]
        require(name in expected and name not in uploaded, f"Unexpected release asset {name}.")
        if (resume and release["draft"] and asset["state"] == "starter" and asset["size"] == 0
                and not asset.get("digest")):
            # GitHub can leave an empty placeholder when an upload returns 502.
            api(f"/releases/assets/{asset['id']}", method="DELETE")
            continue
        require(asset["state"] == "uploaded" and asset["digest"] == "sha256:" + expected[name],
                f"Uploaded bytes differ or upload is incomplete for {name}. Inspect the draft before retrying.")
        uploaded.add(name)
    return uploaded


def check_newer(version, build):
    latest = api("/releases/latest", optional=True)
    if latest:
        title = re.fullmatch(r"Pairlink (\d+\.\d+\.\d+) \(build (\d+)\)", latest["name"])
        require(title, "Cannot determine the previous pilot build from the latest release.")
        version_tuple = lambda text: tuple(map(int, text.split(".")))
        require(version_tuple(version) > version_tuple(title[1]) and int(build) > int(title[2]),
                "The latest release already has an equal or newer version or build.")


def publish(temp, expected, version, build, commit):
    require(api()["private"] is True, f"Publishing requires the private repository {REPO}.")
    require(api(f"/commits/{commit}")["sha"] == commit, "Push the source commit to the private repository first.")
    tag = "v" + version
    title = f"Pairlink {version} (build {build})"
    body = release_notes(version, build, commit)
    release = release_for_tag(tag)
    if release is not None:
        require(release["name"] == title and release["body"].splitlines() == body.splitlines()
                and not release["prerelease"],
                "Existing release metadata differs. Use a new version for changed releases.")
    if release is None or release["draft"]:
        check_newer(version, build)
    if api(f"/git/ref/tags/{tag}", optional=True) is None:
        require(release is None, "The tag of an existing release was removed. Inspect its history.")
        api("/git/refs", method="POST", data={"ref": "refs/tags/" + tag, "sha": commit})
    verify_tag(tag, commit)
    if release is None:
        release = api("/releases", method="POST", data={"tag_name": tag, "target_commitish": commit,
                      "name": title, "body": body, "draft": True, "prerelease": False})
    endpoint = f"/releases/{release['id']}"
    present = verify_assets(release, expected, resume=True)
    if release["draft"]:
        for name in sorted(expected.keys() - present):
            run("gh", "release", "upload", tag, temp / name, "--repo", f"github.com/{REPO}")
        require(verify_assets(api(endpoint), expected) == expected.keys(), "Draft assets are incomplete.")
        check_newer(version, build)
        verify_tag(tag, commit)
        api(endpoint, method="PATCH", data={"draft": False, "make_latest": "true"})
    final = api(endpoint)
    require(not final["draft"] and verify_assets(final, expected) == expected.keys(), "Release is incomplete.")
    verify_tag(tag, commit)
    return final["html_url"]


def main():
    sdk = Path(os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT") or
               Path.home() / "Library/Android/sdk")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify local packages without contacting GitHub")
    parser.add_argument("--artifacts", type=Path, default=ROOT / "target/artifacts")
    parser.add_argument("--android-build-tools", type=Path, default=sdk / "build-tools/36.0.0")
    args = parser.parse_args()
    studio = Path("/Applications/Android Studio.app/Contents/jbr/Contents/Home")
    if studio.is_dir():
        os.environ.setdefault("JAVA_HOME", str(studio))
    version, build = version_info()
    if not args.check:
        require(not run("git", "status", "--porcelain"), "Commit the release source before publishing.")
    commit = run("git", "rev-parse", "HEAD")
    with TemporaryDirectory(prefix="pairlink-publish-") as directory:
        temp = Path(directory)
        expected = prepare(args.artifacts, temp, version, build, args.android_build_tools)
        if args.check:
            print(f"Verified Pairlink {version} (build {build})")
        else:
            print(publish(temp, expected, version, build, commit))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, RuntimeError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
