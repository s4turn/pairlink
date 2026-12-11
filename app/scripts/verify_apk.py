#!/usr/bin/env python3
"""Verify the signer and ARM/x86 native core in a distributable Android APK."""
import argparse
from pathlib import Path
import re
import struct
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile

ELF_MACHINES = {"armeabi-v7a": (1, 40), "arm64-v8a": (2, 183), "x86_64": (2, 62)}
RUST_TARGETS = {
    "armeabi-v7a": "armv7-linux-androideabi",
    "arm64-v8a": "aarch64-linux-android",
    "x86_64": "x86_64-linux-android",
}


def verify_core(contents, abi, cargo_dir, llvm_strip):
    source = cargo_dir / RUST_TARGETS[abi] / "release" / "libpairlink.so"
    if contents == source.read_bytes():
        return
    # AGP normally strips the debug and symbol tables before packaging.
    with TemporaryDirectory() as directory:
        stripped = Path(directory) / "libpairlink.so"
        subprocess.run([llvm_strip, "--strip-unneeded", "-o", stripped, source], check=True)
        if contents != stripped.read_bytes():
            raise ValueError(f"Packaged {abi} core differs from the Cargo release output.")


def verify(apk, fingerprint, apksigner, cargo_dir, llvm_strip):
    fingerprint = fingerprint.replace(":", "").lower()
    if not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
        raise ValueError("Expected a SHA-256 certificate fingerprint.")
    info = subprocess.check_output([apksigner, "verify", "--print-certs", apk], text=True)
    signers = re.findall(r"^Signer #\d+ certificate SHA-256 digest: (\w+)$", info, re.MULTILINE)
    if signers != [fingerprint] or re.search(r"\bCN=Android Debug\b", info, re.IGNORECASE):
        raise ValueError("Unexpected release signer or Android debug certificate.")
    with ZipFile(apk) as archive:
        names = archive.namelist()
        abis = {n.split("/")[1] for n in names if n.startswith("lib/") and n.endswith(".so")}
        if not abis:
            raise ValueError("APK contains no native architectures.")
        for abi in abis:
            for lib in ("libapp.so", "libflutter.so", "libpairlink.so"):
                name = f"lib/{abi}/{lib}"
                if names.count(name) != 1:
                    raise ValueError(f"Missing or duplicate {name}.")
                with archive.open(name) as binary:
                    header = binary.read(20)
                if (len(header) != 20 or header[:4] != b"\x7fELF" or header[5] != 1
                        or (header[4], struct.unpack_from("<H", header, 18)[0]) != ELF_MACHINES.get(abi)):
                    raise ValueError(f"Invalid ELF architecture for {name}.")
            verify_core(archive.read(f"lib/{abi}/libpairlink.so"), abi, cargo_dir, llvm_strip)
    print("Verified release signer, architectures and Cargo-built cores for " + ", ".join(sorted(abis)))

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk")
    parser.add_argument("certificate_sha256")
    parser.add_argument("--apksigner", default="apksigner")
    parser.add_argument("--cargo-target-dir", type=Path, default=Path(__file__).resolve().parents[2] / "target")
    parser.add_argument("--llvm-strip", default="llvm-strip", help="llvm-strip from the build's Android NDK")
    args = parser.parse_args()
    verify(args.apk, args.certificate_sha256, args.apksigner, args.cargo_target_dir, args.llvm_strip)
