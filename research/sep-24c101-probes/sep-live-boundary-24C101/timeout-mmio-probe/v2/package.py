#!/usr/bin/env python3
"""Package the private A25v2 raw kernel without touching the active boot set."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[4]
BASE = ROOT / ".ios2731/sep-research/Ramdisk.A25.timeout-v4-outbox.host-preflight"
SET = HERE / "Ramdisk.A25v2.timer-guard-reasons.host-preflight"
RAW = HERE / "kernelcache.A25v2-timer-guard-reasons.24C101.raw"
TEMPLATE_IM4P = HERE.parent / "kernelcache.A25-timeout-v4-outbox.24C101.im4p"
IM4P = HERE / "kernelcache.A25v2-timer-guard-reasons.24C101.im4p"
IMG4 = HERE / "kernelcache.A25v2-timer-guard-reasons.24C101.img4"
ROUNDTRIP = HERE / "kernelcache.A25v2.roundtrip.raw"
EMBEDDED_TICKET = HERE / "embedded-ticket.im4m"
TICKET = ROOT / ".ios2731/apticket.im4m"
LITER8 = ROOT / ".build/release/liter8"
BASE_MANIFEST_SHA256 = "22542732cf2ccb99a3c5fc0e4f92aab5f9d4a0cd5d298bec3361417631f0d75a"
RAW_SHA256 = "19ac1687212cae24c3c2a50bc4b5322368d3f78a09192e2ad619da019ece9189"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(8 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run(*args: Path | str) -> None:
    subprocess.run([str(x) for x in args], check=True, cwd=ROOT, capture_output=True)


def clone(source: Path, dest: Path) -> None:
    subprocess.run(["cp", "-c", str(source), str(dest)], check=True, capture_output=True)


def verify_set(directory: Path, expected: str | None = None) -> dict:
    manifest = directory / "liter8-boot.json"
    b = manifest.read_bytes()
    if expected is not None and hashlib.sha256(b).hexdigest() != expected:
        raise SystemExit(f"manifest mismatch: {directory}")
    obj = json.loads(b)
    artifacts = obj["artifacts"]
    if len(artifacts) != 19:
        raise SystemExit(f"expected 19 artifacts: {directory}")
    for name, item in artifacts.items():
        p = directory / name
        if not p.is_file() or p.stat().st_size != item["bytes"] or sha256(p) != item["sha256"]:
            raise SystemExit(f"artifact mismatch: {directory}/{name}")
    return obj


def main() -> None:
    if sha256(RAW) != RAW_SHA256:
        raise SystemExit("A25v2 raw hash mismatch")
    obj = verify_set(BASE, BASE_MANIFEST_SHA256)
    if any(p.exists() for p in (IM4P, IMG4, ROUNDTRIP, EMBEDDED_TICKET, SET)):
        raise SystemExit("v2 package output already exists; preserving it")
    run(LITER8, "im4p", "repack", TEMPLATE_IM4P, RAW, IM4P)
    run(LITER8, "im4p", "extract", IM4P, ROUNDTRIP)
    if sha256(ROUNDTRIP) != RAW_SHA256:
        raise SystemExit("IM4P payload round-trip mismatch")
    ROUNDTRIP.unlink()
    run(LITER8, "img4", "create", IM4P, TICKET, IMG4, "--fourcc", "rkrn")
    run(LITER8, "img4", "extract-manifest", IMG4, EMBEDDED_TICKET)
    if EMBEDDED_TICKET.read_bytes() != TICKET.read_bytes():
        raise SystemExit("IMG4 embedded ticket differs from saved ticket")

    SET.mkdir(mode=0o700)
    original_artifacts = obj["artifacts"]
    for name in original_artifacts:
        if name != "Kernelcache.img4":
            clone(BASE / name, SET / name)
    clone(IMG4, SET / "Kernelcache.img4")
    obj["artifacts"]["Kernelcache.img4"] = {
        "bytes": IMG4.stat().st_size, "sha256": sha256(IMG4),
    }
    (SET / "liter8-boot.json").write_text(json.dumps(obj, sort_keys=True, indent=2) + "\n")
    verify_set(SET)
    for name in original_artifacts:
        if name != "Kernelcache.img4" and obj["artifacts"][name] != json.loads((BASE / "liter8-boot.json").read_text())["artifacts"][name]:
            raise SystemExit(f"unexpected non-kernel manifest change: {name}")
    print(json.dumps({
        "set": str(SET),
        "manifestSHA256": sha256(SET / "liter8-boot.json"),
        "kernelIMG4SHA256": sha256(IMG4),
        "members": len(obj["artifacts"]),
        "ticketMatchesSaved": True,
    }))


if __name__ == "__main__":
    main()
