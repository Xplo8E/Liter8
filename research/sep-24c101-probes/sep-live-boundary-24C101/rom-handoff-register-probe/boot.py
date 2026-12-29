#!/usr/bin/env python3
"""Run the isolated A27 boot after operator pwnDFU direction.

This interrupts normal boot and deliberately traps at the ten-second SEP
timer. It never requests TSS, restores firmware, erases, or writes Preboot.
The immutable Serialis segment must be captured separately from capture.raw.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import build


ROOT = build.ROOT
CONTROL = ROOT / ".ios2731/Ramdisk"
BACKUP = build.WORK / "Ramdisk.control.backup"
STAGED = build.WORK / "Ramdisk.A27.staged-after-boot"
CONTEXT = ROOT / ".ios2731/context.json"
TICKET_META = ROOT / ".ios2731/apticket.json"
SERIALIS = Path(
    "/Users/vinay/Library/Application Support/Serialis/Sessions/"
    "2026-12-27_17-03-35/capture.raw"
)
CONTROL_MANIFEST_SHA256 = "190f64285da1b443f3984cb4b8bae8d177bd2608d6b1728ed9201bfcd03ede2e"
DIAGNOSTIC_MANIFEST_SHA256 = "6bf462bf6d74c0d0295339ce5c7366f178b4c1d1cce00446d047d8b38c33650f"
DIAGNOSTIC_RAW_SHA256 = "d775544a0119c9b588dfec1d464292ec2adda06f06d9b78ed255c3a7aa8e144f"


def query_pwndfu() -> dict[str, str]:
    irecovery = shutil.which("irecovery")
    if not irecovery:
        raise SystemExit("irecovery unavailable")
    result = subprocess.run([irecovery, "-q"], capture_output=True, text=True, check=True, timeout=30)
    fields = (line.split(":", 1) for line in result.stdout.splitlines() if ":" in line)
    return {key.strip(): value.strip() for key, value in fields}


def main() -> None:
    context = json.loads(CONTEXT.read_text())
    if (context.get("schema"), context.get("profileID"), context.get("build"), context.get("deviceClass")) != (
        2, "iphone12,1-n104ap-24C101", "24C101", "n104ap",
    ):
        raise SystemExit("wrong 24C101 n104ap workflow context")
    expected_ecid = int(json.loads(TICKET_META.read_text())["ecid"])
    build.verify_set(CONTROL, CONTROL_MANIFEST_SHA256, expected_sep=False)
    build.verify_set(build.SET, DIAGNOSTIC_MANIFEST_SHA256)
    if build.sha256(build.RAW) != DIAGNOSTIC_RAW_SHA256:
        raise SystemExit("A27 raw kernel hash mismatch")
    observed = query_pwndfu()
    if (observed.get("MODE") != "DFU" or observed.get("PWND") != "usbliter8"
            or int(observed.get("CPID", "0"), 0) != 0x8030
            or int(observed.get("BDID", "0"), 0) != 4
            or int(observed.get("ECID", "0"), 0) != expected_ecid):
        raise SystemExit("wrong device or missing usbliter8 pwnDFU")
    if not SERIALIS.is_file():
        raise SystemExit("Serialis capture.raw is absent")
    captures = SERIALIS.parents[1].glob("*/capture.raw")
    if max(captures, key=lambda p: p.stat().st_mtime).resolve() != SERIALIS.resolve():
        raise SystemExit("Serialis switched sessions; update the pinned capture path")
    start = SERIALIS.stat().st_size
    host_log = build.WORK / "boot.host.attempt2.log"
    marker = build.WORK / "boot.start.attempt2.json"
    if any(p.exists() for p in (host_log, marker, BACKUP, STAGED)):
        raise SystemExit("A27 boot record exists; preserving it")
    marker.write_text(json.dumps({"serialisPath": str(SERIALIS), "serialisOffset": start,
                                  "diagnosticManifestSHA256": DIAGNOSTIC_MANIFEST_SHA256}, indent=2) + "\n")
    cmd = [str(ROOT / ".build/release/liter8"), "fw", "boot", "--work-dir", str(ROOT / ".ios2731"),
           "--board", "n104ap", "--python", str(ROOT / ".venv/bin/python3")]
    CONTROL.rename(BACKUP)
    try:
        subprocess.run(["cp", "-cR", str(build.SET), str(CONTROL)], check=True, capture_output=True)
        build.verify_set(CONTROL, DIAGNOSTIC_MANIFEST_SHA256)
        with host_log.open("xb") as out:
            result = subprocess.run(cmd, cwd=ROOT, stdout=out, stderr=subprocess.STDOUT, timeout=300)
    finally:
        if CONTROL.exists():
            CONTROL.rename(STAGED)
        BACKUP.rename(CONTROL)
        build.verify_set(CONTROL, CONTROL_MANIFEST_SHA256, expected_sep=False)
    print(json.dumps({"hostExit": result.returncode, "serialisOffset": start,
                      "serialisPath": str(SERIALIS), "hostLog": str(host_log)}), flush=True)
    if result.returncode:
        raise SystemExit(result.returncode)


if __name__ == "__main__":
    main()
