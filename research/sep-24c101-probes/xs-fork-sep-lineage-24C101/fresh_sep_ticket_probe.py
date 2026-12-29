#!/usr/bin/env python3
"""One 24C101 n104ap research boot: refresh only SEP's IMG4 ticket.

This is an isolated A22/A23 experiment. It never writes .ios2731/Ramdisk.
Run --preflight without hardware. Run --boot only with operator direction.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import plistlib
import shutil
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[3]
WORK = ROOT / ".ios2731"
XS = ROOT.parent / "untethered-xs-liter8"
LINEAGE = Path(__file__).resolve().parent
SOURCE = WORK / "sep-research/Ramdisk.boot-sep-endpoint-poll-mailbox-routing-traps.normal-dt.research"
STAGING = WORK / "sep-research/Ramdisk.A22-A23.fresh-sep-ticket.original-dt.unbooted"
STATE = LINEAGE / "fresh-ticket-state"
SEP_IM4P = LINEAGE / "SEP.im4p"
PROFILE = "iphone12,1-n104ap-24C101"
EXPECTED = {
    "Kernelcache.img4": "d2ff09a06c977c4b1f2282b895888a8a1c849cdc606a2a7b3ba80d30314d28fd",
    "DeviceTree.img4": "fac4066a75671c2a5b8295b3709f8dc3f32c01e1c047756c1629ce190aba4f50",
    "SEP.img4": "85bed91ba36780e2d2227bd4c0193b77c958bac8e677e7d9d95682631ebb9a7d",
}
SEP_IM4P_SHA = "f94d786a855d1c540645e3cf80ace99e4ab06a0b2de65b7490a18bfb6ec94728"
SEQUENCE = (
    ("RestoreLogo.img4", "setpicture 0x1", 0),
    ("ANE.img4", "firmware", 0),
    ("AOP.img4", "firmware", 0),
    ("AVE.img4", "firmware", 1),
    ("SPTM.img4", "firmware", 3),
    ("TXM.img4", "firmware", 0),
    ("GFX.img4", "firmware", 0),
    ("ISP.img4", "firmware", 1),
    ("PMP.img4", "firmware", 0),
    ("StaticTrustCache.img4", "firmware", 0),
    ("RestoreTrustCache.img4", "firmware", 0),
    ("SIO.img4", "firmware", 0),
    ("WCH.img4", "firmware", 0),
)

os.environ["TMPDIR"] = str(LINEAGE)
sys.path.insert(0, str(XS / "scripts"))
import fresh_ticket  # noqa: E402; use the fork's reviewed TSS request builder


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def check_set(root: Path) -> dict:
    document = json.loads((root / "liter8-boot.json").read_text())
    if (document.get("schema"), document.get("profileID"), document.get("mode"),
            document.get("withSep")) != (1, PROFILE, "normal", True):
        raise RuntimeError("wrong boot-set identity")
    records = document.get("artifacts", {})
    if len(records) != 19:
        raise RuntimeError("expected 19 boot artifacts")
    for name, record in records.items():
        path = root / name
        if not path.is_file() or path.stat().st_size != record.get("bytes") or digest(path) != record.get("sha256"):
            raise RuntimeError(f"boot artifact failed hash check: {name}")
    return document


def context_and_identity() -> tuple[SimpleNamespace, dict, int]:
    document = json.loads((WORK / "context.json").read_text())
    if (document.get("schema"), document.get("profileID"), document.get("build"),
            document.get("deviceClass")) != (2, PROFILE, "24C101", "n104ap"):
        raise RuntimeError("wrong workflow context")
    source = Path(document["sourceRoot"]).resolve()
    identities = plistlib.loads((source / "BuildManifest.plist").read_bytes())["BuildIdentities"]
    paths = {name: str(path) for name, path in document["components"].items()}
    matches = [identity for identity in identities
               if identity.get("Info", {}).get("DeviceClass") == "n104ap"
               and identity.get("Info", {}).get("RestoreBehavior") == "Erase"
               and fresh_ticket._component_paths(identity) == paths]
    if len(matches) != 1:
        raise RuntimeError("BuildManifest identity is not unique")
    identity = matches[0]
    chip = fresh_ticket._integer(identity.get("ApChipID"))
    board = fresh_ticket._integer(identity.get("ApBoardID"))
    if (chip, board) != (0x8030, 4):
        raise RuntimeError("wrong chip or board")
    context = SimpleNamespace(
        source=source, components=document["components"], profile_id=PROFILE,
        tss={"deviceClass": "n104ap", "chipID": chip, "boardID": board},
        state=STATE, resources=XS,
    )
    if fresh_ticket.build_identity_from_manifest(context) != identity:
        raise RuntimeError("XS signer selected a different identity")
    metadata = json.loads((WORK / "apticket.json").read_text())
    return context, identity, int(metadata["ecid"])


def preflight() -> tuple[SimpleNamespace, dict, int]:
    source = check_set(SOURCE)
    staged = check_set(STAGING)
    for name, expected in EXPECTED.items():
        if source["artifacts"][name]["sha256"] != expected or staged["artifacts"][name]["sha256"] != expected:
            raise RuntimeError(f"unexpected baseline {name}")
    if digest(SEP_IM4P) != SEP_IM4P_SHA or SEP_IM4P.read_bytes()[13:17] != b"rsep":
        raise RuntimeError("unexpected SEP IM4P")
    context, identity, ecid = context_and_identity()
    if not (ROOT / ".venv/bin/python3").is_file() or not (ROOT / "tools/usbliter8ctl").is_file():
        raise RuntimeError("project transport is unavailable")
    for tool in ("irecovery", "ipsw"):
        if shutil.which(tool) is None:
            raise RuntimeError(f"required host tool is unavailable: {tool}")
    if not (ROOT / ".build/release/liter8").is_file():
        raise RuntimeError("release Liter8 is unavailable")
    return context, identity, ecid


def command(args: list[str | Path], *, timeout: int = 120, allow_disconnect: bool = False) -> int:
    result = subprocess.run([str(item) for item in args], capture_output=True, timeout=timeout)
    if result.returncode and not allow_disconnect:
        raise RuntimeError(f"host command failed with status {result.returncode}")
    return result.returncode


def send(irecovery: str, name: str, command_name: str) -> None:
    command([irecovery, "-f", STAGING / name], timeout=180)
    command([irecovery, "-c", command_name])
    print(f"uploaded {name}", flush=True)


def verify_fresh_ticket(ticket: Path, identity: dict[str, object], context: SimpleNamespace) -> None:
    info = subprocess.run(["ipsw", "img4", "im4m", "info", "--json", str(ticket)],
                          capture_output=True, text=True, timeout=45)
    if info.returncode:
        raise RuntimeError("fresh-ticket parse failed")
    document = json.loads(info.stdout)
    properties = document["properties"]
    if (properties.get("ECID") != identity["ecid"]
            or base64.b64decode(properties["BNCH"], validate=True) != bytes.fromhex(identity["ap_nonce"])
            or base64.b64decode(properties["snon"], validate=True) != bytes.fromhex(identity["sep_nonce"])):
        raise RuntimeError("fresh ticket does not bind both live nonces and ECID")
    rsep = base64.b64decode(document["images"]["rsep"]["DGST"], validate=True)
    if rsep != hashlib.sha384(SEP_IM4P.read_bytes()).digest():
        raise RuntimeError("fresh ticket has wrong RestoreSEP digest")
    result = subprocess.run(["ipsw", "img4", "im4m", "verify", "--build-manifest",
                             str(context.source / "BuildManifest.plist"), str(ticket)],
                            capture_output=True, timeout=45)
    if result.returncode:
        raise RuntimeError("fresh ticket failed BuildManifest verification")
    print("fresh ticket binds live AP and SEP nonces and rsep digest", flush=True)


def sign_sep(ticket: Path) -> None:
    pending = STAGING / "SEP.fresh.pending.img4"
    if pending.exists():
        raise RuntimeError("pending SEP image already exists")
    command([ROOT / ".build/release/liter8", "img4", "create", SEP_IM4P, ticket, pending])
    extracted = STATE / "sep-img4-check"
    if extracted.exists():
        raise RuntimeError("SEP verification directory already exists")
    extracted.mkdir(parents=True)
    command(["ipsw", "img4", "extract", "--im4p", "--im4m", "--output", extracted, pending])
    im4p_files = list(extracted.glob("*.im4p"))
    im4m_files = list(extracted.glob("*.im4m"))
    if (len(im4p_files) != 1 or len(im4m_files) != 1
            or im4p_files[0].read_bytes() != SEP_IM4P.read_bytes()
            or im4m_files[0].read_bytes() != ticket.read_bytes()):
        raise RuntimeError("repacked SEP IMG4 did not round-trip")
    os.replace(pending, STAGING / "SEP.img4")
    manifest = STAGING / "liter8-boot.json"
    document = json.loads(manifest.read_text())
    image = STAGING / "SEP.img4"
    document["artifacts"]["SEP.img4"] = {"bytes": image.stat().st_size, "sha256": digest(image)}
    pending_manifest = STAGING / "liter8-boot.json.pending"
    pending_manifest.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    os.replace(pending_manifest, manifest)
    check_set(STAGING)
    print("isolated SEP IMG4 signed; all 19 artifact hashes pass", flush=True)


def boot() -> None:
    context, build_identity, expected_ecid = preflight()
    STATE.mkdir(parents=True, exist_ok=True)
    if (STATE / "boot/apticket.im4m").exists():
        raise RuntimeError("fresh-ticket output already exists")
    irecovery = shutil.which("irecovery")
    assert irecovery is not None
    initial = fresh_ticket._query(irecovery)
    if (initial.get("MODE") != "DFU" or initial.get("PWND") != "usbliter8"
            or int(initial.get("CPID", "0"), 0) != 0x8030
            or int(initial.get("ECID", "0"), 0) != expected_ecid):
        raise RuntimeError("wrong pwnDFU target")
    print("stage 1: iBSS", flush=True)
    command([ROOT / ".venv/bin/python3", ROOT / "tools/usbliter8ctl", "boot", STAGING / "iBSS.raw"], timeout=120)
    time.sleep(3)
    print("stage 2: iBEC", flush=True)
    send(irecovery, "iBEC.img4", "go")
    time.sleep(2)
    live = fresh_ticket.read_device_identity(irecovery, wait_seconds=120)
    if live["ecid"] != expected_ecid or live["sep_nonce"] is None:
        raise RuntimeError("post-iBEC target identity or SEP nonce mismatch")
    print("post-iBEC identity and both nonces acquired", flush=True)
    with fresh_ticket.managed_tss_proxy(context, euicc_retry=False, publish=False) as proxy:
        fresh_ticket.request_ticket(context, proxy_url=proxy, build_identity=build_identity,
                                    identity=live, mode="normal")
    ticket = STATE / "boot/apticket.im4m"
    verify_fresh_ticket(ticket, live, context)
    sign_sep(ticket)
    print("stage 3: passthrough firmware", flush=True)
    command([irecovery, "-c", "bgcolor 0 191 255"])
    available = check_set(STAGING)["artifacts"]
    for name, cmd, pause in SEQUENCE:
        if name in available:
            send(irecovery, name, cmd)
            if pause:
                time.sleep(pause)
    print("stage 5: DeviceTree, fresh SEP, kernel", flush=True)
    time.sleep(2)
    send(irecovery, "DeviceTree.img4", "devicetree")
    send(irecovery, "SEP.img4", "rsepfirmware")
    command([irecovery, "-f", STAGING / "Kernelcache.img4"], timeout=180)
    final = fresh_ticket.read_device_identity(irecovery)
    if final != live:
        raise RuntimeError("AP or SEP nonce changed before bootx; refusing to boot")
    print("pre-bootx AP and SEP nonces stable", flush=True)
    result = command([irecovery, "-c", "bootx"], allow_disconnect=True)
    print(f"bootx sent; host exit status {result}; device result requires serial", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--preflight", action="store_true")
    parser.add_argument("--boot", action="store_true")
    args = parser.parse_args()
    if args.preflight == args.boot:
        parser.error("select exactly one of --preflight or --boot")
    stage = "preflight"
    try:
        if args.preflight:
            preflight()
            print("exact-build private boot set and XS TSS identity preflight passed")
        else:
            stage = "boot"
            boot()
    except Exception as error:
        # XS TSS/USB errors may contain identity or server text. Keep output generic.
        print(f"{stage} failed: {type(error).__name__}", file=sys.stderr)
        raise SystemExit(1)
