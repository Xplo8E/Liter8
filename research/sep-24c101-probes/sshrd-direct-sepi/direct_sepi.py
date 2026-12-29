#!/usr/bin/env python3
"""One exact-24C101 SSHRD boot with a live-ticket sepi baked into RAM disk.

--prepare and --preflight are host-only. --boot requires the operator to put
the n104ap iPhone 11 in usbliter8 pwnDFU. No Preboot or Data write is used.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import build_base


ROOT = build_base.ROOT
WORK = build_base.WORK
RUN = build_base.RUN
SOURCE = RUN / "Ramdisk"
PREPARED = RUN / "prepared"
PREPARED_RECORD = PREPARED / "prepared.json"
STAGING = RUN / "Ramdisk.fresh-sepi.pending"
STATE = RUN / "fresh-sepi-state"
SAVED_TICKET = WORK / "apticket.im4m"
SOURCE_MANIFEST_SHA256 = "49c9d28010b44bbb08ed305129bb71b478d8036aa052e405456bea3aee5d269b"
SEPI = WORK / "iPhone12,1_27.3.1_24C101_Restore/Firmware/all_flash/sep-firmware.n104.RELEASE.im4p"
SEPI_SHA256 = "6a2f7562aa943f9b9368a423bd0a9cb61bf9f0dde923312b19fde3d9ad292c3f"
RAM_SEPI_PATH = "/liter8-sep-firmware.img4"
SERIAL = (Path.home() / "Library/Application Support/Serialis/Sessions"
          / "2026-12-27_17-03-35/capture.raw")
IMAGE_NAMES = (
    "iBEC", "RestoreLogo", "ANE", "AOP", "AVE", "SPTM", "TXM", "GFX", "ISP",
    "PMP", "RestoreTrustCache", "SIO", "WCH", "RestoreRamdisk", "DeviceTree",
    "SEP", "Kernelcache",
)

sys.path.insert(0, str(ROOT / "research/sep-24c101-probes/xs-fork-sep-lineage-24C101"))
import fresh_sep_ticket_probe as prior  # noqa: E402


def command(arguments: list[object], *, timeout: int = 180) -> None:
    result = subprocess.run([str(arg) for arg in arguments], capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"{Path(str(arguments[0])).name} failed with status {result.returncode}")


def digest(path: Path) -> str:
    return build_base.sha256(path)


def source_check() -> tuple[object, dict, int]:
    document = build_base.verify_set(SOURCE, manifest_hash=SOURCE_MANIFEST_SHA256)
    if document.get("schema") != 1 or document.get("mode") != "restore":
        raise RuntimeError("isolated base is not a restore boot set")
    if set(document["artifacts"]) != {"iBSS.raw"} | {f"{name}.img4" for name in IMAGE_NAMES}:
        raise RuntimeError("unexpected isolated restore member set")
    build_base.verify_set(build_base.CONTROL, manifest_hash=build_base.CONTROL_MANIFEST_SHA256)
    if digest(SAVED_TICKET) != build_base.TICKET_SHA256:
        raise RuntimeError("saved ticket changed")
    if digest(SEPI) != SEPI_SHA256 or SEPI.read_bytes()[13:17] != b"sepi":
        raise RuntimeError("exact 24C101 sepi IM4P changed")
    context, identity, ecid = prior.context_and_identity()
    for path in (ROOT / ".venv/bin/python3", ROOT / "tools/usbliter8ctl",
                 ROOT / ".build/release/liter8", SERIAL):
        if not path.is_file():
            raise RuntimeError(f"required host input missing: {path.name}")
    for tool in ("ipsw", "irecovery", "iproxy", "ssh"):
        if not shutil.which(tool):
            raise RuntimeError(f"required host tool missing: {tool}")
    if shutil.disk_usage(WORK).free < 3 * 1024**3:
        raise RuntimeError("less than 3 GiB free on work volume")
    return context, identity, ecid


def extracted(name: str) -> tuple[Path, Path, Path]:
    directory = PREPARED / name
    return (directory / f"{name}.im4p", directory / f"{name}.im4m",
            directory / f"{name}.resigned-old.img4")


def prepare() -> None:
    source_check()
    if PREPARED_RECORD.exists():
        preflight()
        return
    PREPARED.mkdir(parents=True, exist_ok=True)
    record: dict[str, object] = {"sourceManifestSHA256": SOURCE_MANIFEST_SHA256, "im4p": {}}
    for name in IMAGE_NAMES:
        image = SOURCE / f"{name}.img4"
        payload, manifest, roundtrip = extracted(name)
        payload.parent.mkdir(parents=True, exist_ok=True)
        if not payload.exists() or not manifest.exists():
            if payload.exists() or manifest.exists():
                raise RuntimeError(f"incomplete prepared extraction: {name}")
            command(["ipsw", "img4", "extract", "--im4p", "--im4m",
                     "--output", payload.parent, image])
        if manifest.read_bytes() != SAVED_TICKET.read_bytes():
            raise RuntimeError(f"saved ticket did not round-trip from {name}")
        if not roundtrip.exists():
            command([ROOT / ".build/release/liter8", "img4", "create",
                     payload, SAVED_TICKET, roundtrip])
        if digest(roundtrip) != digest(image):
            raise RuntimeError(f"saved-ticket IMG4 did not round-trip: {name}")
        record["im4p"][name] = digest(payload)
    ramdisk_payload = PREPARED / "RestoreRamdisk/restore-base.dmg"
    if not ramdisk_payload.exists():
        command([ROOT / ".build/release/liter8", "im4p", "extract",
                 extracted("RestoreRamdisk")[0], ramdisk_payload])
    record["ramdiskPayloadSHA256"] = digest(ramdisk_payload)
    pending = PREPARED / "prepared.json.pending"
    pending.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    os.replace(pending, PREPARED_RECORD)
    preflight()
    print("17 saved-ticket IMG4 members extracted and round-tripped; host preparation verified")


def preflight() -> tuple[object, dict, int]:
    context, identity, ecid = source_check()
    record = json.loads(PREPARED_RECORD.read_text())
    if (record.get("sourceManifestSHA256") != SOURCE_MANIFEST_SHA256
            or set(record.get("im4p", {})) != set(IMAGE_NAMES)):
        raise RuntimeError("prepared artifact record is incomplete")
    for name in IMAGE_NAMES:
        payload, manifest, roundtrip = extracted(name)
        if (digest(payload) != record["im4p"][name]
                or manifest.read_bytes() != SAVED_TICKET.read_bytes()
                or digest(roundtrip) != digest(SOURCE / f"{name}.img4")):
            raise RuntimeError(f"prepared IMG4 input changed: {name}")
    if digest(PREPARED / "RestoreRamdisk/restore-base.dmg") != record["ramdiskPayloadSHA256"]:
        raise RuntimeError("prepared SSHRD DMG changed")
    saved_images = ticket_images(SAVED_TICKET)
    for kind, payload in (("rsep", extracted("SEP")[0]), ("sepi", SEPI)):
        encoded = saved_images.get(kind, {}).get("DGST")
        if (not isinstance(encoded, str)
                or base64.b64decode(encoded, validate=True)
                != hashlib.sha384(payload.read_bytes()).digest()):
            raise RuntimeError(f"saved ticket names a different {kind} IM4P")
    if STAGING.exists() or STATE.exists():
        raise RuntimeError("live diagnostic output already exists")
    print("exact 24C101 isolated SSHRD, prepared IM4Ps, and active control verified")
    return context, identity, ecid


def bake_check() -> None:
    """Exercise the whole ramdisk embed/repack path with the saved ticket."""
    global STAGING, STATE
    preflight()
    expected = hashlib.sha384(SEPI.read_bytes()).digest()
    encoded = ticket_images(SAVED_TICKET).get("sepi", {}).get("DGST")
    if not isinstance(encoded, str) or base64.b64decode(encoded, validate=True) != expected:
        raise RuntimeError("saved ticket lacks the exact sepi digest")
    STAGING = RUN / "Ramdisk.saved-ticket-bakecheck-v3"
    STATE = RUN / "saved-ticket-bakecheck-v3-state"
    if STAGING.exists() or STATE.exists():
        raise RuntimeError("saved-ticket bake-check output already exists")
    shutil.copytree(SOURCE, STAGING)
    STATE.mkdir(parents=True, exist_ok=False)
    os.environ["TMPDIR"] = str(STATE)
    sepi_image = STATE / "saved/sepi.img4"
    sepi_image.parent.mkdir(parents=True, exist_ok=False)
    sign("sepi", SAVED_TICKET, "saved", output=sepi_image)
    bake_ramdisk(SAVED_TICKET, "saved", sepi_image)
    build_base.verify_set(STAGING)
    print("saved-ticket ramdisk embed, read-only mount, repack and IMG4 round-trip passed")


def ticket_info(ticket: Path) -> dict:
    result = subprocess.run(["ipsw", "img4", "im4m", "info", "--json", str(ticket)],
                            capture_output=True, text=True, timeout=45, check=True)
    return json.loads(result.stdout)


def ticket_images(ticket: Path) -> dict:
    return ticket_info(ticket)["images"]


def verify_fresh_ticket(ticket: Path, live: dict, context: object) -> None:
    info = ticket_info(ticket)
    properties = info["properties"]
    if (properties.get("ECID") != live["ecid"]
            or base64.b64decode(properties["BNCH"], validate=True)
            != bytes.fromhex(live["ap_nonce"])
            or base64.b64decode(properties["snon"], validate=True)
            != bytes.fromhex(live["sep_nonce"])):
        raise RuntimeError("fresh ticket does not bind both live nonces and ECID")
    for kind, payload in (("rsep", extracted("SEP")[0]), ("sepi", SEPI)):
        encoded = info["images"].get(kind, {}).get("DGST")
        if (not isinstance(encoded, str)
                or base64.b64decode(encoded, validate=True)
                != hashlib.sha384(payload.read_bytes()).digest()):
            raise RuntimeError(f"fresh ticket has wrong {kind} digest")
    command(["ipsw", "img4", "im4m", "verify", "--build-manifest",
             context.source / "BuildManifest.plist", ticket], timeout=45)


def mint(context: object, build_identity: dict, live: dict, phase: str) -> Path:
    context.state = STATE / phase
    context.state.mkdir(parents=True, exist_ok=False)
    with prior.fresh_ticket.managed_tss_proxy(context, euicc_retry=False, publish=False) as proxy:
        prior.fresh_ticket.request_ticket(context, proxy_url=proxy,
                                          build_identity=build_identity,
                                          identity=live, mode="restore")
    ticket = context.state / "boot-rd/apticket.im4m"
    verify_fresh_ticket(ticket, live, context)
    return ticket


def sign(name: str, ticket: Path, phase: str, *, output: Path | None = None) -> None:
    image = output or STAGING / f"{name}.img4"
    pending = image.with_name(f"{image.name}.{phase}.pending")
    if pending.exists():
        raise RuntimeError(f"pending signed output exists: {name}")
    payload = SEPI if name == "sepi" else extracted(name)[0]
    command([ROOT / ".build/release/liter8", "img4", "create", payload, ticket, pending])
    check_dir = STATE / phase / "roundtrip" / name
    check_dir.mkdir(parents=True, exist_ok=False)
    command(["ipsw", "img4", "extract", "--im4p", "--im4m", "--output", check_dir, pending])
    payloads, manifests = list(check_dir.glob("*.im4p")), list(check_dir.glob("*.im4m"))
    if (len(payloads) != 1 or len(manifests) != 1
            or payloads[0].read_bytes() != payload.read_bytes()
            or manifests[0].read_bytes() != ticket.read_bytes()):
        raise RuntimeError(f"fresh IMG4 did not round-trip: {name}")
    os.replace(pending, image)
    if name != "sepi":
        update_manifest(name)


def update_manifest(name: str) -> None:
    path = STAGING / f"{name}.img4"
    manifest = STAGING / "liter8-boot.json"
    document = json.loads(manifest.read_text())
    document["artifacts"][path.name] = {"bytes": path.stat().st_size, "sha256": digest(path)}
    pending = STAGING / "liter8-boot.json.pending"
    pending.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    os.replace(pending, manifest)


def mount_image(image: Path, *, readonly: bool) -> tuple[str, Path]:
    arguments = ["/usr/bin/hdiutil", "attach", "-nobrowse", "-owners", "off"]
    if readonly:
        arguments.append("-readonly")
    result = subprocess.run([*arguments, str(image)], capture_output=True, text=True, timeout=90)
    if result.returncode:
        raise RuntimeError("hdiutil attach failed")
    lines = [line for line in result.stdout.splitlines() if line.startswith("/dev/")]
    mounts = [line.split("\t")[-1] for line in lines if "/Volumes/" in line]
    if not lines or len(mounts) != 1:
        raise RuntimeError("hdiutil attach output did not name one mount")
    device, mount = lines[0].split()[0], Path(mounts[0])
    if not readonly and os.statvfs(mount).f_flag & os.ST_RDONLY:
        command(["/usr/bin/hdiutil", "detach", device], timeout=90)
        raise RuntimeError("diagnostic SSHRD image mounted read-only")
    return device, mount


def bake_ramdisk(ticket: Path, phase: str, sepi_image: Path) -> None:
    scratch = STATE / phase / "ramdisk"
    scratch.mkdir(parents=True, exist_ok=False)
    modified = scratch / "sshrd-with-sepi.dmg"
    shutil.copy2(PREPARED / "RestoreRamdisk/restore-base.dmg", modified)
    device, mount = mount_image(modified, readonly=False)
    try:
        destination = mount / RAM_SEPI_PATH.lstrip("/")
        if destination.exists() or destination.is_symlink():
            raise RuntimeError("ramdisk already contains the diagnostic sepi path")
        command(["/usr/bin/install", "-m", "0644", sepi_image, destination])
        if digest(destination) != digest(sepi_image):
            raise RuntimeError("baked sepi differs from fresh-signed input")
    finally:
        command(["/usr/bin/hdiutil", "detach", device], timeout=90)
    device, mount = mount_image(modified, readonly=True)
    try:
        if digest(mount / RAM_SEPI_PATH.lstrip("/")) != digest(sepi_image):
            raise RuntimeError("read-only ramdisk verification failed")
    finally:
        command(["/usr/bin/hdiutil", "detach", device], timeout=90)
    packed = scratch / "sshrd-with-sepi.im4p"
    command([ROOT / ".build/release/liter8", "im4p", "repack",
             extracted("RestoreRamdisk")[0], modified, packed])
    unpacked = scratch / "repacked-roundtrip.dmg"
    command([ROOT / ".build/release/liter8", "im4p", "extract", packed, unpacked])
    if digest(unpacked) != digest(modified):
        raise RuntimeError("repacked RestoreRamdisk changed its DMG bytes")
    pending = STAGING / f"RestoreRamdisk.img4.{phase}.pending"
    command([ROOT / ".build/release/liter8", "img4", "create", packed, ticket, pending])
    check_dir = scratch / "outer-roundtrip"
    check_dir.mkdir(parents=True, exist_ok=False)
    command(["ipsw", "img4", "extract", "--im4p", "--im4m", "--output", check_dir, pending])
    payloads, manifests = list(check_dir.glob("*.im4p")), list(check_dir.glob("*.im4m"))
    if (len(payloads) != 1 or len(manifests) != 1
            or payloads[0].read_bytes() != packed.read_bytes()
            or manifests[0].read_bytes() != ticket.read_bytes()):
        raise RuntimeError("baked RestoreRamdisk IMG4 failed round-trip")
    os.replace(pending, STAGING / "RestoreRamdisk.img4")
    update_manifest("RestoreRamdisk")


def send(irecovery: str, name: str, action: str) -> None:
    command([irecovery, "-f", STAGING / name], timeout=180)
    command([irecovery, "-c", action])
    print(f"uploaded {name}", flush=True)


def capture_serial(start: int, original_stat: os.stat_result,
                   name: str = "serialis.snapshot.raw") -> None:
    current = SERIAL.stat()
    if (current.st_dev, current.st_ino) != (original_stat.st_dev, original_stat.st_ino):
        raise RuntimeError("Serialis capture file changed during diagnostic")
    snapshot = STATE / name
    with SERIAL.open("rb") as source, snapshot.open("xb") as target:
        source.seek(start)
        shutil.copyfileobj(source, target)
    data = snapshot.read_bytes()
    for marker in (b"SEP accepted IMG4", b"SEP/OS is alive", b"0xfd",
                   b"Failed to initialize SEP", b"seputil"):
        print(f"serial marker {marker.decode()}: {data.count(marker)}", flush=True)
    print(f"private Serialis snapshot: {snapshot.name} ({len(data)} bytes)", flush=True)


def run_load(name: str = "seputil-ssh.raw") -> bytes:
    helper = Path(__file__).with_name("load_in_sshrd.zsh")
    process = subprocess.Popen(["/bin/zsh", str(helper)], stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, start_new_session=True)
    try:
        output, _ = process.communicate(timeout=150)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGTERM)
        output, _ = process.communicate(timeout=10)
        (STATE / name).write_bytes(output)
        raise RuntimeError("SSHRD seputil SSH call timed out") from None
    (STATE / name).write_bytes(output)
    print(f"SSHRD seputil SSH exit status: {process.returncode}", flush=True)
    print(f"remote load-start marker: {b'load-start' in output}", flush=True)
    print(f"remote load-return marker: {b'load-return' in output}", flush=True)
    if b"load-start\n" not in output:
        raise RuntimeError("stock seputil load was not invoked")
    return output


def load_only() -> None:
    """Continue the already booted SSHRD if a host-side guard stopped first."""
    if not STATE.is_dir() or not (STATE / "serialis.snapshot.raw").is_file():
        raise RuntimeError("no completed SSHRD diagnostic boot to continue")
    build_base.verify_set(STAGING)
    if (STATE / "seputil-ssh.retry.raw").exists():
        raise RuntimeError("same-boot load retry already attempted")
    serial_stat = SERIAL.stat()
    try:
        output = run_load("seputil-ssh.retry.raw")
        time.sleep(10)
    finally:
        capture_serial(serial_stat.st_size, serial_stat, "serialis.load-retry.raw")


def boot() -> None:
    context, build_identity, expected_ecid = preflight()
    irecovery = shutil.which("irecovery")
    if irecovery is None:
        raise RuntimeError("irecovery unavailable")
    initial = prior.fresh_ticket._query(irecovery)
    if (initial.get("MODE") != "DFU" or initial.get("PWND") != "usbliter8"
            or int(initial.get("CPID", "0"), 0) != 0x8030
            or int(initial.get("ECID", "0"), 0) != expected_ecid):
        raise RuntimeError("wrong pwnDFU target")
    serial_stat = SERIAL.stat()
    serial_start = serial_stat.st_size
    shutil.copytree(SOURCE, STAGING)
    STATE.mkdir(parents=True, exist_ok=False)
    os.environ["TMPDIR"] = str(STATE)
    try:
        print("stage 1: raw SSHRD iBSS", flush=True)
        command([ROOT / ".venv/bin/python3", ROOT / "tools/usbliter8ctl",
                 "boot", STAGING / "iBSS.raw"])
        time.sleep(3)
        before = prior.fresh_ticket.read_device_identity(irecovery, wait_seconds=120)
        if before["ecid"] != expected_ecid or before["sep_nonce"] is None:
            raise RuntimeError("iBSS identity or SEP nonce mismatch")
        ticket = mint(context, build_identity, before, "pre")
        sign("iBEC", ticket, "pre")
        print("stage 2: fresh-signed iBEC", flush=True)
        send(irecovery, "iBEC.img4", "go")
        time.sleep(2)
        after = prior.fresh_ticket.read_device_identity(irecovery, wait_seconds=120)
        if after["ecid"] != expected_ecid or after["sep_nonce"] is None:
            raise RuntimeError("post-iBEC identity or SEP nonce mismatch")
        phase = "pre"
        if (after["ap_nonce"], after["sep_nonce"]) != (before["ap_nonce"], before["sep_nonce"]):
            ticket = mint(context, build_identity, after, "post")
            phase = "post"
            print("post-iBEC nonce rotation: refreshed unsent ticket", flush=True)
        else:
            print("post-iBEC AP and SEP nonces unchanged", flush=True)
        for name in IMAGE_NAMES:
            if name not in ("iBEC", "RestoreRamdisk"):
                sign(name, ticket, phase)
        sepi_image = STATE / phase / "sepi.img4"
        sign("sepi", ticket, phase, output=sepi_image)
        bake_ramdisk(ticket, phase, sepi_image)
        build_base.verify_set(STAGING)
        print("stage 3: fresh SSHRD chain, baked sepi", flush=True)
        command([irecovery, "-c", "bgcolor 0 191 255"])
        for name, action, pause in prior.SEQUENCE:
            if (STAGING / name).is_file():
                send(irecovery, name, action)
                if pause:
                    time.sleep(pause)
        send(irecovery, "RestoreRamdisk.img4", "ramdisk")
        time.sleep(2)
        send(irecovery, "DeviceTree.img4", "devicetree")
        send(irecovery, "SEP.img4", "rsepfirmware")
        command([irecovery, "-f", STAGING / "Kernelcache.img4"], timeout=180)
        if prior.fresh_ticket.read_device_identity(irecovery) != after:
            raise RuntimeError("AP or SEP nonce changed before bootx")
        print("stage 4: bootx; AP and SEP nonces stable", flush=True)
        subprocess.run([irecovery, "-c", "bootx"], capture_output=True, timeout=90)
        print("stage 5: invoke stock seputil selector 6 from SSHRD", flush=True)
        run_load()
        time.sleep(10)
    finally:
        capture_serial(serial_start, serial_stat)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_mutually_exclusive_group(required=True)
    actions.add_argument("--prepare", action="store_true")
    actions.add_argument("--preflight", action="store_true")
    actions.add_argument("--bake-check", action="store_true")
    actions.add_argument("--boot", action="store_true")
    actions.add_argument("--load-only", action="store_true")
    args = parser.parse_args()
    try:
        if args.prepare:
            prepare()
        elif args.preflight:
            preflight()
        elif args.bake_check:
            bake_check()
        elif args.load_only:
            load_only()
        else:
            boot()
    except Exception as error:
        if STATE.is_dir():
            (STATE / "last-error.private.txt").write_text(
                f"{type(error).__name__}: {error}\n")
        print(f"direct sepi diagnostic stopped: {type(error).__name__}", file=sys.stderr)
        raise SystemExit(1) from None
