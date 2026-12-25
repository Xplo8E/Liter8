#!/usr/bin/env python3
"""Send a Liter8-generated normal or SSHRD boot chain to the device."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from boot_artifacts import create_img4, has_txm, selected_passthrough
from liter8_workflow import Context, WorkflowError, main_guard, run


# The order and pauses come from the beta-4 sequence that was reliable on the
# iPhone 11. Artifact names are Liter8's stable interface; source IPSW names
# remain selected from BuildManifest by the preceding get-boot/get-rd action.
FIRMWARE_SEQUENCE = [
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
]


def selected_firmware_sequence(
    components: dict[str, str], mode: str, *, static_trust_cache: bool = False,
    optional_firmware: frozenset[str] = frozenset()
) -> list[tuple[str, str, int]]:
    """Keep the established upload order, omitting firmware the profile calls optional."""
    available = {
        name for _, name, _ in
        selected_passthrough(components, mode, static_trust_cache=static_trust_cache,
                             optional_firmware=optional_firmware)
    }
    if has_txm(components, mode):
        available.add("TXM.img4")
    # SEP is uploaded separately after DeviceTree.
    return [entry for entry in FIRMWARE_SEQUENCE if entry[0] in available]


def firmware_sequence(context: Context, mode: str) -> list[tuple[str, str, int]]:
    return selected_firmware_sequence(
        context.components, mode,
        static_trust_cache=context.normal_boot_static_trust_cache,
        optional_firmware=context.optional_passthrough_firmware,
    )


# Fourcc each patched intermediate is signed with. A passthrough firmware
# member carries the one its manifest record names instead, because that value
# comes from the component table rather than from this script.
RESTORE_FOURCC: dict[str, str | None] = {
    "iBEC": None,
    "DeviceTree": "rdtr",
    "Kernelcache": "rkrn",
    "RestoreRamdisk": None,
    "TXM": None,
}
RESTORE_REQUIRED_UNSIGNED: frozenset[str] = frozenset(
    {"iBEC", "DeviceTree", "Kernelcache", "RestoreRamdisk"}
)

NORMAL_FOURCC: dict[str, str | None] = {
    "iBEC": None,
    "DeviceTree": "rdtr",
    "Kernelcache": "rkrn",
    "TXM": None,
}
NORMAL_REQUIRED_UNSIGNED: frozenset[str] = frozenset(
    {"iBEC", "DeviceTree", "Kernelcache"}
)


def _mode_constants(
    context: Context, mode: str
) -> tuple[dict[str, str | None], frozenset[str], bool, str]:
    if mode == "restore":
        return (
            RESTORE_FOURCC,
            RESTORE_REQUIRED_UNSIGNED,
            False,
            context.restore_boot_arguments,
        )
    if mode == "normal":
        return (
            NORMAL_FOURCC,
            NORMAL_REQUIRED_UNSIGNED,
            context.normal_boot_static_trust_cache,
            context.normal_boot_arguments,
        )
    raise WorkflowError(f"unexpected boot mode: {mode}")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def require_executable(
    value: str | None, *, name: str, path_fallback: bool, missing: str = ""
) -> str:
    """Resolve a transport, preferring an explicit selection over the PATH."""
    if value:
        path = Path(value).expanduser().resolve()
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
        raise WorkflowError(f"{name} is not executable: {path}")
    if path_fallback:
        found = shutil.which(name)
        if found:
            return found
    raise WorkflowError(missing or f"{name} is required")


def validate_boot_set(
    context: Context, expected_mode: str, *, fresh_ticket: bool = False
) -> Path:
    """Reject stale, incomplete, wrong-profile, or wrong-mode Ramdisk output."""
    if expected_mode not in ("normal", "restore"):
        raise WorkflowError(f"unexpected boot mode: {expected_mode}")
    root = context.work / "Ramdisk"
    manifest_path = root / "liter8-boot.json"
    if not manifest_path.is_file():
        rerun = (
            "fw get-rd"
            if expected_mode == "restore"
            else "fw get-boot --fresh-ticket"
            if fresh_ticket
            else "fw get-boot"
        )
        raise WorkflowError(f"Ramdisk has no Liter8 boot manifest; rerun {rerun}")
    try:
        document = json.loads(manifest_path.read_text())
    except (OSError, ValueError) as error:
        raise WorkflowError(f"Ramdisk boot manifest is unreadable: {error}") from error
    if not isinstance(document, dict):
        raise WorkflowError("unsupported Ramdisk boot manifest")
    # A restore set is always fresh-ticket (schema 2). Normal boot uses schema 2
    # when opted into --fresh-ticket and schema 1 for pre-signed artifacts.
    expected_schema = 2 if (expected_mode == "restore" or fresh_ticket) else 1
    if document.get("profileID") != context.profile_id:
        raise WorkflowError("Ramdisk artifacts belong to another firmware profile")
    # Mode is checked before schema: a restore set read as normal output has to
    # say so, not merely look malformed.
    if document.get("mode") != expected_mode:
        raise WorkflowError(
            f"Ramdisk contains {document.get('mode')} artifacts, expected {expected_mode}"
        )
    actual_schema = document.get("schema")
    if isinstance(actual_schema, bool) or actual_schema != expected_schema:
        if expected_mode == "normal" and not fresh_ticket and actual_schema == 2:
            raise WorkflowError(
                "Ramdisk contains fresh-ticket normal boot artifacts (schema 2); "
                "rerun fw boot --fresh-ticket, or rebuild pre-signed artifacts with "
                "fw get-boot without --fresh-ticket"
            )
        if expected_mode == "normal" and fresh_ticket and actual_schema == 1:
            raise WorkflowError(
                "Ramdisk contains pre-signed normal boot artifacts (schema 1); "
                "rerun fw get-boot --fresh-ticket, or rerun fw boot without --fresh-ticket"
            )
        raise WorkflowError("unsupported Ramdisk boot manifest")

    records = document.get("artifacts", {})
    if expected_mode == "restore" or fresh_ticket:
        required = ["iBSS.raw"]
        _validate_fresh_ticket_members(
            context, root, document, records, mode=expected_mode
        )
    else:
        required = ["iBSS.raw", "iBEC.img4", "DeviceTree.img4", "SEP.img4", "Kernelcache.img4"]
        required += [name for name, _, _ in firmware_sequence(context, expected_mode)]
    for name in required:
        _checked_artifact(root, records, name)
    return root


def _checked_artifact(root: Path, records: object, name: str) -> Path:
    """Return an artifact path after proving it still matches the manifest."""
    path = root / name
    record = records.get(name) if isinstance(records, dict) else None
    if not path.is_file() or not isinstance(record, dict):
        raise WorkflowError(f"boot artifact is missing: {name}")
    expected_bytes = record.get("bytes")
    if isinstance(expected_bytes, bool) or not isinstance(expected_bytes, int):
        raise WorkflowError(f"boot artifact changed after generation: {name}")
    if path.stat().st_size != expected_bytes or sha256_file(path) != record.get("sha256"):
        raise WorkflowError(f"boot artifact changed after generation: {name}")
    return path


def _source_member_path(context: Context, relative: str) -> Path:
    """Resolve a source-signed member, refusing anything outside the tree."""
    root = context.source.resolve()
    path = (root / relative).resolve()
    if not path.is_relative_to(root):
        raise WorkflowError(f"signed firmware escapes its extracted tree: {relative}")
    return path


def _serial_difference(manifest_literal: object, context_literal: str) -> str:
    """Name which side of a literal mismatch carries --serial, if either.

    Swift's `SerialConsole.applied` only ever appends its argument to the
    base literal, so a --serial mismatch is exactly one literal being the
    other plus one trailing token. Deriving that from the two literals keeps
    the argument's text in Swift; a copy here could drift from it.
    """
    if not isinstance(manifest_literal, str):
        return ""
    manifest_words = manifest_literal.split()
    context_words = context_literal.split()
    if manifest_words[:-1] == context_words and len(manifest_words) == len(context_words) + 1:
        return "; the manifest was built with --serial and this boot was not"
    if context_words[:-1] == manifest_words and len(context_words) == len(manifest_words) + 1:
        return "; the manifest was built without --serial and this boot passes it"
    return ""


def _validate_fresh_ticket_members(
    context: Context, root: Path, document: dict, records: object, *, mode: str
) -> None:
    """Check everything `fw boot-rd` or `fw boot --fresh-ticket` will sign and upload.

    A fresh-ticket manifest names two member sets: patched containers still
    needing a ticket (`unsigned`) and images uploaded exactly as Apple shipped
    them (`signedFromSource`). Both are bound to this firmware and this profile,
    so a manifest left behind by another build, board or boot-argument literal
    is refused here rather than signed and sent.
    """
    fourcc_table, required_unsigned, static_trust_cache, expected_boot_arguments = (
        _mode_constants(context, mode)
    )
    get_cmd = "get-rd" if mode == "restore" else "get-boot --fresh-ticket"
    boot_cmd = "boot-rd" if mode == "restore" else "boot --fresh-ticket"

    if document.get("signing") != "fresh-ticket":
        raise WorkflowError(
            f"{mode} boot manifest does not ask for a ticket minted at boot; rerun fw {get_cmd}"
        )
    if not isinstance(expected_boot_arguments, str) or not expected_boot_arguments.strip():
        raise WorkflowError(f"Liter8 context has no {mode} boot-argument literal")
    boot_arguments = document.get("bootArguments")
    if not isinstance(boot_arguments, dict) or \
            boot_arguments.get(mode) != expected_boot_arguments:
        raise WorkflowError(
            f"{mode} boot manifest was built for another boot-argument literal; "
            f"run fw {get_cmd} and fw {boot_cmd} with the same --serial setting"
            + _serial_difference(
                boot_arguments.get(mode) if isinstance(boot_arguments, dict) else None,
                expected_boot_arguments,
            )
        )

    unsigned = document.get("unsigned")
    if not isinstance(unsigned, dict):
        raise WorkflowError(f"{mode} boot manifest records no unsigned members")
    required = set(required_unsigned)
    if has_txm(context.components, mode):
        required.add("TXM")
    unknown = sorted(set(unsigned) - set(fourcc_table))
    if unknown:
        raise WorkflowError(f"{mode} boot manifest names unknown members: {', '.join(unknown)}")
    unexpected = sorted(set(unsigned) - required)
    if unexpected:
        raise WorkflowError(
            f"{mode} boot manifest names unexpected members: {', '.join(unexpected)}"
        )
    missing = sorted(required - set(unsigned))
    if missing:
        raise WorkflowError(f"{mode} boot manifest is missing members: {', '.join(missing)}")
    for name in sorted(required):
        relative = unsigned[name]
        # A path here would let a hand-edited manifest upload any file on disk.
        if (
            not isinstance(relative, str)
            or not relative
            or relative in (".", "..")
            or Path(relative).name != relative
        ):
            raise WorkflowError(f"{mode} boot manifest member is not a file name: {name}")
        _checked_artifact(root, records, relative)

    signed_from_source = document.get("signedFromSource")
    if not isinstance(signed_from_source, dict):
        raise WorkflowError(f"{mode} boot manifest records no source-signed members")
    expected = {
        component: (output_name, fourcc) for component, output_name, fourcc in
        selected_passthrough(
            context.components, mode,
            static_trust_cache=static_trust_cache,
            optional_firmware=context.optional_passthrough_firmware,
        )
    }
    if set(signed_from_source) != set(expected):
        raise WorkflowError(
            f"{mode} boot manifest was built for another firmware member set; rerun fw {get_cmd}"
        )
    for component, record in sorted(signed_from_source.items()):
        if not isinstance(record, dict):
            raise WorkflowError(f"{mode} boot manifest has no record for {component}")
        # The path is this profile's own component path, not just any path
        # inside the tree: otherwise the digest below could describe a
        # different image that happens to be extracted beside it.
        relative = record.get("path")
        if not isinstance(relative, str) or relative != context.components.get(component):
            raise WorkflowError(f"{mode} boot manifest signs {component} from another path")
        if record.get("fourcc") != expected[component][1]:
            raise WorkflowError(f"{mode} boot manifest has the wrong fourcc for {component}")
        expected_bytes = record.get("bytes")
        if isinstance(expected_bytes, bool) or not isinstance(expected_bytes, int):
            raise WorkflowError(f"source firmware changed after generation: {component}")
        path = _source_member_path(context, relative)
        if not path.is_file() or path.stat().st_size != expected_bytes or \
                sha256_file(path) != record.get("sha256"):
            raise WorkflowError(f"source firmware changed after generation: {component}")


def _signing_module():
    """Import the TSS signer only when a restore boot actually needs it."""
    import importlib

    try:
        return importlib.import_module("fresh_ticket")
    except ImportError as error:
        raise WorkflowError("the bundled TSS signer is missing: fresh_ticket") from error


def _write_ticket(context: Context, ticket: bytes) -> Path:
    """Keep the fresh ticket readable only by its owner; it is signing material."""
    path = context.state / "fresh-ticket.im4m"
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(ticket)
    return path


def _assert_nonce(context: Context, image: Path, nonce_hex: str, *, stage: str) -> None:
    """Prove a signed container carries the device nonce before it is uploaded."""
    result = subprocess.run(
        [str(context.liter8), "img4", "assert-nonce", str(image), nonce_hex],
        text=True,
    )
    if result.returncode:
        # Never echo the command: its last argument is the device nonce, and
        # `stage` has to be truthful about what already reached the device.
        raise WorkflowError(f"{image.name} is not signed for the device nonce; {stage}")


def _require_nonce(irecovery: str, nonce_hex: str, stage: str) -> None:
    """Refuse to continue when the device now presents a different nonce."""
    if _signing_module().read_ap_nonce(irecovery) != nonce_hex:
        # Never print either value: a nonce is device-specific material.
        raise WorkflowError(
            f"the device presents a different nonce {stage}, so the signed "
            "containers are stale; nothing further was sent"
        )


def _sign_members(
    context: Context, root: Path, staging: Path, document: dict,
    ticket: Path, nonce_hex: str, *, stage: str, mode: str = "restore",
    skip: frozenset[str] = frozenset(),
) -> None:
    """Sign and nonce-assert every member that has not been sent yet."""
    fourcc_table, _, static_trust_cache, _ = _mode_constants(context, mode)
    output_names = {
        component: output_name for component, output_name, _ in
        selected_passthrough(
            context.components, mode,
            static_trust_cache=static_trust_cache,
            optional_firmware=context.optional_passthrough_firmware,
        )
    }
    for name, relative in sorted(document["unsigned"].items()):
        if name in skip:
            continue
        if name not in fourcc_table:
            raise WorkflowError(f"{mode} boot manifest names unknown member: {name}")
        if (
            not isinstance(relative, str)
            or not relative
            or relative in (".", "..")
            or Path(relative).name != relative
        ):
            raise WorkflowError(f"{mode} boot manifest member is not a file name: {name}")
        output = staging / f"{name}.img4"
        create_img4(
            context, root / relative, ticket, output,
            fourcc=fourcc_table[name],
        )
        _assert_nonce(context, output, nonce_hex, stage=stage)
    for component, record in sorted(document["signedFromSource"].items()):
        output_name = output_names.get(component)
        if output_name is None:
            raise WorkflowError(f"{mode} boot manifest signs an unselected member: {component}")
        output = staging / output_name
        create_img4(
            context, _source_member_path(context, record["path"]), ticket,
            output, fourcc=record["fourcc"],
        )
        _assert_nonce(context, output, nonce_hex, stage=stage)


def _mint_and_sign(
    context: Context, root: Path, irecovery: str, staging: Path, *,
    mode: str = "restore",
    skip: frozenset[str] = frozenset(),
) -> str:
    """Mint a ticket for the nonce the device presents now, then sign.

    The proxy lives for exactly this window and is stopped by its own finally,
    so no loopback listener outlives the mint.
    """
    if mode not in ("normal", "restore"):
        raise WorkflowError(f"unexpected boot mode: {mode}")
    signer = _signing_module()
    try:
        document = json.loads((root / "liter8-boot.json").read_text())
    except (OSError, ValueError) as error:
        raise WorkflowError(f"Ramdisk boot manifest is unreadable: {error}") from error
    # One enumeration for the nonce, the SEP nonce and the ECID: three separate
    # `irecovery -q` calls could describe three different device states.
    identity = signer.read_device_identity(
        irecovery, wait_seconds=signer.QUERY_WAIT_SECONDS
    )
    ap_nonce = identity["ap_nonce"]
    print(
        "[*] signing for the device nonce the phone now presents "
        f"(SEP nonce {'present' if identity['sep_nonce'] else 'absent'})",
        flush=True,
    )
    with signer.managed_tss_proxy(context, euicc_retry=False) as proxy_url:
        ticket = _write_ticket(context, signer.request_ticket(
            context,
            ap_nonce=ap_nonce,
            sep_nonce=identity["sep_nonce"],
            proxy_url=proxy_url,
            build_identity=signer.build_identity_from_manifest(context),
            identity=identity,
            mode=mode,
        ))
        try:
            print(f"[*] signing the {mode} boot set", flush=True)
            _sign_members(
                context, root, staging, document, ticket, ap_nonce,
                stage=(
                    "iBEC was already uploaded and is running; nothing further was sent"
                    if skip else "nothing was uploaded"
                ),
                mode=mode,
                skip=skip,
            )
        finally:
            # The ticket has served its purpose and stays nowhere on disk.
            ticket.unlink(missing_ok=True)
    return ap_nonce


def sign_restore_set(context: Context, root: Path, irecovery: str, staging: Path) -> str:
    """Sign every restore member for the device nonce, and return that nonce.

    The nonce is read here, in iBSS recovery, because iBEC itself has to carry a
    ticket for the nonce the device verifies it against, and nothing can be read
    from iBEC recovery until iBEC is running. `boot()` re-reads the nonce after
    iBEC takes over and, when it changed, calls `remint_restore_set`: two mints
    per boot, one for iBEC and one for everything behind it, is what an
    unmodified iBEC needs. A read before `bootx` still refuses to boot a set
    whose nonce has moved again, because nothing can be re-signed once the
    kernel is on the device.
    """
    return _mint_and_sign(context, root, irecovery, staging, mode="restore")


def remint_restore_set(context: Context, root: Path, irecovery: str, staging: Path) -> str:
    """Re-sign the unsent members for the nonce iBEC now presents.

    iBEC is already on the device, so it is neither re-signed nor re-uploaded.
    """
    return _mint_and_sign(
        context, root, irecovery, staging, mode="restore", skip=frozenset({"iBEC"})
    )


def sign_normal_set(context: Context, root: Path, irecovery: str, staging: Path) -> str:
    """Sign every normal-boot member for the device nonce, and return that nonce."""
    return _mint_and_sign(context, root, irecovery, staging, mode="normal")


def remint_normal_set(context: Context, root: Path, irecovery: str, staging: Path) -> str:
    """Re-sign the unsent normal-boot members for the nonce iBEC now presents.

    iBEC is already on the device, so it is neither re-signed nor re-uploaded.
    """
    return _mint_and_sign(
        context, root, irecovery, staging, mode="normal", skip=frozenset({"iBEC"})
    )


def send(irecovery: str, root: Path, name: str, command: str) -> None:
    """Upload one artifact, then run its load command."""
    print(f"  {name:<24} uploading", flush=True)
    run([irecovery, "-f", root / name])
    run([irecovery, "-c", command])
    print(f"  {name:<24} host commands finished", flush=True)


def _warn_if_host_tool_failed(returncode: int) -> None:
    if returncode:
        print(
            "warning: host tool reported an error. Device status is unverified.",
            file=sys.stderr,
            flush=True,
        )


def boot() -> None:
    context = Context.load()
    action = os.environ.get("LITER8_FW_ACTION") or ""
    mode = {"boot": "normal", "boot-rd": "restore"}.get(action)
    if mode is None:
        raise WorkflowError(f"unexpected device boot action: {action}")
    fresh_ticket = mode == "restore" or os.environ.get("LITER8_FRESH_TICKET") == "1"
    root = validate_boot_set(context, mode, fresh_ticket=fresh_ticket)

    # --irecovery still wins when given, so a non-standard build stays
    # selectable; the PATH copy is the default rather than the only option.
    irecovery = require_executable(
        os.environ.get("LITER8_IRECOVERY"),
        name="irecovery",
        path_fallback=True,
        missing=(
            "irecovery was not found on PATH.\n"
            "  install it with: brew install libirecovery\n"
            "  or pass the one you want: --irecovery /path/to/irecovery"
        ),
    )
    usbliter8ctl = require_executable(None, name="usbliter8ctl", path_fallback=True)

    print("[*] stage 1: raw iBSS through the RP2350 transport", flush=True)
    result = subprocess.run([usbliter8ctl, "boot", str(root / "iBSS.raw")])
    _warn_if_host_tool_failed(result.returncode)
    time.sleep(3)

    # A fresh-ticket boot uploads patched, un-ticketed containers and signs them
    # for the nonce the device presents. The signed set lives beside the work
    # directory only until this boot has sent it.
    staging: Path | None = None
    ap_nonce = ""
    upload_root = root
    if fresh_ticket:
        staging = Path(tempfile.mkdtemp(prefix="fresh-signing-", dir=context.state))
        upload_root = staging
    try:
        if staging is not None:
            if mode == "normal":
                ap_nonce = sign_normal_set(context, root, irecovery, staging)
            else:
                ap_nonce = sign_restore_set(context, root, irecovery, staging)

        print("[*] stage 2: iBEC", flush=True)
        send(irecovery, upload_root, "iBEC.img4", "go")
        time.sleep(2)

        # Re-read the nonce once iBEC has taken over: an iBEC without the
        # cached-nonce patch can rotate NONC on handoff (idevicerestore
        # re-requests TSS in the same situation). Nothing beyond iBEC has been
        # sent, so the unsent members can be re-signed for the new nonce.
        # Like iBSS, iBEC re-enumerates USB after `go`, so wait for recovery.
        if staging is not None:
            signer = _signing_module()
            if (
                signer.read_ap_nonce(irecovery, wait_seconds=signer.QUERY_WAIT_SECONDS)
                != ap_nonce
            ):
                print(
                    "[*] iBEC presents a new nonce; re-minting the ticket for "
                    "the remaining components",
                    flush=True,
                )
                if mode == "normal":
                    ap_nonce = remint_normal_set(context, root, irecovery, staging)
                else:
                    ap_nonce = remint_restore_set(context, root, irecovery, staging)

        print("[*] stage 3: display and firmware", flush=True)
        run([irecovery, "-c", "bgcolor 0 191 255"])
        for name, command, pause_after in firmware_sequence(context, mode):
            send(irecovery, upload_root, name, command)
            if pause_after:
                time.sleep(pause_after)

        if mode == "restore":
            print("[*] stage 4: restore ramdisk", flush=True)
            send(irecovery, upload_root, "RestoreRamdisk.img4", "ramdisk")

        print("[*] stage 5: DeviceTree, SEP and kernel", flush=True)
        time.sleep(2)
        send(irecovery, upload_root, "DeviceTree.img4", "devicetree")
        send(irecovery, upload_root, "SEP.img4", "rsepfirmware")
        print(f"  {'Kernelcache.img4':<24} uploading", flush=True)
        run([irecovery, "-f", upload_root / "Kernelcache.img4"])

        # bootx normally tears down the recovery USB connection before irecovery
        # receives a reply. Report its status, but do not misclassify disconnect
        # as a failed boot.
        print("[*] stage 6: bootx", flush=True)
        if staging is not None:
            # A re-enumerated device presenting a new nonce invalidates every
            # container already sent, and nothing can be re-signed once the
            # kernel is on the device, so this one stays a hard refusal.
            _require_nonce(irecovery, ap_nonce, "before bootx")
            # idevicerestore also sends a zero-length 0x21,1 USB class request
            # first (recovery.c:510); the irecovery CLI has no equivalent, and
            # whether it matters is unverified. The literal is Swift's: a copy
            # in this script could drift from what the iBSS resolver baked in.
            boot_arguments = (
                context.restore_boot_arguments
                if mode == "restore"
                else context.normal_boot_arguments
            )
            run([irecovery, "-c", f"setenv boot-args {boot_arguments}"])
            print(
                "[*] boot-args were sent; whether this iBEC applied them is unverified",
                flush=True,
            )
        result = subprocess.run([irecovery, "-c", "bootx"])
        _warn_if_host_tool_failed(result.returncode)
    finally:
        if staging is not None:
            shutil.rmtree(staging, ignore_errors=True)
    print(f"[*] {mode} host commands finished. Device status is unverified.", flush=True)


if __name__ == "__main__":
    main_guard(boot)
