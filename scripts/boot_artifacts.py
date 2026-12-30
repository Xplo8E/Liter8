"""Build normal-boot artifacts from semantic BuildManifest components."""

from __future__ import annotations

import hashlib
import os
import json
import os
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path

from liter8_workflow import Context, WorkflowError, run, sha256_file


# Output names are the stable interface consumed by the device boot command.
# Source filenames are intentionally absent; BuildManifest supplies them.
PASSTHROUGH_IMG4 = [
    ("RestoreLogo", "RestoreLogo.img4", "rlgo"),
    ("ANE", "ANE.img4", "anef"),
    ("AOP", "AOP.img4", "aopf"),
    ("AVE", "AVE.img4", "avef"),
    ("Ap,SecurePageTableMonitor", "SPTM.img4", "sptm"),
    ("GFX", "GFX.img4", "gfxf"),
    ("ISP", "ISP.img4", "ispf"),
    ("PMP", "PMP.img4", "pmpf"),
    ("StaticTrustCache", "StaticTrustCache.img4", "trst"),
    ("RestoreTrustCache", "RestoreTrustCache.img4", "rtsc"),
    ("SIO", "SIO.img4", "siof"),
    ("WCHFirmwareUpdater", "WCH.img4", "wchf"),
    ("SEP", "SEP.img4", "rsep"),
]

TRUST_CACHES = {"StaticTrustCache", "RestoreTrustCache"}

def selected_passthrough(
    components: dict[str, str], mode: str, *, static_trust_cache: bool = False,
    optional_firmware: frozenset[str] = frozenset()
) -> list[tuple[str, str, str]]:
    """Firmware from PASSTHROUGH_IMG4 that the selected BuildManifest identity has.

    Exactly one trust cache is sent. n104 boots both modes with
    RestoreTrustCache; a profile whose normal boot needs the System-volume
    cache sets static_trust_cache.

    Everything else is mandatory unless the profile names it in
    optional_firmware. That list comes from the reviewed profile, never from
    which components happen to be present: deciding by presence means an
    identity missing an image it should carry passes silently, and
    validate_boot_set derives its required filenames from this same result, so
    nothing downstream would notice before the chain reached the device.

    The empty default is the conservative one and the state of every profile
    registered today, which makes the whole set mandatory. j171aap is the known
    exception, being A12/PPL with no SPTM and therefore none of SPTM, PMP or
    WCH, and it will say so in its own profile.
    """
    trust_cache = (
        "StaticTrustCache" if mode == "normal" and static_trust_cache
        else "RestoreTrustCache"
    )
    unknown = sorted(optional_firmware - {entry[0] for entry in PASSTHROUGH_IMG4})
    if unknown:
        raise WorkflowError(
            f"profile marks firmware optional that is not passthrough: {', '.join(unknown)}"
        )
    required = {
        entry[0] for entry in PASSTHROUGH_IMG4
        if entry[0] not in optional_firmware and entry[0] not in TRUST_CACHES
    } | {trust_cache}
    missing = sorted(required - components.keys())
    if missing:
        raise WorkflowError(f"BuildManifest is missing required boot firmware: {', '.join(missing)}")
    return [
        entry for entry in PASSTHROUGH_IMG4
        if entry[0] in components and (entry[0] not in TRUST_CACHES or entry[0] == trust_cache)
    ]


def has_txm(components: dict[str, str], mode: str) -> bool:
    """Reject a partial SPTM/TXM pair instead of producing an incomplete chain."""
    txm_name = (
        "Ap,TrustedExecutionMonitor" if mode == "normal"
        else "Ap,RestoreTrustedExecutionMonitor"
    )
    has_sptm = "Ap,SecurePageTableMonitor" in components
    has_monitor = txm_name in components
    if has_sptm != has_monitor:
        raise WorkflowError(f"BuildManifest has an incomplete {mode} SPTM/TXM pair")
    return has_monitor


def normal_boot_plans(
    *,
    patch_txm: bool,
    tfp0: bool = False,
    with_sep: bool = False,
    hybrid_ios27: bool = False,
) -> tuple[str, str | None]:
    """Kernel and TXM plans for a normal boot, as (kernel_plan, txm_plan).

    Every normal boot is built for runtime function hooks with TXM's policy
    flags on, by operator decision; there is no switch for that part. Both
    plans weaken code signing for every process, and each covers one
    code-signing monitor and is inert where that monitor is absent: the kernel
    plan carries the PPL patches (only a kernel profile that opts in gets any)
    and clears the exception-port behavior enforcement byte, and txm
    boot-permissive turns on the policy flags and lets TXM approve the debug
    mapping a modified code page needs before it can execute again. No TXM in
    the identity means no TXM plan.

    `tfp0` swaps the kernel plan for boot-tfp0, which is boot-jit plus the
    task_for_pid(0) patches, and is only reachable for a profile whose boot
    plan opts in. `with_sep` swaps the kernel plan for boot-sep, which keeps
    hardware SEPOS active by replacing full AKS stubbing with the handle-0-only
    selector 7/17/35 passthrough shim. Combining both selects boot-sep-tfp0
    (still gated on profile tfp0 support by the Swift runner and resolver).
    `hybrid_ios27` selects `boot-hybrid-sep` (requiring `with_sep=True` and
    incompatible with `tfp0=True`) for experimental hybrid userland boots.
    """
    if hybrid_ios27:
        if not with_sep:
            raise WorkflowError(
                "LITER8_HYBRID_IOS27=1 requires LITER8_WITH_SEP=1 (--with-sep)"
            )
        if tfp0:
            raise WorkflowError(
                "LITER8_HYBRID_IOS27=1 cannot be combined with LITER8_TFP0=1 (--tfp0)"
            )
        kernel_plan = "boot-hybrid-sep"
    elif tfp0 and with_sep:
        kernel_plan = "boot-sep-tfp0"
    elif with_sep:
        kernel_plan = "boot-sep"
    elif tfp0:
        kernel_plan = "boot-tfp0"
    else:
        kernel_plan = "boot-jit"
    return kernel_plan, "boot-permissive" if patch_txm else None


def devicetree_plan(
    mode: str, *, with_sep: bool = False, hybrid_ios27: bool = False
) -> str:
    """Select the DeviceTree patch plan for a boot mode."""
    if mode == "normal":
        if hybrid_ios27:
            if not with_sep:
                raise WorkflowError(
                    "LITER8_HYBRID_IOS27=1 requires LITER8_WITH_SEP=1 (--with-sep)"
                )
            return "normal-hybrid-sep"
        return "normal-sep" if with_sep else "normal"
    if mode == "restore":
        if with_sep:
            raise WorkflowError("restore boot does not support --with-sep")
        if hybrid_ios27:
            raise WorkflowError("restore boot does not support --hybrid-ios27")
        return "restore"
    raise WorkflowError(f"unsupported boot mode: {mode}")


def ticket_from_environment() -> Path:
    value = os.environ.get("LITER8_AP_TICKET")
    if not value:
        raise WorkflowError("get-boot requires --ticket <apticket.im4m>")
    ticket = Path(value).resolve()
    if not ticket.is_file():
        raise WorkflowError(f"AP ticket does not exist: {ticket}")
    return ticket


def create_img4(
    context: Context,
    im4p: Path,
    ticket: Path,
    output: Path,
    *,
    fourcc: str | None = None,
) -> None:
    print(f"[*] signing IMG4: {output.name}", flush=True)
    command: list[object] = [context.liter8, "img4", "create", im4p, ticket, output]
    if fourcc:
        command += ["--fourcc", fourcc]
    run(command)


def publish_directory(staging: Path, destination: Path) -> None:
    """Replace the previous output only after the new set is complete."""
    # The destination's parent is already the selected Liter8 work directory.
    # Keep rollback state beside it instead of creating work-dir/.liter8 again.
    previous = destination.parent / ".Ramdisk.previous"
    if previous.exists():
        try:
            shutil.rmtree(previous)
        except OSError as error:
            # The rollback copy cannot be replaced while it is still there, so
            # failing to clear it must stop the publish rather than proceed.
            raise WorkflowError(
                f"could not clear the previous boot set at {previous}: {error}"
            ) from error
    if destination.exists():
        os.replace(destination, previous)
    try:
        os.replace(staging, destination)
    except Exception:
        if previous.exists() and not destination.exists():
            os.replace(previous, destination)
        raise
    if previous.exists():
        # The new set is already published. A rollback copy that cannot be
        # removed is untidy, not a failed publish, so it must not raise.
        try:
            shutil.rmtree(previous)
        except OSError as error:
            print(f"[!] could not remove the previous boot set: {error}", flush=True)


def _register_signed_from_source(
    context: Context, firmware: list[tuple[str, str, str]]
) -> dict[str, dict]:
    """Record source-tree passthrough members for fresh-ticket signing at boot."""
    signed_from_source: dict[str, dict] = {}
    for component, _, fourcc in firmware:
        source = context.component(component)
        digest = hashlib.sha256()
        with source.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        signed_from_source[component] = {
            "path": context.components[component],
            "bytes": source.stat().st_size,
            "sha256": digest.hexdigest(),
            "fourcc": fourcc,
        }
    return signed_from_source


def write_boot_manifest(
    context: Context,
    staging: Path,
    mode: str,
    *,
    kernel_plan: str | None = None,
    txm_plan: str | None = None,
    with_sep: bool = False,
    hybrid_ios27: bool = False,
    unsigned: dict[str, str] | None = None,
    signed_from_source: dict[str, dict] | None = None,
    fresh_ticket: bool | None = None,
) -> None:
    """Bind a device command to the exact artifact family it is about to send.

    A fresh-ticket boot set (always restore, and normal when opted in) carries
    no ticket. It records the literals and containers `fw boot-rd` or
    `fw boot --fresh-ticket` must sign at boot time as schema 2, while a
    pre-signed normal-boot manifest stays byte-identical schema 1.
    """
    if mode not in ("normal", "restore"):
        raise WorkflowError(f"unsupported boot manifest mode: {mode}")
    if with_sep and mode != "normal":
        raise WorkflowError("restore boot manifest cannot set withSep")
    if hybrid_ios27 and mode != "normal":
        raise WorkflowError("restore boot manifest cannot set hybridIos27")
    if hybrid_ios27 and not with_sep:
        raise WorkflowError("hybridIos27 boot manifest requires withSep")
    artifacts = {}
    for path in sorted(staging.iterdir()):
        if not path.is_file() or path.name.startswith("."):
            continue
        artifacts[path.name] = {
            "bytes": path.stat().st_size,
            "sha256": sha256_file(path),
        }
    document: dict[str, object] = {
        "schema": 1,
        "profileID": context.profile_id,
        "mode": mode,
        "artifacts": artifacts,
    }
    if kernel_plan is not None:
        document["kernelPlan"] = kernel_plan
    # Recorded for the same reason as the kernel plan: boot-permissive relaxes
    # code signing for every process, so which TXM a boot set carries must be
    # visible.
    if txm_plan is not None:
        document["txmPlan"] = txm_plan
    if with_sep:
        document["withSep"] = True
    if hybrid_ios27:
        document["hybridIos27"] = True
    if mode == "restore":
        if fresh_ticket is False:
            raise WorkflowError("a restore boot manifest always requires fresh-ticket signing")
        use_fresh_ticket = True
    else:
        if fresh_ticket is None:
            use_fresh_ticket = unsigned is not None or signed_from_source is not None
        else:
            use_fresh_ticket = fresh_ticket
        if not use_fresh_ticket and (unsigned is not None or signed_from_source is not None):
            raise WorkflowError(
                "pre-signed normal boot manifest cannot carry unsigned or source member sets"
            )
    if use_fresh_ticket:
        # A fresh-ticket set is signed at boot time for the nonce the device
        # then presents, so the manifest has to say which members still need a
        # ticket, which ones are signed from the extracted tree, and which
        # boot-argument literal the operator's profile selected.
        if unsigned is None or signed_from_source is None:
            raise WorkflowError(
                f"a {mode} boot manifest needs its unsigned and source member sets"
            )
        boot_arguments = (
            context.restore_boot_arguments
            if mode == "restore"
            else context.normal_boot_arguments
        )
        if not isinstance(boot_arguments, str) or not boot_arguments.strip():
            raise WorkflowError(f"Liter8 context has no {mode} boot-argument literal")
        document["schema"] = 2
        document["signing"] = "fresh-ticket"
        document["bootArguments"] = {mode: boot_arguments}
        document["unsigned"] = unsigned
        document["signedFromSource"] = signed_from_source
    (staging / "liter8-boot.json").write_text(
        json.dumps(document, indent=2, sort_keys=True) + "\n"
    )


@dataclass(frozen=True)
class BootChain:
    """What differs between the normal and SSHRD builds of the shared stages."""

    label: str
    record_prefix: str
    ibec_plan: str
    txm_component: str
    devicetree_component: str
    devicetree_plan: str
    kernel_component: str


NORMAL_CHAIN = BootChain(
    label="normal boot",
    record_prefix="boot",
    ibec_plan="ibss-normal",
    txm_component="Ap,TrustedExecutionMonitor",
    devicetree_component="DeviceTree",
    devicetree_plan="normal",
    kernel_component="KernelCache",
)
RESTORE_CHAIN = BootChain(
    label="SSHRD",
    record_prefix="rd",
    ibec_plan="ibss-ramdisk",
    txm_component="Ap,RestoreTrustedExecutionMonitor",
    devicetree_component="RestoreDeviceTree",
    devicetree_plan="restore",
    kernel_component="RestoreKernelCache",
)


def sign_ibec(context: Context, chain: BootChain, ticket: Path, staging: Path) -> None:
    """Patch iBEC and publish it as a ticketed IMG4."""
    # iBEC needs a patched IM4P before the device ticket is attached.
    print(f"[*] {chain.label}: patching and signing iBEC", flush=True)
    raw = staging / ".iBEC.raw"
    im4p = staging / ".iBEC.im4p"
    source = context.component("iBEC")
    context.extract_im4p(source, raw)
    context.apply("iboot", chain.ibec_plan, raw, record_name=f"{chain.record_prefix}-ibec")
    context.repack_im4p(source, raw, im4p)
    create_img4(context, im4p, ticket, staging / "iBEC.img4")


def sign_firmware_and_kernel(
    context: Context,
    chain: BootChain,
    ticket: Path,
    staging: Path,
    firmware: list[tuple[str, str, str]],
    *,
    kernel_plan: str,
    txm_plan: str | None,
) -> None:
    """Sign passthrough firmware, then patch and sign TXM, DeviceTree and kernel.

    No txm_plan means the identity has no TXM, so none is built.
    """
    print(f"[*] {chain.label}: signing firmware payloads", flush=True)
    for component, output_name, fourcc in firmware:
        create_img4(
            context,
            context.component(component),
            ticket,
            staging / output_name,
            fourcc=fourcc,
        )

    if txm_plan is not None:
        print(f"[*] {chain.label}: patching TXM", flush=True)
        txm = staging / ".TXM.im4p"
        shutil.copy2(context.component(chain.txm_component), txm)
        context.apply("txm", txm_plan, txm, record_name=f"{chain.record_prefix}-txm")
        create_img4(context, txm, ticket, staging / "TXM.img4")

    print(f"[*] {chain.label}: patching DeviceTree", flush=True)
    devicetree = staging / ".DeviceTree.im4p"
    shutil.copy2(context.component(chain.devicetree_component), devicetree)
    context.apply(
        "devicetree", chain.devicetree_plan, devicetree,
        record_name=f"{chain.record_prefix}-devicetree", capture_records=False,
    )
    create_img4(context, devicetree, ticket, staging / "DeviceTree.img4", fourcc="rdtr")

    print(f"[*] {chain.label}: patching kernelcache", flush=True)
    kernel = staging / ".Kernelcache.im4p"
    shutil.copy2(context.component(chain.kernel_component), kernel)
    context.apply("kernel", kernel_plan, kernel, record_name=f"{chain.record_prefix}-kernel")
    create_img4(context, kernel, ticket, staging / "Kernelcache.img4", fourcc="rkrn")


def build_normal_boot() -> None:
    context = Context.load()
    fresh_ticket = os.environ.get("LITER8_FRESH_TICKET") == "1"
    ticket = None if fresh_ticket else ticket_from_environment()
    firmware = selected_passthrough(
        context.components, "normal",
        static_trust_cache=context.normal_boot_static_trust_cache,
        optional_firmware=context.optional_passthrough_firmware,
    )
    patch_txm = has_txm(context.components, "normal")
    with_sep = os.environ.get("LITER8_WITH_SEP") == "1"
    hybrid_ios27 = os.environ.get("LITER8_HYBRID_IOS27") == "1"
    kernel_plan, txm_plan = normal_boot_plans(
        patch_txm=patch_txm,
        tfp0=os.environ.get("LITER8_TFP0") == "1",
        with_sep=with_sep,
        hybrid_ios27=hybrid_ios27,
    )
    dt_plan = devicetree_plan("normal", with_sep=with_sep, hybrid_ios27=hybrid_ios27)
    unsigned: dict[str, str] = {
        "iBEC": "iBEC.im4p",
        "DeviceTree": "DeviceTree.im4p",
        "Kernelcache": "Kernelcache.im4p",
    }
    signed_from_source: dict[str, dict] | None = None

    # Build beside .liter8 first. A failed resolver or signing step leaves the
    # operator's previous Ramdisk directory intact.
    with tempfile.TemporaryDirectory(prefix="boot-staging-", dir=context.state) as directory:
        staging = Path(directory)

        print("[*] normal boot: patching iBSS", flush=True)
        ibss = staging / "iBSS.raw"
        context.extract_im4p(context.component("iBSS"), ibss)
        context.apply("iboot", "ibss-normal", ibss, record_name="boot-ibss-normal")
        for plan in context.normal_ibss_additional_plans:
            context.apply("iboot", plan, ibss, record_name=f"boot-{plan}")

        # iBEC needs a patched IM4P before a device ticket is attached.
        print(
            "[*] normal boot: patching iBEC"
            if fresh_ticket
            else "[*] normal boot: patching and signing iBEC",
            flush=True,
        )
        ibec_raw = staging / ".iBEC.raw"
        ibec_im4p = staging / (unsigned["iBEC"] if fresh_ticket else ".iBEC.im4p")
        ibec_source = context.component("iBEC")
        context.extract_im4p(ibec_source, ibec_raw)
        context.apply("iboot", "ibss-normal", ibec_raw, record_name="boot-ibec")
        context.repack_im4p(ibec_source, ibec_raw, ibec_im4p)
        if not fresh_ticket:
            if ticket is None:
                raise WorkflowError("get-boot requires --ticket <apticket.im4m>")
            create_img4(context, ibec_im4p, ticket, staging / "iBEC.img4")

        # LLB and iBoot remain raw because the downstream USB boot sequence
        # sends these payloads in that representation.
        print("[*] normal boot: extracting LLB and iBoot", flush=True)
        context.extract_im4p(context.component("LLB"), staging / "LLB.raw")
        context.extract_im4p(context.component("iBoot"), staging / "iBoot.raw")

        if fresh_ticket:
            print(
                "[*] normal boot: registering firmware payloads signed from the source tree",
                flush=True,
            )
            signed_from_source = _register_signed_from_source(context, firmware)
        else:
            if ticket is None:
                raise WorkflowError("get-boot requires --ticket <apticket.im4m>")
            print("[*] normal boot: signing firmware payloads", flush=True)
            for component, output_name, fourcc in firmware:
                create_img4(
                    context,
                    context.component(component),
                    ticket,
                    staging / output_name,
                    fourcc=fourcc,
                )

        if patch_txm:
            # patch_txm is derived from has_txm(); a plan that is absent here
            # means the selector and the plan disagreed, and continuing would
            # sign an unpatched TXM into the boot set.
            if txm_plan is None:
                raise WorkflowError(
                    "normal boot patches TXM but no TXM plan was selected"
                )
            print("[*] normal boot: patching TXM", flush=True)
            txm = staging / ".TXM.im4p"
            shutil.copy2(context.component("Ap,TrustedExecutionMonitor"), txm)
            context.apply("txm", txm_plan, txm, record_name="boot-txm")
            if fresh_ticket:
                os.replace(txm, staging / "TXM.im4p")
                unsigned["TXM"] = "TXM.im4p"
            else:
                if ticket is None:
                    raise WorkflowError("get-boot requires --ticket <apticket.im4m>")
                create_img4(context, txm, ticket, staging / "TXM.img4")

        print("[*] normal boot: patching DeviceTree", flush=True)
        devicetree = staging / ".DeviceTree.im4p"
        shutil.copy2(context.component("DeviceTree"), devicetree)
        context.apply(
            "devicetree", dt_plan, devicetree,
            record_name="boot-devicetree", capture_records=False,
        )
        if fresh_ticket:
            os.replace(devicetree, staging / unsigned["DeviceTree"])
        else:
            if ticket is None:
                raise WorkflowError("get-boot requires --ticket <apticket.im4m>")
            create_img4(
                context, devicetree, ticket, staging / "DeviceTree.img4", fourcc="rdtr"
            )

        print("[*] normal boot: patching kernelcache", flush=True)
        kernel = staging / ".Kernelcache.im4p"
        shutil.copy2(context.component("KernelCache"), kernel)
        context.apply("kernel", kernel_plan, kernel, record_name="boot-kernel")
        if fresh_ticket:
            os.replace(kernel, staging / unsigned["Kernelcache"])
        else:
            if ticket is None:
                raise WorkflowError("get-boot requires --ticket <apticket.im4m>")
            create_img4(
                context, kernel, ticket, staging / "Kernelcache.img4", fourcc="rkrn"
            )

        # Dot-prefixed intermediates are not part of the public boot artifact set.
        for intermediate in staging.glob(".*"):
            intermediate.unlink()
        if fresh_ticket:
            write_boot_manifest(
                context, staging, "normal",
                kernel_plan=kernel_plan, txm_plan=txm_plan,
                with_sep=with_sep, hybrid_ios27=hybrid_ios27,
                unsigned=unsigned, signed_from_source=signed_from_source,
                fresh_ticket=True,
            )
        else:
            write_boot_manifest(
                context, staging, "normal",
                kernel_plan=kernel_plan, txm_plan=txm_plan,
                with_sep=with_sep, hybrid_ios27=hybrid_ios27,
            )
        publish_directory(staging, context.work / "Ramdisk")

    print("[+] normal boot artifacts are ready in Ramdisk", flush=True)


def build_restore_boot() -> None:
    """Build the patched, un-ticketed SSH restore-ramdisk set.

    `fw boot-rd` signs these containers for the nonce the device presents, so a
    ticket captured earlier would be stale by the time it is used. Nothing here
    reads `LITER8_AP_TICKET`.
    """
    context = Context.load()
    firmware = selected_passthrough(
        context.components, "restore",
        optional_firmware=context.optional_passthrough_firmware,
    )
    patch_txm = has_txm(context.components, "restore")

    # Members `fw boot-rd` signs from a patched container in this boot set.
    unsigned = {
        "iBEC": "iBEC.im4p",
        "DeviceTree": "DeviceTree.im4p",
        "Kernelcache": "Kernelcache.im4p",
        "RestoreRamdisk": "RestoreRamdisk.im4p",
    }

    with tempfile.TemporaryDirectory(prefix="rd-staging-", dir=context.state) as directory:
        staging = Path(directory)

        print("[*] SSHRD: patching iBSS", flush=True)
        ibss = staging / "iBSS.raw"
        context.extract_im4p(context.component("iBSS"), ibss)
        context.apply("iboot", "ibss-ramdisk", ibss, record_name="rd-ibss")
        # The selected profile may add a board-specific display handoff (n104
        # currently does). Extra plans are intentionally applied only to iBSS;
        # iBEC must retain its own display initialization behavior.
        for plan in context.restore_ibss_additional_plans:
            context.apply("iboot", plan, ibss, record_name=f"rd-{plan}")

        print("[*] SSHRD: patching iBEC", flush=True)
        ibec_raw = staging / ".iBEC.raw"
        ibec_source = context.component("iBEC")
        context.extract_im4p(ibec_source, ibec_raw)
        context.apply("iboot", "ibss-ramdisk", ibec_raw, record_name="rd-ibec")
        context.repack_im4p(ibec_source, ibec_raw, staging / unsigned["iBEC"])

        print("[*] SSHRD: registering firmware payloads signed from the source tree", flush=True)
        signed_from_source = _register_signed_from_source(context, firmware)

        if patch_txm:
            print("[*] SSHRD: patching TXM", flush=True)
            txm = staging / ".TXM.im4p"
            shutil.copy2(context.component("Ap,RestoreTrustedExecutionMonitor"), txm)
            context.apply("txm", "restore", txm, record_name="rd-txm")
            os.replace(txm, staging / "TXM.im4p")
            unsigned["TXM"] = "TXM.im4p"

        print("[*] SSHRD: patching DeviceTree", flush=True)
        devicetree = staging / ".DeviceTree.im4p"
        shutil.copy2(context.component("RestoreDeviceTree"), devicetree)
        context.apply(
            "devicetree", devicetree_plan("restore"), devicetree,
            record_name="rd-devicetree", capture_records=False,
        )
        os.replace(devicetree, staging / unsigned["DeviceTree"])

        print("[*] SSHRD: patching kernelcache", flush=True)
        kernel = staging / ".Kernelcache.im4p"
        shutil.copy2(context.component("RestoreKernelCache"), kernel)
        context.apply("kernel", "restore", kernel, record_name="rd-kernel")
        os.replace(kernel, staging / unsigned["Kernelcache"])

        print("[*] SSHRD: building restore ramdisk", flush=True)
        from sshrd import build_sshrd
        build_sshrd(context, staging / unsigned["RestoreRamdisk"])

        for intermediate in staging.glob(".*"):
            intermediate.unlink()
        write_boot_manifest(
            context, staging, "restore",
            unsigned=unsigned, signed_from_source=signed_from_source,
        )
        publish_directory(staging, context.work / "Ramdisk")

    print("[+] SSH restore boot artifacts are ready in Ramdisk", flush=True)
