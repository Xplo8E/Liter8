"""Build normal-boot artifacts from semantic BuildManifest components."""

from __future__ import annotations

import os
import json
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
    *, patch_txm: bool, tfp0: bool = False, with_sep: bool = False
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

    `tfp0` selects boot-tfp0. `with_sep` selects the experimental live-SEP
    plan. They are distinct artifact families and cannot be combined here.
    """
    if tfp0 and with_sep:
        raise WorkflowError("normal boot cannot combine --tfp0 and --with-sep")
    kernel_plan = "boot-sep" if with_sep else "boot-tfp0" if tfp0 else "boot-jit"
    return kernel_plan, "boot-permissive" if patch_txm else None


def devicetree_plan(mode: str, *, with_sep: bool = False) -> str:
    if mode == "normal":
        return "normal-sep" if with_sep else "normal"
    if mode == "restore" and not with_sep:
        return "restore"
    raise WorkflowError(f"unsupported DeviceTree mode or SEP option: {mode}")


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
        shutil.rmtree(previous)
    if destination.exists():
        os.replace(destination, previous)
    try:
        os.replace(staging, destination)
    except Exception:
        if previous.exists() and not destination.exists():
            os.replace(previous, destination)
        raise
    if previous.exists():
        shutil.rmtree(previous)


def write_boot_manifest(
    context: Context,
    staging: Path,
    mode: str,
    *,
    kernel_plan: str | None = None,
    txm_plan: str | None = None,
    with_sep: bool = False,
) -> None:
    """Bind a device command to the exact artifact family it is about to send."""
    if with_sep and mode != "normal":
        raise WorkflowError("restore boot manifest cannot set withSep")
    if with_sep != (kernel_plan == "boot-sep"):
        raise WorkflowError("withSep and boot-sep kernel plan must be selected together")
    artifacts = {}
    for path in sorted(staging.iterdir()):
        if not path.is_file() or path.name.startswith("."):
            continue
        artifacts[path.name] = {
            "bytes": path.stat().st_size,
            "sha256": sha256_file(path),
        }
    document = {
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
    dt_plan: str | None = None,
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
        "devicetree", dt_plan or chain.devicetree_plan, devicetree,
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
    ticket = ticket_from_environment()
    firmware = selected_passthrough(
        context.components, "normal",
        static_trust_cache=context.normal_boot_static_trust_cache,
        optional_firmware=context.optional_passthrough_firmware,
    )
    patch_txm = has_txm(context.components, "normal")
    with_sep = os.environ.get("LITER8_WITH_SEP") == "1"
    kernel_plan, txm_plan = normal_boot_plans(
        patch_txm=patch_txm,
        tfp0=os.environ.get("LITER8_TFP0") == "1",
        with_sep=with_sep,
    )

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

        sign_ibec(context, NORMAL_CHAIN, ticket, staging)

        # LLB and iBoot remain raw because the downstream USB boot sequence
        # sends these payloads in that representation.
        print("[*] normal boot: extracting LLB and iBoot", flush=True)
        context.extract_im4p(context.component("LLB"), staging / "LLB.raw")
        context.extract_im4p(context.component("iBoot"), staging / "iBoot.raw")

        sign_firmware_and_kernel(
            context, NORMAL_CHAIN, ticket, staging, firmware,
            kernel_plan=kernel_plan, txm_plan=txm_plan,
            dt_plan=devicetree_plan("normal", with_sep=with_sep),
        )

        # Dot-prefixed intermediates are not part of the public boot artifact set.
        for intermediate in staging.glob(".*"):
            intermediate.unlink()
        write_boot_manifest(
            context, staging, "normal", kernel_plan=kernel_plan,
            txm_plan=txm_plan, with_sep=with_sep,
        )
        publish_directory(staging, context.work / "Ramdisk")

    print("[+] normal boot artifacts are ready in Ramdisk", flush=True)


def build_restore_boot() -> None:
    """Build the ticketed SSH restore-ramdisk artifact set."""
    context = Context.load()
    ticket = ticket_from_environment()
    firmware = selected_passthrough(
        context.components, "restore",
        optional_firmware=context.optional_passthrough_firmware,
    )
    patch_txm = has_txm(context.components, "restore")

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

        sign_ibec(context, RESTORE_CHAIN, ticket, staging)
        sign_firmware_and_kernel(
            context, RESTORE_CHAIN, ticket, staging, firmware,
            kernel_plan="restore", txm_plan="restore" if patch_txm else None,
        )

        print("[*] SSHRD: building and signing restore ramdisk", flush=True)
        from sshrd import build_sshrd
        build_sshrd(context, ticket, staging / "RestoreRamdisk.img4")

        for intermediate in staging.glob(".*"):
            intermediate.unlink()
        write_boot_manifest(context, staging, "restore")
        publish_directory(staging, context.work / "Ramdisk")

    print("[+] SSH restore boot artifacts are ready in Ramdisk", flush=True)
