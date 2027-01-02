"""Create the SSH restore ramdisk used by `liter8 fw get-rd`."""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
from pathlib import Path

from liter8_workflow import (
    HDIUTIL_QUIET_VARIABLE,
    Context,
    WorkflowError,
    run,
    runnable_tool,
    sha256_file,
)


REVIEWED_PAYLOAD_SHA256 = "ddfa230acd2789c7e61ddb0d2ec3df9a6c741f2ddcab58fc1a826d278be1d74d"


def hdiutil(arguments: list[object], *, capture: bool = False):
    return run(["/usr/bin/hdiutil", *arguments], capture=capture)


def attach_image(image: Path, *options: str) -> tuple[str, Path]:
    """Attach an image with these hdiutil options; return its device and mountpoint."""
    result = hdiutil(["attach", "-nobrowse", *options, image], capture=True)
    device = next((line.split()[0] for line in result.stdout.splitlines()
                   if line.startswith("/dev/")), None)
    mount = None
    for line in result.stdout.splitlines():
        if "/Volumes/" not in line:
            continue
        match = re.search(r"(/Volumes/\S.*)$", line)
        if match:
            mount = match.group(1)
            break
    if not device or not mount:
        raise WorkflowError("could not parse hdiutil attach output")
    return device, Path(mount.strip())


def attach(image: Path, *, readonly: bool) -> tuple[str, Path]:
    """Attach an SSHRD image, refusing a read-only mount when writes are needed."""
    options = ["-owners", "off"]
    if readonly:
        options.append("-readonly")
    device, mounted = attach_image(image, *options)
    if not readonly and os.statvfs(mounted).f_flag & os.ST_RDONLY:
        detach(device)
        raise WorkflowError(f"SSHRD image mounted read-only: {mounted}")
    return device, mounted


def detach(device: str, *, label: str = "") -> None:
    """Detach a device, forcing it on refusal; label prefixes it in the error."""
    result = subprocess.run(["/usr/bin/hdiutil", "detach", device])
    if result.returncode:
        result = subprocess.run(["/usr/bin/hdiutil", "detach", "-force", device])
    if result.returncode:
        raise WorkflowError(f"could not detach {label}{device}")


def privileged(arguments: list[object]) -> None:
    """Run a filesystem operation as root, prompting in the operator's terminal."""
    command: list[object] = [str(argument) for argument in arguments]
    if os.geteuid() == 0:
        run(command)
        return

    # Do not preflight with `sudo -n`: that turns an ordinary authentication
    # request into a confusing failure. Liter8 is attached to the operator's
    # terminal, so normal sudo can show the password or Touch ID prompt here.
    # macOS caches the successful authorization, therefore the remaining
    # privileged image operations normally continue without prompting again.
    #
    # env carries the hdiutil setting across sudo's env_reset. A `VAR=value`
    # argument to sudo itself needs a sudoers setenv grant; env needs none.
    quiet = f"{HDIUTIL_QUIET_VARIABLE}={os.environ.get(HDIUTIL_QUIET_VARIABLE, '1')}"
    # A caller with no terminal (an agent harness, CI) can configure an
    # askpass helper; sudo only consults it with -A. Unset is the interactive
    # case above, so the normal terminal prompt is unchanged.
    askpass = ["-A"] if os.environ.get("SUDO_ASKPASS") else []
    run(["/usr/bin/sudo", *askpass, "/usr/bin/env", quiet, *command])


def build_sshrd(context: Context, output: Path) -> None:
    """Repack the SSH ramdisk and stop at the unsigned IM4P.

    `fw get-rd` publishes tagged, un-ticketed intermediates; `fw boot-rd`
    mints a ticket for the nonce the device presents and signs this container
    right before it is uploaded, so a ticket must not be attached here.
    """
    payload = Path(os.environ.get(
        "LITER8_SSHRD_PAYLOAD",
        context.resources / "payloads" / "ssh.tar.gz",
    )).resolve()
    entitlements = context.resources / "payloads" / "sftp_server_ents.plist"
    # The public workflow names its reviewed arm64 binary explicitly. Prefer a
    # conventional ldid when supplied by the operator, then accept that bundled
    # filename from Liter8's tools directory.
    ldid = runnable_tool("ldid", "ldid_macosx_arm64")
    gtar = runnable_tool("gtar")
    for required in (payload, entitlements):
        if not required.is_file():
            raise WorkflowError(f"missing SSHRD resource: {required}")
    payload_digest = sha256_file(payload)
    if payload_digest != REVIEWED_PAYLOAD_SHA256:
        raise WorkflowError(
            f"SSHRD payload SHA-256 is {payload_digest}, expected {REVIEWED_PAYLOAD_SHA256}"
        )
    if not ldid:
        raise WorkflowError(
            "a runnable ldid is required for SSHRD construction "
            "(bundled in tools/, or brew install ldid-procursus)"
        )
    if not gtar:
        raise WorkflowError(
            "a runnable GNU tar is required for SSHRD construction "
            "(brew install gnu-tar; the bundled tools/gtar is x86_64 and needs Rosetta)"
        )

    source = context.component("RestoreRamDisk")
    with tempfile.TemporaryDirectory(prefix="sshrd-", dir=context.state) as directory:
        scratch = Path(directory)
        original_dmg = scratch / "restore.dmg"
        expanded_dmg = scratch / "sshrd.dmg"
        context.extract_im4p(source, original_dmg)

        source_device, source_mount = attach(original_dmg, readonly=True)
        try:
            # Recreate the image with enough space for the SSH payload instead
            # of resizing Apple's original in place.
            privileged([
                "/usr/bin/hdiutil", "create", "-size", "254m",
                "-imagekey", "diskimage-class=CRawDiskImage",
                "-format", "UDRW", "-fs", "APFS", "-layout", "NONE",
                "-srcfolder", source_mount, "-copyuid", "root", expanded_dmg,
            ])
        finally:
            detach(source_device)

        privileged(["/usr/sbin/chown", f"{os.getuid()}:{os.getgid()}", expanded_dmg])
        device, mount = attach(expanded_dmg, readonly=False)
        try:
            privileged([gtar, "-x", "--no-overwrite-dir", "-f", payload, "-C", mount])
            # These large/debug helpers were carried by the historical payload
            # but are unused by the SSH restore environment.
            for relative in (
                "usr/bin/img4tool", "usr/bin/img4",
                "usr/sbin/dietappleh13camerad", "usr/sbin/dietappleh16camerad",
                "usr/local/bin/wget", "usr/local/bin/procexp",
            ):
                candidate = mount / relative
                if candidate.exists():
                    privileged(["/bin/rm", "-f", candidate])
            privileged([
                ldid, f"-S{entitlements}", "-M", "-Cadhoc",
                mount / "usr/libexec/sftp-server",
            ])
        finally:
            detach(device)

        privileged(["/usr/bin/hdiutil", "resize", "-sectors", "min", expanded_dmg])
        context.repack_im4p(source, expanded_dmg, output)
