#!/usr/bin/env python3
"""Boot the restore iBSS and erase-restore the Liter8 CFW."""

from __future__ import annotations

import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import usb.core  # pyright: ignore[reportMissingImports]  # installed by make setup

from apticket import TICKET_NAME, capture_from_debug_log, tickets_from_debug_log
from device_boot import require_executable
from fresh_ticket import managed_tss_proxy
from liter8_workflow import Context, WorkflowError, main_guard, run

# libirecovery.h: IRECV_K_RECOVERY_MODE_1 through _4.
RECOVERY_PRODUCT_IDS = (0x1280, 0x1281, 0x1282, 0x1283)


def wait_for_recovery(timeout: float = 30.0) -> None:
    """Block until the booted iBSS re-enumerates in recovery mode.

    usbliter8ctl returns when the USB transition starts, not when it finishes,
    so idevicerestore could open the device mid-re-enumeration and fail with
    "Unable to discover device type" despite a healthy iBSS.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if any(usb.core.find(idProduct=pid) for pid in RECOVERY_PRODUCT_IDS):
            return
        time.sleep(0.2)
    raise WorkflowError(
        f"device did not reach recovery mode within {timeout:.0f}s of the iBSS boot"
    )


def stage(number: int, title: str) -> None:
    """Make long restore logs readable without hiding the tool's live output."""
    separator = "+" * 72
    print(f"\n{separator}", flush=True)
    print(f"RESTORE STAGE {number}/5: {title}", flush=True)
    print(separator, flush=True)


def restore_log_path(context: Context) -> Path:
    """Allocate a new log file so a failed retry never overwrites its evidence."""
    logs = context.state / "logs"
    logs.mkdir(exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    candidate = logs / f"restore-cfw-{timestamp}.log"
    suffix = 1
    while candidate.exists():
        candidate = logs / f"restore-cfw-{timestamp}-{suffix}.log"
        suffix += 1
    return candidate


def executable_from_environment(variable: str, command: str) -> str:
    value = os.environ.get(variable)
    if value:
        path = Path(value).expanduser().resolve()
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
        raise WorkflowError(f"{variable} is not executable: {path}")
    found = shutil.which(command)
    if not found:
        raise WorkflowError(f"{command} is required; pass --{command} <executable>")
    return found

def restore() -> None:
    context = Context.load()
    ibss = context.work / "CFW-iBSS.raw"
    if not ibss.is_file():
        raise WorkflowError("restore iBSS is missing; run fw make-cfw first")
    if not context.cfw.is_dir():
        raise WorkflowError("CFW is missing; run fw make-cfw first")

    # Refuse to erase-restore from stale or modified output. This invokes the
    # same verifier used after make-cfw before the device is touched.
    stage(1, "verify every custom-firmware artifact")
    verifier = context.resources / "scripts/verify_cfw.py"
    run([Path(sys.executable), verifier])

    usbliter8ctl = require_executable(
        None, name="usbliter8ctl", missing="bundled usbliter8ctl is missing"
    )
    idevicerestore = require_executable(
        os.environ.get("LITER8_IDEVICERESTORE"),
        name="idevicerestore",
        value_label="LITER8_IDEVICERESTORE",
        missing="idevicerestore is required; pass --idevicerestore <executable>",
    )
    log_path = restore_log_path(context)

    stage(2, "start the restore-scoped TSS proxy")
    with managed_tss_proxy(context) as tss_url:
        try:
            stage(3, "boot the patched restore iBSS through RP2350")
            print("[*] booting restore iBSS through the RP2350 transport", flush=True)
            result = subprocess.run([usbliter8ctl, "boot", str(ibss)])
            if result.returncode:
                print("  usbliter8ctl returned after the expected USB transition", flush=True)
            print("[*] waiting for the device to re-enumerate in recovery mode", flush=True)
            wait_for_recovery()
            print("[+] device is in recovery mode", flush=True)

            stage(4, "personalize, transfer, ASR-restore, and finalize the CFW")
            print(f"[*] detailed idevicerestore log: {log_path}", flush=True)
            print(f"[*] erase-restoring CFW through managed proxy {tss_url}", flush=True)
            # Debug output stays live on the terminal and is also retained by
            # idevicerestore. The timestamped file is essential when the device
            # closes a transient service such as ASR before returning its reason.
            run([
                idevicerestore,
                "-d",
                "--logfile", log_path,
                "-s", tss_url,
                "-e", "-y",
                context.cfw,
            ])
            # The proxy normally publishes directly from Apple's response. Confirm
            # that idevicerestore later handed restored those exact bytes. Older
            # proxy builds can still recover through the debug-log fallback.
            ticket = context.work / TICKET_NAME
            logged_tickets = tickets_from_debug_log(log_path.read_text(errors="strict"))
            if ticket.is_file():
                if logged_tickets and logged_tickets != [ticket.read_bytes()]:
                    raise WorkflowError("proxied and idevicerestore APTickets do not match")
            else:
                ticket = capture_from_debug_log(
                    log_path, context.work, profile_id=context.profile_id
                )
            print(f"[+] verified restore APTicket: {ticket}", flush=True)
        finally:
            # Printed before the proxy is stopped, so the log still tells an
            # operator which stage a failed restore stopped in.
            stage(5, "stop the managed TSS proxy and preserve diagnostics")
    print("[+] idevicerestore completed", flush=True)


if __name__ == "__main__":
    main_guard(restore)
