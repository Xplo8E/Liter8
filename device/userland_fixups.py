#!/usr/bin/env python3
"""Build and verify the post-restore userland fixes used during provisioning.

This helper deliberately contains no firmware offsets. Liter8's Swift resolvers
discover every instruction from the pristine binary pulled from the phone. The
Python code owns only the file-format chores around that operation: retaining
the original entitlements and code-signing identifier, then producing a stable
ad-hoc-signed artifact that the SSHRD workflow can deploy and read back.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import plistlib
import subprocess
import sys
from pathlib import Path


SCREEN_TIME_LABELS = (
    "com.apple.ScreenTimeAgent",
    "com.apple.ScreenTimeSettingsAgent",
    "com.apple.FamilyControlsAgent",
    "com.apple.familycircled",
    "com.apple.familynotificationd",
)

# On --with-sep boots, Apple services and iCloud run against live hardware SEP.
# The SEP-less Setup deadlock that motivated disabling these five labels does
# not apply there, so keep all five explicitly enabled (false) in disabled.plist
# while keeping all five disabled (true) on default SEP-less boots.
# (Note: com.apple.familynotificationd.plist actually uses label
# com.apple.familynotification, so clearing its key is harmless consistency.)
WITH_SEP_ENABLED_LABELS = SCREEN_TIME_LABELS


def run(arguments: list[object], *, capture: bool = False) -> subprocess.CompletedProcess[bytes]:
    """Run one tool without a shell so paths and signing arguments stay literal."""
    result = subprocess.run(
        [str(argument) for argument in arguments],
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
    )
    if result.returncode:
        detail = result.stderr.decode(errors="replace").strip() if capture else ""
        suffix = f": {detail}" if detail else ""
        raise SystemExit(f"[!] command failed ({result.returncode}): {arguments[0]}{suffix}")
    return result


def signing_identifier(binary: Path) -> str:
    """Read Apple's existing identifier instead of guessing it from a filename."""
    result = run(["/usr/bin/codesign", "-d", "--verbose=4", binary], capture=True)
    for line in result.stderr.decode(errors="replace").splitlines():
        if line.startswith("Identifier="):
            identifier = line.partition("=")[2].strip()
            if identifier:
                return identifier
    raise SystemExit(f"[!] codesign did not report an identifier for {binary}")


def entitlements(ldid: Path, binary: Path) -> bytes:
    """Return the complete entitlement plist emitted by ldid."""
    return run([ldid, "-e", binary], capture=True).stdout


def build_binary(
    *,
    liter8: Path,
    ldid: Path,
    plan: str,
    pristine: Path,
    output: Path,
    records: Path,
) -> None:
    """Resolve, patch and re-sign one daemon from an untouched device copy."""
    if not pristine.is_file() or pristine.stat().st_size == 0:
        raise SystemExit(f"[!] pristine userland binary is missing: {pristine}")

    records.parent.mkdir(parents=True, exist_ok=True)
    output.parent.mkdir(parents=True, exist_ok=True)

    structural_loads = {
        "lockdownd": ("/usr/lib/l8pair.dylib", "lockdownd.load-l8pair"),
        "remotepairingdeviced": (
            "/usr/lib/l8remotepairing.dylib",
            "remotepairingdeviced.load-l8remotepairing",
        ),
        "wifid": ("/usr/lib/l8wifi.dylib", "wifid.load-l8wifi"),
    }

    # Daemons that need a semantic instruction patch *and* a weak dependency.
    #
    # All these dylibs sit in /usr/lib rather than somewhere on the Data volume,
    # however tempting that is. The System volume is APFS-sealed and cannot be
    # remounted writable on a booted device, so these paths can only be updated
    # from SSHRD, which on a tethered boot costs a DFU cycle per iteration.
    # Moving l8fdr.dylib to /var/jb/usr/lib to avoid that was tried and does not
    # work: dyld silently declines to load it into CommCenter, with no AMFI or
    # dyld message anywhere in the boot log, while the same adhoc-signed file at
    # this path loads, and the same file on Data loads fine into an
    # unrestricted process. Inference: a restricted platform binary may only
    # load dylibs from the sealed system volume.
    instruction_and_load = {
        "coreauthd": ("/usr/lib/l8coreauth.dylib", "coreauthd.load-l8coreauth"),
        "CommCenter": ("/usr/lib/l8fdr.dylib", "CommCenter.load-l8fdr"),
    }
    if plan in structural_loads:
        # These daemons need no instruction patch. Add one weak dependency in
        # the reviewed zero-padded Mach-O header so the process-local shim is
        # present before its target framework binds the interposed call.
        dylib_path, record_id = structural_loads[plan]
        patcher = Path(__file__).resolve().parent / "launchdhook/patch_launchd.py"
        run([
            sys.executable,
            patcher,
            pristine,
            "-o",
            output,
            "--path",
            dylib_path,
            "--apply",
        ], capture=True)
        records.write_text(json.dumps([{
            "id": record_id,
            "component": plan,
            "operation": "LC_LOAD_WEAK_DYLIB",
            "path": dylib_path,
        }], indent=2) + "\n")
    else:
        # Save the semantic resolver output beside the built artifact. Besides
        # documenting the selected sites, this makes a future failure answerable
        # without repeating a device session.
        # The daemon name and the resolver plan name are the same everywhere
        # except CommCenter, whose executable is capitalised while the CLI plan
        # keeps the lowercase spelling the other plans use.
        resolver_plan = {"CommCenter": "commcenter"}.get(plan, plan)
        resolved = run(
            [liter8, "resolve", "userland", resolver_plan, pristine, "--json"],
            capture=True,
        ).stdout
        resolved_records = json.loads(resolved)
        if plan in instruction_and_load:
            dylib_path, record_id = instruction_and_load[plan]
            instruction_patched = output.with_suffix(output.suffix + ".instructions")
            run([liter8, "apply", "userland", resolver_plan, pristine, instruction_patched])
            patcher = Path(__file__).resolve().parent / "launchdhook/patch_launchd.py"
            try:
                run([
                    sys.executable,
                    patcher,
                    instruction_patched,
                    "-o",
                    output,
                    "--path",
                    dylib_path,
                    "--apply",
                ], capture=True)
            finally:
                instruction_patched.unlink(missing_ok=True)
            resolved_records.append({
                "id": record_id,
                "component": plan,
                "operation": "LC_LOAD_WEAK_DYLIB",
                "path": dylib_path,
            })
        else:
            run([liter8, "apply", "userland", resolver_plan, pristine, output])
        records.write_text(json.dumps(resolved_records, indent=2) + "\n")

    original_identifier = signing_identifier(pristine)
    original_entitlements = entitlements(ldid, pristine)
    entitlement_file = output.with_suffix(output.suffix + ".entitlements.plist")
    entitlement_file.write_bytes(original_entitlements)

    # ldid otherwise derives the identifier from the temporary filename. That
    # is survivable for some daemons but rejected for others, and previously
    # produced a misleading second failure after the instruction fix worked.
    run([
        ldid,
        f"-I{original_identifier}",
        f"-S{entitlement_file}",
        "-Cadhoc",
        output,
    ])
    run(["/usr/bin/codesign", "-v", output], capture=True)

    if signing_identifier(output) != original_identifier:
        raise SystemExit(f"[!] signing identifier changed while patching {plan}")
    if entitlements(ldid, output) != original_entitlements:
        raise SystemExit(f"[!] entitlements changed while patching {plan}")

    digest = hashlib.sha256(output.read_bytes()).hexdigest()
    output.with_suffix(output.suffix + ".sha256").write_text(f"{digest}\n")
    print(f"[+] {plan}: patched, entitlement-preserving signature verified ({digest})")


def load_plist(path: Path) -> dict[str, object]:
    with path.open("rb") as stream:
        document = plistlib.load(stream)
    if not isinstance(document, dict):
        raise SystemExit(f"[!] {path} is not a dictionary plist")
    return document


def screen_time(path: Path, *, verify_only: bool, with_sep: bool = False) -> None:
    """Set or verify launchd's ScreenTime overrides (all five enabled on --with-sep)."""
    if path.exists():
        document = load_plist(path)
    elif verify_only:
        raise SystemExit(f"[!] ScreenTime override is missing: {path}")
    else:
        document = {}

    enabled_labels = WITH_SEP_ENABLED_LABELS if with_sep else ()
    disabled_labels = tuple(
        label for label in SCREEN_TIME_LABELS if label not in enabled_labels
    )
    missing = [label for label in disabled_labels if document.get(label) is not True]
    still_disabled = [label for label in enabled_labels if document.get(label) is not False]
    if verify_only:
        problems = []
        if missing:
            problems.append(f"missing disabled overrides: {', '.join(missing)}")
        if still_disabled:
            problems.append(f"labels not explicitly enabled: {', '.join(still_disabled)}")
        if problems:
            raise SystemExit(f"[!] ScreenTime overrides mismatch ({'; '.join(problems)})")
        if with_sep:
            print(
                f"[+] all {len(enabled_labels)} ScreenTime/Family overrides enabled (--with-sep)"
            )
        else:
            print(f"[+] all {len(disabled_labels)} ScreenTime overrides are enabled")
        return

    for label in disabled_labels:
        document[label] = True
    for label in enabled_labels:
        document[label] = False
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as stream:
        # launchd reads this particular override database as a binary plist.
        plistlib.dump(document, stream, fmt=plistlib.FMT_BINARY, sort_keys=True)
    screen_time(path, verify_only=True, with_sep=with_sep)


def main() -> None:
    parser = argparse.ArgumentParser()
    subcommands = parser.add_subparsers(dest="command", required=True)

    binary = subcommands.add_parser("binary")
    binary.add_argument(
        "plan",
        choices=(
            "coreauthd",
            "mobileactivationd",
            "ctkd",
            "lockdownd",
            "remotepairingdeviced",
            "wifid",
            "CommCenter",
        ),
    )
    binary.add_argument("pristine", type=Path)
    binary.add_argument("output", type=Path)
    binary.add_argument("records", type=Path)
    binary.add_argument("--liter8", type=Path, default=Path(os.environ.get("LITER8_SELF", "")))
    binary.add_argument("--ldid", type=Path, required=True)

    overrides = subcommands.add_parser("screen-time")
    overrides.add_argument("plist", type=Path)
    overrides.add_argument("--verify", action="store_true")
    overrides.add_argument("--with-sep", action="store_true")

    arguments = parser.parse_args()
    if arguments.command == "binary":
        if not arguments.liter8.is_file():
            raise SystemExit("[!] Liter8 executable was not supplied")
        build_binary(
            liter8=arguments.liter8,
            ldid=arguments.ldid,
            plan=arguments.plan,
            pristine=arguments.pristine,
            output=arguments.output,
            records=arguments.records,
        )
    else:
        screen_time(arguments.plist, verify_only=arguments.verify, with_sep=arguments.with_sep)


if __name__ == "__main__":
    main()
