"""Mint an ApImg4Ticket for the APNonce a device presents in recovery.

`fw boot-rd` uploads no artifact signed by a stale ticket: it reads the nonce
from the booted iBEC, asks Apple for a manifest bound to that nonce, and proves
the reply carries the same nonce before anything is signed. Design and its
citations: docs/design/TSS_FRESH_TICKET_SIGNING.md.

TSS request and response bodies contain device signing material, so nothing in
this module prints, logs or records them. The nonce is not printed either.
"""

from __future__ import annotations

import json
import os
import plistlib
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import TypedDict

from apticket import publish_ticket, ticket_from_tss_response, validate_im4m
from liter8_workflow import Context, WorkflowError, runnable_tool
from tss_proxy import tss_message, tss_status

TSS_PATH = "/TSS/controller?action=2"

# libtatsu's TSS_CLIENT_VERSION_STRING is "libauthinstall-" plus AUTH_VERSION
# (src/tss.c:52), and AUTH_VERSION is a hardcoded #define, not the release from
# configure.ac AC_INIT (src/tss.c:47). It becomes @VersionInfo at
# src/tss.c:130. Apple is not known to act on it; match the value the
# working restore path sends anyway, so a refusal cannot be blamed on it.
# Source: libtatsu src/tss.c @ 5d31f587710e30a1de07f47e6b5e47badef6b450.
TSS_CLIENT_VERSION = "libauthinstall-1104.0.9"

# libirecovery parses the `NONC`/`SNON` tags out of USB string descriptor index
# 1 and prints them as contiguous lowercase hex (libirecovery.c:697,721).
_HEX = re.compile(r"^[0-9a-f]+$")
NONCE_MIN_BYTES = 16
NONCE_MAX_BYTES = 64

# libtatsu's DER walker must not recurse without a bound (matches the committed
# Swift IMG4Signing.manifestNonce depth cap).
DER_DEPTH_LIMIT = 12

# libtatsu skips these component names whatever the identity says
# (src/tss.c:727-751): they belong to baseband, recovery-OS or diag requests.
SKIPPED_COMPONENTS = frozenset({
    "BasebandFirmware", "SE,UpdatePayload", "BaseSystem", "Diags", "Ap,ExclaveOS",
})

# Exactly the identity keys libtatsu copies into the *request* on the restore
# ticket path (src/tss.c @ 5d31f58): the nine ap_img4 scalars at :343-351, the
# ApSecurityDomain uint from tss_request_add_common_tags (:441), and the NeRD
# trio at :376-378. Missing optional keys are skipped, as libtatsu does.
#
# Everything else tss_parameters_add_from_manifest copies (:190-334) lands in
# the parameter dict only: baseband, vinyl, cryptex and local-policy builders
# consume those, so those keys never belong in this request. On the restore
# (-e) path Liter8 uses, get_tss_response calls none of them; restore.c sends its
# own baseband and cryptex requests separately, each with its own key set.
# Source: libtatsu src/tss.c @ 5d31f58.
WIRE_IDENTITY_KEYS = (
    "Ap,OSEnvironment", "Ap,OSLongVersion", "Ap,OSReleaseType",
    "Ap,ProductMarketingVersion", "Ap,ProductType", "Ap,SDKPlatform",
    "Ap,Target", "Ap,TargetType", "Ap,Timestamp", "ApSecurityDomain",
    "NeRDEpoch", "PearlCertificationRootPub", "AllowNeRDBoot",
)
# BuildManifest.plist encodes several uint TSS fields as 0x-prefixed strings
# (e.g. ApSecurityDomain: "0x01" on 22H390). libtatsu writes these as
# PLIST_UINT (tss_request_add_common_tags src/tss.c:441, ap_img4 :343,:376),
# so sending a <string> on the wire is a schema mismatch.
WIRE_INTEGER_IDENTITY_KEYS = frozenset({
    "ApSecurityDomain", "Ap,OSEnvironment", "NeRDEpoch",
})


# --- device reads ----------------------------------------------------------


class DeviceIdentity(TypedDict):
    """Everything a ticket needs from one device query."""

    ap_nonce: str
    sep_nonce: str | None
    ecid: int


# A device handed a raw iBSS, or a fresh iBEC, re-enumerates as recovery some
# seconds later, so a non-zero status there is "not yet" rather than "no
# device". The window is generous because the pwned-DFU transport is still a
# USB re-enumeration: measured once at over 20 s on the RP2350 attachment.
# Only the boot path asks for this wait; every other read fails immediately.
QUERY_WAIT_SECONDS = 120.0
QUERY_INTERVAL_SECONDS = 0.5
QUERY_PROGRESS_SECONDS = 5.0


def _query(irecovery: str, wait_seconds: float = 0.0) -> dict[str, str]:
    """Read the recovery-mode descriptor tags without echoing any of them."""
    started = time.monotonic()
    deadline = started + wait_seconds
    announced = started
    while True:
        try:
            result = subprocess.run(
                [irecovery, "-q"], capture_output=True, text=True, timeout=30
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise WorkflowError(f"could not query the device: {error}") from error
        if not result.returncode:
            break
        now = time.monotonic()
        if now >= deadline:
            # `-q` also prints the serial number and ECID; never reproduce it.
            raise WorkflowError(
                f"device query exited with status {result.returncode}"
            )
        if now - announced >= QUERY_PROGRESS_SECONDS:
            # Silence reads as a hang; the phone is usually still enumerating.
            print(
                "[*] waiting for the device to report its nonce "
                f"({now - started:.0f}s of {wait_seconds:.0f}s)",
                flush=True,
            )
            announced = now
        time.sleep(QUERY_INTERVAL_SECONDS)
    fields: dict[str, str] = {}
    for line in result.stdout.splitlines():
        name, separator, value = line.partition(":")
        if separator:
            fields[name.strip()] = value.strip()
    return fields


def _nonce(fields: dict[str, str], tag: str, description: str) -> str | None:
    """Validate one nonce tag; None when the device reports none."""
    value = fields.get(tag)
    if value is None or value in ("", "N/A"):
        return None
    lowered = value.lower()
    if len(lowered) % 2 or not _HEX.match(lowered):
        raise WorkflowError(f"device reported a malformed {description}")
    length = len(lowered) // 2
    if not NONCE_MIN_BYTES <= length <= NONCE_MAX_BYTES:
        raise WorkflowError(
            f"device reported an implausible {description} length: {length} bytes"
        )
    return lowered


def _valid_nonce(value: str, description: str) -> str:
    """Normalize a caller-supplied nonce, refusing anything unreportable."""
    checked = _nonce({"value": value}, "value", description)
    if checked is None:
        raise WorkflowError(f"refusing to request a ticket for a malformed {description}")
    return checked


def _ecid(fields: dict[str, str]) -> int:
    """Validate the ECID a personalized ticket is bound to.

    `irecovery -q` reports it 0x-prefixed hex, while a caller-supplied value is
    usually decimal, so accept either rather than assuming one. A zero or
    unparsable value still fails closed: no real device reports one, and a
    ticket minted for the wrong chip is worse than a stopped run.
    """
    value = fields.get("ECID", "").strip()
    try:
        ecid = int(value, 16) if value[:2].lower() == "0x" else int(value, 10)
    except ValueError as error:
        raise WorkflowError("device reported no usable ECID") from error
    if ecid <= 0:
        raise WorkflowError("device reported no usable ECID")
    return ecid


def read_device_identity(irecovery: str, wait_seconds: float = 0.0) -> DeviceIdentity:
    """Read every value a ticket needs from ONE `irecovery -q` output.

    Preferred over the three single-value readers below, which each query the
    device again. `wait_seconds` is for a call made right after a raw iBSS or
    iBEC upload, when the phone has not finished re-enumerating yet.
    """
    fields = _query(irecovery, wait_seconds)
    nonce = _nonce(fields, "NONC", "APNonce")
    if nonce is None:
        raise WorkflowError("device reported no APNonce; the NONC tag was absent or N/A")
    return {
        "ap_nonce": nonce,
        "sep_nonce": _nonce(fields, "SNON", "SepNonce"),
        "ecid": _ecid(fields),
    }


def read_ap_nonce(irecovery: str, wait_seconds: float = 0.0) -> str:
    """Return the ApNonce the device presents, as lowercase contiguous hex."""
    return read_device_identity(irecovery, wait_seconds=wait_seconds)["ap_nonce"]


def read_sep_nonce(irecovery: str) -> str | None:
    """Return the SepNonce, or None when this device or mode reports none."""
    return _nonce(_query(irecovery), "SNON", "SepNonce")


def read_ecid(irecovery: str) -> int:
    """Return the device ECID a personalized ticket has to be bound to."""
    return _ecid(_query(irecovery))


# --- managed proxy ---------------------------------------------------------


@contextmanager
def managed_tss_proxy(
    context: Context, *, euicc_retry: bool = True, publish: bool | None = None
) -> Iterator[str]:
    """Run the bundled loopback proxy for exactly one signing operation.

    `euicc_retry=False` is the boot-rd path: the proxy's reviewable eUICC
    fields describe one specific device, so retrying a 168 there would sign
    against another device's eUICC (TSS_FRESH_TICKET_SIGNING.md section 4.3).
    `publish=False` keeps the proxy from writing `<work>/apticket.im4m`, which
    is restore-cfw's provenance record: a boot-rd ticket is published by
    request_ticket only after its nonce is asserted, under `boot-rd/`. It
    defaults to `euicc_retry` so an existing signing-only caller needs no
    second flag to be safe.
    """
    if publish is None:
        publish = euicc_retry
    proxy_script = context.resources / "scripts/tss_proxy.py"
    if not proxy_script.is_file():
        raise WorkflowError(f"bundled TSS proxy is missing: {proxy_script}")

    with tempfile.TemporaryDirectory(prefix="tss-proxy-", dir=context.state) as directory:
        ready_file = Path(directory) / "ready.json"
        pid_file = context.state / "tss-proxy.pid"
        command = [
            sys.executable, "-u", proxy_script,
            "--bind", "127.0.0.1", "--port", "0",
            "--ready-file", ready_file,
        ]
        if publish:
            command.extend(["--ticket-directory", context.state])
        command.extend(["--profile-id", context.profile_id])
        if not euicc_retry:
            command.append("--no-euicc-retry")
        process = subprocess.Popen(command, start_new_session=True)
        try:
            deadline = time.monotonic() + 10
            ready = None
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise WorkflowError(
                        f"managed TSS proxy exited with status {process.returncode} before readiness"
                    )
                if ready_file.is_file():
                    try:
                        ready = json.loads(ready_file.read_text())
                    except (OSError, ValueError):
                        ready = None
                    if ready is not None:
                        break
                time.sleep(0.05)

            if ready is None:
                raise WorkflowError("managed TSS proxy did not become ready within 10 seconds")
            if ready.get("pid") != process.pid:
                raise WorkflowError("managed TSS proxy published an unexpected PID")
            port = ready.get("port")
            if not isinstance(port, int) or not 0 < port < 65536:
                raise WorkflowError("managed TSS proxy published an invalid port")

            # Keep a visible PID for diagnostics during signing. The owning
            # parent removes it only after it has reaped this exact process.
            pid_file.write_text(f"{process.pid}\n")
            url = f"http://127.0.0.1:{port}"
            print(f"[+] managed TSS proxy ready: pid {process.pid}, {url}", flush=True)
            yield url
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            try:
                if pid_file.read_text().strip() == str(process.pid):
                    pid_file.unlink()
            except FileNotFoundError:
                pass
            print(f"[+] managed TSS proxy stopped: pid {process.pid}", flush=True)


# --- build identity --------------------------------------------------------


def _integer(value: object) -> int | None:
    """BuildManifest numbers appear as integers or as 0x/decimal strings."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        try:
            return int(text[2:], 16) if text[:2].lower() == "0x" else int(text, 10)
        except ValueError:
            return None
    return None


def _component_paths(identity: dict) -> dict[str, str]:
    manifest = identity.get("Manifest")
    if not isinstance(manifest, dict):
        return {}
    paths: dict[str, str] = {}
    for name, entry in manifest.items():
        info = entry.get("Info") if isinstance(entry, dict) else None
        path = info.get("Path") if isinstance(info, dict) else None
        if isinstance(path, str):
            paths[name] = path
    return paths


def _tss_field(context: Context, name: str, kind: type) -> object:
    tss = getattr(context, "tss", None)
    if not isinstance(tss, dict):
        raise WorkflowError("Liter8 context carries no TSS identity")
    value = tss.get(name)
    if isinstance(value, bool) or not isinstance(value, kind):
        raise WorkflowError(f"Liter8 context TSS identity has no usable {name}")
    return value


def build_identity_from_manifest(context: Context) -> dict:
    """Select the one identity Swift selected, identified by its output.

    Matching the component map avoids restating the erase/research variant
    predicate in Python; the device fields keep a same-paths identity that
    belongs to another board from being accepted.
    """
    bundle = context.source / "BuildManifest.plist"
    try:
        document = plistlib.loads(bundle.read_bytes())
    except (OSError, plistlib.InvalidFileException) as error:
        raise WorkflowError(f"cannot read BuildManifest.plist: {bundle.name}") from error
    identities = document.get("BuildIdentities") if isinstance(document, dict) else None
    if not isinstance(identities, list):
        raise WorkflowError("BuildManifest.plist contains no build identities")

    expected = {name: str(path) for name, path in context.components.items()}
    device_class = _tss_field(context, "deviceClass", str)
    board_id = _tss_field(context, "boardID", int)
    chip_id = _tss_field(context, "chipID", int)

    matches = [
        identity for identity in identities
        if isinstance(identity, dict)
        and isinstance(identity.get("Info"), dict)
        and identity["Info"].get("DeviceClass") == device_class
        and _integer(identity.get("ApBoardID")) == board_id
        and _integer(identity.get("ApChipID")) == chip_id
        and _component_paths(identity) == expected
    ]
    if len(matches) != 1:
        # Two identities with the same paths and the same device are genuinely
        # ambiguous: the fix is for the context to carry the variant, not for a
        # heuristic to pick one here.
        raise WorkflowError(
            "expected exactly one BuildManifest identity matching the Liter8 "
            f"context; found {len(matches)}"
        )
    return matches[0]


# --- TSS request -----------------------------------------------------------


def _component_entries(identity: dict) -> dict[str, dict]:
    """Turn each identity `Manifest` node into one request entry.

    Mirrors tss_request_add_ap_tags (libtatsu src/tss.c:710-827): the entry is
    the manifest node without `Info`, plus the restore-request-rule result, or
    EPRO/ESEC mirroring the production/security mode we request.
    """
    manifest = identity.get("Manifest")
    if not isinstance(manifest, dict):
        raise WorkflowError("selected build identity has no Manifest")
    entries: dict[str, dict] = {}
    for name, node in manifest.items():
        if name in SKIPPED_COMPONENTS or not isinstance(node, dict):
            continue
        info = node.get("Info")
        if not isinstance(info, dict):
            continue
        trusted = node.get("Trusted") is True
        rules = info.get("RestoreRequestRules")
        # image4 is always requested, and such an entry is only signed when the
        # manifest asks for it explicitly or marks it trusted.
        if rules is None and not trusted:
            continue
        if info.get("IsFTAB") is True:
            continue
        entry = {key: value for key, value in node.items() if key != "Info"}
        if rules is not None:
            _apply_restore_request_rules(entry, rules)
        else:
            entry["EPRO"] = True
            entry["ESEC"] = True
        if trusted and "Digest" not in node:
            entry["Digest"] = b""
        if entry:
            entries[name] = entry
    return entries


def _apply_restore_request_rules(entry: dict, rules: object) -> None:
    """Apply the identity's restore rules to one entry.

    Conditions name the parameters we request, which are production and
    security mode on with image4 support; `DemotionPolicy` is the research
    `--demote-ap` experiment and is never requested here, so a rule depending on
    it does not apply. An unknown condition therefore never fabricates a value.
    """
    if not isinstance(rules, list):
        return
    parameters = {
        "ApRawProductionMode": True,
        "ApCurrentProductionMode": True,
        "ApRawSecurityMode": True,
        "ApRequiresImage4": True,
    }
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        conditions = rule.get("Conditions")
        actions = rule.get("Actions")
        if not isinstance(conditions, dict) or not isinstance(actions, dict):
            continue
        if any(key not in parameters or parameters[key] != value
               for key, value in conditions.items()):
            continue
        for key, value in actions.items():
            if isinstance(value, bool):
                entry[key] = value


def _request_body(
    identity: dict, *, ecid: int, nonce: bytes, sep_nonce: bytes | None
) -> dict[str, object]:
    """Assemble the request libtatsu would send for this identity."""
    unique_build_id = identity.get("UniqueBuildID")
    if not isinstance(unique_build_id, bytes):
        raise WorkflowError("selected build identity has no UniqueBuildID")
    chip_id = _integer(identity.get("ApChipID"))
    board_id = _integer(identity.get("ApBoardID"))
    if chip_id is None or board_id is None:
        raise WorkflowError("selected build identity has no ApChipID/ApBoardID")

    request: dict[str, object] = {
        "@HostPlatformInfo": "mac",
        "@VersionInfo": TSS_CLIENT_VERSION,
        "@UUID": str(uuid.uuid4()).upper(),
        "@ApImg4Ticket": True,
        "ApECID": ecid,
        "ApNonce": nonce,
        "ApSecurityMode": True,
        "ApProductionMode": True,
        "ApChipID": chip_id,
        "ApBoardID": board_id,
        "UniqueBuildID": unique_build_id,
    }
    if sep_nonce is not None:
        # The wire key is SepNonce; ApSepNonce is only the parameter-side name
        # idevicerestore sets (idevicerestore.c:2430), which libtatsu reads as a
        # fallback and rewrites (src/tss.c:375).
        request["SepNonce"] = sep_nonce
    for key in WIRE_IDENTITY_KEYS:
        if key in identity:
            if key in WIRE_INTEGER_IDENTITY_KEYS:
                parsed = _integer(identity[key])
                if parsed is None:
                    raise WorkflowError(f"selected build identity has unusable {key}")
                request[key] = parsed
            else:
                request[key] = identity[key]
    # libtatsu: a NeRDEpoch implies an empty PermitNeRDPivot (src/tss.c:284-285,
    # copied to the request at :379), and a UID-mode identity is asked to
    # confirm it is not in UID mode.
    if "NeRDEpoch" in identity:
        request["PermitNeRDPivot"] = b""
    info = identity.get("Info")
    if isinstance(info, dict) and info.get("RequiresUIDMode") is True:
        request["UID_MODE"] = False
        request["Ap,SikaFuse"] = 0
    request.update(_component_entries(identity))
    return request


def _post(proxy_url: str, body: bytes) -> bytes:
    # The URL comes from our own proxy context manager; refuse anything else so
    # a wrong argument cannot send signing material somewhere unexpected.
    if not proxy_url.startswith("http://127.0.0.1:"):
        raise WorkflowError(f"refusing to send a TSS request to {proxy_url}")
    request = urllib.request.Request(  # noqa: S310 - loopback only, checked above
        proxy_url.rstrip("/") + TSS_PATH,
        data=body,
        headers={
            "Content-Type": "text/xml; charset=utf-8",
            "Cache-Control": "no-cache",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310
            return response.read()
    except urllib.error.HTTPError as error:
        raise WorkflowError(
            f"managed TSS proxy returned HTTP {error.code}"
        ) from error
    except OSError as error:
        raise WorkflowError(f"could not reach the managed TSS proxy: {error}") from error


def request_ticket(
    context: Context,
    *,
    ap_nonce: str | None = None,
    sep_nonce: str | None = None,
    proxy_url: str,
    build_identity: dict,
    ecid: int | None = None,
    identity: dict | None = None,
    mode: str = "restore",
) -> bytes:
    """Mint, verify and publish the ApImg4Ticket for the device nonce.

    Pass `identity` (the `read_device_identity` result) to use the nonce, SEP
    nonce and ECID from that ONE query; `ap_nonce` and `ecid` remain for an
    existing caller. Without either, the ECID forces one more device query.
    Nothing is published until the reply's BNCH equals the nonce presented.
    """
    if mode not in ("restore", "normal"):
        raise WorkflowError(f"unsupported ticket signing mode: {mode}")
    if identity is not None:
        ap_nonce = identity["ap_nonce"]
        sep_nonce = identity["sep_nonce"]
        ecid = identity["ecid"]
    if ap_nonce is None:
        raise WorkflowError("request_ticket needs an APNonce or a device identity")
    nonce = bytes.fromhex(_valid_nonce(ap_nonce, "APNonce"))
    sep = (
        bytes.fromhex(_valid_nonce(sep_nonce, "SepNonce"))
        if sep_nonce is not None
        else None
    )
    device_ecid = ecid if ecid is not None else read_ecid(_required_irecovery())
    if not isinstance(device_ecid, int) or isinstance(device_ecid, bool) or device_ecid <= 0:
        raise WorkflowError("refusing to request a ticket without a device ECID")

    body = plistlib.dumps(
        _request_body(build_identity, ecid=device_ecid, nonce=nonce, sep_nonce=sep),
        fmt=plistlib.FMT_XML,
    )
    response = _post(proxy_url, body)
    status = tss_status(response)
    if status != "0":
        # Carry Apple's own reason; STATUS alone has no documented meaning and
        # a bare number sends the operator back to the device for another run.
        message = tss_message(response)
        detail = f"STATUS={status or 'absent'}"
        if message:
            detail += f" MESSAGE={message}"
        raise WorkflowError(
            f"TSS refused the request bound to the device nonce: {detail}"
        )
    ticket = ticket_from_tss_response(response)
    if ticket is None:
        raise WorkflowError("TSS reply carried no ApImg4Ticket")
    validate_im4m(ticket)
    assert_ticket_nonce(ticket, ap_nonce)
    provenance_directory = context.state / ("boot-rd" if mode == "restore" else "boot")
    publish_ticket(
        ticket,
        provenance_directory,
        source="apple-tss-fresh",
        metadata={"profileID": context.profile_id, "mode": mode},
    )
    return ticket


def _required_irecovery() -> str:
    """Locate `irecovery` the way device_boot does, so the ECID can be read.

    The caller passes the nonce it already read but no ECID, so this module
    resolves the tool rather than duplicating a device query into the API.
    """
    configured = os.environ.get("LITER8_IRECOVERY")
    if configured:
        # A wrong path fails closed in _query, which reports only the status.
        return configured
    found = runnable_tool("irecovery")
    if found is None:
        raise WorkflowError("irecovery is required to read the device ECID")
    return found


# --- BNCH ------------------------------------------------------------------


def _der_element(data: bytes, offset: int) -> tuple[int, int, int]:
    """Return (identifier octet, payload start, payload end) of one element."""
    if offset + 2 > len(data):
        raise WorkflowError("APTicket DER ends inside an element header")
    identifier = data[offset]
    position = offset + 1
    if identifier & 0x1F == 0x1F:
        # High tag number: continuation octets, then one that clears the bit.
        while position < len(data) and data[position] & 0x80:
            position += 1
            if position - offset > 6:
                raise WorkflowError("APTicket DER has an oversized tag")
        position += 1
    if position >= len(data):
        raise WorkflowError("APTicket DER ends inside a tag")
    length = data[position]
    position += 1
    if length & 0x80:
        octets = length & 0x7F
        if octets == 0 or octets > 4 or position + octets > len(data):
            raise WorkflowError("APTicket DER has an invalid length")
        length = int.from_bytes(data[position:position + octets], "big")
        position += octets
    if position + length > len(data):
        raise WorkflowError("APTicket DER ends inside an element")
    return identifier, position, position + length


def _der_children(data: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    children = []
    offset = start
    while offset < end:
        tag, payload_start, payload_end = _der_element(data, offset)
        children.append((tag, payload_start, payload_end))
        offset = payload_end
    return children


def _collect_nonces(data: bytes, start: int, end: int, depth: int, found: list[bytes]) -> None:
    """Collect every BNCH property value under one constructed element.

    A property is a private-class wrapper around `SEQUENCE { IA5String "BNCH",
    OCTET STRING }` (img4tool `parsePrivTag`, vendored img4.c:745-775), so the
    shape is matched rather than one fixed tag number or nesting depth.
    """
    if depth > DER_DEPTH_LIMIT:
        raise WorkflowError("APTicket DER nests deeper than the parser allows")
    for tag, payload_start, payload_end in _der_children(data, start, end):
        if not tag & 0x20:
            continue
        inner = _der_children(data, payload_start, payload_end)
        if (
            len(inner) == 2
            and inner[0][0] == 0x16
            and data[inner[0][1]:inner[0][2]] == b"BNCH"
            and not inner[1][0] & 0x20
            and 1 <= inner[1][2] - inner[1][1] <= NONCE_MAX_BYTES
        ):
            found.append(data[inner[1][1]:inner[1][2]])
        _collect_nonces(data, payload_start, payload_end, depth + 1, found)


def ticket_nonces(ticket: bytes) -> list[bytes]:
    """Return the BNCH values in an Image4 manifest."""
    validate_im4m(ticket)
    found: list[bytes] = []
    _collect_nonces(ticket, 0, len(ticket), 0, found)
    return found


def assert_ticket_nonce(ticket: bytes, ap_nonce: str) -> None:
    """Fail unless the ticket's single BNCH is exactly the device nonce."""
    nonces = ticket_nonces(ticket)
    if not nonces:
        raise WorkflowError("APTicket contains no BNCH nonce property")
    if len(nonces) != 1:
        raise WorkflowError(f"APTicket contains {len(nonces)} BNCH nonce properties")
    if nonces[0] != bytes.fromhex(ap_nonce):
        raise WorkflowError("APTicket BNCH does not match the device APNonce")
