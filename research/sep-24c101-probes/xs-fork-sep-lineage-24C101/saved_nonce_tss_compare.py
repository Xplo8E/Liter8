#!/usr/bin/env python3
"""Compare a new Apple TSS reply with the saved 24C101 ticket, host only.

Request the exact saved AP and SEP nonce pair using the same n104ap erase
identity and ECID. Keep tickets, nonces, and TSS logs in the ignored
.ios2731 research directory; publish only field names and equality results.
This does not query or boot the phone and cannot prove SEP ROM acceptance.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path

import fresh_sep_ticket_probe as base


ROOT = Path(__file__).resolve().parents[3]
WORK = ROOT / ".ios2731"
STATE = WORK / "sep-research/xs-fork-sep-lineage-24C101/saved-nonce-tss-comparison"
SAVED = WORK / "apticket.im4m"
SAVED_SHA256 = "e05bb67b6a89c4bc9f19ed13d3e68e2869135cb579b8e5d41ad790a3ea862f6d"


def ticket_info(path: Path) -> dict:
    result = subprocess.run(
        ["ipsw", "img4", "im4m", "info", "--json", str(path)],
        capture_output=True, text=True, check=True, timeout=45,
    )
    return json.loads(result.stdout)


def main() -> None:
    if hashlib.sha256(SAVED.read_bytes()).hexdigest() != SAVED_SHA256:
        raise RuntimeError("saved ticket changed")
    context, identity, ecid = base.context_and_identity()
    STATE.mkdir(parents=True, exist_ok=True)
    if (STATE / "boot/apticket.im4m").exists() or (STATE / "comparison.json").exists():
        raise RuntimeError("comparison output already exists")
    context.state = STATE
    os.environ["TMPDIR"] = str(STATE)
    tempfile.tempdir = str(STATE)

    old = ticket_info(SAVED)
    old_properties = old["properties"]
    if old_properties["ECID"] != ecid:
        raise RuntimeError("saved ticket ECID differs from exact device context")
    ap_nonce = base64.b64decode(old_properties["BNCH"], validate=True)
    sep_nonce = base64.b64decode(old_properties["snon"], validate=True)
    if len(ap_nonce) != 32 or len(sep_nonce) != 20:
        raise RuntimeError("saved ticket nonce shape changed")

    with base.fresh_ticket.managed_tss_proxy(
        context, euicc_retry=False, publish=False,
    ) as proxy:
        fresh = base.fresh_ticket.request_ticket(
            context, proxy_url=proxy, build_identity=identity,
            ap_nonce=ap_nonce.hex(), sep_nonce=sep_nonce.hex(),
            ecid=ecid, mode="normal",
        )
    new_path = STATE / "boot/apticket.im4m"
    if new_path.read_bytes() != fresh:
        raise RuntimeError("published ticket differs from TSS reply")
    new = ticket_info(new_path)
    properties = new["properties"]
    if (properties["ECID"] != ecid
            or base64.b64decode(properties["BNCH"], validate=True) != ap_nonce
            or base64.b64decode(properties["snon"], validate=True) != sep_nonce):
        raise RuntimeError("TSS reply did not bind the requested nonce pair")
    subprocess.run(
        ["ipsw", "img4", "im4m", "verify", "--build-manifest",
         str(context.source / "BuildManifest.plist"), str(new_path)],
        capture_output=True, check=True, timeout=45,
    )

    keys = old_properties.keys() | properties.keys()
    report = {
        "saved_sha256": SAVED_SHA256,
        "reissued_sha256": hashlib.sha256(fresh).hexdigest(),
        "same_requested_ap_nonce": old_properties["BNCH"] == properties["BNCH"],
        "same_requested_sep_nonce": old_properties["snon"] == properties["snon"],
        "changed_property_names": sorted(
            key for key in keys if old_properties.get(key) != properties.get(key)
        ),
        "same_image_entries": old.get("images") == new.get("images"),
        "same_certificate_chain": old["certificate_chain"] == new["certificate_chain"],
        "same_signature": old.get("signature") == new.get("signature"),
        "same_other_top_level_fields": all(
            old.get(key) == new.get(key)
            for key in (old.keys() | new.keys()) - {"properties", "signature"}
        ),
        "host_build_manifest_verify": "passed",
    }
    (STATE / "comparison.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
