#!/usr/bin/env python3
"""Host-side orchestration for `liter8 fw hybrid-provision`.

Validates a Swift/Python-prepared `hybrid-bundle.json` (fail-closed on schema,
missing manifests, traversal, or cryptex1 canary flags) and dispatches
`device/sshrd_hybrid_transplant.sh` over SSHRD.
"""

from __future__ import annotations

from collections.abc import Mapping
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from liter8_workflow import WorkflowError  # noqa: E402

VALID_JB_MODES = frozenset({"rootless", "roothide"})
VALID_PKG_MANAGERS = frozenset({"sileo", "irisin", "both"})


def resolve_jb_mode(environment: Mapping[str, str] | None = None) -> str:
    """Validate and return the requested jailbreak layout mode."""
    env = os.environ if environment is None else environment
    if "LITER8_JB_MODE" not in env:
        return "rootless"
    mode = env["LITER8_JB_MODE"]
    if mode not in VALID_JB_MODES:
        raise WorkflowError(
            f"unsupported LITER8_JB_MODE={mode!r}; expected 'rootless' or 'roothide'"
        )
    return mode


def validate_hybrid_bundle_dir(bundle_dir: Path) -> dict[str, Any]:
    """Validate hybrid-bundle.json and referenced manifests fail-closed."""
    if bundle_dir.is_symlink() or not bundle_dir.is_dir():
        raise WorkflowError(f"hybrid bundle directory must be a non-symlink directory: {bundle_dir}")
    bundle_path = bundle_dir / "hybrid-bundle.json"
    if bundle_path.is_symlink() or not bundle_path.is_file():
        raise WorkflowError(f"missing hybrid-bundle.json in {bundle_dir}")
    try:
        data = json.loads(bundle_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise WorkflowError(f"invalid hybrid-bundle.json ({bundle_path}): {exc}") from exc
    if not isinstance(data, dict):
        raise WorkflowError(f"hybrid-bundle.json must be a JSON object: {bundle_path}")
    if data.get("schema") != 1:
        raise WorkflowError(f"unsupported hybrid-bundle.json schema: {data.get('schema')!r}")
    if data.get("omit_cryptex1_canary") is not True:
        raise WorkflowError("hybrid-bundle.json must explicitly set omit_cryptex1_canary=true")
    if data.get("checkOnly") is True:
        raise WorkflowError("hybrid-bundle.json was produced by --check dry-run; materialize the bundle first")

    for key in ("cryptexManifest", "overlayManifest"):
        ref = data.get(key)
        if not isinstance(ref, str) or not ref or not Path(ref).is_file():
            raise WorkflowError(f"hybrid-bundle.json missing valid {key}: {ref!r}")
    return data


def resolve_pkg_manager(env: Mapping[str, str] | None = None) -> str:
    """Return validated LITER8_PKG_MANAGER ('sileo', 'irisin', or 'both'), defaulting to 'irisin'."""
    resolved_env = os.environ if env is None else env
    if "LITER8_PKG_MANAGER" not in resolved_env:
        return "irisin"
    mgr = resolved_env["LITER8_PKG_MANAGER"]
    if mgr not in VALID_PKG_MANAGERS:
        raise WorkflowError(
            f"unsupported LITER8_PKG_MANAGER={mgr!r}; expected 'sileo', 'irisin', or 'both'"
        )
    return mgr


def run_hybrid_provision(env: dict[str, str] | None = None) -> int:
    run_env = dict(os.environ if env is None else env)
    run_env["LITER8_JB_MODE"] = resolve_jb_mode(run_env)
    run_env["LITER8_PKG_MANAGER"] = resolve_pkg_manager(run_env)
    resource_dir = Path(run_env.get("LITER8_RESOURCE_DIR", str(_SCRIPT_DIR.parent)))
    transplant_sh = resource_dir / "device" / "sshrd_hybrid_transplant.sh"
    if not transplant_sh.is_file():
        raise WorkflowError(f"missing SSHRD hybrid transplant script: {transplant_sh}")

    check_only = run_env.get("LITER8_CHECK_ONLY") == "1"
    rollback = run_env.get("LITER8_HYBRID_ROLLBACK") == "1"
    bundle_raw = run_env.get("LITER8_HYBRID_BUNDLE", "").strip()

    cmd = ["zsh", str(transplant_sh)]
    if rollback:
        cmd.append("--rollback")
    else:
        if not bundle_raw:
            raise WorkflowError("fw hybrid-provision requires --hybrid-bundle <dir> (or --rollback)")
        bundle_dir = Path(bundle_raw)
        validate_hybrid_bundle_dir(bundle_dir)
        cmd.extend(["--bundle", str(bundle_dir)])
        dylib = resource_dir / "device" / "hybrid27fix" / "l8hybrid27.dylib"
        if dylib.is_file():
            cmd.extend(["--dylib", str(dylib)])
        runtime_dir = run_env.get("LITER8_HYBRID_RUNTIME_DIR", "").strip()
        if runtime_dir:
            runtime_path = Path(runtime_dir)
            if runtime_path.is_symlink() or not runtime_path.is_dir():
                raise WorkflowError(f"hybrid runtime directory must be a non-symlink directory: {runtime_path}")
            cmd.extend(["--runtime-dir", str(runtime_path)])
        if run_env.get("LITER8_HYBRID_SYNC_CRYPTEX") == "1":
            cmd.append("--sync-cryptex")
        if check_only:
            cmd.append("--check")

    proc = subprocess.run(cmd, env=run_env)
    return proc.returncode


def main() -> int:
    try:
        return run_hybrid_provision()
    except WorkflowError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
