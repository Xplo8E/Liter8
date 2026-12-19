#!/usr/bin/env python3
"""Normalize RootHide internal symlinks and synthesize .jbroot relative links."""

import argparse
import os
import sys
from pathlib import Path

MACHO_MAGICS = (
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
)
INTERNAL_ABS_PREFIXES = (
    "/usr/",
    "/bin/",
    "/sbin/",
    "/etc/",
    "/Library/",
    "/Applications/",
    "/var/",
)
INTERNAL_ABS_EXACT = {p.rstrip("/") for p in INTERNAL_ABS_PREFIXES}
KNOWN_RUNTIME_DIRS = (
    "bin",
    "sbin",
    "usr/bin",
    "usr/sbin",
    "usr/lib",
    "usr/lib/ellekit",
    "usr/lib/TweakInject",
    "usr/libexec",
    "Applications/Sileo.app",
    "Applications/RootHide.app",
    "Applications/Patcher.app",
    "Applications/irisin.app",
)
RUNTIME_DANGLING_ROOTS = (
    "bin",
    "sbin",
    "usr/bin",
    "usr/sbin",
    "usr/lib",
    "usr/libexec",
    "Library",
    "Applications",
)


def is_jbroot_name(name: str) -> bool:
    """Return True iff name is .jbroot-<16-UPPERCASE-HEX> with valid XOR checksum."""
    if len(name) != 24 or not name.startswith(".jbroot-"):
        return False
    hex_part = name[8:]
    if not all(ch in "0123456789ABCDEF" for ch in hex_part):
        return False
    val = int(hex_part, 16)
    if val == 0:
        return False
    checksum = (
        (val >> 8)
        ^ (val >> 16)
        ^ (val >> 24)
        ^ (val >> 32)
        ^ (val >> 40)
        ^ (val >> 48)
        ^ (val >> 56)
    ) & 0xFF
    return (val & 0xFF) == checksum


def is_macho_entry(entry: os.DirEntry) -> bool:
    """Return True iff entry is a non-symlink regular file starting with Mach-O magic."""
    if not entry.is_file(follow_symlinks=False):
        return False
    try:
        if entry.stat(follow_symlinks=False).st_size < 4:
            return False
        with open(entry.path, "rb") as fh:
            return fh.read(4) in MACHO_MAGICS
    except OSError:
        return False


def _rel_no_escape(start_parts: list[str], target: str) -> list[str] | None:
    """Resolve target segments from start_parts; return None if '..' escapes root."""
    stack = list(start_parts)
    for seg in target.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if not stack:
                return None
            stack.pop()
        else:
            stack.append(seg)
    return stack


def _classify_abs_target(
    target: str, jbroot_name: str, root_real: str, abs_root: str
) -> tuple[str, str | None]:
    """Classify an absolute symlink target without touching files outside jbroot."""
    if ".." in target.split("/"):
        return ("escape", None)
    if (
        target == "/var/jb"
        or target.startswith("/var/jb/")
        or target == "/private/var/jb"
        or target.startswith("/private/var/jb/")
    ):
        return ("forbidden_varjb", None)

    if is_jbroot_name(jbroot_name):
        # Upstream dual-container AppGroup bridge:
        # <jbroot>/private/var -> /private/var/mobile/Containers/Shared/AppGroup/<SAME_JBROOT>/var
        secondary_prefixes = (
            f"/private/var/mobile/Containers/Shared/AppGroup/{jbroot_name}",
            f"/var/mobile/Containers/Shared/AppGroup/{jbroot_name}",
        )
        for sprefix in secondary_prefixes:
            if target == sprefix or target.startswith(sprefix + "/"):
                return ("dual_container", None)

        self_prefixes = (
            root_real,
            abs_root,
            f"/private/var/containers/Bundle/Application/{jbroot_name}",
            f"/var/containers/Bundle/Application/{jbroot_name}",
        )
        for prefix in self_prefixes:
            if target == prefix:
                return ("internal_abs", ".")
            if target.startswith(prefix + "/"):
                stripped = target[len(prefix) + 1 :].lstrip("/")
                return ("internal_abs", stripped or ".")

    if target.startswith(
        (
            "/var/containers/Bundle/Application/.jbroot-",
            "/private/var/containers/Bundle/Application/.jbroot-",
            "/var/mobile/Containers/Shared/AppGroup/.jbroot-",
            "/private/var/mobile/Containers/Shared/AppGroup/.jbroot-",
        )
    ):
        return ("forbidden_cross_jbroot", None)

    if target in INTERNAL_ABS_EXACT or target.startswith(INTERNAL_ABS_PREFIXES):
        stripped = target.lstrip("/")
        return ("internal_abs", stripped or ".")

    return ("external", None)


def _atomic_symlink_replace(link_path: str, target: str) -> None:
    parent = os.path.dirname(link_path)
    tmp_path = os.path.join(parent, f".l8fixlinks.{os.getpid()}.{os.path.basename(link_path)}")
    try:
        if os.path.lexists(tmp_path):
            os.unlink(tmp_path)
        os.symlink(target, tmp_path)
        os.replace(tmp_path, link_path)
    except Exception:
        if os.path.lexists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise


def _walk_tree(root_real: str):
    """Yield (dir_path, rel_dir, symlinks, has_macho) top-down without following symlinks."""
    stack = [(root_real, ".")]
    while stack:
        dir_path, rel_dir = stack.pop()
        symlinks = []
        subdirs = []
        has_macho = False
        with os.scandir(dir_path) as it:
            entries = sorted(it, key=lambda e: e.name)
        for entry in entries:
            if entry.is_symlink():
                symlinks.append(entry)
            elif entry.is_dir(follow_symlinks=False):
                child_rel = entry.name if rel_dir == "." else f"{rel_dir}/{entry.name}"
                subdirs.append((entry.path, child_rel))
            elif not has_macho and is_macho_entry(entry):
                has_macho = True
        yield dir_path, rel_dir, symlinks, has_macho
        for sub in reversed(subdirs):
            stack.append(sub)


def _is_runtime_dangling_scope(rel_path: str) -> bool:
    return any(
        rel_path == prefix or rel_path.startswith(prefix + "/")
        for prefix in RUNTIME_DANGLING_ROOTS
    )


def fix_or_check_jbroot(
    jbroot_dir: str, *, check_only: bool = False, allow_staging_name: bool = False
) -> tuple[bool, list[str], dict[str, int]]:
    """Validate, normalize internal symlinks, and synthesize .jbroot links."""
    abs_root = os.path.abspath(jbroot_dir)
    if not os.path.lexists(abs_root):
        return False, [f"missing jbroot directory: {jbroot_dir}"], {}
    if os.path.islink(abs_root):
        return False, [f"jbroot directory must not be a symlink: {jbroot_dir}"], {}
    if not os.path.isdir(abs_root):
        return False, [f"jbroot path is not a directory: {jbroot_dir}"], {}

    jbroot_name = os.path.basename(abs_root)
    if not allow_staging_name and not is_jbroot_name(jbroot_name):
        return False, [f"invalid jbroot directory name: {jbroot_name}"], {}

    root_real = os.path.realpath(abs_root)
    fatal_errors: list[str] = []
    defects: list[str] = []
    stats = {"links_converted": 0, "jbroot_links_written": 0}

    macho_rel_dirs: set[str] = set()
    existing_dirs: set[str] = set()

    # Pass 1: Validate all symlinks (fail closed on traversal/forbidden targets) and
    # convert internal absolute symlinks to relative paths.
    for dir_path, rel_dir, symlinks, has_macho in _walk_tree(root_real):
        existing_dirs.add(rel_dir)
        if has_macho:
            macho_rel_dirs.add(rel_dir)

        parent_parts = [] if rel_dir == "." else rel_dir.split("/")
        for entry in symlinks:
            link_path = entry.path
            rel_link = entry.name if rel_dir == "." else f"{rel_dir}/{entry.name}"
            try:
                target = os.readlink(link_path)
            except OSError as exc:
                fatal_errors.append(f"cannot readlink {rel_link}: {exc}")
                continue

            if not target:
                fatal_errors.append(f"empty symlink target: {rel_link}")
                continue

            if not target.startswith("/"):
                if _rel_no_escape(parent_parts, target) is None:
                    fatal_errors.append(
                        f"symlink escapes jbroot via '..' traversal: {rel_link} -> {target}"
                    )
                    continue
                if check_only and (entry.name == ".jbroot" or _is_runtime_dangling_scope(rel_link)):
                    if not os.path.exists(link_path):
                        defects.append(f"dangling symlink: {rel_link} -> {target}")
                continue

            kind, rel_target = _classify_abs_target(target, jbroot_name, root_real, abs_root)
            if kind == "escape":
                fatal_errors.append(
                    f"absolute symlink uses '..' traversal: {rel_link} -> {target}"
                )
                continue
            if kind == "forbidden_varjb":
                fatal_errors.append(
                    f"forbidden /var/jb symlink target in roothide tree: {rel_link} -> {target}"
                )
                continue
            if kind == "forbidden_cross_jbroot":
                fatal_errors.append(
                    f"symlink points to foreign .jbroot container: {rel_link} -> {target}"
                )
                continue
            if kind in ("external", "dual_container"):
                continue

            assert rel_target is not None
            if target == "/" + rel_link:
                # Host-iOS passthrough symlink (e.g. bin/df -> /bin/df,
                # sbin/mount -> /sbin/mount, etc/hosts -> /etc/hosts):
                # converting it to a relative path would create a self-loop.
                continue
            candidate = root_real if rel_target == "." else os.path.join(root_real, rel_target)
            if not os.path.lexists(candidate):
                if target.startswith("/var/") or target == "/var":
                    # External iOS system /var target (e.g., /var/db/timezone/localtime)
                    continue
                if check_only and _is_runtime_dangling_scope(rel_link):
                    defects.append(
                        f"dangling internal absolute symlink: {rel_link} -> {target}"
                    )
                continue

            new_rel = os.path.relpath(candidate, dir_path)
            if check_only:
                defects.append(
                    f"unconverted internal absolute symlink: {rel_link} -> {target} (expected {new_rel})"
                )
            else:
                if target != new_rel:
                    _atomic_symlink_replace(link_path, new_rel)
                    stats["links_converted"] += 1

    if fatal_errors:
        return False, fatal_errors + defects, stats

    # Pass 2: Synthesize/verify .jbroot links at root, known runtime dirs, and Mach-O dirs.
    required_dirs = {"."} | macho_rel_dirs
    for known in KNOWN_RUNTIME_DIRS:
        if known in existing_dirs:
            required_dirs.add(known)

    # Sort shallowest first so root/.jbroot exists before subdirectory .jbroot links.
    for rel_dir in sorted(required_dirs, key=lambda d: (0 if d == "." else len(d.split("/")), d)):
        dir_path = root_real if rel_dir == "." else os.path.join(root_real, rel_dir)
        jb_link = os.path.join(dir_path, ".jbroot")
        expected = "." if rel_dir == "." else ("../" * len(rel_dir.split("/"))) + ".jbroot"

        if os.path.lexists(jb_link):
            if not os.path.islink(jb_link):
                fatal_errors.append(
                    f"non-symlink blocks .jbroot link synthesis: {rel_dir}/.jbroot"
                )
                continue
            cur = os.readlink(jb_link)
            if cur != expected:
                if check_only:
                    defects.append(
                        f"incorrect .jbroot symlink: {rel_dir}/.jbroot -> {cur} (expected {expected})"
                    )
                else:
                    _atomic_symlink_replace(jb_link, expected)
                    stats["jbroot_links_written"] += 1
        else:
            if check_only:
                defects.append(f"missing .jbroot symlink: {rel_dir}/.jbroot (expected {expected})")
            else:
                os.symlink(expected, jb_link)
                stats["jbroot_links_written"] += 1

    issues = fatal_errors + defects
    return len(issues) == 0, issues, stats


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Normalize RootHide internal absolute symlinks and synthesize .jbroot links."
    )
    parser.add_argument("jbroot_dir", help="Path to .jbroot-<16HEX> (or staging dir with flag)")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify without modifying; exit non-zero if any defects remain.",
    )
    parser.add_argument(
        "--allow-staging-name",
        action="store_true",
        help="Allow non-.jbroot-<16HEX> directory basename (for pre-rename staging).",
    )
    args = parser.parse_args(argv)

    ok, issues, stats = fix_or_check_jbroot(
        args.jbroot_dir,
        check_only=args.check,
        allow_staging_name=args.allow_staging_name,
    )
    if not ok:
        for issue in issues:
            print(f"roothide_fixlinks: {issue}", file=sys.stderr)
        return 1

    if args.check:
        print(f"roothide_fixlinks: OK ({args.jbroot_dir})")
    else:
        print(
            f"roothide_fixlinks: OK ({stats['links_converted']} symlink(s) converted, "
            f"{stats['jbroot_links_written']} .jbroot link(s) written)"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
