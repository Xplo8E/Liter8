#!/usr/bin/env python3
"""Normalize RootHide internal symlinks and synthesize .jbroot relative links."""

import argparse
import os
import plistlib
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


def _walk_tree(start_dir: str, start_rel: str = "."):
    """Yield (dir_path, rel_dir, symlinks, has_macho) top-down without following symlinks."""
    stack = [(start_dir, start_rel)]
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


def _validate_only_dir(
    raw: str, jbroot_name: str, root_real: str, abs_root: str
) -> tuple[str | None, str | None, str | None]:
    """Validate and normalize an --only-dir path strictly inside jbroot."""
    if not raw or not raw.strip() or "\x00" in raw:
        return None, None, f"invalid empty --only-dir path: {raw!r}"

    if raw.startswith("/"):
        if ".." in raw.split("/"):
            return None, None, f"--only-dir escapes jbroot via '..' traversal: {raw}"
        if (
            raw == "/var/jb"
            or raw.startswith("/var/jb/")
            or raw == "/private/var/jb"
            or raw.startswith("/private/var/jb/")
        ):
            return None, None, f"forbidden /var/jb --only-dir path: {raw}"
        prefixes = [root_real, abs_root]
        if is_jbroot_name(jbroot_name):
            prefixes.extend(
                [
                    f"/private/var/containers/Bundle/Application/{jbroot_name}",
                    f"/var/containers/Bundle/Application/{jbroot_name}",
                ]
            )
        rel_candidate = None
        for prefix in prefixes:
            if raw == prefix:
                rel_candidate = "."
                break
            if raw.startswith(prefix + "/"):
                rel_candidate = raw[len(prefix) + 1 :]
                break
        if rel_candidate is None:
            if ".jbroot-" in raw:
                return None, None, f"--only-dir points to foreign .jbroot container: {raw}"
            return None, None, f"--only-dir escapes jbroot: {raw}"
    else:
        rel_candidate = raw

    parts = [seg for seg in rel_candidate.split("/") if seg not in ("", ".")]
    if any(seg == ".." for seg in parts):
        return None, None, f"--only-dir escapes jbroot via '..' traversal: {raw}"

    if (
        len(parts) >= 2 and parts[0] == "var" and parts[1] == "jb"
    ) or (
        len(parts) >= 3
        and parts[0] == "private"
        and parts[1] == "var"
        and parts[2] == "jb"
    ):
        return None, None, f"forbidden /var/jb --only-dir path: {raw}"

    rel_norm = "." if not parts else "/".join(parts)
    cur = root_real
    partial: list[str] = []
    for seg in parts:
        partial.append(seg)
        cur = os.path.join(cur, seg)
        partial_rel = "/".join(partial)
        if not os.path.lexists(cur):
            return None, None, f"missing --only-dir target: {partial_rel}"
        if os.path.islink(cur):
            return None, None, f"--only-dir component must not be a symlink: {partial_rel}"
        if not os.path.isdir(cur):
            return None, None, f"--only-dir target is not a directory: {partial_rel}"

    cur_real = os.path.realpath(cur)
    if cur_real != root_real and not cur_real.startswith(root_real + os.sep):
        return None, None, f"--only-dir escapes jbroot: {raw}"
    return rel_norm, cur_real, None


def _prune_nested_walk_roots(targets: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Deduplicate and drop child directories already covered by a parent walk root."""
    ordered = sorted(
        set(targets),
        key=lambda item: (0 if item[0] == "." else len(item[0].split("/")), item[0]),
    )
    pruned: list[tuple[str, str]] = []
    for rel, path in ordered:
        if rel == ".":
            return [(".", path)]
        if any(rel == parent or rel.startswith(parent + "/") for parent, _ in pruned):
            continue
        pruned.append((rel, path))
    return pruned


def _is_runtime_dangling_scope(rel_path: str) -> bool:
    return any(
        rel_path == prefix or rel_path.startswith(prefix + "/")
        for prefix in RUNTIME_DANGLING_ROOTS
    )


def _masked_by_jbroot(followed: list[str]) -> bool | None:
    """False when a .jbroot hop masked a missing target, else None (out of scope)."""
    return False if ".jbroot" in followed else None


def _jbroot_path_state(
    rel_path: str, root_real: str, jbroot_name: str, abs_root: str
) -> bool | None:
    """Resolve rel_path inside jbroot following symlinks.

    True = exists, False = missing/dangling, None = target leaves jbroot scope.
    """
    pending = [p for p in rel_path.split("/") if p not in ("", ".")]
    stack: list[str] = []
    hops = 0
    # Components this resolution followed through a symlink. A hop that leaves
    # jbroot (None) is only masking a missing target when one of these was a
    # .jbroot link: then the "valid" path exists one level up, on the host, and
    # would otherwise hide a dangling link (ROUND11_DASH_XRASH_SHSHD.md 1.4).
    followed: list[str] = []
    while pending:
        seg = pending.pop(0)
        if seg == ".":
            continue
        if seg == "..":
            if not stack:
                return None
            stack.pop()
            continue
        candidate_parts = stack + [seg]
        candidate = os.path.join(root_real, *candidate_parts)
        if os.path.islink(candidate):
            hops += 1
            followed.append(seg)
            if hops > 40:
                return False
            try:
                target = os.readlink(candidate)
            except OSError:
                return False
            if not target:
                return False
            if target.startswith("/"):
                if target == "/" + "/".join(candidate_parts):
                    return _masked_by_jbroot(followed)  # host-iOS passthrough symlink
                if target == "/var" or target.startswith("/var/"):
                    return _masked_by_jbroot(followed)  # external iOS /var path
                kind, rel_target = _classify_abs_target(
                    target, jbroot_name, root_real, abs_root
                )
                if kind != "internal_abs" or rel_target is None:
                    return None
                new_parts = (
                    []
                    if rel_target == "."
                    else [p for p in rel_target.split("/") if p not in ("", ".")]
                )
                pending = new_parts + pending
                stack = []
                continue
            new_parts = _rel_no_escape(stack, target)
            if new_parts is None:
                return _masked_by_jbroot(followed)
            pending = new_parts + pending
            stack = []
            continue
        if not os.path.lexists(candidate):
            return False
        stack.append(seg)
    return True


def _regular_executable(rel_path: str, root_real: str) -> bool:
    """True iff rel_path inside jbroot is a non-symlink executable regular file."""
    if not rel_path or rel_path == ".":
        return False
    path = os.path.join(root_real, *[p for p in rel_path.split("/") if p not in ("", ".")])
    try:
        return (
            os.path.isfile(path)
            and not os.path.islink(path)
            and os.access(path, os.X_OK)
        )
    except OSError:
        return False


def _shshd_program_defect(
    data: dict, jbroot_name: str, root_real: str, abs_root: str
) -> str | None:
    """Report a us.diatr.shshd Program that runs the wrapper through a shell.

    The package plist is Program=<jbroot>/bin/sh with
    ProgramArguments=[<jbroot>/usr/bin/sh, <jbroot>/usr/libexec/shshd-wrapper].
    launchd resolves Program in the kernel view, so one missing dash link makes
    the daemon exit 78 (EX_CONFIG) before the wrapper runs. usr/sbin/shshd is
    setuid and entitled and needs neither shell nor wrapper, so the fixed form
    is Program=<jbroot>/usr/sbin/shshd with no ProgramArguments.

    Returns "repair" when the plist has that shape and the binary is usable,
    "missing-binary" when it does not, and None when nothing applies.
    """
    program = data.get("Program")
    if not isinstance(program, str) or not program:
        return None
    if program.startswith("/"):
        program_rel = _jbroot_target_rel(program, jbroot_name, root_real, abs_root)
    else:
        # A relative Program is resolved by launchd against the working
        # directory, which is not meaningful here; only the .jbroot form is.
        program_rel = None
        if program.startswith(".jbroot/"):
            program_rel = program[len(".jbroot/") :]
    if program_rel is None or os.path.basename(program_rel) != "sh":
        return None
    args = data.get("ProgramArguments")
    if not (
        isinstance(args, list)
        and all(isinstance(a, str) for a in args)
        and any(a.endswith("/shshd-wrapper") for a in args)
    ):
        return None
    if not _regular_executable("usr/sbin/shshd", root_real):
        return "missing-binary"
    wrapper = os.path.join(root_real, "usr/libexec/shshd-wrapper")
    if not os.path.isfile(wrapper) or os.path.islink(wrapper):
        return None
    try:
        with open(wrapper, "rb") as fh:
            body = fh.read(512).decode("utf-8", errors="replace")
    except OSError:
        return None
    lines = [line.strip() for line in body.splitlines() if line.strip()]
    if len(lines) != 2 or not lines[0].startswith("#!") or "/shshd" not in lines[1]:
        return None
    return "repair"


def _jbroot_target_rel(
    raw: str, jbroot_name: str, root_real: str, abs_root: str
) -> str | None:
    """Return jbroot-relative path if raw explicitly targets this jbroot."""
    if not isinstance(raw, str) or not raw.startswith("/"):
        return None
    prefixes = {root_real, abs_root}
    if is_jbroot_name(jbroot_name):
        prefixes.update(
            (
                f"/private/var/containers/Bundle/Application/{jbroot_name}",
                f"/var/containers/Bundle/Application/{jbroot_name}",
            )
        )
    for prefix in prefixes:
        if raw == prefix:
            return "."
        if raw.startswith(prefix + "/"):
            parts = _rel_no_escape([], raw[len(prefix) + 1 :])
            if parts is None:
                return None
            return "/".join(parts) if parts else "."
    return None


def _scan_launch_daemons(
    root_real: str, jbroot_name: str, abs_root: str, *, fix: bool, stats: dict[str, int]
) -> list[str]:
    """Report dangling jbroot targets and a shell-wrapped shshd (read-only unless fix)."""
    defects: list[str] = []
    lib_dir = os.path.join(root_real, "Library")
    ld_dir = os.path.join(lib_dir, "LaunchDaemons")
    if not os.path.lexists(ld_dir):
        return defects
    if os.path.islink(lib_dir) or os.path.islink(ld_dir) or not os.path.isdir(ld_dir):
        print(
            "roothide_fixlinks: warning: skipping unsafe Library/LaunchDaemons path",
            file=sys.stderr,
        )
        return defects
    try:
        with os.scandir(ld_dir) as it:
            entries = sorted(it, key=lambda e: e.name)
    except OSError as exc:
        print(
            f"roothide_fixlinks: warning: cannot scan Library/LaunchDaemons: {exc}",
            file=sys.stderr,
        )
        return defects
    for entry in entries:
        if not entry.name.endswith(".plist"):
            continue
        rel_plist = f"Library/LaunchDaemons/{entry.name}"
        if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
            print(
                f"roothide_fixlinks: warning: skipping non-regular LaunchDaemon plist: {rel_plist}",
                file=sys.stderr,
            )
            continue
        try:
            with open(entry.path, "rb") as fh:
                data = plistlib.load(fh)
        except Exception as exc:
            print(
                f"roothide_fixlinks: warning: skipping unreadable LaunchDaemon plist: {rel_plist}: {exc}",
                file=sys.stderr,
            )
            continue
        if not isinstance(data, dict):
            print(
                f"roothide_fixlinks: warning: skipping non-dictionary LaunchDaemon plist: {rel_plist}",
                file=sys.stderr,
            )
            continue
        candidates: list[tuple[str, str]] = []
        program = data.get("Program")
        if isinstance(program, str) and program:
            candidates.append(("Program", program))
        args = data.get("ProgramArguments")
        if (
            isinstance(args, list)
            and args
            and isinstance(args[0], str)
            and args[0]
        ):
            candidates.append(("ProgramArguments[0]", args[0]))
        seen: set[str] = set()
        for field, raw in candidates:
            if raw in seen:
                continue
            seen.add(raw)
            rel_target = _jbroot_target_rel(raw, jbroot_name, root_real, abs_root)
            if rel_target is None:
                continue
            if _jbroot_path_state(rel_target, root_real, jbroot_name, abs_root) is False:
                defects.append(f"dangling LaunchDaemon {field}: {rel_plist} -> {raw}")
        if entry.name == "us.diatr.shshd.plist":
            shshd_state = _shshd_program_defect(data, jbroot_name, root_real, abs_root)
            if shshd_state == "missing-binary":
                defects.append(
                    f"us.diatr.shshd runs a shell wrapper but usr/sbin/shshd is missing or not executable: {rel_plist}"
                )
            elif shshd_state == "repair":
                if not fix:
                    defects.append(
                        "us.diatr.shshd runs shshd through a shell wrapper; set Program to "
                        f"<jbroot>/usr/sbin/shshd with no ProgramArguments: {rel_plist}"
                    )
                else:
                    data = dict(data)
                    # abs_root, not root_real: the plist must name the path the
                    # device has, not the host's resolved temp/private path.
                    data["Program"] = os.path.join(abs_root, "usr/sbin/shshd")
                    data.pop("ProgramArguments", None)
                    tmp_plist = os.path.join(ld_dir, f".l8fixlinks.{os.getpid()}.{entry.name}")
                    try:
                        with open(tmp_plist, "wb") as fh:
                            plistlib.dump(data, fh)
                        os.chmod(tmp_plist, os.stat(entry.path).st_mode & 0o777)
                        os.replace(tmp_plist, entry.path)
                    except Exception:
                        if os.path.lexists(tmp_plist):
                            os.unlink(tmp_plist)
                        raise
                    stats["daemon_plists_repaired"] += 1
                    print(
                        f"roothide_fixlinks: repaired us.diatr.shshd Program -> usr/sbin/shshd: {rel_plist}",
                        file=sys.stderr,
                    )
    return defects


def fix_or_check_jbroot(
    jbroot_dir: str,
    *,
    check_only: bool = False,
    allow_staging_name: bool = False,
    only_dirs: list[str] | tuple[str, ...] | None = None,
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
    stats = {"links_converted": 0, "jbroot_links_written": 0, "daemon_plists_repaired": 0}

    scoped_rel_dirs: set[str] = set()
    if only_dirs is None:
        walk_roots = [(root_real, ".")]
    else:
        if len(only_dirs) == 0:
            return False, ["--only-dir requires at least one subdirectory"], stats
        validated: list[tuple[str, str]] = []
        for raw_dir in only_dirs:
            rel_norm, abs_target, err = _validate_only_dir(
                raw_dir, jbroot_name, root_real, abs_root
            )
            if err is not None:
                fatal_errors.append(err)
                continue
            assert rel_norm is not None and abs_target is not None
            scoped_rel_dirs.add(rel_norm)
            validated.append((rel_norm, abs_target))
        if fatal_errors:
            return False, fatal_errors, stats
        walk_roots = [(path, rel) for rel, path in _prune_nested_walk_roots(validated)]

    macho_rel_dirs: set[str] = set()
    existing_dirs: set[str] = set()

    # Pass 1: Validate all symlinks (fail closed on traversal/forbidden targets) and
    # convert internal absolute symlinks to relative paths.
    for walk_path, walk_rel in walk_roots:
        for dir_path, rel_dir, symlinks, has_macho in _walk_tree(walk_path, walk_rel):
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
                        state = _jbroot_path_state(rel_link, root_real, jbroot_name, abs_root)
                        dangling = (
                            not os.path.exists(link_path) if state is None else state is False
                        )
                        if dangling:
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
                    if (
                        _is_runtime_dangling_scope(rel_link)
                        and _jbroot_path_state(rel_target, root_real, jbroot_name, abs_root)
                        is False
                    ):
                        defects.append(
                            f"dangling internal absolute symlink: {rel_link} -> {target}"
                        )
                    else:
                        defects.append(
                            f"unconverted internal absolute symlink: {rel_link} -> {target} (expected {new_rel})"
                        )
                else:
                    if target != new_rel:
                        _atomic_symlink_replace(link_path, new_rel)
                        stats["links_converted"] += 1

    if fatal_errors:
        return False, fatal_errors + defects, stats

    if only_dirs is None:
        defects.extend(
            _scan_launch_daemons(root_real, jbroot_name, abs_root, fix=not check_only, stats=stats)
        )

    # Pass 2: Synthesize/verify .jbroot links at root, known runtime dirs, Mach-O dirs,
    # and any explicitly requested --only-dir targets (modeled on upstream
    # ensure_jbroot_symlink()).
    required_dirs = {"."} | macho_rel_dirs | scoped_rel_dirs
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
    parser.add_argument(
        "--only-dir",
        action="append",
        default=None,
        dest="only_dirs",
        metavar="RELPATH",
        help=(
            "Limit normalization and .jbroot synthesis to the given jbroot-relative "
            "subdirectory (repeatable). Default scans the entire tree."
        ),
    )
    args = parser.parse_args(argv)

    ok, issues, stats = fix_or_check_jbroot(
        args.jbroot_dir,
        check_only=args.check,
        allow_staging_name=args.allow_staging_name,
        only_dirs=args.only_dirs,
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
            f"{stats['jbroot_links_written']} .jbroot link(s) written, "
            f"{stats['daemon_plists_repaired']} daemon plist(s) repaired)"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
