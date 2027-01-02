#!/bin/sh
#
# Normalize internal absolute symlinks to relative paths and synthesize .jbroot
# relative symlinks in every Mach-O / runtime directory inside <jbroot>.
#
# Installed to <jbroot>/usr/libexec/liter8/roothide-fixlinks and invoked by dpkg
# post-invoke before tweaksign so stock dyld resolves @loader_path/.jbroot/*
# without kernel R/W dyldhook.

# Callers may hand us a bare PATH (l8boot spawns this with the boot job's
# environment), so do not depend on any external tool to find ourselves: $0 is
# enough, and pwd is a shell builtin.
case "$0" in
    */*) SELF_DIR=${0%/*} ;;
    *)   SELF_DIR=. ;;
esac

PATH="${PATH:+$PATH:}/usr/bin:/bin:/usr/sbin:/sbin"

SCRIPT_DIR=$(cd "$SELF_DIR" 2>/dev/null && pwd -L) || {
    echo "roothide-fixlinks: cannot resolve script directory" >&2
    exit 1
}

case "$SCRIPT_DIR" in
    */usr/libexec/liter8)
        JBROOT=${SCRIPT_DIR%/usr/libexec/liter8}
        ;;
    *)
        echo "roothide-fixlinks: must be invoked from <jbroot>/usr/libexec/liter8/roothide-fixlinks (got $SCRIPT_DIR)" >&2
        exit 1
        ;;
esac

is_jbroot_name() {
    name=$1
    case "$name" in
        .jbroot-[0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F]) ;;
        *) return 1 ;;
    esac
    hex=${name#.jbroot-}
    [ "$hex" = "0000000000000000" ] && return 1
    b7=${hex%??????????????}; rest=${hex#??}
    b6=${rest%????????????}; rest=${rest#??}
    b5=${rest%??????????}; rest=${rest#??}
    b4=${rest%????????}; rest=${rest#??}
    b3=${rest%??????}; rest=${rest#??}
    b2=${rest%????}; rest=${rest#??}
    b1=${rest%??}
    b0=${rest#??}
    xor=$(( (0x$b7 ^ 0x$b6 ^ 0x$b5 ^ 0x$b4 ^ 0x$b3 ^ 0x$b2 ^ 0x$b1) & 0xFF ))
    [ "$xor" -eq "$((0x$b0))" ]
}

is_real_jbroot_dir() {
    d=$1
    [ -n "$d" ] && [ -d "$d" ] || return 1
    if [ -L "$d" ]; then
        # Under Procursus-roothide (e.g. dpkg hooks), roothideinit.dylib
        # virtualizes lstat(<jbroot>) as a symlink to "/".
        [ "$(readlink "$d" 2>/dev/null)" = "/" ] && [ -f "$d/.thebootstrapped" ] || return 1
    fi
    return 0
}

if ! is_real_jbroot_dir "$JBROOT"; then
    echo "roothide-fixlinks: invalid jbroot directory: $JBROOT" >&2
    exit 1
fi

JBROOT_NAME=${JBROOT##*/}
if ! is_jbroot_name "$JBROOT_NAME"; then
    echo "roothide-fixlinks: invalid jbroot name: $JBROOT_NAME" >&2
    exit 1
fi

# jbroot last so a bootstrap tool is only used when the system lacks it: the
# jbroot copies are iOS binaries and are not runnable from every caller.
PATH="$PATH:$JBROOT/usr/bin:$JBROOT/bin:$JBROOT/usr/sbin:$JBROOT/sbin"

for tool in readlink find ln od rm tr; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "roothide-fixlinks: required tool '$tool' not found in $PATH" >&2
        exit 1
    }
done

# Normalize path $2 starting from root-relative dir $1. Fails (rc=1) on '..' escape.
norm_under_root() {
    old_ifs=$IFS
    IFS=/
    set -f
    norm=$1
    for seg in $2; do
        case "$seg" in
            ""|".") continue ;;
            "..")
                if [ -z "$norm" ]; then
                    IFS=$old_ifs
                    set +f
                    return 1
                fi
                case "$norm" in
                    */*) norm=${norm%/*} ;;
                    *)   norm="" ;;
                esac
                ;;
            *)
                norm=${norm:+$norm/}$seg
                ;;
        esac
    done
    IFS=$old_ifs
    set +f
    printf '%s\n' "$norm"
}

# Compute shortest relative path from root-relative dir $1 to root-relative target $2.
compute_relpath() {
    src=$1
    dst=$2
    while [ -n "$src" ] && [ -n "$dst" ]; do
        case "$src" in */*) sh=${src%%/*}; st=${src#*/} ;; *) sh=$src; st="" ;; esac
        case "$dst" in */*) dh=${dst%%/*}; dt=${dst#*/} ;; *) dh=$dst; dt="" ;; esac
        [ "$sh" = "$dh" ] || break
        src=$st
        dst=$dt
    done
    prefix=""
    while [ -n "$src" ]; do
        prefix="${prefix}../"
        case "$src" in */*) src=${src#*/} ;; *) src="" ;; esac
    done
    if [ -z "$dst" ]; then
        [ -z "$prefix" ] && printf '%s\n' "." || printf '%s\n' "${prefix%/}"
    else
        printf '%s\n' "${prefix}${dst}"
    fi
}

ensure_jbroot_link() {
    dir_path=$1
    rel_dir=$2
    if [ -z "$rel_dir" ] || [ "$rel_dir" = "." ]; then
        expected="."
    else
        tmp=$rel_dir
        expected=""
        while [ -n "$tmp" ]; do
            expected="${expected}../"
            case "$tmp" in */*) tmp=${tmp#*/} ;; *) tmp="" ;; esac
        done
        expected="${expected}.jbroot"
    fi

    jb_link="$dir_path/.jbroot"
    if [ -e "$jb_link" ] && [ ! -L "$jb_link" ]; then
        echo "roothide-fixlinks: non-symlink blocks $jb_link" >&2
        return 1
    fi
    if [ -L "$jb_link" ]; then
        cur=$(readlink "$jb_link")
        [ "$cur" = "$expected" ] && return 0
        rm -f "$jb_link" || return 1
    fi
    ln -s "$expected" "$jb_link"
}

is_macho_or_dylib() {
    case "$1" in
        *.dylib) return 0 ;;
    esac
    magic=$(od -A n -t x1 -N 4 "$1" 2>/dev/null | tr -d ' \n\t')
    case "$magic" in
        feedfacf|cffaedfe|cafebabe|bebafeca) return 0 ;;
    esac
    return 1
}

# Pass 1: Validate symlinks against traversal/rootless leaks and normalize internal absolute links.
find -H "$JBROOT" \
    \( -path "$JBROOT/rootfs" -o -path "$JBROOT/dev" -o -path "$JBROOT/System" -o -path "$JBROOT/private" -o -path "$JBROOT/var" -o -path "$JBROOT/usr/share/man" -o -path "$JBROOT/usr/share/doc" -o -path "$JBROOT/usr/share/locale" -o -path "$JBROOT/usr/include" \) -prune \
    -o -type l -print | {
    err=0
    while IFS= read -r link; do
        [ "${link##*/}" = ".jbroot" ] && continue
        target=$(readlink "$link")
        if [ -z "$target" ]; then
            echo "roothide-fixlinks: empty symlink target at $link" >&2
            err=1
            continue
        fi

        rel_link=${link#"$JBROOT"/}
        case "$rel_link" in
            */*) rel_parent=${rel_link%/*} ;;
            *)   rel_parent="" ;;
        esac

        case "$target" in
            /*)
                case "$target" in
                    /var/jb|/var/jb/*|/private/var/jb|/private/var/jb/*)
                        echo "roothide-fixlinks: forbidden /var/jb target at $link -> $target" >&2
                        err=1
                        continue
                        ;;
                esac
                case "/$target/" in
                    */../*)
                        echo "roothide-fixlinks: '..' traversal in absolute symlink $link -> $target" >&2
                        err=1
                        continue
                        ;;
                esac

                internal_rel=""
                matched_internal=0
                case "$target" in
                    "$JBROOT")
                        internal_rel=""
                        matched_internal=1
                        ;;
                    "$JBROOT"/*)
                        internal_rel=${target#"$JBROOT"/}
                        matched_internal=1
                        ;;
                    "/private/var/containers/Bundle/Application/$JBROOT_NAME")
                        internal_rel=""
                        matched_internal=1
                        ;;
                    "/private/var/containers/Bundle/Application/$JBROOT_NAME"/*)
                        internal_rel=${target#"/private/var/containers/Bundle/Application/$JBROOT_NAME"/}
                        matched_internal=1
                        ;;
                    "/var/containers/Bundle/Application/$JBROOT_NAME")
                        internal_rel=""
                        matched_internal=1
                        ;;
                    "/var/containers/Bundle/Application/$JBROOT_NAME"/*)
                        internal_rel=${target#"/var/containers/Bundle/Application/$JBROOT_NAME"/}
                        matched_internal=1
                        ;;
                    "/private/var/mobile/Containers/Shared/AppGroup/$JBROOT_NAME"|"/private/var/mobile/Containers/Shared/AppGroup/$JBROOT_NAME"/*|"/var/mobile/Containers/Shared/AppGroup/$JBROOT_NAME"|"/var/mobile/Containers/Shared/AppGroup/$JBROOT_NAME"/*)
                        # Upstream dual-container AppGroup bridge for matching jbrand; leave intact.
                        continue
                        ;;
                    /var/containers/Bundle/Application/.jbroot-*|/private/var/containers/Bundle/Application/.jbroot-*|/var/mobile/Containers/Shared/AppGroup/.jbroot-*|/private/var/mobile/Containers/Shared/AppGroup/.jbroot-*)
                        echo "roothide-fixlinks: foreign .jbroot target at $link -> $target" >&2
                        err=1
                        continue
                        ;;
                    /usr|/usr/*|/bin|/bin/*|/sbin|/sbin/*|/etc|/etc/*|/Library|/Library/*|/Applications|/Applications/*|/var|/var/*)
                        internal_rel=${target#/}
                        matched_internal=1
                        ;;
                esac

                [ "$matched_internal" = 1 ] || continue
                internal_rel=$(norm_under_root "" "$internal_rel") || {
                    echo "roothide-fixlinks: invalid internal path $link -> $target" >&2
                    err=1
                    continue
                }
                if [ "$target" = "/$rel_link" ]; then
                    # Host-iOS passthrough symlink (e.g. bin/df -> /bin/df,
                    # sbin/mount -> /sbin/mount, etc/hosts -> /etc/hosts):
                    # converting it to a relative path would create a self-loop.
                    continue
                fi
                if [ -z "$internal_rel" ]; then
                    candidate=$JBROOT
                else
                    candidate="$JBROOT/$internal_rel"
                fi
                if [ ! -e "$candidate" ] && [ ! -L "$candidate" ]; then
                    continue
                fi
                new_rel=$(compute_relpath "$rel_parent" "$internal_rel")
                if [ "$target" != "$new_rel" ]; then
                    rm -f "$link" && ln -s "$new_rel" "$link" || {
                        echo "roothide-fixlinks: failed to update $link -> $new_rel" >&2
                        err=1
                    }
                fi
                ;;
            *)
                if ! norm_under_root "$rel_parent" "$target" >/dev/null; then
                    echo "roothide-fixlinks: symlink escapes jbroot at $link -> $target" >&2
                    err=1
                    continue
                fi
                ;;
        esac
    done
    exit "$err"
} || exit 1

# Pass 2: Synthesize .jbroot links at root, known runtime dirs, and Mach-O/.dylib directories.
ensure_jbroot_link "$JBROOT" "" || exit 1

for d in bin sbin usr/bin usr/sbin usr/lib usr/lib/ellekit usr/lib/TweakInject usr/libexec Applications/Sileo.app Applications/RootHide.app Applications/Patcher.app Applications/irisin.app; do
    if [ -d "$JBROOT/$d" ] && [ ! -L "$JBROOT/$d" ]; then
        ensure_jbroot_link "$JBROOT/$d" "$d" || exit 1
    fi
done

find -H "$JBROOT" \
    \( -path "$JBROOT/rootfs" -o -path "$JBROOT/dev" -o -path "$JBROOT/System" -o -path "$JBROOT/private" -o -path "$JBROOT/var" -o -path "$JBROOT/usr/share" -o -path "$JBROOT/usr/include" \) -prune \
    -o -type f \
    ! -name '*.plist' ! -name '*.strings' ! -name '*.png' ! -name '*.txt' \
    ! -name '*.md' ! -name '*.h' ! -name '*.json' ! -name '*.nib' ! -name '*.car' \
    ! -name '*.gz' ! -name '*.xz' ! -name '*.zst' -print | {
    err=0
    last_dir=""
    while IFS= read -r file; do
        dir=${file%/*}
        [ "$dir" = "$last_dir" ] && continue
        if [ -L "$dir/.jbroot" ]; then
            rel_dir=${dir#"$JBROOT"}
            rel_dir=${rel_dir#/}
            ensure_jbroot_link "$dir" "$rel_dir" || err=1
            last_dir=$dir
            continue
        fi
        if is_macho_or_dylib "$file"; then
            rel_dir=${dir#"$JBROOT"}
            rel_dir=${rel_dir#/}
            ensure_jbroot_link "$dir" "$rel_dir" || err=1
            last_dir=$dir
        fi
    done
    exit "$err"
} || exit 1

exit 0
