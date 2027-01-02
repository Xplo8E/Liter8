# Shared host-side RootHide jbroot validation and bundle packaging helpers.
#
# POSIX sh and zsh compatible. Sourced by device/sshrd_provision.sh,
# device/finalize.sh, and device/sshrd_hybrid_transplant.sh.
#
# NOTE: device/tweaksign/{tweaksign,roothide-fixlinks}.sh run standalone on the
# device without a sibling common/ directory, so they keep their own inline
# copies of is_jbroot_name().

is_jbroot_name() {
    _jb_name=$1
    case "$_jb_name" in
        .jbroot-[0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F]) ;;
        *) return 1 ;;
    esac
    _jb_hex=${_jb_name#.jbroot-}
    [ "$_jb_hex" = "0000000000000000" ] && return 1
    _jb_b7=${_jb_hex%??????????????}; _jb_rest=${_jb_hex#??}
    _jb_b6=${_jb_rest%????????????}; _jb_rest=${_jb_rest#??}
    _jb_b5=${_jb_rest%??????????}; _jb_rest=${_jb_rest#??}
    _jb_b4=${_jb_rest%????????}; _jb_rest=${_jb_rest#??}
    _jb_b3=${_jb_rest%??????}; _jb_rest=${_jb_rest#??}
    _jb_b2=${_jb_rest%????}; _jb_rest=${_jb_rest#??}
    _jb_b1=${_jb_rest%??}
    _jb_b0=${_jb_rest#??}
    _jb_xor=$(( (0x$_jb_b7 ^ 0x$_jb_b6 ^ 0x$_jb_b5 ^ 0x$_jb_b4 ^ 0x$_jb_b3 ^ 0x$_jb_b2 ^ 0x$_jb_b1) & 0xFF ))
    [ "$_jb_xor" -eq "$((0x$_jb_b0))" ]
}

# Build a GNU tar archive of a sanitized RootHide app bundle with normalized
# ownership, modes, optional setuid file, and a root .jbroot -> ../../.jbroot
# symlink.
# Args: <out_tar> <payload_dir> <bundle> <gid> <gname> <setuid_rel> [tar_mode]
build_roothide_app_tar() {
    python3 - "$@" <<'PY'
import os, stat, sys, tarfile

out_tar, payload_dir, bundle, gid_s, gname, setuid_rel = sys.argv[1:7]
tar_mode = sys.argv[7] if len(sys.argv) > 7 else "w:"
gid = int(gid_s)
src_root = os.path.join(payload_dir, bundle)

def add_tree(tf, host_path, arcname):
    st = os.lstat(host_path)
    info = tarfile.TarInfo(name=arcname)
    info.uid = 0
    info.gid = gid
    info.uname = "root"
    info.gname = gname
    info.mtime = int(st.st_mtime)
    if stat.S_ISLNK(st.st_mode):
        info.type = tarfile.SYMTYPE
        info.linkname = os.readlink(host_path)
        info.mode = 0o777
        tf.addfile(info)
    elif stat.S_ISDIR(st.st_mode):
        info.type = tarfile.DIRTYPE
        info.mode = 0o755
        tf.addfile(info)
        for name in sorted(os.listdir(host_path)):
            if name.startswith("._"):
                continue
            if arcname == bundle and name == ".jbroot":
                continue
            add_tree(tf, os.path.join(host_path, name), f"{arcname}/{name}")
    elif stat.S_ISREG(st.st_mode):
        info.type = tarfile.REGTYPE
        info.size = st.st_size
        if setuid_rel and arcname == f"{bundle}/{setuid_rel}":
            info.mode = 0o4755
        elif st.st_mode & 0o111:
            info.mode = 0o755
        else:
            info.mode = 0o644
        with open(host_path, "rb") as f:
            tf.addfile(info, f)

with tarfile.open(out_tar, tar_mode, format=tarfile.GNU_FORMAT) as tf:
    add_tree(tf, src_root, bundle)
    jb_link = tarfile.TarInfo(name=f"{bundle}/.jbroot")
    jb_link.type = tarfile.SYMTYPE
    jb_link.linkname = "../../.jbroot"
    jb_link.mode = 0o777
    jb_link.uid = 0
    jb_link.gid = gid
    jb_link.uname = "root"
    jb_link.gname = gname
    tf.addfile(jb_link)
PY
}
