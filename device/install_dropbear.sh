#!/bin/zsh
#
# Install dropbear onto the device's System volume. RUN FROM THE MAC, with the device
# booted into SSHRD.
#
#   ./install_dropbear.sh            install
#   ./install_dropbear.sh --check    verify only, change nothing
# Reuses `iproxy 2222:22` when running, or starts its own fallback.
#
# Source is ssh.tar.gz here, byte-identical to upstream's work-27.0b3/ssh.tar.gz.
# The server, key generator and the three minimal System utilities proven by the
# beta-4 research are installed. The archive also contains old host keys, but
# copying one private identity to every phone would be wrong. This installer
# therefore runs the device's own dropbearkey while Data is mounted writable in
# SSHRD. The launchd job later reads those unique keys from /private/var/dropbear.
# Generating them here is deliberate: this old Dropbear's -R mode only handles
# its default /etc/dropbear paths and does not populate arbitrary -r paths.
#
# Deliberately minimal. The restored System volume contains only df and ps in /bin.
# Dropbear reads root's /etc/passwd shell, which is /bin/sh, and com.jbboot names the
# same interpreter explicitly in its signed launchd-cache job. Omitting it therefore
# gives a listening SSH server that cannot open a login shell and a jbboot job that
# fails at launchd initialization. ls and cat are retained because the known-working
# beta-4 shell used them and they make recovery possible before /var/jb is prepared.
#
# sftp-server is installed too, as a convenience rather than a requirement, and is
# handled by OPTIONAL_FILES below so a failure to copy it cannot cost anything else.
# Dropbear implements no SFTP of its own: for a `sftp` subsystem request its
# sessioncommand replaces the command with the SFTPSERVER_PATH compiled into the
# binary, which in this build is the literal /usr/libexec/sftp-server. Stock iOS has
# no such file, and scripts/sshrd.py only puts one inside the ramdisk image, so a
# normally-booted device used to exec a path that does not exist and drop the
# channel. That cost scp as well as sftp, because OpenSSH 9 and later speak SFTP for
# scp by default with no fallback, which is why the normal-boot helpers here transfer
# through `ssh "cat > path"` instead.
#
# The binaries are NOT re-signed. They ship signed with `platform-application` and
# `com.apple.private.security.container-required=false`, and an ldid re-sign would strip
# the restricted entitlement. Loading it relies on the AMFIIsCDHashInTrustCache kernel
# patch, same as everything else we run.

set -u
cd "${0:A:h}"

PKG=ssh.tar.gz
STAGE=${TMPDIR:-/tmp}/dropbear-stage-$$
# ssh's own askpass hook rather than sshpass, which races this dropbear's
# password prompt and intermittently sends the wrong secret. The shim keeps the
# `-p <password> ssh|scp ...` call shape, so the call sites below are unchanged.
# Its header has the measurements.
SSHPASS=${0:A:h}/askpass-sshpass

# ssh takes -p <port>, scp takes -P <port>. Keeping them as separate arrays avoids the
# obvious trap: `-p 2222` inside one array is TWO elements, so trying to rewrite it with a
# string substitution silently does nothing and scp ends up with -p (preserve times) and
# no port at all, connecting to localhost:22.
# Allow the device's ECDSA key and AES-CTR cipher without dropping SSH defaults.
COMMON=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
        -o LogLevel=ERROR -o ConnectTimeout=8
        -o HostKeyAlgorithms=+ecdsa-sha2-nistp521 -o Ciphers=+aes128-ctr)
SSH_OPTS=("${COMMON[@]}" -p 2222)
SCP_OPTS=("${COMMON[@]}" -P 2222)

CHECK_ONLY=0
[[ "${1:-}" == "--check" ]] && CHECK_ONLY=1

# Left = path inside the tarball, right = path on the device. /mnt1 is the System volume.
# Recovery-critical: a transfer failure here stops the installer, because a device
# missing any of these has no login shell and a com.jbboot job launchd cannot start.
FILES=(
  "usr/local/bin/dropbear|/mnt1/usr/local/bin/dropbear"
  "usr/local/bin/dropbearkey|/mnt1/usr/local/bin/dropbearkey"
  "bin/sh|/mnt1/bin/sh"
  "bin/ls|/mnt1/bin/ls"
  "bin/cat|/mnt1/bin/cat"
)

# Convenience, and therefore kept out of FILES and out of every exit status below.
# Without sftp-server a normally-booted device still has ssh, a login shell and
# com.jbboot; it only loses sftp and scp. Making it a sixth fatal transfer would let
# one flaky copy abort the run before the chmod and host-key steps, leaving the
# recovery-critical set installed but non-executable and keyless. Reporting it as a
# check failure would also fail `fw provision --check` on every device provisioned
# before this file existed, and stop the check that follows from running at all.
OPTIONAL_FILES=(
  "usr/libexec/sftp-server|/mnt1/usr/libexec/sftp-server"
)

# type | Data-volume path | key size. Dropbear 2016.74 advertises these three
# server key types, so create every identity named by the launchd job. The
# private keys never leave the phone and are not copied from ssh.tar.gz.
HOST_KEYS=(
  "rsa|/mnt2/dropbear/dropbear_rsa_host_key|2048"
  "ecdsa|/mnt2/dropbear/dropbear_ecdsa_host_key|521"
  "dss|/mnt2/dropbear/dropbear_dss_host_key|1024"
)

# ---------------------------------------------------------------- preflight
[[ -f "$PKG" ]]     || { print -u2 "[!] missing $PKG"; exit 1; }
[[ -x "$SSHPASS" ]] || { print -u2 "[!] missing $SSHPASS"; exit 1; }

# Insurance on a physical link, not a workaround for a known fault: the
# password-prompt race that used to make this look flaky was sshpass, and
# askpass-sshpass fixed it. iproxy over USB can still drop a connection under
# load, so one transport failure is not treated as the device being
# unreachable. 255 is ssh's own transport/auth failure; every other status is
# the remote command's result and must be passed through untouched, because
# callers use this for boolean tests.
sshdev() {
    # Not named `status`: zsh reserves that as a read-only alias for $?.
    local -i attempt rc
    for attempt in 1 2 3 4; do
        # SSHRD's shell has umask 0000; see sh_dev in sshrd_provision.sh.
        "$SSHPASS" -p alpine ssh "${SSH_OPTS[@]}" root@localhost "umask 022;" "$@"
        rc=$?
        (( rc == 255 )) || return $rc
        sleep 1
    done
    return 255
}

# Same reasoning. scp has no status that means "the file legitimately
# did not copy", so retrying any failure is safe.
scpdev() {
    local -i attempt
    for attempt in 1 2 3 4; do
        "$SSHPASS" -p alpine scp "${SCP_OPTS[@]}" "$@" && return 0
        sleep 1
    done
    return 1
}

# A following workflow phase may need the same local port immediately. Merely
# sending SIGTERM leaves a small window where the old forward still accepts a
# connection and then vanishes underneath it, so reap it before returning.
stop_owned_iproxy() {
    kill "$IPROXY_PID" 2>/dev/null || true
    wait "$IPROXY_PID" 2>/dev/null || true
}

if ! sshdev true 2>/dev/null; then
    command -v iproxy >/dev/null || { print -u2 "[!] iproxy not installed (brew install libimobiledevice)"; exit 1; }
    iproxy 2222:22 >/dev/null 2>&1 &
    IPROXY_PID=$!
    trap stop_owned_iproxy EXIT
    sleep 2
fi

sshdev true 2>/dev/null || { print -u2 "[!] no SSH on port 2222. Is the device booted into SSHRD?"; exit 1; }

# Refuse to run against a normally-booted device. /mnt1 only exists under SSHRD, and this
# check is upstream's own (COMMANDS.md section 3).
WHERE=$(sshdev "/sbin/mount | grep -q 'md0 on /' && echo SSHRD || echo NORMAL" 2>/dev/null)
if [[ "$WHERE" != "SSHRD" ]]; then
    print -u2 "[!] device reports '${WHERE:-unknown}', not SSHRD."
    print -u2 "    Refusing: /mnt1 only exists on the ramdisk, so this would write nothing useful."
    exit 1
fi
print "[*] device is in SSHRD"

mount_volume() {
    local dev="$1" mnt="$2" opts="" suffix=""
    if (( CHECK_ONLY )); then
        opts="-o rdonly "
        suffix=" (read-only)"
    fi
    sshdev "/sbin/mount | grep -q ' on $mnt ' || /sbin/mount_apfs ${opts}$dev $mnt" >/dev/null 2>&1
    sshdev "/sbin/mount | grep -q ' on $mnt '" || { print -u2 "[!] $mnt not mounted"; exit 1; }
    print "[*] $mnt mounted${suffix}"
}

mount_volume /dev/disk1s1 /mnt1
mount_volume /dev/disk1s2 /mnt2

# ---------------------------------------------------------------- stage
mkdir -p "$STAGE" || exit 1
tar xzf "$PKG" -C "$STAGE" || { print -u2 "[!] extract failed"; exit 1; }
print "[*] extracted $PKG -> $STAGE"

# Both sets, including the optional one: a member missing from a digest-pinned
# archive means the local resource is wrong, which is not a device condition and
# must not be silently skipped.
for e in "${FILES[@]}" "${OPTIONAL_FILES[@]}"; do
    src="${e%%|*}"
    [[ -f "$STAGE/$src" ]] || { print -u2 "[!] not in the tarball: $src"; exit 1; }
done

# report <label> compares on-device size against the staged source
report() {
    local src="$1" dst="$2" want got line perm
    want=$(stat -f %z "$STAGE/$src")
    line=$(sshdev "ls -l '$dst' 2>/dev/null")
    got=$(print -r -- "$line" | awk '{print $5}')
    perm=$(print -r -- "$line" | awk '{print $1}')
    if [[ -z "$got" ]];           then printf "  ABSENT    %-56s want %s\n" "$dst" "$want"; return 1
    elif [[ "$got" == "$want" ]]; then printf "  OK        %-56s %s bytes  %s\n" "$dst" "$got" "$perm"; return 0
    else                               printf "  MISMATCH  %-56s have %s, want %s\n" "$dst" "$got" "$want"; return 1
    fi
}

# Report a host key without printing any key material. A non-empty file with
# mode 0600 is enough to prove that Dropbear can read a private identity while
# keeping it inaccessible to normal users.
report_key() {
    local key_file="$1" line size perm
    line=$(sshdev "ls -l '$key_file' 2>/dev/null")
    size=$(print -r -- "$line" | awk '{print $5}')
    perm=$(print -r -- "$line" | awk '{print $1}')
    if [[ -n "$size" && "$size" != "0" && "$perm" == "-rw-------" ]]; then
        printf "  OK        %-56s %s bytes  %s\n" "$key_file" "$size" "$perm"
        return 0
    fi
    printf "  MISMATCH  %-56s have %s bytes, %s\n" "$key_file" "${size:-0}" "${perm:-absent}"
    return 1
}

# A check must report the device exactly as it is. In particular, do not make
# an absent installation look partially present by creating its directories.
if (( CHECK_ONLY )); then
    print "\n[*] --check\n"
    check_failed=0
    for e in "${FILES[@]}"; do
        report "${e%%|*}" "${e#*|}" || check_failed=1
    done
    key_dir=$(sshdev "ls -ld /mnt2/dropbear 2>/dev/null" | awk '{print $1}')
    if [[ "$key_dir" == "drwx------" ]]; then
        printf "  OK        %-56s %s\n" "/mnt2/dropbear" "$key_dir"
    else
        printf "  MISMATCH  %-56s have %s, want drwx------\n" "/mnt2/dropbear" "${key_dir:-absent}"
        check_failed=1
    fi
    for e in "${HOST_KEYS[@]}"; do
        report_key "${${e#*|}%%|*}" || check_failed=1
    done
    # Reported, never counted. A device provisioned before sftp-server was added
    # is complete for boot, ssh and com.jbboot, so this must not turn a passing
    # check into a failure that also stops sshrd_provision.sh --check from running.
    print "\n  optional (reported only, does not affect the exit status)"
    for e in "${OPTIONAL_FILES[@]}"; do
        report "${e%%|*}" "${e#*|}" || true
    done
    rm -rf "$STAGE"
    (( check_failed == 0 )) || exit 1
    exit 0
fi

# A fresh restore may not have either target directory yet. Creation belongs
# to the install path, after the non-mutating --check exit above.
#
# Do not assume the System volume inherited a writable mount from an earlier
# command. A diagnostic collection deliberately mounts it read-only, and a
# later provisioning retry must repair that state instead of failing inside
# scp with no useful explanation.
sshdev "/sbin/mount -u -o rw /dev/disk1s1 2>/dev/null; \
        /usr/bin/touch /mnt1/.liter8-write-test && \
        /bin/rm -f /mnt1/.liter8-write-test" \
    || { print -u2 "[!] System volume is not writable"; exit 1; }
sshdev "/sbin/mount -u -o rw /dev/disk1s2 2>/dev/null; \
        /usr/bin/touch /mnt2/.liter8-write-test && \
        /bin/rm -f /mnt2/.liter8-write-test" \
    || { print -u2 "[!] Data volume is not writable"; exit 1; }
sshdev "/bin/mkdir -p /mnt1/usr/local/bin /mnt1/bin /mnt1/usr/libexec" \
    || { print -u2 "[!] could not create dropbear target directories"; exit 1; }
sshdev "/bin/mkdir -p /mnt2/dropbear && /bin/chmod 700 /mnt2/dropbear" \
    || { print -u2 "[!] could not create the private host-key directory"; exit 1; }
print "[*] target directories present"

# ---------------------------------------------------------------- install
print ""
for e in "${FILES[@]}"; do
    src="${e%%|*}"; dst="${e##*|}"
    printf "  %-56s " "$dst"
    if scpdev "$STAGE/$src" "root@localhost:$dst" >/dev/null 2>&1; then
        print "sent"
    else
        print "FAILED"
        print -u2 "[!] stopping. Files sent before this point are already in place."
        exit 1
    fi
done

# Sent last and never fatal. A failure here costs sftp and scp on the booted
# device and nothing else, so it must not skip the chmod and host-key steps.
for e in "${OPTIONAL_FILES[@]}"; do
    src="${e%%|*}"; dst="${e##*|}"
    printf "  %-56s " "$dst"
    if scpdev "$STAGE/$src" "root@localhost:$dst" >/dev/null 2>&1; then
        print "sent"
    else
        print "FAILED (optional: sftp and scp will not work, ssh still will)"
    fi
done

# scp does not reliably carry the executable bit here. Try chmod from whichever location
# actually has one: the ramdisk may not, and a System-volume binary may or may not run from
# the ramdisk's dyld cache. Not fatal if none work, so report instead of dying.
CHMOD=$(sshdev 'for c in /bin/chmod /usr/bin/chmod /mnt1/bin/chmod; do [ -x "$c" ] && { echo "$c"; break; }; done' 2>/dev/null)
if [[ -n "$CHMOD" ]]; then
    sshdev "$CHMOD 755 /mnt1/usr/local/bin/dropbear /mnt1/usr/local/bin/dropbearkey \
                        /mnt1/usr/libexec/sftp-server \
                        /mnt1/bin/sh /mnt1/bin/ls /mnt1/bin/cat 2>/dev/null" >/dev/null 2>&1
    print "\n[*] permissions set using $CHMOD"
else
    print "\n[!] no chmod found on the device; check the mode column below and fix by hand"
fi

# ---------------------------------------------------------------- host identity
# Generate keys after installing dropbearkey and before the normal boot. A
# zero-byte remnant is removed explicitly because dropbearkey refuses to
# overwrite an existing path. Existing non-empty keys are preserved so the
# device's SSH identity stays stable across repeated provisioning runs.
print "\n[*] preparing unique normal-boot Dropbear host keys"
for e in "${HOST_KEYS[@]}"; do
    type="${e%%|*}"
    rest="${e#*|}"
    key_file="${rest%%|*}"
    bits="${e##*|}"

    if sshdev "[ -s '$key_file' ]" 2>/dev/null; then
        printf "  %-56s preserved\n" "$key_file"
        continue
    fi

    # This is one exact, validated path under /mnt2/dropbear, never a glob.
    sshdev "/bin/rm -f '$key_file'; \
            /mnt1/usr/local/bin/dropbearkey -t '$type' -s '$bits' -f '$key_file' \
            >/dev/null 2>&1" \
        || { print -u2 "[!] could not generate the $type host key at $key_file"; exit 1; }
    printf "  %-56s generated (%s %s-bit)\n" "$key_file" "$type" "$bits"
done

if [[ -n "$CHMOD" ]]; then
    # HOST_KEYS contains structured records, so name the validated destinations
    # explicitly instead of attempting a brittle shell transformation.
    sshdev "$CHMOD 600 \
        /mnt2/dropbear/dropbear_rsa_host_key \
        /mnt2/dropbear/dropbear_ecdsa_host_key \
        /mnt2/dropbear/dropbear_dss_host_key" \
        || { print -u2 "[!] could not protect generated host keys"; exit 1; }
fi
sshdev sync >/dev/null 2>&1

# ---------------------------------------------------------------- verify
print "\n[*] verifying on-device\n"
fail=0
for e in "${FILES[@]}"; do report "${e%%|*}" "${e##*|}" || fail=1; done
key_dir=$(sshdev "ls -ld /mnt2/dropbear 2>/dev/null" | awk '{print $1}')
if [[ "$key_dir" == "drwx------" ]]; then
    printf "  OK        %-56s %s\n" "/mnt2/dropbear" "$key_dir"
else
    printf "  MISMATCH  %-56s have %s, want drwx------\n" "/mnt2/dropbear" "${key_dir:-absent}"
    fail=1
fi
for e in "${HOST_KEYS[@]}"; do
    report_key "${${e#*|}%%|*}" || fail=1
done
# Same reasoning as the --check block: reported, not counted.
print "\n  optional (reported only, does not affect the exit status)"
for e in "${OPTIONAL_FILES[@]}"; do
    report "${e%%|*}" "${e##*|}" || true
done

print ""
if (( fail )); then
    print -u2 "[!] one or more files did not land."
    exit 1
fi
print "[+] dropbear installed and verified."
print ""
print "    This only installs the binaries. Nothing in ssh.tar.gz is a LaunchDaemon, so"
print "    dropbear is started by the com.dropbear job that patch_launchd_cache.py adds"
print "    to the signed cache; fetch_payloads.sh builds it and sshrd_provision.sh"
print "    deploys it. See README.md steps 7 and 8."
print ""
print "    Staging dir left at: $STAGE"
