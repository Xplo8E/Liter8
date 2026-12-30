# Shared SSH access to a device booted into SSHRD. Sourced, never run.
#
# Used by install_dropbear.sh and install_bootstrap.sh, each after its
# `cd "${0:A:h}"`. Set SSHRD_CONNECT_TIMEOUT (seconds) before sourcing: the two
# installers use different values. Normal-boot scripts use normal_boot_ssh.zsh.
#
# The caller owns the EXIT trap that stops IPROXY_PID, and must install it at
# top level. zsh fires an EXIT trap set inside a function when that function
# returns, so a trap set in connect_sshrd would kill the forward at once.

# ssh's own askpass hook rather than sshpass, which races this dropbear's
# password prompt and intermittently sends the wrong secret. The shim keeps the
# `-p <password> ssh|scp ...` call shape, so the call sites are unchanged.
# Its header has the measurements.
SSHPASS=${0:A:h}/askpass-sshpass

# ssh takes -p <port>, scp takes -P <port>. Keeping them as separate arrays avoids the
# obvious trap: `-p 2222` inside one array is TWO elements, so trying to rewrite it with a
# string substitution silently does nothing and scp ends up with -p (preserve times) and
# no port at all, connecting to localhost:22.
# Allow the device's ECDSA key and AES-CTR cipher without dropping SSH defaults.
COMMON=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
        -o LogLevel=ERROR -o ConnectTimeout=$SSHRD_CONNECT_TIMEOUT
        -o HostKeyAlgorithms=+ecdsa-sha2-nistp521 -o Ciphers=+aes128-ctr)
SSH_OPTS=("${COMMON[@]}" -p 2222)
SCP_OPTS=("${COMMON[@]}" -P 2222)

# Empty until connect_sshrd starts a forward, so an inherited value can never
# make the caller's trap kill a process this run does not own.
IPROXY_PID=

# Insurance on a physical link, not a workaround for a known fault: the
# password-prompt race that used to make this look flaky was sshpass, and
# askpass-sshpass fixed it (measured 0 failures in 70 connections, and a full
# bootstrap and provision with no retries). iproxy over USB can still drop a
# connection under load, and restarting provisioning is expensive, so one
# transport failure is not treated as the device being unreachable. 255 is ssh's
# own transport/auth failure; every other status is the remote command's result
# and must be passed through untouched, because callers use this for boolean
# tests.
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

# connect_sshrd <refusal>
#
# Reach the device, starting a temporary iproxy (recorded in IPROXY_PID) when no
# forward is already up, and exit unless it is booted into SSHRD. <refusal> ends
# the message shown for any other mode.
connect_sshrd() {
    local where
    if ! sshdev true 2>/dev/null; then
        command -v iproxy >/dev/null || { print -u2 "[!] iproxy not installed (brew install libimobiledevice)"; exit 1; }
        iproxy 2222:22 >/dev/null 2>&1 &
        IPROXY_PID=$!
        sleep 2
    fi

    sshdev true 2>/dev/null || { print -u2 "[!] no SSH on port 2222. Is the device booted into SSHRD?"; exit 1; }

    where=$(sshdev "/sbin/mount | grep -q 'md0 on /' && echo SSHRD || echo NORMAL" 2>/dev/null)
    if [[ "$where" != "SSHRD" ]]; then
        print -u2 "[!] device reports '${where:-unknown}', not SSHRD.$1"
        exit 1
    fi
    print "[*] device is in SSHRD"
}
