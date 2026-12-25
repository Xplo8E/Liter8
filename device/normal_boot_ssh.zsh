# Shared SSH access to a NORMALLY BOOTED device. Sourced, never run.
#
# Used by finalize.sh, setup_shell.sh and setup_debugger.sh, each after its
# `cd "${0:A:h}"`. The SSHRD installers use sshrd_ssh.zsh instead: their
# timeouts, retries and mode check are different.
#
# The caller owns the EXIT trap that stops IPROXY_PID, and must install it at
# top level. zsh fires an EXIT trap set inside a function when that function
# returns, so a trap set in connect_normal_boot would kill the forward at once.

# Allow the device's ECDSA key and AES-CTR cipher without dropping SSH defaults.
SSHOPT=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
        -o LogLevel=ERROR -o ConnectTimeout=25
        -o HostKeyAlgorithms=+ecdsa-sha2-nistp521 -o Ciphers=+aes128-ctr
        -p "${LITER8_SSH_PORT:-2222}")
DEV="root@${LITER8_SSH_HOST:-localhost}"
PW=alpine
# ssh's own askpass hook rather than sshpass, which races this dropbear's
# password prompt and intermittently sends the wrong secret. The shim keeps the
# `-p <password> ssh|scp ...` call shape, so the call sites are unchanged.
# Its header has the measurements.
SSHPASS=${0:A:h}/askpass-sshpass

# Remote PATH. The System volume ships about five commands, so anything beyond
# the shell builtins has to come from the bootstrap.
RPATH='export PATH=/var/jb/usr/bin:/var/jb/bin:/var/jb/usr/sbin:/var/jb/sbin:/usr/bin:/bin:/usr/sbin:/sbin'

# Empty until connect_normal_boot starts a forward, so an inherited value can
# never make the caller's trap kill a process this run does not own.
IPROXY_PID=

# Progress lines. die also ends the calling script.
say()  { printf '\n\033[1m==> %s\033[0m\n' "$1" }
ok()   { printf '    [+] %s\n' "$1" }
skip() { printf '    [=] %s\n' "$1" }
die()  { printf '    [!] %s\n' "$1"; exit 1 }

# sh_dev <command...>: run a command on the device.
sh_dev() { "$SSHPASS" -p "$PW" ssh "${SSHOPT[@]}" "$DEV" "$@" }
# put <local file> <remote path>: copy a file over ssh stdin.
put()    { "$SSHPASS" -p "$PW" ssh "${SSHOPT[@]}" "$DEV" "cat > $2" < "$1" }

# Reuse an operator-owned forward when one exists. Otherwise start a temporary
# iproxy and record it in IPROXY_PID for the caller's EXIT trap.
connect_normal_boot() {
    if sh_dev 'exit 0' >/dev/null 2>&1; then
        return 0
    fi
    [[ "$DEV" == root@localhost && "${LITER8_SSH_PORT:-2222}" == 2222 ]] \
        || die "cannot reach $DEV on port ${LITER8_SSH_PORT:-2222}"
    command -v iproxy >/dev/null 2>&1 || die "iproxy not found (brew install libimobiledevice)"
    # Older iproxy 2222 22 syntax fails with the installed version; use 2222:22.
    iproxy 2222:22 >/dev/null 2>&1 &
    IPROXY_PID=$!
    sleep 2
}
