#!/bin/zsh
# One read-only SSHRD invocation of stock seputil. The image is baked into md0.
cd "${0:A:h}/../../.." || exit 1
SSHRD_CONNECT_TIMEOUT=8
source device/sshrd_ssh.zsh
trap 'if [[ -n "$IPROXY_PID" ]]; then kill "$IPROXY_PID" 2>/dev/null; fi' EXIT
connect_sshrd 'The diagnostic requires the isolated SSHRD boot.'
# The load can panic the phone. Do not use sshdev's transport retry for this
# non-idempotent action: a dropped SSH connection must remain one invocation.
"$SSHPASS" -p alpine ssh "${SSH_OPTS[@]}" root@localhost 'umask 022; /sbin/mount | grep -q "md0 on /" || exit 91; test -r /liter8-sep-firmware.img4 || exit 92; printf "load-start\n"; /usr/libexec/seputil --load /liter8-sep-firmware.img4; rc=$?; printf "load-return %d\n" "$rc"; exit "$rc"'
exit $?
