#!/bin/zsh
# Read the exact normally booted seputil to an ignored host research path.
cd "${0:A:h}/../../.." || exit 1
source device/normal_boot_ssh.zsh
DEST=.ios2731/sep-research/normal-ram-sepi-24C101/normal-slot2-state/normal-seputil.readback
[[ ! -e "$DEST" ]] || exit 70
trap '[[ -z "$IPROXY_PID" ]] || kill "$IPROXY_PID" 2>/dev/null' EXIT
connect_normal_boot
sh_dev 'cat /usr/libexec/seputil' > "$DEST" || exit 71
print 'normal seputil copied read-only to private host research path'
