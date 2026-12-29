#!/bin/zsh
# Operator-approved cleanup of the one named Data-backed diagnostic image.
cd "${0:A:h}/../../.." || exit 1
source device/normal_boot_ssh.zsh
DEST=/private/var/run/liter8-sepi-fresh-24c101.img4
EXPECTED=d2e62ceadae067cb4584183d810397e62f42dda5a8c7444942ce87416864eb04
trap '[[ -z "$IPROXY_PID" ]] || kill "$IPROXY_PID" 2>/dev/null' EXIT
connect_normal_boot
BOOTARGS=$(sh_dev 'export PATH=/var/jb/usr/sbin:/usr/sbin:/bin; sysctl -n kern.bootargs' | tr -d '\r') || exit 70
[[ "$BOOTARGS" != *rd=md0* ]] || exit 71
if ! sh_dev "test -e $DEST"; then
    print 'diagnostic Data file already absent'
    exit 0
fi
GOT=$(sh_dev "export PATH=/var/jb/usr/bin:/usr/bin:/bin; sha256sum $DEST" | awk '{print $1}' | tr -d '\r') || exit 72
[[ "$GOT" == "$EXPECTED" ]] || exit 73
sh_dev "export PATH=/var/jb/usr/bin:/usr/bin:/bin; rm -f $DEST && test ! -e $DEST" || exit 74
print 'removed exact diagnostic Data file'
