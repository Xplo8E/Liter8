#!/bin/zsh
# One same-boot 24C101 normal-mode stock seputil load from an operator-approved Data file.
cd "${0:A:h}/../../.." || exit 1
source device/normal_boot_ssh.zsh
DEST=/private/var/run/liter8-sepi-fresh-24c101.img4
STATE=.ios2731/sep-research/normal-ram-sepi-24C101/normal-fresh-state
MODE=${1:-first}
[[ "$MODE" == first || "$MODE" == --clean || "$MODE" == --slot2 ]] || exit 68
if [[ "$MODE" != first ]]; then
    if [[ "$MODE" == --slot2 ]]; then
        STATE=.ios2731/sep-research/normal-ram-sepi-24C101/normal-slot2-state
        OLD_SHA=d2e62ceadae067cb4584183d810397e62f42dda5a8c7444942ce87416864eb04
    else
        STATE=.ios2731/sep-research/normal-ram-sepi-24C101/normal-clean-kernel-state
        OLD_SHA=d0086d38a0fd1f450e9a1cae73bd9d8997a784052ac76dc18dd5ec2abf918d64
    fi
    SEPI=($STATE/{pre,post}/sepi.img4(N))
    [[ $#SEPI -eq 1 ]] || exit 69
    SEPI=$SEPI[1]
else
    SEPI=$STATE/pre/sepi.img4
fi
SERIAL="$HOME/Library/Application Support/Serialis/Sessions/2026-12-27_17-03-35/capture.raw"
[[ -f "$SEPI" && -f "$SERIAL" && -d "$STATE" ]] || exit 70
[[ ! -e "$STATE/seputil-normal-ssh.raw" ]] || exit 71
trap '[[ -z "$IPROXY_PID" ]] || kill "$IPROXY_PID" 2>/dev/null' EXIT
connect_normal_boot
BOOTARGS=$(sh_dev 'export PATH=/var/jb/usr/sbin:/usr/sbin:/bin; sysctl -n kern.bootargs' | tr -d '\r') || exit 72
ROOTMOUNT=$(sh_dev '/sbin/mount' | head -n 1 | tr -d '\r') || exit 73
[[ "$BOOTARGS" != *rd=md0* && "$ROOTMOUNT" == *' on / (apfs, sealed,'* ]] || exit 74
WANT=$(shasum -a 256 "$SEPI" | awk '{print $1}')
if [[ "$MODE" != first ]]; then
    if sh_dev "test -e $DEST"; then
        PREVIOUS=$(sh_dev "export PATH=/var/jb/usr/bin:/usr/bin:/bin; sha256sum $DEST" | awk '{print $1}' | tr -d '\r') || exit 75
        [[ "$PREVIOUS" == "$OLD_SHA" ]] || exit 75
        sh_dev "umask 077; cat > $DEST" < "$SEPI" || exit 76
    else
        sh_dev "umask 077; set -C; cat > $DEST" < "$SEPI" || exit 76
    fi
else
    sh_dev "test ! -e $DEST" || exit 75
    sh_dev "umask 077; set -C; cat > $DEST" < "$SEPI" || exit 76
fi
GOT=$(sh_dev "export PATH=/var/jb/usr/bin:/usr/bin:/bin; sha256sum $DEST" | awk '{print $1}' | tr -d '\r') || exit 77
[[ "$GOT" == "$WANT" ]] || exit 78
print "normal root, fresh sepi staged and hash verified"
START=$(wc -c < "$SERIAL" | tr -d ' ')
if [[ "$MODE" == --slot2 ]]; then
    sh_dev 'printf "load-start\n"; /usr/libexec/seputil --slot 2 --load /private/var/run/liter8-sepi-fresh-24c101.img4; rc=$?; printf "load-return %d\n" "$rc"; exit "$rc"' > "$STATE/seputil-normal-ssh.raw" 2>&1
else
    sh_dev 'printf "load-start\n"; /usr/libexec/seputil --load /private/var/run/liter8-sepi-fresh-24c101.img4; rc=$?; printf "load-return %d\n" "$rc"; exit "$rc"' > "$STATE/seputil-normal-ssh.raw" 2>&1
fi
STATUS=$?
sleep 10
tail -c +$((START + 1)) "$SERIAL" > "$STATE/serialis.manual-load.raw"
print "one seputil SSH call exited $STATUS; Serialis segment $STATE/serialis.manual-load.raw"
for marker in 'load-start' 'load-return'; do
    print "$marker: $(grep -c "$marker" "$STATE/seputil-normal-ssh.raw")"
done
exit 0
