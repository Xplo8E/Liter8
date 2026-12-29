#!/bin/zsh
# Read-only same-boot gate before a normal-mode sepi load.
cd "${0:A:h}/../../.." || exit 1
source device/normal_boot_ssh.zsh
trap '[[ -z "$IPROXY_PID" ]] || kill "$IPROXY_PID" 2>/dev/null' EXIT
connect_normal_boot
sh_dev 'export PATH=/var/jb/usr/bin:/var/jb/bin:/var/jb/usr/sbin:/var/jb/sbin:/usr/bin:/bin:/usr/sbin:/sbin; command -v sysctl; sysctl -n kern.bootargs; /sbin/mount; command -v ls; ls -ld /dev/md* /mnt* /Volumes/* 2>/dev/null; echo inventory-done'
