# 24C101 normal-mode fresh `sepi` loads

Goal: distinguish a stale/missing Preboot `sepi` from a SEP ROM failure on
the n104ap iPhone 11. This is an exact-build research probe, not a native
SEP fix. The signed firmware, tickets, Serialis segments, and device
identifiers stay in ignored `.ios2731/sep-research/normal-ram-sepi-24C101/`.

## Host guards and ABI

`normal_ram_sepi_probe.py --bake-check` passed a saved-ticket 20-member
repack/readback check. Its exact 24C101 DeviceTree edit changes only the
four-byte `/chosen/sepfw-load-at-boot` value from 1 to 0; `ipsw dtree
--json` confirmed both values. The exact `seputil` boot-task branch skips
automatic firmware loading when the flag is zero. This leaves the first
stock selector-6 `seputil --load <path>` call available later in the same
boot. The device's actual manager state before that call was not read.

The first diagnostic (`--boot`) signed all normal boot IMG4s and the exact
24C101 `sepi` to the live AP and SEP nonces, verified both again after iBEC
and before `bootx`, and uploaded a separately baked ramdisk containing
`sepi`. Normal iOS and SSH came up with `-v debug=0x2014e
launchd_unsecure_cache=1 wdt=-1 serial=3`, `/dev/disk1s1 on /`,
`/chosen/sepfw-load-at-boot = 0`, and `Skipping SEP firmware load`.
No `/dev/md*` device or secondary ramdisk mount appeared. Some port logs
nevertheless said `isBootedFromRamDisk(): YES`; because the ramdisk upload
could affect mode state, this first boot is not the clean comparison.

The operator approved one Data-backed file. `load_normal_sepi.zsh` copied
the freshly signed 6,990,509-byte IMG4 to
`/private/var/run/liter8-sepi-fresh-24c101.img4`, checked its SHA-256
`d0086d38a0fd1f450e9a1cae73bd9d8997a784052ac76dc18dd5ec2abf918d64`
on the phone, and invoked stock `/usr/libexec/seputil --load` once. SSH
printed `load-start` and disconnected without `load-return`. The existing
A22 terminal receive trap fired before the original mode-4 store:
`BRK #0xA22`, X0=`0x00ff00ff`, X8=`0xff`. This is the ROM-panic-mode
entry word in the inspected AppleSEPManager route; the terminal trap
prevented collection of the panic buffer. The 10,113-byte private
`normal-fresh-state/serialis.manual-load.raw` has SHA-256
`ff5f1acc2eaa1bfdeb600e957d4cb9d03a4ce431907b73605b987482790bc014`.
There is no IMG4 ACK, alive log, or `0xfd` before the deliberate trap.

The second diagnostic (`--boot-clean`) used the device-tested endpoint-poll
kernel without A22/A23 traps and did **not** upload a ramdisk. Host guard
compared the clean `Kernelcache.im4p` SHA-256
`02a40b0e738e0cc0aba89b18b7866047805d87e9ae19b6110c700a95e8bd612b`
with the A22/A23 IM4P: they differ in exactly 14 bytes at the two trap
sites. The same four-byte DeviceTree flag edit skipped automatic loading.
The full 19-member normal chain and `sepi` were signed to both current
nonces and checked before `bootx`. The previous `/private/var/run` file
was absent on this boot. The corrected helper copied the new IMG4 to the
same path, verified its phone-side hash, confirmed normal root and no
`rd=md0`, then invoked stock `seputil --load` exactly once. An initial
helper attempt stopped at its stale-file guard before copying or loading;
the correction allows the path to be absent after reboot.

The second SSH call also printed `load-start`, disconnected, and never
printed `load-return`. The 11,667-byte private
`normal-clean-kernel-state/serialis.manual-load.raw`, SHA-256
`4f565637613c9aaf5e6b432dea0f65af17e81b733371e3740f7e7664b55f2a1b`,
contains a full `SEP ROM boot panic` at `SEPROMPanicBuffer.cpp:71`.
[`decode_rom_panic.py`](../sshrd-direct-sepi/decode_rom_panic.py), guarded
to that hash, decoded status **`0xe5`** and ROM return offsets
`0x67c0, 0xa154, 0x67c0, 0xa154, 0x6db4, 0x3b80` from `0x240000000`.
Those are identical to the earlier fresh-ticket SSHRD restore-mode panic.
No `SEP accepted IMG4`, `SEP/OS is alive`, or `0xfd` appeared before it.
The direct evidence establishes a pre-SEPOS ROM failure in this **normal
root, fresh-ticket manual-load** path. The B1 ROM's `0xe5` site is a
platform/config predicate, not a demonstrated nonce comparison; see the
[ROM branch note](../sshrd-direct-sepi/README.md).

The original saved-ticket boot with `/chosen/sepfw-load-at-boot = 1`
reached an IMG4 ACK and then lacked alive/`0xfd`. These manual tests change
both the auto-load flag and load timing, so the identical `0xe5` result
does **not** yet prove that original post-ACK silence has this cause. The
next fix must address the ROM predicate or show the corresponding path in
the original automatic boot. Blindly suppressing the AP panic would not
make SEPOS execute.

Host-only mistakes were kept visible. The first DeviceTree preflight
mistook the IM4P FourCC for `dtre`; its actual tag at the checked offset
is `rdtr`, and the corrected preflight passed before any boot. The first
read-only SSH inventory tried `/usr/sbin/sysctl` and `/usr/bin/id`, absent
on this device; the corrected helper uses the installed bootstrap PATH.
The second load helper's stale-file guard returned before any load, then
was corrected as described above.

After the operator's pwnDFU transition, the unchanged 19-member
`.ios2731/Ramdisk` control boot reached `backboardd` and `lockdownd`.
The 184,540-byte private
`normal-clean-kernel-state/control-after-e5.serialis.snapshot.raw` has
SHA-256 `4b14867a24c024611bf9403684afe473b2371e4bf3bd3876eec64dff9b0b2a19`,
one `SEP accepted IMG4`, and no `panic(` marker in that snapshot. No
erase or Preboot write occurred. The approved named Data file was absent
after the first reboot. An operator-approved SSH check after the final
control boot also found it absent; `cleanup_normal.zsh` made no write.
