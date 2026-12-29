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

## Slot-2 attempt and correction

Host disassembly of `seputil` showed `--slot <id>` and a selector-6 fourth
scalar. An initial interpretation that automatic loading defaults to slot
2 was wrong: the exact automatic **no-patches IM4R** arm sets `0xff`;
`snid` or fallback 2 is used only when patches are present. The fresh and
saved `sepi` IMG4s inspected here have no IM4R. The manual default also
remains `0xff` when `IODeviceTree:/arm-io/sep/iop-sep-nub/Sandcat` is
absent; the checked DeviceTrees have `Lynx` and `xART` there, not
`Sandcat`. This is host evidence for the same scalar in the two paths,
not a runtime scalar capture.
The restore SSHRD DeviceTree also lacks `Sandcat`. The exact shared
selector-6 helper builds four scalars `[IMG4 byte length, 0, 0, slot]`;
manual default and original automatic no-IM4R loading both infer slot
`0xff`. Their remaining material differences are signed IMG4/ticket
bytes, time and boot state, and iBoot/SEP mode. None is singled out by
the `0xe5` panic alone.

The operator authorized one `--slot 2` discriminator. A third clean
normal-root, no-extra-ramdisk, fresh-ticket boot reached SSH; the fresh
`sepi` was copied to the same named Data path and its SHA-256
`aa3e8917f5fb92e7996c784db9be065b5eb154cb5a9a5ade7d877efb2796b3e7`
verified on the phone.
The stock command returned 22 with `seputil: unrecognized option
\`--slot\'`, before any firmware load. Its private 76,399-byte
`normal-slot2-state/serialis.manual-load.raw` has SHA-256
`15d97f7e68db8b48d790690f02c53af729ee442cad1166b3b5838e96e94f47e8`;
it contains no SEP ROM panic. A read-only SSH copy of the normal iOS
`/usr/libexec/seputil` matched the restore ramdisk binary byte-for-byte
(SHA-256 `c48486343ab1cce24a46aff081b7da97b9f180ff16d275210d840bd1543c15ee`).
The first hypothesis that the two environments used different `seputil`
binaries was therefore also wrong. Static code contains the option, but
the active device parser rejected it; the runtime gate is still being
traced. **No slot-2 firmware load occurred**, so this run says nothing
about whether slot 2 changes `0xe5`.

The host control wrapper then exited 1 because its zsh variable name
`status` is read-only, *after* Liter8's recorded `bootx` completion. The
device result was checked separately from Serialis: the later
241,909-byte control segment, SHA-256
`889a00266711bc0ca9e66c9aef9f9ea669aeaf5fe8a315a5a75516a420e72a4c`,
contains `backboardd`, `lockdownd`, one `SEP accepted IMG4`, and no
panic. The exact named Data file was absent after this reboot. The
control host wrapper error is not a device boot failure.

Further host instruction tracing shows that the kernel's SEP incoming
opcode-`0x0e` handler itself reads `/chosen/sepfw-load-at-boot` at
unslid `0xfffffff0091a23d0..23d8`. Its `CBZ W22` at
`0xfffffff0091a243c` selects a separate flag-0 response arm. Thus the
manual tests did more than skip the userspace auto load: they also changed
a kernel ROM-protocol response *if opcode `0x0e` arrived*. Whether this
branch fired in these boots and whether it caused `0xe5` remain unproved.
The restore SSHRD DeviceTree in the earlier `0xe5` run had this flag set
to **1**, so the flag-0 kernel branch is not necessary for `0xe5`.

`build_flag1_response.py --prepare` host-verified that possible diagnostic
kernel: clean raw SHA-256
`c6fe5d7b540b482106a97ead9b50d68c4bc4296d2c69afdea2fbccc7cde9d8eb`,
raw `0x219e43c` preimage `b6 10 00 34` (`CBZ W22,flag0`), replacement
`1f 20 03 d5` (`NOP`), and repacked IM4P SHA-256
`458a2ef6e7c139bb7aa52b14ec21a2205c38b966d7d926758e4bd6b743c6d46e`.
It changes no other raw byte and round-trips. **It is unbooted and
deprioritized**: opcode `0x0e` was not captured in the failing run, and
three further guards on the fallthrough can still choose the flag-0 arm.
An unchanged `0xe5` result would therefore be ambiguous; the restore
flag-1 `0xe5` already weakens this branch as a remedy. The more direct
original-path test is a fresh-signed `sepi` delivered to property-1
automatic loading in the *same* nonce-bound boot. Its safe carrier is
still being researched.

A proposed stock `seputil --rom status` check on the control boot was
cancelled before execution. Exact kernel selector 3 sends an active
mailbox RPC and waits for Booter's cached response; it is not an
independent SEPOS execution or Discovery measurement. It could perturb
the working control without resolving the original post-ACK gap.

## Original property-1 IMG4 ACK boundary

Focused Cebu B1 ROM tracing resolved what the original automatic boot's
`SEP accepted IMG4` log actually proves. ROM `0x68bc` calls `0x9e94`,
which emits `0xff/0x6a` through `0x9a04`; this is the Booter ACK. ROM
then calls `0x11e8` at `0x68f0`, descriptor/MMIO setup `0x6bb8` at
`0x6968`, and image/page-table setup `0x3438` at `0x6b68`.
`0x3438` reaches `0x388c` and low-level handoff `0x2c68` later.
**Therefore the ACK precedes SEPOS handoff.** It cannot establish that
those calls completed or SEPOS executed.

The bounded post-ACK `0x11e8` body checks cache/control MMIO and has
ROM panic codes `0xdf` and `0xe7`; `0x6bb8 -> 0xa668` configures MMIO,
waits, and has panic codes `0x22` and `0x3b`. These bodies do not visibly
compare an IM4M or SEP nonce after the ACK. On its first non-reentrant
entry, ROM's panic writer sends `0x00ff00ff` before its buffer; a
reentrant entry or stalled mailbox send need not produce that AP-visible
header. The original A22/A23 boot did not hit that trap. This excludes
an *observed* transported ROM-panic header there,
but not a silent MMIO wait, an unreported later failure, or SEPOS startup
failure. A stale ticket remains unproved as the cause. The next useful
probe must measure post-ACK ROM progress or SEP execution directly.
