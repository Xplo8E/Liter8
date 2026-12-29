# Direct `sepi` load from the 24C101 SSH ramdisk

Goal: give the exact 24C101 `sepi` IMG4 a live-nonce ticket and invoke the
stock `seputil --load` path from the SSH ramdisk before SEPOS advertises
itself. This is a direct discriminator for SEPOS alive and `0xfd`, not a
normal-boot fix.

## Established host path

- The exact restore ramdisk contains `/usr/libexec/seputil`, SHA-256
  `c48486343ab1cce24a46aff081b7da97b9f180ff16d275210d840bd1543c15ee`,
  with the AppleSEPUserClient entitlement. Its `--load <file>` option reads
  the named file and invokes `IOConnectCallMethod` selector 6. The normal
  `init_data_protection` task uses that same selector. `--restore` selects 7,
  so it is not the comparison to run.
- Ramdisk launchd retains the embedded `data-protection` boot-task definition,
  but its restore-mode gate skips tasks without `PerformInRestore`. The task
  lacks that flag; SSHRD iBSS sets `rd=md0`, which selects restore mode.
  The ramdisk has no `/usr/libexec/init_data_protection` file. Thus automatic
  normal-mode SEP loading is skipped before SSH.
- Clean kernel `AppleSEPManager::setFirmwareBytes` at raw
  `0x21a2a00..0x21a2a0c` requires a null manager+`0xe0` firmware pointer
  and manager+`0xdc` state 2. Normal control boot has already loaded firmware
  and reached state 5, so an SSH retry there cannot test a fresh image.
  State 2 at SSHRD login is inferred from the launch gate and still needs
  runtime confirmation.

## Isolated base and direct boot

`build_base.py --preflight` checks the exact five input component hashes,
saved ticket, active 19-member control, disk space, and unused private output
path. It does not call sudo or touch the device. `--build` invokes Liter8's
existing restore artifact and SSH payload builders in
`.ios2731/sep-research/sshrd-direct-sepi-24C101/`, preserving the active
`.ios2731/Ramdisk/` control. The builder's host sudo was operator-approved
and ran once. The isolated base has 18 verified members, manifest SHA-256
`49c9d28010b44bbb08ed305129bb71b478d8036aa052e405456bea3aee5d269b`.

The SSHRD root is read-only and `/mnt2` is persistent Data. Therefore
`direct_sepi.py` embeds the fresh-signed `sepi.img4` at
`/liter8-sep-firmware.img4` in a private copy of the APFS ramdisk, rather
than transferring it into the phone's Data volume. It signs iBEC after the
iBSS nonce query, re-mints the ticket if either nonce changes after iBEC,
signs all unsent chain members and `sepi` with the live ticket, repacks the
ramdisk, verifies the file through a read-only host mount, and checks the
repacked DMG and IMG4 round trips. The saved-ticket `--bake-check` passed.
The first bake attempt incorrectly tried to expand a fixed-size raw APFS
image (`hdiutil` status 22); inspection showed 35 MiB already free. The
second attempt's redundant sudo install waited for credentials. The final
host bake used the writable owner mapping and passed without another sudo.

## Device result and limit

One operator-directed fresh-ticket SSHRD boot ran. The full 18-member set
and exact `sepi` were signed to both live nonces, which remained stable
after iBEC and before `bootx`. The diagnostic manifest SHA-256 is
`6756443c5879150f9eec43c0a89e4aecfa2273b5b17b252905502ee1c46348a1`.
SSHRD reached SSH. The initial load guard used `/usr/bin/grep`, absent on
this ramdisk, and stopped before `seputil`. The corrected same-boot command
printed `load-start` but no `load-return`; SSH closed and a kernel panic
reported `SEP ROM boot panic` in `kernel_task`. Its 7,543-byte private
Serialis segment is `fresh-sepi-state/serialis.load-retry.raw`, SHA-256
`57b5ebf487a68fe4831073e7f43667db00718cc080f472e88d3120220a37936a`.
It contains no `SEP/OS is alive` or `0xfd`. The SSH helper originally
retried on disconnect, so its final status 92 reflects a later attempt;
the helper is corrected to make the non-idempotent load only once. The
panic follows the first `load-start`, which proves the remote shell reached
the invocation line; the exact number of attempts before the panic is not
independently recorded. No `load-return` was observed. The post-run one-shot SSH helper
passed host syntax inspection; that correction has not been device-run.

The panic stack's AppleSEPManager receive branch has manager state 4 and
calls its ROM-panic-buffer handler at clean restore-kernel raw `0x219a7a0`;
that calls `0x21afbcc`, which reaches the formatter at `0x21c292c` and
the `SEPROMPanicBuffer.cpp:71` panic. The earlier notes reported both
branch targets incorrectly (`0x219e7a0` and `0x21c692c`); the exact
`BL` instruction bytes at `0x21a1cb0` and `0x21afc70` resolve to the
corrected addresses. The ROM panic is a direct failure in this
restore-mode, freshly signed load, before the expected alive and
Discovery messages. Its counter reached the expected ROM-panic-buffer
word count, proving SEP-origin messages reached the AP in this boot.

## Decoded ROM panic and bounded cause

`decode_rom_panic.py` decodes this exact private Serialis segment using
the [public T8030 panic format and key](https://github.com/Cryptiiiic/SEPROMPanicDecrypt)
and checks the expected input SHA-256 and decoded shape. It reports status
`0xe5` and ROM return offsets `0x67c0, 0xa154, 0x67c0, 0xa154, 0x6db4,
0x3b80` from base `0x240000000`. A wrong-key check fails the shape guard;
XOR round trip reproduces the ciphertext. The private panic bytes remain
outside Git.

The [public Cebu ROM collection](https://securerom.fun/) supplied
`AppleSEPROM-Cebu-B1` (86,016 bytes, SHA-256
`e3b11f624e3382a203c1f781b889b407554668936c86b0e2d41d229976317a1b`)
and `AppleSEPROM-Cebu-A0` (262,144 bytes, SHA-256
`5ffcfb56f365994cf43b2da27a62b83cc71d4ad10893d9896599b64203f0d312`).
Both remain private host inputs. **Revision inference:** B1 has a `BL` at
`0xa150` returning to the decoded `0xa154`, while A0 has no call there.
The B1 mapping fits the other decoded returns; no phone ROM dump was taken.

In B1, `0x67b4` sets `W0=0xe5` and `0x67bc` calls the nonreturning ROM
panic writer `0x5088`, producing decoded LR `0x67c0`. `0x6770` reaches
this branch when `W23` is nonzero. `W23` comes from the platform/config
checks at `0x6138..6154`: cached MMIO-derived flags via `0x7c6c` and
`0x7d48`, or the inverse of `0x8020`. The latter checks a mode latch
set through ROM mailbox opcode 9 and a further hardware predicate. The
panic does **not** identify which check had which runtime value.

The same path first calls the ROM IMG4 parser at `0x60f0`. Its output
byte `SP+0x120` starts zero; the nonzero arm would call `0x924c` and
bypass the `0xe5` site on success. The observed `0xe5` instead implies
the zero-output arm (`0x6448..644c`, `0x6620..6624`, `0x66e0`) and
nonzero `W23`. That byte is copied from an optional parsed IMG4 field
at `0x892c..8938`; its exact meaning and why it was zero here are not
proved. In particular, `0xe5` is **not** an established ticket or nonce
verification error. This is a direct cause for the SSHRD restore-mode ROM
panic, not yet the cause of the earlier normal-mode post-ACK silence.
The normal-mode saved-ticket run reached Booter's
IMG4 ACK but emitted no ROM-panic log, and its exact runtime `sepi`/nonce
pair was not recorded.

The sibling XS fork's documented success is a different A12 d331pap
profile on 22H390. Its normal path wraps stock `rsep`, sends it through
`rsepfirmware`, and reads existing Preboot `sepi`; its `boot-sep` plan
and `normal-sep` DeviceTree differ from this restore-mode manual load.
No tracked XS serial trace proving alive or `0xfd` was found. That
reported XS result cannot assign a cause to this A13 ROM panic.
Although both normal `boot-sep` plans stub `sepPanicCheck`, the direct
state-4 ROM-panic receive branch observed here remains present in the
normal image; that stub alone is not an established masking mechanism.

After the operator returned the phone to pwnDFU, the unchanged 19-member
`.ios2731/Ramdisk` control boot reached `backboardd` and `lockdownd`
without panic. Its 249,519-byte private Serialis segment is
`fresh-sepi-state/control-after-panic.serialis.snapshot.raw`, SHA-256
`1295083dcbdc29aae46b5e0f306670306aeba2ab602cdf138426b2818f22d701`.
No device Preboot write or erase was part of this run. The phone is back on
the verified normal-boot control.
