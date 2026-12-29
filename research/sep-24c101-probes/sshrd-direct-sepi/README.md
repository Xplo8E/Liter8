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
calls its ROM-panic-buffer handler at clean restore-kernel raw `0x219e7a0`;
that calls `0x21afbcc`, which reaches the formatter at `0x21c692c` and
the `SEPROMPanicBuffer.cpp:71` panic. The ROM panic is a direct failure
in this restore-mode, freshly signed load, before the expected alive and
Discovery messages. Its counter reached the expected ROM-panic-buffer
word count, proving SEP-origin messages reached the AP in this boot.
It does **not** prove that the earlier normal-mode
saved-ticket boot failed for the same reason: that run reached Booter's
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
