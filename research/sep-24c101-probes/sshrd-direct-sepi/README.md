# Direct `sepi` load from the 24C101 SSH ramdisk

Goal: give the exact 24C101 `sepi` IMG4 a live-nonce ticket and invoke the
stock `seputil --load` path from a RAM-backed file before SEP's first firmware
load. This is a direct discriminator for SEPOS alive and `0xfd`, not a normal
boot fix. The phone has not run this experiment.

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

## Isolated base builder

`build_base.py --preflight` checks the exact five input component hashes,
saved ticket, active 19-member control, disk space, and unused private output
path. It does not call sudo or touch the device. `--build` invokes Liter8's
existing restore artifact and SSH payload builders in
`.ios2731/sep-research/sshrd-direct-sepi-24C101/`, preserving the active
`.ios2731/Ramdisk/` control. The builder uses host sudo to preserve root
ownership inside the APFS image; its temporary directory is confined to the
private output path. Do not run `--build` before the operator approves that
first host sudo action.

The device phase still needs a separately preflighted script. It must bind
the `sepi` ticket to the same boot's post-iBEC AP and SEP nonces, verify they
stay stable through upload, keep signed boot artifacts in the isolated set,
and stage `sepi.img4` only in SSHRD RAM. It must capture Serialis directly
from the log file and record `seputil` return, `SEP accepted IMG4`, SEPOS
alive, and `0xfd`. No device Preboot write or erase is part of this test.
