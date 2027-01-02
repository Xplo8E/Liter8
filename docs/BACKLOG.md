# Liter8 backlog

## Device and runtime issues

- [ ] Restore passcode functionality.
- [ ] Fix cellular functionality.
- [x] Fix USB lockdown pairing on the iPhone 11 `24A446` SEP-less profile.
- [x] Fix same-boot RemoteXPC pairing and reconnect on the iPhone 11 `24A446` SEP-less profile.
- [x] Fix QuickTime/Valeria capture after USB re-enumeration.
- [ ] Restore MobileBackup2 persona state.
- [x] Automate DeveloperDiskImage job registration on the iPhone 11 `24A446` profile.
- [ ] Validate the normal Xcode/debugserver/LLDB lifecycle on-device.
- [ ] Fix Apple services.
- [ ] Update the existing tweak-injection path for the current Liter8 runtime.
- [ ] Add an on-device launcher app icon for `l8reboot` (explicit non-goal of the current semi-tethered userspace-reboot implementation; currently triggered via `sudo /var/jb/usr/bin/l8reboot` from a terminal app or via `liter8 fw userspace-reboot` over SSH; see [the userspace reboot runbook](runs/UNTETHERED_RUNBOOK.md)).

## P1: Make `fw get-boot` and `fw get-rd` incremental

Both commands currently rebuild every artifact even when the IPSW, APTicket, patch plans and bundled payloads are unchanged. This makes normal boot and SSHRD iteration unnecessarily slow.

Before optimizing, add per-stage elapsed-time logging so the actual cost is visible. Then investigate:

- cache extracted IM4P payloads by source-file hash;
- reuse patched and signed artifacts only when the source, selected firmware profile, patch plan, boot arguments, APTicket and Liter8 version all match;
- build independent firmware IMG4 artifacts concurrently;
- avoid repeating the common iBSS/iBEC base patch work while preserving the iBSS-only n104 display patch;
- cache the expensive SSHRD DMG construction using the restore ramdisk and SSH payload hashes as inputs.

Cached output must still pass the existing payload, IMG4 and `liter8-boot.json` hash verification. A cache mismatch or incomplete entry must fall back to a clean rebuild, never a partially reused boot set.

Acceptance criteria:

- the first run remains a fully verified clean build;
- an unchanged second run clearly reports cache hits and is substantially faster;
- changing any patch input, boot argument, ticket or payload invalidates only the affected artifacts;
- `fw boot` and `fw boot-rd` continue rejecting stale or mode-mismatched sets.
