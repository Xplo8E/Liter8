# Semi-tethered userspace reboot runbook

> [!CAUTION]
> **OPERATOR-ONLY — no agent runs these commands.** Every action below touches a
> live phone or triggers a userspace reboot. Under `AGENTS.md`, no agent may
> execute `fw provision`, `fw finalize`, `fw userspace-reboot`, `fw boot`,
> `l8reboot`, or any device SSH/USB transport without explicit operator direction
> for the exact device, build, work directory, and action.

This is a **runbook, not a run record**. The semi-tethered userspace-reboot
path (`l8reboot` and `liter8 fw userspace-reboot`) is **hardware-unverified**
until an operator runs it on a real device. A **full reboot** still requires
the Mac and RP2350 (`fw boot` from pwn DFU).

Never record ECIDs, APNonces, serial numbers, APTickets/SHSH blobs, pairing
records, or device credentials in logs or run reports.

## Operator commands (in order)

Assumes an already-provisioned, finalized iPhone 11 (`iPhone12,1`, `n104ap`)
booted into Liter8 iOS (with the relevant `--work-dir <work>` set or `WORK_DIR`
exported):

1. **Provision & finalize verification:**

   - *(If checking or upgrading from **SSHRD** first)* Mount the host rootfs
     via `fw prepare-rootfs` (or pass `--rootfs <dir>`, in which case omit
     `fw unmount-rootfs`), verify System `/usr/local/bin/l8reboot` and its
     pinned SHA-256 `/private/var/root/.liter8/l8reboot.sha256` (if upgrading
     an older provisioned device that lacks `l8reboot`, run `fw provision`
     before `--check`), unmount, and boot normally into iOS via `fw boot`:

     ```sh
     .build/release/liter8 fw prepare-rootfs
     .build/release/liter8 fw provision --check
     .build/release/liter8 fw unmount-rootfs
     # Then enter pwn DFU and run: .build/release/liter8 fw boot
     ```

   - *(Once booted normally into iOS)* Over USB/`iproxy` SSH (refuses SSHRD),
     verify `/var/jb/usr/bin/l8reboot` and the finalized bootstrap (or run
     `fw finalize` first if `/var/jb/usr/bin/l8reboot` is not yet installed):

     ```sh
     .build/release/liter8 fw finalize --check
     ```

2. **Host-side readiness check & userspace reboot over SSH:**

   Run over normal-boot SSH (auto-starts `iproxy 2222:22` if `localhost:2222`
   is not already forwarded; refuses SSHRD):

   ```sh
   .build/release/liter8 fw userspace-reboot --check
   .build/release/liter8 fw userspace-reboot
   ```

   `--check` verifies `/usr/local/bin/l8reboot` against
   `/private/var/root/.liter8/l8reboot.sha256`, checks `/var/jb/usr/bin/l8reboot`,
   and confirms `/usr/local/bin/l8reboot status` reports `JAILBROKEN`. Without
   `--check`, it records the pre-reboot `=== jbboot start ===` count in
   `/var/mobile/jbboot.log`, invokes `/usr/local/bin/l8reboot`, polls Dropbear
   SSH every 5s (up to 600s), and verifies `l8reboot status`, incremented
   `jbboot.log` start count, `pfwatch` running, and `/var/jb/.lhook_autoenable`
   state.

3. **Device-only route (no Mac attached):**

   Open a terminal app on the device (for example, NewTerm), optionally check
   kernel state first, then run the rootless wrapper as root:

   ```sh
   /var/jb/usr/bin/l8reboot status
   sudo /var/jb/usr/bin/l8reboot
   ```

4. **Any-computer SSH route (no RP2350 / no provisioning Mac):**

   With `iproxy 2222:22` (or USB/Wi-Fi Dropbear access from any machine), SSH
   to Dropbear as `root` and run the System helper directly:

   ```sh
   /usr/local/bin/l8reboot status
   /usr/local/bin/l8reboot
   ```

## What still needs the Mac + RP2350

A userspace reboot only restarts PID 1 (`/sbin/launchd`) and userspace processes
while keeping XNU, permissive TXM, loaded trustcaches, and kernel personas in
RAM. The Mac + RP2350 (`fw boot` from pwn DFU) is still required for:

- **Full cold reboot** (hardware button restart, Settings shutdown, `reboot(2)`).
- **Power-off or battery drain** (power loss clears volatile kernel/TXM state).
- **Kernel panic or watchdog reset** (resets SoC through SecureROM/LLB/iBoot).
- **Forced DFU, recovery mode, or iOS restore / software update.**
- **Recovery from a hung userspace reboot.** In E07
  ([`docs/aks-research/E07-passcode-milestone-recon.md:171-173`](../aks-research/E07-passcode-milestone-recon.md#L171-L173)),
  running `launchctl reboot userspace` left the device with a black screen and
  dead USB until recovered from pwn DFU via `fw boot`.

## Hardware-unverified

Every item below has host build, unit, CLI, or mocked-SSH coverage only and is
**unverified on hardware**. Each carries the smallest discriminating on-device
test.

1. **`reboot3(RB2_USERREBOOT)` acceptance on iOS 27 `launchd` for an ad-hoc System binary.**
   `/usr/local/bin/l8reboot` is ad-hoc signed with
   `com.apple.private.xpc.launchd.userspace-reboot` and
   `platform-application`. It is unverified whether iOS 27 `launchd` accepts
   `reboot3(0x2000000000000000ULL)` from an ad-hoc System helper, and whether
   `platform-application` is required or rejected.
   *Smallest test:* On a normally-booted, finalized device over SSH, run
   `/usr/local/bin/l8reboot`. Observe whether it returns an error (`reboot3
   failed (rc=..., errno=...)`, e.g. `EPERM`) or tears down userspace and drops
   the SSH connection. If rejected with `EPERM`, rebuild once without
   `platform-application` in `device/reboot/l8reboot.entitlements` (and
   temporarily drop the `platform-application` check in
   `device/reboot/build.sh`), re-provision from SSHRD, and retest to isolate
   whether `platform-application` caused the rejection.

2. **`com.jbboot` launchd-cache job re-running after PID 1 re-exec.**
   It is unverified whether `launchd` reloads `/System/Library/xpc/launchd.plist`
   and runs `com.jbboot` (`/bin/sh /usr/local/bin/jbboot.sh`) again on userspace
   reboot, appending `=== jbboot start ===` to `/var/mobile/jbboot.log`.
   *Smallest test:* Compare `grep -c '^=== jbboot start ===$' /var/mobile/jbboot.log`
   before and after `l8reboot` (`fw userspace-reboot` checks this automatically).
   An unchanged count proves `com.jbboot` did not re-run.

3. **`lhook` injection re-establishing safely after `.lhook_enabled` unlink + `l8boot` 20s SpringBoard settle.**
   Because `kern.bootsessionuuid` does not change across a userspace reboot,
   `l8reboot` unlinks `/var/jb/.lhook_enabled` before calling `reboot3()` so
   `lhook` stays inactive during early PID 1 re-exec, expecting `l8boot` to wait
   20s after SpringBoard starts before re-enabling injection and respringing
   once when `/var/jb/.lhook_autoenable` exists.
   *Smallest test:* Test once with `/var/jb/.lhook_autoenable` moved aside and
   confirm `l8reboot status` reports `lhook_session=off` after userspace reboot;
   then restore `/var/jb/.lhook_autoenable`, repeat `l8reboot`, wait ~20–30s after
   SpringBoard comes up for `l8boot`'s settle timer, and inspect
   `/var/mobile/jbboot.log` (`l8boot: injection enabled for this boot`),
   `l8reboot status` (`lhook_session=on`), and SpringBoard stability to separate
   core `reboot3` behavior from tweak injection.

4. **Dropbear launchd job returning and accepting SSH on port 22 (and `com.jbboot` / `pfwatch` timing).**
   It is unverified whether `com.dropbear` restarts cleanly on port 22 using the
   existing Data host keys, and whether `com.jbboot` / `pfwatch` can still be
   starting when Dropbear first accepts SSH (causing `fw userspace-reboot`'s
   immediate post-SSH `jbboot.log` and `pfwatch` checks to race).
   *Smallest test:* Run `liter8 fw userspace-reboot` (or reconnect via
   `iproxy 2222:22` immediately after `l8reboot`) and inspect `ps aux` for
   `dropbear` and `pfwatch` plus `/var/mobile/jbboot.log`. If Dropbear accepts
   SSH before `com.jbboot` execs `pfwatch`, `fw userspace-reboot` will fail on
   the immediate check while a check a few seconds later passes.

5. **Kernel persona 99 surviving userspace reboot and `personaalloc` tolerating pre-existing persona 99 inside `jbboot.sh`.**
   Kernel personas live in XNU outside `usrctl(0)` resets, so persona 99 is
   expected to already exist when `jbboot.sh` invokes `/usr/local/bin/personaalloc`.
   It is unverified on hardware that `kpersona_alloc` returning `EEXIST` leaves
   `personaalloc` still emitting `YES: id=99` so `jbboot.sh` records
   `persona 99 created` rather than `persona 99 FAILED`.
   *Smallest test:* After userspace reboot, read the new `jbboot.sh` block in
   `/var/mobile/jbboot.log` for `persona 99 created`, run `/usr/local/bin/personaalloc`
   directly to confirm `YES: id=99`, and perform a Sileo root-spawn action.

6. **Provisioned userland shims remaining healthy when the kernel is NOT fresh.**
   `/usr/lib/l8pair.dylib`, `/usr/lib/l8wifi.dylib` (where active instead of
   retired by `.liter8-keychain`), `/usr/lib/l8coreauth.dylib`,
   `/usr/lib/l8remotepairing.dylib`, `/usr/local/bin/sbextissue`,
   `/usr/local/bin/pfwatch`, and `/usr/local/bin/ddiwatch` have only been tested
   after cold `fw boot` runs, not after PID 1 re-exec on an already-used kernel
   (for example, with pre-existing lock files under `/private/var/tmp/` or
   prior daemon state).
   *Smallest test:* After userspace reboot, verify `pfwatch` and `ddiwatch` are
   running in `ps aux`, check `/var/mobile/jbboot.log` (`icon read token ready`),
   `/var/mobile/pfwatch.log`, and `/var/mobile/ddiwatch.log`, confirm Wi-Fi
   association and Sileo/TrollStore Lite icons survive, and verify host USB
   lockdown / RemoteXPC (`devicectl device info processes`) still works.

7. **SpringBoard / Setup not re-running first-boot behavior, and display/USB staying alive (unlike E07).**
   E07 observed a black screen and dead USB after `launchctl reboot userspace`.
   It is unverified on iOS 27 `n104ap` whether display wake, touchscreen input,
   USB enumeration, and Setup bypass all succeed cleanly after `reboot3(RB2_USERREBOOT)`.
   *Smallest test:* Run `l8reboot` while watching the device screen and host USB
   bus (`idevice_id -l` / `ioreg -p IOUSB`); confirm USB re-enumerates and the
   display reaches the home/lock screen (not Setup) within ~2–5 minutes. If it
   stays black and USB-dead past 5 minutes, force pwn DFU and recover with
   `fw boot`.

8. **Sealed System launchd cache verification (`e1a88838...` / per-build `launchdCacheSHA256` hash guard) remaining undisturbed.**
   It is unverified whether a userspace reboot alters or invalidates anything
   under `/System/Library/xpc/launchd.plist`, its pristine `.orig` backup, or
   `launchd.plist.sig`. Note that `fw provision --check` checks the live patched
   `/mnt1/System/Library/xpc/launchd.plist` (`launchd cache`, daemon count
   `LAUNCHD_CACHE_DAEMONS + 3`, and injected jobs) while `.orig` vs
   `LAUNCHD_CACHE_SHA` (per build in `Sources/Liter8Core/Firmware/IPSWManifest.swift`,
   such as `e1a88838…` on `22H390` or the target `n104ap` profile's pinned
   `launchdCacheSHA256`) and `.sig` are only checked by `sshrd_provision.sh`'s
   mutating `cache` step.
   *Smallest test:* After a userspace reboot, boot SSHRD via `fw boot-rd`, run
   `fw prepare-rootfs`, and run `liter8 fw provision --check` (then
   `fw unmount-rootfs`) to confirm `launchd cache` still reports the exact
   daemon count and injected jobs. In the same read-only SSHRD session, read
   back `/mnt1/System/Library/xpc/launchd.plist.orig` and
   `/mnt1/System/Library/xpc/launchd.plist.sig` and verify with `shasum -a 256`
   on the host that `.orig` still matches the target profile's
   `launchdCacheSHA256` in `IPSWManifest.swift` and `.sig` is intact.

9. **Stock-boot behavior after a full cold reboot with Liter8 provisioning on disk.**
   Whether a device carrying Liter8's System/Preboot/Data modifications
   (`l8reboot`, `lhook`, patched `launchd.plist`, etc.) boots cleanly into
   stock iOS after a full cold reboot (power-off / battery drain) — or fails to
   boot until recovered via `fw boot` from pwn DFU — is unverified.
   *Smallest test:* From a working provisioned device, trigger one deliberate
   full cold reboot without the Mac/RP2350 attached, wait ~5 minutes, and
   record whether the phone reaches the stock iOS lock/home screen or hangs
   until recovered from pwn DFU with `fw boot`.

## After a run

Record what happened in a new run log under `docs/runs/` modeled on
[`IOS_27_BETA4_IPHONE11.md`](IOS_27_BETA4_IPHONE11.md): exact commands, elapsed
times, observed device/USB/display behavior, and an **Observed** note for each
of the 9 items above — without committing ECIDs, nonces, serials, tickets,
pairing records, or credentials. Keep design rationale linked in
[`2026-12-17-untethered-design.md`](../superpowers/specs/2026-12-17-untethered-design.md)
and [`UNTETHERED_USERSPACE_REBOOT.md`](../research/UNTETHERED_USERSPACE_REBOOT.md).
