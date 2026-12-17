# Semi-tethered userspace reboot runbook — iPhone XS Max (`iPhone11,6` / `d331pap`, iOS 18.7.12 `22H390`)

> [!CAUTION]
> **OPERATOR-ONLY — no agent runs these commands.** Every action below touches a
> live phone, erases it, or triggers a userspace reboot. Under
> [`AGENTS.md`](../../AGENTS.md), no agent may execute `fw restore-cfw`,
> `fw boot`, `fw boot-rd`, `fw bootstrap`, `fw prepare-rootfs`, `fw provision`,
> `fw finalize`, `fw setup-*`, `fw userspace-reboot`, `l8reboot`, `idevicerestore`,
> or any device USB/SSH transport without explicit operator direction for the
> exact device, build, work directory, action, and expected data loss.

This is a **runbook, not a run record**. The maintainer reports the `d331pap` /
`22H390` restore, normal boot and reboot (including `--with-sep`) as hardware-tested
on `main`, but no device-run record exists under `docs/runs/` yet, and the
semi-tethered userspace-reboot path (`l8reboot`, `liter8 fw userspace-reboot`,
`l8rebootui.dylib`, and `pfwatch` reboot-watch) has had no hardware run, so
nothing here is claimed as observed. [`IOS_27_BETA4_IPHONE11.md`](IOS_27_BETA4_IPHONE11.md) is
the form a completed run record takes, and
[`IPHONE11_6_22H390_RUNBOOK.md`](IPHONE11_6_22H390_RUNBOOK.md) is the base
`22H390` device runbook.

Never record ECIDs, APNonces, serial numbers, APTickets/SHSH blobs, pairing
records, or device credentials in logs or run reports.

Target: **iPhone XS Max (`iPhone11,6`, device class `d331pap`, board `0x1A`)**,
chip `0x8020` (T8020 / A12), **iOS 18.7.12 (`22H390`)**, kernel
`xnu-11417.140.69.706.66~1/RELEASE_ARM64_T8020` (A12 PPL-only, **no
TXM/SPTM**), iBoot `11881.140.96.700.4` (`11881.140.96`). Profile
`iphone11,6-d331pap-22H390` is `.experimental` in `DeviceWorkflowRegistry`, so
`--board d331pap --experimental` is required on every `fw` command. (`iPhone11,4`
/ `d331ap`, board `0x0A`, shares the IPSW, kernelcache, and rootfs, and uses
`--board d331ap --experimental` with its own separate `<work>` directory.)

## Preconditions

- macOS 14+, Swift 6, `make setup` and `make release` complete;
  `.build/release/liter8 preflight` clean (host tools: `7zz`, `idevicerestore`,
  `irecovery`, `usbliter8ctl`, `ipsw`, `aea`, `ldid`, `hdiutil`, plus `iproxy`
  from `libimobiledevice` for SSH steps).
- `iPhone11,2,iPhone11,4,iPhone11,6_18.7.12_22H390_Restore.ipsw`
  (8,848,398,345 B) present locally.
- A **pwned DFU** device on the RP2350 `usbliter8` tethered transport for
  `restore-cfw`, `boot-rd`, and `boot`.
- An open signing window (`gs.apple.com` reachable) for the erase restore (and
  for `boot-rd`, plus `fw boot --fresh-ticket` if minting per-boot tickets):
  `apticket.im4m` comes from the erase restore.
- **One work directory per board.** `prepare_cfw` refuses a CFW built for
  another profile id, so `d331pap` and `d331ap` never share `<work>`. The
  extraction tree may be shared (one directory name, one marker), the CFW may
  not.

`--board d331pap --experimental` is required on every `fw` step: `22H390` is a
multi-board IPSW and `iphone11,6-d331pap-22H390` is `.experimental`, which
refuses any device action without both flags.

## The 16 steps (and semi-tethered userspace reboot)

Follow the exact 16-step sequence from
[`IPHONE11_6_22H390_RUNBOOK.md`](IPHONE11_6_22H390_RUNBOOK.md), with the
userspace-reboot steps placed right after Step 15 (`fw finalize`). Wall-clock
figures are estimates from `n104ap` runs on comparable hardware and measured
input sizes, not measurements on `d331pap`.

| # | command | needs | irreversible? | wall clock |
| --- | --- | --- | --- | --- |
| 1 | `.build/release/liter8 preflight` | — | no | <1 min |
| 2 | `.build/release/liter8 fw prepare --file <ipsw> --work-dir <work> --board d331pap --experimental` | 17 GB free; no network, no sudo | no (idempotent: verifies, then exits when `.extract-complete` is present) | 15–40 min |
| 3 | `.build/release/liter8 fw make-cfw --work-dir <work> --board d331pap --experimental [--serial]` | ~10 GB extra; mounts the restore ramdisk via `hdiutil` (no sudo) | no | 10–25 min |
| 4 | `.build/release/liter8 fw verify-cfw --work-dir <work> --board d331pap --experimental` | — | no | 1–5 min |
| 5 | `.build/release/liter8 fw restore-cfw --work-dir <work> --board d331pap --experimental [--idevicerestore <path>]` | **network** (loopback TSS proxy → `https://gs.apple.com/TSS/controller?action=2`); pwned DFU; produces `apticket.im4m` | **YES — ERASE. Wipes the phone.** Do not detach the cable: `InterruptibleProcess` kills a stray `idevicerestore` on interrupt, and an aborted restore must not continue unattended | 15–30 min |
| 6 | `.build/release/liter8 fw capture-ticket --work-dir <work> --board d331pap --experimental` | the restore debug log | no | <1 min |
| 7 | `.build/release/liter8 fw get-rd --work-dir <work> --board d331pap --experimental [--sshrd-payload <ssh.tar.gz>] [--serial]` | no APTicket and no network: publishes patched, unsigned containers and `fw boot-rd` mints the ticket | no (replaces `<work>/Ramdisk` atomically, keeps `.Ramdisk.previous`) | 5–15 min |
| 8 | `.build/release/liter8 fw boot-rd --work-dir <work> --board d331pap --experimental [--irecovery <path>]` | `usbliter8ctl` + `irecovery` on PATH; pwned DFU; **network** (loopback TSS proxy → `https://gs.apple.com/TSS/controller?action=2`) for the ticket it mints for the nonce the device presents, and a second ticket when iBEC presents a new nonce; consumes `liter8-boot.json` mode `restore` | no, but **this is the first point a wrong artifact reaches the phone** | 5–15 min |
| 9 | `.build/release/liter8 fw bootstrap --work-dir <work> --board d331pap --experimental --check` (report only), then the same command **without** `--check` to install | live SSHRD | no, but the mutating form writes the 103 MB Procursus rootless bootstrap into `/var/jb` (`/mnt2/jb` from SSHRD): 6529 entries, 1151 symlinks, 8 setuid binaries, **files only** — `prep_bootstrap.sh` still needs a booted device (step 15) | 5–15 min |
| 10 | `.build/release/liter8 fw prepare-rootfs --work-dir <work> --board d331pap --experimental` | **~8.3 GB free**; `ipsw` + `aea`; network only if the local AEA key table lacks `22H390`; mounts the image and writes `<work>/rootfs/rootfs.json` | no | 20–45 min |
| 11 | `.build/release/liter8 fw provision --work-dir <work> --board d331pap --experimental [--rootfs <dir>]` (optionally `--check` afterwards to verify) | live SSHRD **and** the rootfs mounted by step 10; enforces the four measured guards (launchd `e2323c09…`, cache `e1a88838…`, 628 daemons, 58 Setup controllers); installs System `/usr/local/bin/l8reboot` + pinned `/private/var/root/.liter8/l8reboot.sha256` | no (per-daemon verification, `--check`) | 15–30 min |
| 12 | `.build/release/liter8 fw unmount-rootfs --work-dir <work> --board d331pap --experimental` | — | no | <1 min |
| 13 | `.build/release/liter8 fw get-boot --work-dir <work> --board d331pap --experimental [--serial]` | APTicket (`--ticket` / `apticket.im4m`, or `--fresh-ticket` to mint at boot time); no network when pre-signed; sends `StaticTrustCache` (`normalBootUsesStaticTrustCache: true`) | no (publishes `Ramdisk` atomically) | 5–15 min |
| 14 | `.build/release/liter8 fw boot --work-dir <work> --board d331pap --experimental [--irecovery <path>]` (pass `--fresh-ticket` if step 13 used it) | pwned DFU; `liter8-boot.json` mode `normal` | no, but a bad boot plan can cost another DFU cycle | 5–15 min + ~5 min before calling a black screen a failure |
| 15 | `.build/release/liter8 fw finalize --work-dir <work> --board d331pap --experimental --check` (report only), then the same command **without** `--check` to finish, then `--check` again | booted, normal-boot SSH reachable (refuses SSHRD) | no, but the mutating form runs `prep_bootstrap.sh`, installs `/var/jb/usr/bin/l8reboot`, configures shell/dpkg/`tweaksign`/`.lhook_autoenable`, and runs one-time `uicache -a` (`uicache -a` is guarded to that one run and must never become a per-boot repair) | 5–15 min |

### Semi-tethered userspace reboot (right after Step 15)

Run only after Step 15 (`fw finalize` and `fw finalize --check`) succeeds on a
normally booted `d331pap`:

1. **Host-side readiness check & userspace reboot over normal-boot SSH:**

   Auto-starts `iproxy 2222:22` if `localhost:2222` is not already forwarded;
   refuses SSHRD (`md0 on /`), validates the `iphone11,6-d331pap-22H390`
   profile, verifies `/usr/local/bin/l8reboot` against
   `/private/var/root/.liter8/l8reboot.sha256`, checks `/var/jb/usr/bin/l8reboot`,
   and checks `/usr/local/bin/l8reboot status` (`JAILBROKEN`). Without `--check`,
   it records the pre-reboot `=== jbboot start ===` count in
   `/var/mobile/jbboot.log`, calls `/usr/local/bin/l8reboot` (which unlinks
   `/var/jb/.lhook_enabled` and calls `reboot3(RB2_USERREBOOT)`), polls Dropbear
   SSH every 5s up to 600s, and verifies `l8reboot status`, incremented
   `jbboot.log` start count, `pfwatch` running, and `/var/jb/.lhook_autoenable`
   state:

   ```sh
   .build/release/liter8 fw userspace-reboot --work-dir <work> --board d331pap --experimental --check
   .build/release/liter8 fw userspace-reboot --work-dir <work> --board d331pap --experimental
   ```

2. **Device-only route (no Mac attached):**

   Open an on-device terminal app (for example, NewTerm), check kernel state, and
   run the rootless wrapper as root:

   ```sh
   /var/jb/usr/bin/l8reboot status
   sudo /var/jb/usr/bin/l8reboot
   ```

3. **Any-computer SSH route (no RP2350 / no provisioning Mac):**

   With `iproxy 2222:22` (or USB/Wi-Fi Dropbear access from any machine), SSH
   to Dropbear as `root` and run the System helper directly:

   ```sh
   /usr/local/bin/l8reboot status
   /usr/local/bin/l8reboot
   ```

4. **Reboot from Settings (no Mac, RP2350, or terminal):**

   Requires `lhook` injection to be active for the current boot session (either
   `/var/jb/usr/bin/lhookctl enable` or `/var/jb/.lhook_autoenable` created by
   `fw finalize`, per [`SESSION_GUARD.md`](../../device/launchdhook/SESSION_GUARD.md);
   relaunch Settings if it was already open before enabling). Because
   `l8rebootui.dylib` is a `TweakInject` dylib loaded via `lhook`, the
   **Settings > General > Userspace Reboot** row appears **only while `lhook`
   injection is enabled** (and `Preferences` can write `/private/var/mobile`).

   - Open **Settings > General > Userspace Reboot**, confirm the alert, and wait
     ~1 minute while userspace restarts (`l8rebootui.dylib` → `pfwatch` →
     `/usr/local/bin/l8reboot`; **hardware-unverified**).
   - Independent trigger without UI injection: creating a regular,
     non-group/world-writable file at `/private/var/mobile/.liter8-reboot-request`
     owned by `mobile` or `root` (for example,
     `touch /private/var/mobile/.liter8-reboot-request`, mode `0600`/`0644`)
     also triggers `pfwatch` within ~2 seconds without requiring `Preferences`
     or `lhook` injection.

*(If checking or upgrading an older provisioned device from **SSHRD** first,
run Step 10 `fw prepare-rootfs`, `.build/release/liter8 fw provision --work-dir <work> --board d331pap --experimental --check`
or mutating `fw provision`, Step 12 `fw unmount-rootfs`, then Steps 13–15.)*

| # | command | needs | irreversible? | wall clock |
| --- | --- | --- | --- | --- |
| 16 | optional: `.build/release/liter8 fw setup-shell --work-dir <work> --board d331pap --experimental …`, `.build/release/liter8 fw setup-debugger --work-dir <work> --board d331pap --experimental …` | booted, SSH | no | 2–5 min each |

### Sequence hazard

The high-level order is `prepare → make-cfw → restore-cfw → get-rd → boot-rd →
provision → get-boot → boot → finalize → userspace-reboot`, and **steps 10–12
run from SSHRD, i.e. between 9 and 13.** Running `get-boot` (13) before
`unmount-rootfs` (12) leaves the rootfs mounted while the normal-boot set is
published; running `provision` (11) without a live SSH ramdisk fails or leaves
the phone unchanged; and running `fw userspace-reboot` before `fw finalize` (15)
fails preflight because `/var/jb/usr/bin/l8reboot` is not yet installed. Keep
the numbered order.

### Refused / not applicable on this build

- `fw get-boot --tfp0` → refused: `tfp0 is not supported for firmware profile iphone11,6-d331pap-22H390` (`FirmwareWorkflowRunner`). `boot-tfp0` also refuses with `signature variant unregistered`.
- `--demote-ap` → documented as non-booting research. Leave unset; `FirmwareCommands` writes `"0"` into the child environment so an inherited `LITER8_DEMOTE_AP=1` cannot enable it.
- `--serial` → moves the kernel console to UART and blanks the on-screen verbose log. Both `n104ap` reference runs used it; the on-screen path is unverified here.
- `fw userspace-reboot` → refuses SSHRD (`md0 on /`), refuses un-finalized devices lacking `/var/jb/usr/bin/l8reboot`, and refuses `NOT_JAILBROKEN` (stock) kernels.
- `kernel-boot-jit` → live resolution on `22H390` emits 134 records: `boot-public` (131 records, including `kernel.amfi.launch-constraints.landing` and `kernel.ppl.loaded-trust-cache-result`), `KernelPPLRestrictedEntitlementsResolver` (`kernel.ppl.restricted-entitlements` and `kernel.ppl.task-for-pid-hardened` — 2 records for T8020 PPL without TXM), and `kernel.exception-port.behavior-enforcement` (1 record). Note that `fixtures/22H390/d331pap/kernel-boot-jit-d331pap-22H390.json` still pins the pre-`a536a58` 132-record set (before `KernelPPLRestrictedEntitlementsResolver` was added).

## What still needs the Mac + RP2350

On iPhone XS Max (`d331pap`, A12 T8020, `22H390`), a userspace reboot restarts
PID 1 (`/sbin/launchd`) and all userspace processes while keeping patched XNU
(`xnu-11417.140.69.706.66~1/PATCHED_ARM64_T8020`), A12 PPL patches (T8020 has
**no TXM/SPTM**), loaded trustcaches (`StaticTrustCache`), and kernel personas
in RAM (**UNVERIFIED on `d331pap` / `22H390` hardware; see below**). The Mac +
RP2350 (`fw boot --work-dir <work> --board d331pap --experimental` from pwn DFU)
is still required for:

- **Full cold reboot** (hardware button restart, Settings shutdown, `reboot(2)`).
- **Power-off or battery drain** (power loss clears volatile kernel, PPL, and trustcache state in RAM).
- **Kernel panic or watchdog reset** (resets the SoC through SecureROM/LLB/iBoot).
- **Forced DFU, recovery mode, or iOS restore / software update.**
- **Recovery from a hung userspace reboot.** In E07
  ([`docs/aks-research/E07-passcode-milestone-recon.md:171-173`](../aks-research/E07-passcode-milestone-recon.md#L171-L173)),
  running `launchctl reboot userspace` left the device with a black screen and
  dead USB until recovered from pwn DFU via `fw boot` (**measured on `n104ap` /
  iOS 27; UNVERIFIED on `d331` / `22H390`**).

## Hardware-unverified

Every item below combines the `d331` / `22H390` port behaviors and the
semi-tethered userspace-reboot behaviors. Userspace reboot is **unverified on all
hardware**; the port items are those the `--with-sep` run did not write up as a run
record, so they stand until that record exists. Each
item carries the smallest discriminating on-device test.

1. **First-ever end-to-end `d331pap` (`22H390`) CFW restore, SSHRD provision, and normal boot.**
   The maintainer reports this chain completed on `d331pap` (with `--with-sep`) on
   `main`, but it is not written up as a `docs/runs/` record. Until it is, re-run it
   here and record it, so the userspace-reboot steps below rest on a documented
   boot rather than on a report.
   *Smallest test:* Execute Steps 1–15 with `--work-dir <work> --board d331pap --experimental`
   (adding `--serial` on `make-cfw`/`get-rd`/`get-boot` if UART is connected)
   and record each stage's exit/reachability boundary (`restore-cfw` completion,
   SSHRD SSH login, `fw provision --check` pass, normal-boot Dropbear SSH, and
   `fw finalize --check` pass).

2. **The SEP shim on A12 (`kernel-sep` 29 records, `kernel-sep-silence` 7 records).**
   Both plans were derived on `xnu-11417` and pin 29 / 7 records (`AppleSEPManager::_didTimeout`
   and the PRNG-reseed gate are measured absent on this kernel), but no A12
   device has booted with the shim active.
   *Smallest test:* Boot normally with `boot-jit` (shim enabled) and observe
   whether the SEP watchdog panics within the first 5 minutes; if it panics,
   compare against a boot using a no-SEP-shim / `kernel-diagnostic` kernel. A
   panic present only with the shim isolates the SEP shim from the rest of the
   boot chain.

3. **The valeria `tbz #0` predicate (`IOService::_state = 0x48`) against a live `IOUSBDeviceInterface` user client.**
   `_state = 0x48` was derived by two independent decodes in
   `KernelValeriaResolver.swift`, but the predicate has never been evaluated by
   a real `IOUSBDeviceInterface` client on `d331`.
   *Smallest test:* With the phone booted normally, open the
   `IOUSBDeviceInterface` from a host `libusb` client (or tether test) and
   confirm the class-command callback fires once without returning
   `kIOReturnBusy`; a missing callback with the patch applied implicates the
   predicate/offset.

4. **IM4P compression flag (`preservesIM4PCompression: true`) across the full `d331pap` boot chain.**
   `DeviceWorkflowRegistry` sets `preservesIM4PCompression: true` on
   `iphone11,6-d331pap-22H390` after early `d331pap` hardware attempts showed
   iBoot refusing uncompressed `iBEC` while LZFSE-repacked containers matched
   Apple's structure. However, LZFSE-repacked `Kernelcache`, `DeviceTree`, and
   `RestoreRamdisk` have not completed a full `boot-rd` or normal `boot` cycle
   on `d331pap`.
   *Smallest test:* Run `fw boot-rd` (then `fw boot`) with the current
   `preservesIM4PCompression: true` profile. If iBSS/iBEC rejects a compressed
   patched payload at load (non-rotating NONC before kernel handoff) while
   `im4p info` checks pass, rebuild one test boot set with the flag toggled to
   `false` to isolate iBoot's compression requirement at that stage.

5. **The `22H390` `/sbin/launchd` `--reclaim-metadata` 16-byte slack shape.**
   iOS 18.7.12 `/sbin/launchd` (`e2323c09…`) leaves only 16 bytes of
   load-command slack where `LC_LOAD_WEAK_DYLIB '/usr/lib/lhook'` requires 40,
   so `patch_launchd.py --reclaim-metadata` drops `LC_FUNCTION_STARTS` and
   `LC_DATA_IN_CODE` and `resign_pagehashes.py` updates page 0. It is exercised
   only against a synthetic Mach-O in `Tests/launchd-patch-tests.py` and is the
   top boot-critical risk of the port: a bad shape prevents PID 1 from
   starting.
   *Smallest test:* Run `L18_LAUNCHD=/path/to/22H390/sbin/launchd python3 Tests/launchd-patch-tests.py`
   on the extracted stock `/sbin/launchd` before touching hardware, then
   provision and confirm Dropbear SSH comes up on the first normal boot. If SSH
   does not start, boot SSHRD and restore `/mnt1/sbin/launchd.bak` over
   `/mnt1/sbin/launchd` to test whether PID 1 now launches without `lhook`.

6. **The Summit OLED display-init path.**
   Both `normalIBSSAdditionalPlans` and `restoreIBSSAdditionalPlans` are empty
   (`[]`) because neither `ibss-skip-display-init` nor `ibec-ignore-pinot-failure`
   has a target in iBoot `11881.140.96`. The panel may stay dark even on a
   successful boot.
   *Smallest test:* Wait ~5 minutes after `fw boot` (or `fw boot-rd`) before
   calling failure, then test USB enumeration and Dropbear SSH (`iproxy 2222:22`).
   A dark panel with working SSH isolates a display-handoff gap; a dark panel
   without SSH indicates an earlier boot failure.

7. **Missing `kernel-codesign-invalid` relaxation, and whether ad-hoc signed `/usr/local/bin/l8reboot` executes under A12 PPL + `StaticTrustCache`.**
   `ios18_7_12-22H390-d331` registers `kernel-ppl-trust-cache` and
   `kernel-ppl-restricted-entitlements` (for T8020 PPL without TXM), but no
   `11417` profile registers `kernel-codesign-invalid` (`KernelCodeSigningResolver.swift`),
   so `boot-jit` carries **no** `ppl-allow-invalid`, `vm-fault-cs-bypass`, or
   `vm-map-protect` records: runtime code-page rewriting (e.g. `MSHookFunction`)
   is expected to kill the target process with `CODESIGNING / Invalid page`.
   Separately, `d331pap` normal boot sends `StaticTrustCache`
   (`normalBootUsesStaticTrustCache: true`) and `/usr/local/bin/l8reboot` is
   ad-hoc signed (`flags=0x2(adhoc)`), not in `StaticTrustCache`: it is
   unverified on hardware whether `/usr/local/bin/l8reboot` launches cleanly
   under A12 PPL (`kernel.ppl.loaded-trust-cache-result`) on `22H390`.
   *Smallest test:* After `fw finalize`, first run `/usr/local/bin/l8reboot status`
   over SSH to observe whether an ad-hoc-signed System helper executes cleanly
   without `OS_REASON_EXEC` / `SIGKILL` under PPL + `StaticTrustCache`; second,
   test one `MSHookFunction` instruction rewrite in a trivial process to
   observe whether it survives or is killed with `CODESIGNING / Invalid page`.

8. **`reboot3(RB2_USERREBOOT)` acceptance on iOS 18.7.12 (`22H390`) `launchd` for an ad-hoc System binary.**
   `/usr/local/bin/l8reboot` is ad-hoc signed with
   `com.apple.private.xpc.launchd.userspace-reboot` and
   `platform-application`. It is unverified whether iOS 18.7.12 `launchd`
   (running under A12 PPL with `kernel.ppl.loaded-trust-cache-result` and
   `kernel.ppl.restricted-entitlements`) accepts `reboot3(0x2000000000000000ULL)`
   from an ad-hoc binary, and whether `platform-application` is required or
   rejected.
   *Smallest test:* On a normally booted, finalized `d331pap` over SSH, run
   `/usr/local/bin/l8reboot`. Observe whether it returns `reboot3 failed
   (rc=..., errno=...)` (e.g. `EPERM`) or tears down userspace and drops SSH. If
   rejected with `EPERM`, rebuild once without `platform-application` in
   `device/reboot/l8reboot.entitlements` (temporarily adjusting
   `device/reboot/build.sh`), re-provision from SSHRD, and retest.

9. **`com.jbboot` launchd-cache job re-running after PID 1 re-exec on `22H390`.**
   It is unverified whether iOS 18.7.12 `launchd` reloads
   `/System/Library/xpc/launchd.plist` (under `launchd_unsecure_cache=1`) and
   executes `com.jbboot` (`/bin/sh /usr/local/bin/jbboot.sh`) again on
   userspace reboot, appending `=== jbboot start ===` to `/var/mobile/jbboot.log`.
   *Smallest test:* Compare `grep -c '^=== jbboot start ===$' /var/mobile/jbboot.log`
   before and after `l8reboot` (`fw userspace-reboot` checks this automatically).
   An unchanged count proves `com.jbboot` did not re-run.

10. **`lhook` injection re-establishing safely after `.lhook_enabled` unlink + `l8boot` 20s SpringBoard settle.**
    Because `kern.bootsessionuuid` does not change across a userspace reboot,
    `l8reboot` unlinks `/var/jb/.lhook_enabled` before calling `reboot3()` so
    `lhook` stays inactive during early PID 1 re-exec. It is unverified whether
    the `--reclaim-metadata`-patched `/sbin/launchd` reloads weak-loaded
    `/usr/lib/lhook` cleanly on `POSIX_SPAWN_SETEXEC` and whether `l8boot` waits
    20s after SpringBoard starts before re-enabling injection and respringing
    once when `/var/jb/.lhook_autoenable` exists.
    *Smallest test:* Test once with `/var/jb/.lhook_autoenable` moved aside and
    confirm `l8reboot status` reports `lhook_session=off` after userspace
    reboot; then restore `/var/jb/.lhook_autoenable`, repeat `l8reboot`, wait
    ~20–30s after SpringBoard comes up for `l8boot`'s settle timer, and inspect
    `/var/mobile/jbboot.log` (`l8boot: injection enabled for this boot`),
    `l8reboot status` (`lhook_session=on`), and SpringBoard stability.

11. **Dropbear launchd job returning and accepting SSH on port 22 (and `com.jbboot` / `pfwatch` timing).**
    It is unverified whether `com.dropbear` restarts cleanly on port 22 using the
    existing Data host keys after `22H390` userspace reboot, and whether
    `com.jbboot` / `pfwatch` can still be starting when Dropbear first accepts
    SSH (causing `fw userspace-reboot`'s poll checks to observe a startup race).
    *Smallest test:* Run `liter8 fw userspace-reboot --work-dir <work> --board d331pap --experimental`
    (or reconnect via `iproxy 2222:22` immediately after `l8reboot`) and inspect
    `/bin/ps aux` for `dropbear` and `pfwatch` plus `/var/mobile/jbboot.log`. If
    immediate SSH lacks `pfwatch` while a check seconds later finds it, the
    issue is startup timing.

12. **Kernel persona 99 surviving userspace reboot and `personaalloc` tolerating `EEXIST` inside `jbboot.sh`.**
    Kernel personas live in XNU (`xnu-11417`) outside `usrctl(0)` resets, so
    persona 99 is expected to already exist when `jbboot.sh` invokes
    `/usr/local/bin/personaalloc`. It is unverified on `22H390` that
    `kpersona_alloc` returning `EEXIST` leaves `personaalloc` emitting
    `YES: id=99` so `jbboot.sh` records `persona 99 created` rather than
    `persona 99 FAILED`.
    *Smallest test:* After userspace reboot, inspect the new `jbboot.sh` block
    in `/var/mobile/jbboot.log` for `persona 99 created`, run
    `/usr/local/bin/personaalloc` directly to confirm `YES: id=99`, and perform
    a Sileo root-spawn action.

13. **Provisioned userland shims remaining healthy when the kernel is NOT fresh.**
    `/usr/lib/l8pair.dylib`, `/usr/lib/l8keychain.dylib`, `/usr/lib/l8trustd.dylib`
    (and `/usr/lib/l8wifi.dylib` where active instead of retired by
    `.liter8-keychain`), `/usr/lib/l8coreauth.dylib`,
    `/usr/lib/l8remotepairing.dylib`, `/usr/lib/l8fdr.dylib`,
    `/usr/local/bin/sbextissue`, `/usr/local/bin/pfwatch`, and
    `/usr/local/bin/ddiwatch` have never been verified on `22H390` after cold
    `fw boot`, let alone after PID 1 re-exec on a warm kernel (e.g. with
    pre-existing `/private/var/tmp/` state or prior daemon state).
    *Smallest test:* After userspace reboot, verify `pfwatch` and `ddiwatch` are
    running in `/bin/ps aux`, check `/var/mobile/jbboot.log` (`icon read token
    ready`), `/var/mobile/pfwatch.log`, and `/var/mobile/ddiwatch.log`, confirm
    Wi-Fi/Keychain persistence and Sileo/TrollStore Lite icons survive, and
    verify host USB lockdown / RemoteXPC (`devicectl device info processes`) still
    works.

14. **SpringBoard / Setup not re-running first-boot behavior, and display/USB staying alive (unlike `n104ap` E07).**
    E07 observed a black screen and dead USB on `n104ap` after `launchctl reboot
    userspace`. It is unverified on `d331pap` / `22H390` whether display wake,
    touchscreen input, USB re-enumeration, and Setup bypass all succeed cleanly
    after `reboot3(RB2_USERREBOOT)`.
    *Smallest test:* Run `l8reboot` while watching the screen and host USB bus
    (`idevice_id -l` / `ioreg -p IOUSB`); confirm USB re-enumerates and the
    display reaches the home/lock screen (not Setup) within ~2–5 minutes. If it
    stays black and USB-dead past 5 minutes, force pwn DFU and recover with
    `fw boot --work-dir <work> --board d331pap --experimental`.

15. **Sealed System launchd cache verification (`.orig`, `.sig`, and `e1a88838...` hash guard integrity) remaining undisturbed.**
    It is unverified whether a `22H390` userspace reboot alters or invalidates
    anything under `/System/Library/xpc/launchd.plist`, its pristine `.orig`
    backup, or `launchd.plist.sig`. `fw provision --check` checks the live
    patched `/mnt1/System/Library/xpc/launchd.plist` (`launchd cache`, daemon
    count `628 + 3 = 631`, and injected jobs), while `.orig` vs
    `e1a888384a0f465b033634022eb98de76a735bf268c001a7dc2fd2c7557871ae`
    (`launchdCacheSHA256` for `iphone11,6-d331pap-22H390` in
    `Sources/Liter8Core/Firmware/IPSWManifest.swift`) and `.sig` are only
    checked by `sshrd_provision.sh`'s mutating `cache` step.
    *Smallest test:* After a userspace reboot, rebuild the SSHRD boot set with
    `liter8 fw get-rd --work-dir <work> --board d331pap --experimental` (since
    `Ramdisk/` holds normal-boot artifacts after Step 13), enter pwn DFU and
    boot SSHRD via `liter8 fw boot-rd --work-dir <work> --board d331pap --experimental`,
    run `liter8 fw prepare-rootfs --work-dir <work> --board d331pap --experimental`,
    and run `liter8 fw provision --work-dir <work> --board d331pap --experimental --check`
    (then `liter8 fw unmount-rootfs --work-dir <work> --board d331pap --experimental`)
    to confirm `launchd cache` reports `631 daemons, all jobs present, watchdogd
    mitigated`. In that same read-only SSHRD session, read back
    `/mnt1/System/Library/xpc/launchd.plist.orig` and
    `/mnt1/System/Library/xpc/launchd.plist.sig` and verify with `shasum -a 256`
    on the host that `.orig` still matches `e1a888384a0f465b033634022eb98de76a735bf268c001a7dc2fd2c7557871ae`
    and `.sig` is intact. (Re-run `fw get-boot --work-dir <work> --board d331pap --experimental`
    before the next normal `fw boot`.)

16. **Stock-boot behavior after a full cold reboot with Liter8 provisioning on disk.**
    Whether a `d331pap` / `22H390` device carrying Liter8's System/Preboot/Data
    modifications (`l8reboot`, `--reclaim-metadata`-patched `/sbin/launchd`,
    `lhook`, patched `launchd.plist`, etc.) boots cleanly into stock iOS after a
    full cold reboot (power-off / battery drain) — or fails to boot until
    recovered via `fw boot` from pwn DFU — is unverified.
    *Smallest test:* From a working provisioned `d331pap`, trigger one
    deliberate full cold reboot without the Mac/RP2350 attached, wait ~5
    minutes, and record whether the phone reaches the stock iOS lock/home
    screen or hangs until recovered from pwn DFU with
    `fw boot --work-dir <work> --board d331pap --experimental`.

17. **`l8rebootui.dylib` loading in `Preferences` on `22H390` without `CODESIGNING / Invalid page`, `"Userspace Reboot"` row visibility, and `Preferences` Seatbelt writability to `/private/var/mobile`.**
    `l8rebootui.dylib` (`com.liter8.l8rebootui`, zero entitlements) uses pure
    Objective-C `method_setImplementation` swizzling on `PSGGeneralController`
    rather than code-page rewriting, so it does not touch executable pages
    itself; however, it still loads into `Preferences` via `lhook` + ElleKit
    (`TweakLoader.dylib`) under A12 PPL on `22H390` (where `CODESIGNING /
    Invalid page` kills runtime code-page writes). In addition, `l8_rebootui_init`
    gates row insertion on `access("/private/var/mobile", W_OK | X_OK) == 0`,
    and `l8_write_reboot_request` performs an atomic `mkstemp` + `fchmod(0600)`
    + `rename` to `/private/var/mobile/.liter8-reboot-request`: it is unverified
    on hardware whether `Preferences`'s Seatbelt sandbox on `22H390` permits
    `access("/private/var/mobile", W_OK | X_OK)` and that atomic file write.
    *Smallest test:* First confirm with `/var/jb/usr/bin/lhookctl status`
    reporting `disabled for this boot` (relaunching Settings if needed) that
    **Settings > General** shows no `"Userspace Reboot"` row. Then enable
    `lhook` injection (`lhookctl enable`, or wait ~20–30 s after boot with
    `/var/jb/.lhook_autoenable`), stream device logs with
    `tools/logdev --info --debug`, force-close and reopen **Settings > General**,
    and check `/bin/ps aux` and crash logs for `Preferences` staying alive with
    no `CODESIGNING / Invalid page` kill. Inspect `oslog` for
    `l8rebootui: hooked PSGGeneralController spec=1 select=1 btn=1` versus
    `l8rebootui: request parent directory is not writable; hooks not installed`
    (or sandbox `deny` entries on `/private/var/mobile`), and verify whether the
    `"Userspace Reboot"` row is visible at the bottom of **Settings > General**.

18. **Settings `"Userspace Reboot"` confirm alert, Cancel no-op, and Confirm → `pfwatch` → `/usr/local/bin/l8reboot` userspace reboot.**
    It is unverified on hardware that tapping `"Userspace Reboot"` presents the
    `UIAlertController` confirmation, that tapping **Cancel** leaves
    `/private/var/mobile/.liter8-reboot-request` absent and does nothing, and
    that tapping **Confirm** (`"Userspace Reboot"`) atomically writes
    `/private/var/mobile/.liter8-reboot-request` (surviving `Preferences`
    Seatbelt on `22H390`) and causes `pfwatch` to validate/unlink the request,
    verify `/usr/local/bin/l8reboot` against `/private/var/root/.liter8/l8reboot.sha256`,
    and exec `/usr/local/bin/l8reboot` cleanly.
    *Smallest test:* With `pfwatch` running (`/bin/ps aux`), record the pre-test
    `grep -c '^=== jbboot start ===$' /var/mobile/jbboot.log` count and confirm
    `/private/var/mobile/.liter8-reboot-request` is absent. Tap
    **Settings > General > Userspace Reboot** and verify the alert opens; tap
    **Cancel**, wait >5 seconds, and verify over SSH that
    `.liter8-reboot-request` was not created and `jbboot.log` is unchanged. Then
    tap `"Userspace Reboot"` again and tap **Confirm** while streaming
    `tools/logdev --info --debug`: observe `l8rebootui: requested userspace reboot`
    (or `mkstemp`/`rename` `errno=...` if Seatbelt rejects the write), confirm
    `.liter8-reboot-request` is unlinked before reboot, check
    `/var/mobile/pfwatch.log` for `[pfwatch] l8reboot pid ... exited 0` (versus
    `reboot rejected`), and confirm userspace restarts with `l8reboot status`
    reporting `JAILBROKEN` and an incremented `jbboot.log` count. (If
    `Preferences` Seatbelt blocks the file write, run
    `touch /private/var/mobile/.liter8-reboot-request` as `mobile` or `root`
    over SSH to isolate `pfwatch` → `l8reboot` from `Preferences` sandboxing.)

19. **`pfwatch` continuing to repair `PosterBoard` (`ensure exit 0`) both before and after a `.liter8-reboot-request` userspace reboot.**
    It is unverified on `22H390` hardware that adding the 2-second
    `.liter8-reboot-request` watch loop (`pfwatch_reboot_poll_if_due`) leaves
    `pfwatch`'s `PosterBoard` repair loop (`ensure_repaired`) intact both
    before the reboot and after `com.jbboot` re-launches `pfwatch` following a
    userspace reboot triggered via `/private/var/mobile/.liter8-reboot-request`.
    *Smallest test:* Before triggering the reboot, confirm
    `/var/mobile/pfwatch.log` shows `[pfwatch] pid <pid> started` and
    `[pfwatch] target <posterboard_pid> ensure exit 0` (optionally kill
    `PosterBoard` once to observe a live `ensure exit 0` line). Trigger a
    userspace reboot via `/private/var/mobile/.liter8-reboot-request` (from
    Settings or `touch`), then after userspace returns verify `/bin/ps aux`
    shows a new `pfwatch` PID and `/var/mobile/pfwatch.log` records a new
    `[pfwatch] pid <new_pid> started` and
    `[pfwatch] target <new_posterboard_pid> ensure exit 0` (and kill
    `PosterBoard` once if needed to verify an on-demand post-reboot repair).

## After a run

Record what happened in a new run log under `docs/runs/` modeled on
[`IOS_27_BETA4_IPHONE11.md`](IOS_27_BETA4_IPHONE11.md): exact commands, elapsed
times, observed device/USB/display behavior, and an **Observed** note for each
of the 19 items above — without committing ECIDs, nonces, serials, tickets,
pairing records, or credentials. Promote `validationState` from `.experimental`
to `.reviewed` only after an erase restore, SSHRD provisioning, a normal boot, a
repeat boot, and finalization have all passed on the exact board (`d331pap`),
and update the four guards only if re-measured on that build's own root
filesystem. Keep design rationale linked in
[`2026-12-17-untethered-design.md`](../superpowers/specs/2026-12-17-untethered-design.md),
[`UNTETHERED_USERSPACE_REBOOT.md`](../research/UNTETHERED_USERSPACE_REBOOT.md),
[`IPHONE11_4_IOS18_PORT_DESIGN.md`](../plans/IPHONE11_4_IOS18_PORT_DESIGN.md), and
[`fixtures/22H390/README.md`](../../fixtures/22H390/README.md).
