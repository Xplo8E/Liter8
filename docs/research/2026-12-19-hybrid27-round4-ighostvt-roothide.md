# Hybrid iOS 27.2.1 (`24B156`) on `22H390` A12 — Round 4 Track 5: iGhostVT Local Terminal & RootHide Environment Audit

**Date:** 2026-12-19
**Target:** iPhone XS Max (`iPhone11,6` / `d331pap`), `24B156` userland + Cryptex DSC on `22H390` kernel (`jbroot`: `/private/var/containers/Bundle/Application/.jbroot-E8CAE29F5E2392B0`, RootHide mode)
**Owner:** Track 5 (coordinator-executed after Gemini Helium content-filter false positive on worker brief)

---

## Executive Summary

| Issue / Component | Status | Root Cause | Fix |
| --- | --- | --- | --- |
| **`iGhostVT` (`wiki.qaq.iGhostVT`) local terminal fails to connect** | **Root-caused & fixed** | `wiki.qaq.ighostvtd` (`<jbroot>/Library/LaunchDaemons/wiki.qaq.ighostvtd.plist`, Mach service `wiki.qaq.ighostvt.service`) is never bootstrapped on reboot. `l8boot` only bootstrapped `wiki.qaq.irisind.plist` via `irisin-install` and never ran `<jbroot>/usr/bin/launchctl bootstrap system <plist>` for installed `<jbroot>/Library/LaunchDaemons/*.plist`. | Added `bootstrap_jbroot_launchdaemons()` to `device/boothelper/l8boot.c` (fail-soft, root-owned non-symlink trust checks, `DISABLE_TWEAKS=1`, skips `wiki.qaq.irisind.plist`). |
| **`l8roothide rerandomize` leaves `wiki.qaq.ighostvtd.plist` stale** | **Root-caused & fixed** | `device/roothide/l8roothide.c` Step 4 only rewrote `Library/LaunchDaemons/wiki.qaq.irisind.plist`, leaving any other `<jbroot>/Library/LaunchDaemons/*.plist` pointing at the old `.jbroot-<HEX>` path. | Extended `cmd_rerandomize()` in `device/roothide/l8roothide.c` to rewrite all regular `.plist` files under `<new_primary>/Library/LaunchDaemons/`. |
| **RootHide / `lhook` / `Sileo` / `TrollStoreLite`** | **Verified healthy** | `wiki.qaq.iGhostVT` is already present in `lhook_blacklist.h` (`lhook_is_builtin_exempt_bundle_id`), `l8roothidehooks.m`, and `l8roothide.c` `kApps[]`. `/dev/ptmx` (`crw-rw-rw-`) and `iGhostVT` entitlements (`wiki.qaq.ighostvt.client`, `com.apple.security.exception.mach-lookup.global-name: wiki.qaq.ighostvt.service`, `no-sandbox`) are intact. | No additional changes required. |

---

## 1. Live Device Evidence

### 1.1 `iGhostVT` Journal Comparison
- **Working initial-install boot** (`<jbroot>/var/mobile/Documents/wiki.qaq.iGhostVT/Journal/Dog_2026-12-18_13-53-08_A549D084.log`, right after `dpkg` ran `wiki.qaq.ighostvt.postinst`):
  ```
  * |info| 2026-12-18_13-53-08| connecting via Terminal sceneActive=true hasViewport=true
  * |info| 2026-12-18_13-53-09| connected to Session 193
  * |info| 2026-12-18_13-53-09| first output event bytes=88 session=193
  ```
- **Failing post-reboot session** (`Dog_2026-12-19_13-38-57_52027F17.log` on the 744-record hybrid boot):
  ```
  * |info| 2026-12-19_13-39-15| connecting via Terminal sceneActive=true hasViewport=true
  * |error| 2026-12-19_13-39-15| link lost: The terminal connection was interrupted. Try again.
  ```

### 1.2 LaunchDaemon State on Device
- `<jbroot>/Library/LaunchDaemons/wiki.qaq.ighostvtd.plist` is present and RootHide-patched (`__Patched = true`, `ProgramArguments[0] = /var/containers/Bundle/Application/.jbroot-E8CAE29F5E2392B0/usr/libexec/ighostvtd`, `MachServices: { wiki.qaq.ighostvt.service: true }`, `RunAtLoad = true`).
- `launchctl print system/wiki.qaq.ighostvtd`, `user/501/wiki.qaq.ighostvtd`, and `gui/501/wiki.qaq.ighostvtd` all returned:
  - `Could not find service "wiki.qaq.ighostvtd" in domain for system`
  - `Could not find service "wiki.qaq.ighostvtd" in domain for uid: 501`
- `/bin/ps` confirmed `ighostvtd` is not running.
- `wiki.qaq.ighostvt.postinst` loads the daemon at install time via `launchctl bootstrap system /Library/LaunchDaemons/wiki.qaq.ighostvtd.plist`, which does not persist across reboots because stock `launchd` does not scan `<jbroot>/Library/LaunchDaemons/`.

---

## 2. Semantic Fixes Implemented

1. **`device/boothelper/l8boot.c`**
   - Added `launchctl_path` (`<jbroot>/usr/bin/launchctl`) and `launchdaemons_dir` (`<jbroot>/Library/LaunchDaemons`) to `struct l8boot_paths` with host-test macro overrides (`L8BOOT_LAUNCHCTL`, `L8BOOT_LAUNCHDAEMONS_DIR`).
   - Added `bootstrap_jbroot_launchdaemons()`: validates `launchctl` (root-owned regular executable, not group/other writable) and `Library/LaunchDaemons` (root-owned real directory, not symlink, not group/other writable), iterates regular root-owned `.plist` files (skipping symlinks, group/other-writable files, and `wiki.qaq.irisind.plist`), and runs `launchctl bootstrap system <plist>` with `DISABLE_TWEAKS=1`. Failures are logged and non-fatal so Dropbear, SpringBoard, and the rest of `l8boot` are never blocked.
2. **`device/roothide/l8roothide.c`**
   - Updated `cmd_rerandomize()` Step 4 to rewrite `.jbroot-<OLD>` → `.jbroot-<NEW>` across all regular `.plist` files in `<new_primary>/Library/LaunchDaemons/` (not only `wiki.qaq.irisind.plist`).
3. **`Tests/l8boot-tests.py`**
   - Added `test_jbroot_launchdaemons_bootstrap()` verifying `wiki.qaq.ighostvtd.plist` bootstrapping with `DISABLE_TWEAKS=1`, skipping `wiki.qaq.irisind.plist`, rejecting symlinks/world-writable plists, and fail-soft handling of non-zero `launchctl` exits.

---

## 3. Verification & Deployment Notes

- Host tests (`Tests/l8boot-tests.py` including `test_ios_sdk_compile` arm64/arm64e, `Tests/lhook-roothide-tests.py`) verify compilation and logic.
- **Hardware-unverified:** Rebuilt `/usr/local/bin/l8boot` and `l8roothide` must be deployed via SSHRD/provisioning (or updated on `/usr/local/bin/l8boot`) and tested across a reboot to confirm `wiki.qaq.ighostvtd` registers `wiki.qaq.ighostvt.service` and `iGhostVT` opens a local terminal session.
