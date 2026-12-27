# 24C101 SEP userland gap against the XS fork

Scope: current `liter8` on iPhone 11 (`iPhone12,1/n104ap`, iOS 27.3.1
`24C101`) versus sibling `../untethered-xs-liter8`. This is a source review,
not a new device test. The fork's native XS Max `22H390` SEP/activation/iCloud
success is **maintainer-reported** in its
`docs/runs/IPHONE11_6_22H390_RUNBOOK.md:132-142`; it does not validate this
A13 kernel or our current root filesystem. The current A13 boot and keybag
observations are in `docs/runs/SEP_24C101_START_SKIP.md`.

## What “SEP working” means in the fork

The fork does **not** restore a normal persistent system keybag at handle 0.
Its kernel selector shim synthesizes handle-0 lock/device-state replies for
selectors 7/17/35 while passing other requests to SEPOS
(`../untethered-xs-liter8/Sources/Liter8Core/Resolvers/Kernel/KernelSEPResolver.swift:93-111`).
Its hybrid A12+iOS 27 shim additionally handles selected negative session and
per-user handles, plus A12/24B156 arity differences. Those hybrid rules target
`22H390` A12 with `24B156` userland and are not an A13 port
(`../untethered-xs-liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridAKSPassthroughResolver.swift:1-66`).

For CryptoTokenKit, the fork selects **stock `ctkd`**, then creates a separate,
no-passcode SEPOS bag under the jailbreak root. `l8sepbag` uses
`aks_create_bag`, `aks_save_bag`, `aks_load_bag`, and `aks_unlock_bag`; an existing
trusted bag is loaded and verified without replacement, and a new bag is
written atomically (`../untethered-xs-liter8/device/sepctkd/l8sepbag.c:1-17,33-57,130-222`).
The opt-in `l8ctkd` tweak swizzles only
`+[TKLocalSEPKey keybagHandleForceSystemSession:]` inside `ctkd`. It loads and
unlocks that bag and returns its **positive** SEPOS handle, otherwise it calls
the original method (`../untethered-xs-liter8/device/sepctkd/l8ctkd.m:1-28,253-320`).
This is a route for SEP keys and SIK attestation through stock `ctkd`; it is
not proof of ordinary device Data Protection or a passcode-backed keybag.

The fork retains a **software** `l8keychain` interposer for selected
securityd item-secret classes when its marker is enabled. It intercepts
`aks_wrap_key`/`aks_unwrap_key` for handle 0 and stores a software master under
`/private/var/Keychains` (`../untethered-xs-liter8/device/keychainprobe/l8keychain.m:1-69,118-140,237-253`).
Consequently, success of `SecItemAdd` in that configuration would not by
itself prove hardware-backed class keys. The active marker state on the A13
phone has not been measured in this review.

Activation and iCloud are separate opt-in layers after SEP key service:

| Fork layer | Code behavior | Evidence limit |
| --- | --- | --- |
| `l8act` | In `mobileactivationd`, marker-gated `-[DeviceType should_hactivate]` returns `NO` so the real activation path runs (`device/realactfix/l8act.m:1-24,89-104` in the fork). | A lockdown `Activated` value can be pre-existing or locally hactivated; it is not fresh activation proof. |
| `l8icloud` | In `akd`/`accountsd`, narrowly rewrites passcode-only or access-control keychain inserts/updates to after-first-unlock device-only class (`device/icloudfix/l8icloud.m:1-35` in the fork). | This changes keychain policy for those calls and is not needed to prove a live SEP endpoint. |
| `l8cdp` | In Preferences/Setup/akd/accountsd, sets/encodes CDP's `_ignoreLockAssertErrors` flag when the marker is active (`device/cdpfix/l8cdp.m:1-42` in the fork). | This bypasses a CDP lock assertion caused by the absent handle-0 bag; it does not repair that bag. |

The fork's `device/finalize.sh:2622-2735` first checks all SEP payloads and
ownership, verifies or creates the persistent bag, then arms the `ctkd`, real
activation and iCloud markers. It restarts relevant daemons under injection at
`device/finalize.sh:3462-3465`. These are post-boot operations with persistent
effects, distinct from a bootable kernel.

## Current local path and missing integration

| Boundary | Current `liter8` | Fork | Port implication |
| --- | --- | --- | --- |
| Boot selector | `Sources/Liter8CLI/FirmwareCommands.swift:356-383` exposes `fw get-boot --with-sep`; `scripts/boot_artifacts.py:107-119` selects `boot-sep` and `normal-sep`. | Same basic boot separation, plus hybrid-only variants. | Boot artifact generation alone cannot exercise `ctkd` or a SEP bag. |
| Provision CLI | Local `FirmwareCommands.swift` has no `--with-sep` on `fw provision`; local `FirmwareScriptRunner.swift:119` carries the flag from callers but only get-boot opts in. | Fork `FirmwareCommands.swift:650-674` makes provision explicitly opt in. | Add an explicit provision option and pass-through only after kernel AKS open works. |
| `ctkd` install | Local `device/sshrd_provision.sh:590-597` always patches `ctkd`; `:1910-1914` always verifies the patched binary. Local `CTKDResolver.swift:3-7,39-54` forces `serverAttributesOfKey:error:` to return nil before its SEP-backed body. | Fork `sshrd_provision.sh:1035-1091` restores or keeps stock `ctkd` under `WITH_SEP`; `:2892-2943` verifies stock versus the rootfs or preserved original. | Inspect the actual installed A13 `ctkd` first. A source-level branch does not prove current on-device identity. A guarded stock restore is required before testing native CTK key creation. |
| SEP bag/provider | Local tree has no `device/sepctkd/`; local `device/fetch_payloads.sh:569-573` only builds the software keychain helper. | Fork `fetch_payloads.sh:1061-1091` builds/stages `l8ctkd` and `l8sepbag`; `sshrd_provision.sh:1779-1830` installs them. | Port as a separate, marker-off payload with source hashes, signature/readback and A13 selector/ABI checks; do not enable it as part of this kernel diagnostic. |
| Finalize | Local `FirmwareCommands.swift` has no `fw finalize --with-sep`, and `device/finalize.sh` has no SEP bag/marker branch. | Fork `FirmwareCommands.swift:764-790` and `device/finalize.sh:2622-2735` gate the persistent bag, markers and process restarts. | A staged payload is not active integration. Add explicit check and enable phases after a live bag verifier passes. |
| Existing shims | Local `device/keychainprobe/l8keychain.m:1-69` is software backed; local `device/fdrfix/l8fdr.c`, `l8ari.cpp`, and `l8radio.m` are byte-identical to the fork copies in this review. | Fork keeps software keychain and FDR fixes alongside SEP-specific opt-ins. | Keep software and hardware evidence separate. FDR code does not explain the current AKS open stall. |

The installed A13 `ctkd`, securityd weak load, software-keychain marker,
SEP bag file and tweak state were **not** read from the device in this review.
Do not infer those states from source or from the fork runbook.

## Experiment order for this phone

1. **Unblock AKS client open first.** The `boot-sep-start-skip` diagnostic
   reaches SpringBoard/SSH, but `PasswordProtected` and the read-only
   `MKBDeviceUnlockedSinceBoot` call time out. Its 30-sample stack remains in
   MobileKeyBag → AppleKeyStore → IOKit under a one-time connection setup
   (`docs/runs/SEP_24C101_START_SKIP.md`). The completed stock-start/old-inline-stub
   comparison also stalled, so the stock start call can reproduce the early
   failure without the new selector shim. Resolve that path before porting any
   activation or CTK tweak. Capture a symbolicated or boundary trace to
   distinguish `IOServiceOpen` from selector dispatch.
2. **Prove a live SEPOS operation.** On a boot where AKS client open returns,
   compare selector 7/17/35 synthetic responses with an unrelated selector
   that reaches stock SEPOS. Then perform a bounded `aks_create_bag` → save →
   load → unlock round trip in a separate research path. Preserve its output
   privately; success of SEP IMG4 upload or lockdown is insufficient.
3. **Measure local on-disk state read-only.** Compare installed `ctkd` bytes
   and any `.orig` with the exact 24C101 rootfs, and inspect whether
   `/usr/lib/.liter8-keychain` and the securityd weak load are active. This
   determines the actual rollback and disabled-path behavior before changing
   provisioning.
4. **Port stock-`ctkd` provisioning and the gated provider.** Keep the
   existing default SEP-less path intact. Add explicit `--with-sep`, exact
   24C101 rootfs/backup guards, stock readback, `l8sepbag` and `l8ctkd`
   packaging, marker-off installation, host tests and device `--check`.
   Verify CTK key creation/signing/attestation first with marker absent,
   then enabled, and verify the software keychain path separately.
5. **Only then test activation/iCloud.** Port `l8act`, `l8icloud`, and `l8cdp`
   as individually gated experiments. Require a fresh activation record,
   fresh APNs/iCloud event and reproducible readback; cached `Activated` is
   baseline data, not outcome evidence. Check disabled behavior and repeat
   boot before broadening support claims.

Native XS Max `22H390` code and hybrid A12/27 shims are useful mechanisms,
but offsets, payload bytes, kernel handles, framework ABI and device claims
must be reverified against `n104ap/24C101`.
