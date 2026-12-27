# Fork SEP implementation: exact code path

Read-only comparison on 2026-12-27. Local baseline: `Xplo8E/Liter8`
`7f584e3` (`origin/dev`). Sibling fork: `teppyboy/Liter8` `1d49a79`
(`main`). The decisive changes entered in `0df67c5` (kernel, DeviceTree,
shims, host selection) and `63ffb61` (stock ctkd, finalization, restart).
Later `boot-sep-tfp0` and `boot-hybrid-sep` work is separate.

Full original patches, without relying on a generated diff file:

```sh
git -C ../untethered-xs-liter8 show --format= --find-renames 0df67c5 -- Sources/Liter8Core/Resolvers/Kernel/KernelPlanResolvers.swift Sources/Liter8Core/Resolvers/Kernel/KernelSEPResolver.swift Sources/Liter8Core/Resolvers/DeviceTree/DeviceTreePatcher.swift Sources/Liter8CLI/Support.swift Sources/Liter8CLI/FirmwareCommands.swift Sources/Liter8CLI/FirmwareScriptRunner.swift scripts/boot_artifacts.py
git -C ../untethered-xs-liter8 show --format= --find-renames 63ffb61 -- Sources/Liter8CLI/FirmwareCommands.swift device/sshrd_provision.sh device/finalize.sh device/boothelper/l8boot.c
git -C ../untethered-xs-liter8 show --format= 0df67c5 -- device/sepctkd/l8ctkd.m device/sepctkd/l8sepbag.c device/realactfix/l8act.m device/icloudfix/l8icloud.m device/cdpfix/l8cdp.m
```

## 1. The baseline deliberately removes AKS access to SEP

Local [`KernelBootJITResolver`](../../Sources/Liter8Core/Resolvers/Kernel/KernelPlanResolvers.swift#L80)
calls `KernelBootCompatibilityResolver`, which composes `KernelSEPResolver`.
Local [`KernelSEPResolver`](../../Sources/Liter8Core/Resolvers/Kernel/KernelSEPResolver.swift#L161)
is `KernelAKSResolver + KernelSEPSilenceResolver`. The first NOPs the SEP call
in `AKSUserClient::start`, replaces `externalMethod` after `PACIBSP` with a
selector 7 shim, and returns success for other selectors. The second stubs
failure/panic paths. Local [`CTKDResolver`](../../Sources/Liter8Core/Resolvers/Userland/CTKDResolver.swift#L3)
also makes `-[TKSEPKeyServer serverAttributesOfKey:error:]` return `nil`.
Local [`sshrd_provision.sh`](../../device/sshrd_provision.sh#L594) installs
the patched `ctkd` in normal provisioning.

## 2. `0df67c5` replaces the AKS part of the kernel boot plan

Selected **literal commit hunk** from
[`KernelPlanResolvers.swift`](../../../untethered-xs-liter8/Sources/Liter8Core/Resolvers/Kernel/KernelPlanResolvers.swift#L105):

```diff
+public struct KernelBootWithSEPResolver: Sendable {
+    public static let name = "kernel-boot-sep"
+    public init() {}
+
+    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
+        try KernelBootPlanComposer.compose(
+            restore: KernelRestoreResolver().resolve(in: image),
+            bootPolicy: KernelBootPolicyResolver().resolve(in: image),
+            sep: KernelAKSSelector7PassthroughResolver().resolve(in: image)
+                + KernelSEPSilenceResolver().resolve(in: image),
+            credentialManager: KernelCredentialManagerResolver().resolve(in: image),
+            sandbox: KernelSandboxCompatibilityResolver().resolve(in: image),
+            valeria: KernelValeriaResolver.compositeRecords(in: image)
+        )
```

Thus the new plan retains the old `KernelSEPSilenceResolver` and the
`KernelCredentialManagerResolver` stubs. The changed member is the AKS
resolver. This is a mixed boot, not a stock kernel or native encrypted
Data-volume configuration.

The new [`KernelAKSSelector7PassthroughResolver`](../../../untethered-xs-liter8/Sources/Liter8Core/Resolvers/Kernel/KernelSEPResolver.swift#L91)
finds `AKSUserClient::externalMethod` by the existing unique semantic pattern,
requires `PACIBSP` at entry and a relocatable instruction at `entry+4`, and
branches from `entry+4` to an executable zero padding cave. The cave is
selected dynamically from the `com.apple.kernel` `__TEXT_EXEC` segment,
checked against direct branch references and branch range; no fixed offset
is consumed. It preserves the original `PACIBSP`. The cave contains 51 ARM64
instruction words and a 120-byte DER state dictionary (81 words/324 bytes
total). See [entry and cave selection](../../../untethered-xs-liter8/Sources/Liter8Core/Resolvers/Kernel/KernelSEPResolver.swift#L140),
[cave constraints](../../../untethered-xs-liter8/Sources/Liter8Core/Resolvers/Kernel/KernelSEPResolver.swift#L366), and
[normal EL1 range selection](../../../untethered-xs-liter8/Sources/Liter8Core/Resolvers/Kernel/KernelSEPResolver.swift#L439).

The actual dispatch in [the cave](../../../untethered-xs-liter8/Sources/Liter8Core/Resolvers/Kernel/KernelSEPResolver.swift#L199):

- Selector 7 (`aks_get_lock_state`) with keybag handle 0 writes scalar
  `0x04000006` (`noPin | beenUnlocked`) and returns success.
- Selector 17/35 (`aks_get_device_state` / extended) with implicit or explicit
  handle 0 writes the 120-byte DER state to `structureOutput`, sets its size
  to 120, and returns success. The DER reports `sls=3` (disabled) and
  `ss=0x04000006`. It checks output pointer, descriptor and capacity first.
- Every other selector, including 7/17/35 on a nonzero handle, executes the
  displaced prologue instruction and branches back to `externalMethod+8`.
  `AKSUserClient::start` is never patched by this resolver. Those calls can
  reach the real `sep-endpoint,sks` path.

This handles the kernel-visible absence of system keybag slot 0 caused by
`ephemeral-storage=1`. It does **not** create or unlock that system bag.
The authors describe the 120-byte dictionary as captured from live A12
SEPOS; the checked-in bytes are evidence of the chosen payload, not independent
proof of that capture.

## 3. `0df67c5` selects a different DeviceTree and host plan

The old [`normal` DeviceTree plan](../../Sources/Liter8Core/Resolvers/DeviceTree/DeviceTreePatcher.swift#L158)
removes `/defaults/content-protect`, sets
`/defaults/no-effaceable-storage=1`,
`/product/boot-ios-diagnostics=1`, and
`/chosen/ephemeral-storage=1`.
The fork's [`normalWithSEP` plan](../../../untethered-xs-liter8/Sources/Liter8Core/Resolvers/DeviceTree/DeviceTreePatcher.swift#L194)
retains all of those except `boot-ios-diagnostics`. Its comment says the
unencrypted `/private/var` path still needs the first two properties, while
`boot-ios-diagnostics=1` blocks DCBAASigner BAA signing. That latter causal
statement is the fork author's rationale; no independent runtime check was
performed here.

Selected **literal `0df67c5` hunk**:

```diff
+        case .normalWithSEP:
+            operations += [
+                .set(nodePath: "/defaults", property: "no-effaceable-storage", value: littleEndianOne),
+                .set(nodePath: "/chosen", property: "ephemeral-storage", value: littleEndianOne),
+            ]
```

`--with-sep` was added to `fw get-boot` in
[`FirmwareCommands.swift`](../../../untethered-xs-liter8/Sources/Liter8CLI/FirmwareCommands.swift#L423).
[`FirmwareScriptRunner`](../../../untethered-xs-liter8/Sources/Liter8CLI/FirmwareScriptRunner.swift#L169)
sets `LITER8_WITH_SEP` explicitly after environment merging. The current
[`normal_boot_plans`](../../../untethered-xs-liter8/scripts/boot_artifacts.py#L94)
selects `boot-sep` (or `boot-sep-tfp0` when both flags are used); the
[`devicetree_plan`](../../../untethered-xs-liter8/scripts/boot_artifacts.py#L142)
selects `normal-sep`. `build_normal_boot` applies these to the selected
kernel and DeviceTree, then records `withSep: true` in the artifact manifest.
The manifest field describes the chosen build. `device_boot.py` does not
branch on that field.

Selected **literal `0df67c5` hunk** from `scripts/boot_artifacts.py`:

```diff
-    return ("boot-tfp0" if tfp0 else "boot-jit"), "boot-permissive" if patch_txm else None
+    if tfp0 and with_sep:
+        raise WorkflowError("normal boot cannot combine --tfp0 and --with-sep")
+    if with_sep:
+        kernel_plan = "boot-sep"
+    elif tfp0:
+        kernel_plan = "boot-tfp0"
+    else:
+        kernel_plan = "boot-jit"
+    return kernel_plan, "boot-permissive" if patch_txm else None
```

That conflict check describes the original commit. Later fork commits changed
the current selector to `boot-sep-tfp0` for the combined flags, subject to the
profile's tfp0 gate.

The SEP firmware itself is unchanged by these two commits. Existing
[`PASSTHROUGH_IMG4`](../../../untethered-xs-liter8/scripts/boot_artifacts.py#L17)
includes `SEP` as `rsep`, and existing
[`device_boot.py`](../../../untethered-xs-liter8/scripts/device_boot.py#L615)
uploads `SEP.img4` between DeviceTree and kernel. `0df67c5` has no
`scripts/device_boot.py` diff. The change is in AP kernel policy and state,
not a modified SEPOS image or newly introduced SEP upload.

## 4. `63ffb61` restores stock `ctkd`, then adds a real SEP bag

The decisive provisioning hunk in
[`sshrd_provision.sh`](../../../untethered-xs-liter8/device/sshrd_provision.sh#L1035):

```diff
-    for U_NAME in coreauthd mobileactivationd ctkd; do
-        deploy_userland_daemon "$U_NAME"
-    done
+    if [ "$WITH_SEP" = 1 ]; then
+        for U_NAME in coreauthd mobileactivationd; do
+            deploy_userland_daemon "$U_NAME"
+        done
+        restore_stock_ctkd
+    else
+        for U_NAME in coreauthd mobileactivationd ctkd; do
+            deploy_userland_daemon "$U_NAME"
+        done
+    fi
```

The new `restore_stock_ctkd` reads the active binary and `.orig`, compares
with mounted rootfs when present, restores from `.orig` if needed, then
compares a device readback. The matching `--check` uses `verify_stock_ctkd`.
This matters because the local `CTKDResolver` returns before the SEP-backed
method. The fork uses **stock `ctkd` plus a narrow process tweak**, not the
local patched `ctkd`.

The new [`l8sepbag`](../../../untethered-xs-liter8/device/sepctkd/l8sepbag.c#L1)
loads `AppleKeyStore` and resolves `aks_create_bag`, `aks_save_bag`,
`aks_load_bag`, `aks_unlock_bag` and `aks_unload_bag`. If a trusted bag file
already exists, it loads and unlocks it without replacing it. Otherwise it
creates a no-PIN bag, saves it, tests load/unlock, then writes it through a
temporary file with `fsync` and rename. This is a distinct positive handle,
not the synthesized system handle 0.

[`l8ctkd.dylib`](../../../untethered-xs-liter8/device/sepctkd/l8ctkd.m#L253)
swizzles `+[TKLocalSEPKey keybagHandleForceSystemSession:]` only in `ctkd`,
after validating method arity and types. Its relevant code is:

```c
if (l8ctkd_is_target_process() && l8ctkd_marker_enabled()) {
    int32_t handle = l8ctkd_ensure_sep_bag_handle();
    if (handle > 0) {
        return handle;
    }
}
if (g_orig_keybag_handle != NULL) {
    return g_orig_keybag_handle(self, _cmd, forceSystemSession);
}
```

The helper loads/unlocks the persistent bag and caches its positive handle;
the fallback creates an ephemeral bag only if the file is absent. Failure
returns to stock behavior. The marker and bag file have root ownership,
regular-file and mode checks. The positive handle takes the kernel shim's
pass-through path, permitting stock `ctkd` to request real hardware key
operations. The `l8ctkd.plist` filter names only `ctkd`.

## 5. Service shims and activation are downstream consumers

- [`l8act.m`](../../../untethered-xs-liter8/device/realactfix/l8act.m#L94)
  swizzles `-[DeviceType should_hactivate]` in `mobileactivationd`. With its
  marker, it returns `NO` so the daemon attempts real Apple activation.
  Otherwise it calls the original implementation.
- [`l8icloud.m`](../../../untethered-xs-liter8/device/icloudfix/l8icloud.m#L176)
  interposes `SecItemAdd`/`SecItemUpdate` in `akd`/`accountsd` and changes
  `WhenPasscodeSetThisDeviceOnly` / access-control requests to
  `AfterFirstUnlockThisDeviceOnly` without an access-control object. It also
  changes a matching `ACDKeychainManager` call. This explicitly weakens the
  accessibility requirement for those items; it is a compatibility shim,
  not evidence of SEP-backed passcode protection.
- [`l8cdp.m`](../../../untethered-xs-liter8/device/cdpfix/l8cdp.m#L173)
  sets or encodes `_ignoreLockAssertErrors=YES` in selected client processes
  to avoid CDP failure when the device keybag slot 0 is unavailable.
- [`l8coreauth.m`](../../../untethered-xs-liter8/device/coreauthfix/l8coreauth.m#L25)
  extends the existing short ratchet-state padding guard to
  `watchdogPackFromState:`. [`l8keychain.m`](../../../untethered-xs-liter8/device/keychainprobe/l8keychain.m#L1)
  adds iOS 18 software class-key/RFC3394 compatibility. These do not turn
  the whole keychain into hardware-backed storage.

[`fetch_payloads.sh`](../../../untethered-xs-liter8/device/fetch_payloads.sh#L1090)
builds/stages the tweaks and helper. The
[`sshrd_provision.sh` tweak table](../../../untethered-xs-liter8/device/sshrd_provision.sh#L1779)
installs them on Data. [`finalize.sh`](../../../untethered-xs-liter8/device/finalize.sh#L2623)
runs `l8sepbag` before arming SEP, activation and iCloud markers and enabling
injection. [`l8boot.c`](../../../untethered-xs-liter8/device/boothelper/l8boot.c#L823)
restarts opted-in daemons after injection is enabled on later boots.

## Evidence and the iPhone 11 gap

The fork's [`README`](../../../untethered-xs-liter8/README.md#L25) and
[`d331pap` runbook](../../../untethered-xs-liter8/docs/runs/IPHONE11_6_22H390_RUNBOOK.md#L134)
report native A12 `22H390` hardware success. The
[`userspace reboot runbook`](../../../untethered-xs-liter8/docs/runs/UNTETHERED_RUNBOOK.md#L194)
notes that the first end-to-end run lacks a per-operation `docs/runs/` record.
These are author reports, not an independently reproduced run here. A later
hybrid A12 kernel/iOS 27 userland report must be evaluated separately.

The fork's [`KernelBootWithSEPResolverTests`](../../../untethered-xs-liter8/Tests/Liter8CoreTests/Resolvers/Kernel/KernelBootWithSEPResolverTests.swift#L25)
compares record composition on a private beta-4 A13 kernel when available,
skips otherwise. Its
[`boot_artifacts_sep_tests.py`](../../../untethered-xs-liter8/Tests/boot_artifacts_sep_tests.py#L158)
uses fake components. We ran that Python file on the fork tip: 13/13 pass.
This proves plan selection/manifest behavior in the mocked host workflow,
not SEP execution.

Our [`24C101` n104ap profile](../../Sources/Liter8Core/Firmware/IPSWManifest.swift#L904)
and [device run](../runs/IOS_27_3_1_24C101_N104AP.md#L1) exist only in this
local baseline, not the fork tip. That run used the SEP-less plan. Its
`ActivationState=Activated` cannot substitute for an independent SEP key
operation. No iPhone 11 / `24C101` SEP run is established by either tree.

The next research slice for this iPhone 11 is to port the new opt-in plan
behind the existing exact build/board gates, resolve and guarded-apply it on
the clean `24C101` kernel and DeviceTree, verify stock iOS 27 `ctkd` and the
`TKLocalSEPKey` method ABI, then use an explicitly authorized hardware run
to check (1) SEPOS endpoint reachability, (2) fresh positive-handle
create/save/load/unlock, (3) fresh `SecKey*` operation and attestation versus
cached results, (4) stock and enabled boot/SSH recovery, and only then
(5) activation, APNs and iCloud. The fork's A12 result cannot be promoted to
A13 support from host resolution alone.
