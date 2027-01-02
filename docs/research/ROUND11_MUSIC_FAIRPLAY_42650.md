# Round 11: Apple Music FairPlay `-42650` producer trace and OS/IPC/ABI compatibility check (`24B156` userland on `22H390` base)

Date: 2026-12-22
Repo HEAD: working tree at the time of writing (read-only research)
Device context: iPhone XS Max (`iPhone11,6`, `D331pAP`, T8020), `24B156` userland on `22H390` base, kernel `Darwin 24.6.0` (`xnu-11417`, `PATCHED_ARM64_T8020`)
Access: **host-only static analysis**. No SSH session, no device write, no daemon action, no key material read. Zero DRM bypass, zero FairPlay cracking, zero key extraction.

Evidence classes:

- **[S24]** static, host, `24B156` binary (`MediaToolbox` from the `24B156` system cryptex DSC, UUID `9C2FFFE6-41BF-33DE-AA3C-50283AE000F1`).
- **[S22]** static, host, `22H390` binary (`MediaToolbox` from the `22H390` system cryptex DSC on `/private/tmp/l9/sys22`, UUID `C1D28E67-EB74-313C-BB50-828D65B939B1`).
- **[D]** device log from Round 10 (decoded archive), reproduced here only as reported by the Round 10 documents.
- **[U]** unverified / hypothesis.

Read alongside: [ROUND10_MUSIC_PKD_DISASS.md](./ROUND10_MUSIC_PKD_DISASS.md), [ROUND10_MUSIC_LOSSLESS_FP.md](./ROUND10_MUSIC_LOSSLESS_FP.md), [ROUND10_MUSIC_LIVE_IPC.md](./ROUND10_MUSIC_LIVE_IPC.md), [ROUND9_MUSIC_LOSSLESS.md](./ROUND9_MUSIC_LOSSLESS.md), [ROUND9_DEEP_AKS_SEL43.md](./ROUND9_DEEP_AKS_SEL43.md).

## 1. Verdict

**`BLOCKED`** on proving an OS/IPC/kernel ABI compatibility bug. No compatibility defect is proven, and the evidence found in this round points away from the kernel/IPC layer.

| Question | Answer | Class |
| --- | --- | --- |
| Is `-42650` produced by an OS/IPC/kernel interface mismatch? | **No evidence.** The producer is `MediaToolbox`'s own obfuscated FairPlay-PKD glue, which builds the status in registers and tail-branches into an internally resolved function. The same call shape exists in `22H390`. | [S24][S22] |
| Does `24B156` `lskdd` need anything the `22H390` kernel does not provide? | **No.** Its new XPC surface uses `libxpc` APIs that the `22H390` `libxpc.dylib` already exports (`_xpc_connection_send_notification`, `_xpc_connection_send_message_with_reply`, `_xpc_connection_get_euid`, `_xpc_dictionary_apply`, `_xpc_uint64_create`, `_xpc_dictionary_get_audit_token` all present in the `22H390` DSC copy). | [S22] |
| Does `24B156` `libCoreFP` use libc/libSystem entry points that `22H390` lacks? | **No.** All of `mmap`, `munmap`, `sched_yield`, `sysconf`, `strtoull`, `abort`, `__error` resolve in the `22H390` userland (`libsystem_kernel`, `libsystem_c`, `libsystem_pthread`, `libsystem_platform`). | [S22] |
| Does `24B156` `keybagd` use AKS selectors the `22H390` `AppleSEPKeyStore` lacks? | **Unproven, and the plist-level checks come out clean.** The `*_with_opts` family is a `24B156` `AppleKeyStore.framework` userland API change; the imports are exported symbols of the framework, not kernel selectors. Both keybagd builds share `__TEXT`-independent IOKit calls (`IOConnectCallMethod` in `22H390`; `IOConnectCallScalarMethod`/`IOConnectCallStructMethod` added in `24B156`, all exported by `22H390` `IOKit`). | [S22] |
| Is there a concrete ABI bug to fix? | **Not proven.** No selector number, XPC message key or syscall is shown to be missing on the `22H390` side. | — |

Why not `ISSUES`: there is a real, measured drift (lskdd's XPC server, libCoreFP's allocator swap, keybagd's AKS API move), but drift is not a bug. Nothing in this round ties any of it to the `-42650` return.

Why not `COMPAT-BUG-PROVEN`: proving it needs a runtime capture (which XPC peer, which selector, which return) that a read-only host session cannot produce.

## 2. `-42650` producer trace

### 2.1 Correction to Round 10's helper annotation

Round 10 typed `_Rr2gWoCJX` (`0x1970eccf8` in `24B156`, `0x194677e84` in `22H390`) as the function that *returns* `-0xa69a`. The disassembly shows something narrower:

```text
; 24B156, inside _Rr2gWoCJX
1970ece68   ldr x10, [x16, w10, uxtw 3]     ; table lookup: descriptor
1970ece6c   sub x26, x10, 4
1970ece70   ldr x9,  [x26, w9, uxtw 3]      ; table lookup: target function
1970ece74   mov w0, -0xa69a                 ; 0xffff5966, pre-loaded return value
1970ece78   mov x17, 0x93fe                 ; PAC discriminator
1970ece7c   braa x9, x17                    ; authenticated tail branch to x9
```

`-0xa69a` is put in `w0` immediately before `braa`, so the value is a **default in case the tail-branched target does not overwrite `w0`**. `_Rr2gWoCJX` does not itself return it; it forwards into a target chosen from an obfuscated table. This is exactly the shape of a `switch` over an error code compiled with a pre-seeded register.

The same pattern repeats at every `-0xa69a` site in `24B156`:

| Site | Containing symbol | Offset |
| --- | --- | --- |
| `0x1970ece74` | `_Rr2gWoCJX` | `+0x17c` |
| `0x1970ee8c0` | `_NShFxR7kzzF227Pf` | `+0x76c` |
| `0x197102af4` | `_X4YQtfVMnk` | `+0x174` |
| `0x19705f40c` | `_oHoupA` | `+0xf58` |
| `0x197071e3c` | `_LbnGnho9SXS` | `+0xc8b8` |
| `0x1970c0704` | `_LbnGnho9SXS` | `+0x5b180` |
| `0x1970c31f8` | `_LbnGnho9SXS` | `+0x5dc74` |

All seven are `mov wN, -0xa69a` (`MOVN` with imm16 `0xa699`) followed by a PAC-authenticated tail branch, in the obfuscated FairPlay-PKD family. `22H390` `MediaToolbox` has exactly two such encoded `-0xa69a` sites (`MOVN` imm16 `0xa699`, rd `w22`/`w25`/`w0`), so the construct is not new in `24B156`; `24B156` simply has more instances.

### 2.2 Call chain to `GetMovieIDGuts`

Both builds share one shape, verified instruction by instruction:

| Step | 24B156 | 22H390 |
| --- | --- | --- |
| `PKDKeyManagerGetMovieID` | `0x1973cdfec` | `0x19428c720` |
| -> `keyManager_ensureMovieIDInternal` | `0x1973ce0e0`, `bl 0x1973ce06c` | `0x19428c814`, `bl 0x19428c79c` |
| -> obfuscated dispatcher (`_Qhl17oSYJtCJIxM` / `_V2qUlL4PZ5VKVXDsUHg5z`) | `0x1973ce21c bl _Qhl17oSYJtCJIxM` | `0x19428c864` region, same dispatcher family |
| -> provider call | `_GetMovieIDGuts` `0x1975dc0f8`, `0x1975dc2b0 blraaz x22` | `_GetMovieIDGuts` `0x1944933e4`, `0x194493580 blraaz x22` |

`GetMovieIDGuts` in both builds loads the provider function pointer from `[x27, 0x10]` (`ldr x22, [x27, 0x10]`; `22H390`: `ldr x22, [x28, 0x10]`) and calls it through `blraaz`. On a nonzero return (`cbnz w0`) both builds jump to the shared tail that stores the status at `[x19, 0x10]` (`str w22, [x19, 0x10]` in `24B156`, `str w26, [x19, 0x10]` in `22H390`) and returns. The `-0x2f80` utility-check failure is separate (`mov w2, -0x2f80` at `0x1975dc258` / `mov w0, -0x2f80` at `0x194493510`).

So `-42650` reaches the `keyManager_createMovieIDInternal: created movieId 0 err=-42650` log from the **provider's return value**, not from any MediaToolbox constant and not from a kernel interface. The provider is the FairPlay implementation reached through a function pointer, i.e. the obfuscated `libCoreFP`/`libCoreLSKD`/`lskdd` path.

### 2.3 Data condition, not syscall condition

Inside the obfuscated dispatcher the table base is a fixed `__AUTH_CONST` address and the index is derived from data:

```text
1970eac34  adrp x25, 0x1e3b78000
1970eac38  add  x25, x25, 0x6f0        ; __AUTH_CONST jump-target table
...
1970eac40  ldr  x26, [x25, w13, uxtw 3]
1970eac44  ldr  x13, [x26, -4]!
```

Dumping `0x1e3b786f0` from the `__AUTH_CONST` segment shows ordinary signed pointers (`0x100000017aa3654`, `0x10000006b9003c0`, ...), i.e. a plain table of function addresses with a per-entry header word. The index into it is computed from a byte-stream/state value (the `mul`/`eor`/`ldrb` chain at `0x1970eac0c..0x1970eac40`). A wrong index selects a different target function, and a target that does not set `w0` leaves the pre-seeded `-0xa69a`.

Consequence: `-42650` is a **state/data-driven dispatch miss** (unexpected key blob, protocol version, or persisted state), not an instruction that a kernel ABI mismatch would change. This is consistent with Round 10's device log, where the failing call is the SPC request-data creation step on a stale packaged offline key.

### 2.4 What `22H390` shows for comparison

`22H390` `MediaToolbox` has the same `_PKDKeyManagerGetMovieID` -> `_keyManager_ensureMovieIDInternal` -> `blraaz` -> `str w26, [x19, 0x10]` chain. The `22H390` binary has no `ojnLk5bGHv1gfF2B7KE62ErZzpg` symbol or `com.apple.han` subsystem (both are `24B156` additions: 2 and 1 occurrences respectively). The logging wrapper is newer; the underlying provider-call structure is not.

## 3. `lskdd` verification

| Property | 22H390 | 24B156 |
| --- | --- | --- |
| Undefined symbols | 161 | 204 |
| Mach services (launchd plist) | `com.apple.lskdd` | `com.apple.lskdd`, `com.apple.lskdd.xpc` |
| XPC client code | none | `_xpc_connection_create_mach_service`, `_xpc_connection_send_message_with_reply_sync`, `_xpc_dictionary_get_audit_token`, `_xpc_dictionary_set_int64`, `_xpc_release`, ... |
| `_bootstrap_look_up` | imported | **dropped** |
| `_memset_pattern16` | imported | **dropped** |
| New non-XPC imports | — | `_MGCopyAnswer`, `_SecTaskCopySigningIdentifier`, `_proc_pidpath`, `_getpid`, `_getprogname`, `_snprintf`, `_strnlen`, `_NSXPCConnection`, `_NSXPCInterface` |
| Entitlements | 57 lines | 57 lines, **byte-identical** |

Reading:

- The `24B156` `lskdd` gains an XPC **server** (it accepts connections, checks the peer's audit token, and validates the peer's signing identifier via `SecTaskCopySigningIdentifier`). That is a new attack/authorization surface, not a new kernel requirement: `xpc_connection_create_mach_service` with a launchd-provided service name is served by launchd, and every `xpc_*` symbol it uses is present in `22H390` `libxpc.dylib` (checked individually).
- The entitlements did not grow a `mach-lookup` exception for `com.apple.lskdd.xpc`, and the launchd plist registers it. That is internally consistent: the service registers its own endpoint and peers look it up under their own entitlements.
- `com.apple.fpassetmanagerd` exists **only** in `24B156` (`/usr/libexec/fpassetmanagerd`, launchd job with `LaunchEvents` for `com.apple.bg.system.task`, `UserName mobile`, entitlements `com.apple.rootless.storage.fpsd`, `com.apple.security.network.client`, `com.apple.duet.activityscheduler.allow`). In the hybrid it does run (`[D]` Round 10), so its absence from the kernel is not the issue.

## 4. `libCoreFP` verification

| Import | 22H390 | 24B156 | Resolves on 22H390? |
| --- | --- | --- | --- |
| `_malloc_type_malloc` | yes | **no** | n/a |
| `_free` | yes | **no** | n/a |
| `_strtol` | yes | **no** | n/a |
| `_mmap` / `_munmap` | no | **yes** | yes (`libsystem_kernel`) |
| `_sched_yield` | no | **yes** | yes (`libsystem_pthread`) |
| `_sysconf` / `_strtoull` / `_abort` | no | **yes** | yes (`libsystem_c`) |
| `___error` | no | **yes** | yes (`libsystem_kernel`) |

All seven new imports resolve in the `22H390` userland (verified against the `22H390` DSC's `libsystem_kernel.dylib`, `libsystem_c.dylib`, `libsystem_pthread.dylib`). The swap is consistent with Apple moving `libCoreFP` from malloc-backed buffers to `mmap`-backed ones (allocator change, plus a yield loop and environment queries). That is a userland behavior change, not an ABI incompatibility: no new kernel syscall is involved (`mmap`, `munmap` and `sched_yield` all exist in `xnu-11417`).

The same pattern appears in `libCoreLSKD` (`_xpc_connection_create_mach_service` added, `_memset_pattern16` dropped) and `fairplayd.H2` (`_abort`/`_strtoull` added, run-loop-based `__dispatch_main_q` replaced with a dispatch-source server: `_dispatch_source_create`, `_dispatch_activate`, `_dispatch_main`). Both use only APIs already exported by `22H390` `libxpc` / `libdispatch`.

## 5. `keybagd` verification

`24B156` keybagd uses 71 `aks_*` symbols vs 60 in `22H390`.

| 24B156 only | 22H390 only |
| --- | --- |
| `aks_backup_enable_volume_with_acm` | `aks_change_secret` |
| `aks_change_secret_epilogue_with_opts` | `aks_change_secret_epilogue` |
| `aks_dealloc` | `aks_change_secret_se` |
| `aks_fv_apfs_get_default_disk` | `aks_se_get_reset_token_for_memento_secret` |
| `aks_fv_apfs_get_vek` | `aks_verify_password_memento` |
| `aks_fv_get_blob_state` | |
| `aks_get_internal_info`, `aks_get_sks_heap_stats` | |
| `aks_keybag_persona_create_with_flags` | |
| `aks_recover_with_escrow_bag_with_acm` | |
| `aks_se_get_passcode_derivation` | |
| `aks_se_get_reset_token_for_memento_secret_with_opts` | |
| `aks_se_recover_with_opts` | |
| `aks_set_system_with_opts` | |
| `aks_unlock_device_with_opts` | |
| `aks_verify_password_with_opts` | |

Assessment:

- These are symbols of the **userland** `AppleKeyStore.framework` (`otool -L` links `AppleKeyStore.framework`), whose `_with_opts` variants wrap the kernel user client call. They are not kernel selectors themselves; the selector number is chosen inside the framework.
- The `AppleSEPKeyStore` kext in both builds is stripped (`nm` reports no symbols) and its strings carry no `_with_opts` names. Its `24B156` string set adds `kAppleKeyStoreUnlockDevice=%d`, `identity_verify`, `max_unlock_attempts` and `com.apple.keystore.config.set.max_unlock_attempts`; `22H390` has `kAppleKeyStoreUnlockWithSyncBag` and the memento/recovery strings. So the kernel's AKS surface did grow, and a `*_with_opts` call that lands on a selector only `24B156` implements would fail on `22H390`.
- That failure mode is **not proven** and is **not tied to `-42650`**. keybagd's own entitlements diff (`com.apple.apfs.wvek`, `com.apple.keystore.se.passcode_derivation`, ACM context-copy entitlements, hardened-process flags, `AppleCredentialManagerUserClient`) shows `24B156` keybagd is built against newer kernel features, but Round 10 already recorded `keybagd` uninjected and off the movie-ID path.
- IOKit calls used by keybagd are all exported by `22H390` `IOKit` (`IOConnectCallMethod` in both; `IOConnectCallScalarMethod`/`IOConnectCallStructMethod` added in `24B156`, also exported).

## 6. Proper fix design

**None is justified.** No OS/IPC/kernel ABI compatibility bug is proven, so there is nothing to fix at the owning layer, and no DRM-weakening change will ever be proposed here.

If a future round proves a concrete mismatch, the only legitimate shape would be a fail-closed, stock-first passthrough at the owning layer (e.g. `KernelHybridAKSPassthroughResolver` for an AKS selector, or a logging-only `lskdd` XPC probe), with exact-match-only retry rules and negative tests. That is not warranted by this evidence.

## 7. What would decide it

1. Host-side `idevicesyslog archive` + `log show -A` during one lossless attempt, filtered on `FigPKDKeyManager|FigCPECryptor|FigCPE|com.apple.han|lskdd|fpassetmanagerd|SKD` (operator).
2. With operator approval, move the single stale `EnhancedAudioSharedKeys/ic-key-*.dat` aside and replay one lossless track. If it plays, the trigger is persisted state, not ABI.
3. Only if both fail: a logging-only pass-through probe on `lskdd`'s XPC entry (selector and return code only, never payloads), as a `device/` change with negative tests.

## 8. Verification boundary

- **Verified [S24][S22]:** helper layout and `-0xa69a` seeding before `braa` at all seven `24B156` sites; the two `22H390` encoded `-0xa69a` sites; the identical `PKDKeyManagerGetMovieID` -> `blraaz` -> `str wN, [x19, 0x10]` chain in both builds; lskdd/libCoreFP/keybagd/fairplayd.H2/libCoreLSKD import diffs; lskdd plist MachServices; lskdd entitlement equality; fpassetmanagerd plist/entitlements; `22H390` `libxpc`/`libsystem_*` export presence for every new import.
- **Not verified:** which XPC peer or selector actually returns `-42650` at runtime; whether any `*_with_opts` selector is missing from `22H390` `AppleSEPKeyStore` (needs a kernel disassembly of the selector dispatch table, and the kext is stripped); whether the stale key file is the trigger.
- **Not done:** no device connection, no daemon action, no key/DSID/ticket read, no DRM circumvention.
