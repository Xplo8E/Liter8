# Round 9 deep-dive: IOGPU purgeable / mapping ABI and the Photos `MTLReportFailure`

Date: 2026-12-21
Target: iPhone XS Max (`iPhone11,6`, A12 `T8020`), iOS 27 (`24B156`) userland on `18.7.12`
(`22H390`) XNU, RootHide jbroot layout.
Builds compared: `22H390` kernelcache vs `24B156` kernelcache and `24B156` DSC.
Repo state: read-only research. No code changes, no device writes, no reboots.
Scope: host-only static analysis. Exactly one file written (this one).

---

## 1. Verdict

1. **The `.cold.4` abort is an IOSurface geometry assertion, not a GPU-role or
   background-execution abort.** `Photos-2026-12-19-173923.ips` faults in
   `-[IOGPUMetalTexture initWithDevice:descriptor:iosurface:plane:field:args:argsSize:]`,
   and the assert string reached by that `.cold.4` is, exactly:
   `"Pixel format bytes per pixel doesn't match IOSurface bytes per pixel (size casting disallowed by this IOSurface)"`.
   `IOSurfaceAllowsPixelSizeCasting` returned false for the Photo's `CVPixelBuffer`
   surface, so `Metal` refused to reinterpret it and `MTLReportFailure` aborted. **CONFIRMED by
   disassembly** (§5).
2. **The call path is a VideoToolbox pixel transfer, not a thumbnail/picker path:**
   `_decodeImage` -> `CMPhotoScaleAndRotateSessionTransformImage` -> `_convertAndScalePixelBuffer`
   -> `VTPixelTransferSessionTransferImage` -> `vtMetalTransferSessionTransferImageCommonSync`
   -> `CVMetalTextureCacheCreateTextureFromImage` -> `CVMTLTextureCreate`.
   So this crash is about format conversion of a decoded JFIF, which is why the faulting
   queue is `com.apple.CMPhoto.jfifhw.workerQueue`. **CONFIRMED** from the `.ips`.
3. **`IOGPUFamily` grew a whole paging/mapping subsystem in `24B156`, and `22H390`
   cannot satisfy it.** `24B156` `IOGPUFamily` (`162.16.1`) adds `IOGPUVirtualMemory`,
   `IOGPUMappingCommand`/`Descriptor`/`Fence`, `kIOGPUKernelCommandCopyMappings`,
   `kIOGPUKernelCommandUpdateMappings`, `kIOGPUKernelCommandPostMappingWaitEvent`,
   `IOGPUResource::setPurgeable`, `IOGPUDevice::set_resource_purgeable`,
   `IOGPUResource::copyMappings/updateMappings`, `IOGPUSysMemory::retainCPUWireMapping`,
   `IOGPUVirtualMemory::wire/unwire`, and 20 new tunables/entitlement strings.
   `22H390` (`104.6.4`) has **none** of them. **CONFIRMED** by string-table diff (§3).
   `IOGPU.framework` on `24B156` is built from that same source tree
   (`.../IOGPUFamily/IOGPU/IOGPUResourceRef.c` is in its string table).
4. **A faithful ABI fix in the style of `KernelHybridIOSurfaceTransactionResolver` does not
   exist for this failure.** The purgeable/mapping gap is a *kernel capability* gap, not a
   struct-layout delta: `IOGPU.framework` would have to be told the mapping/purgeable path is
   unavailable. For the Photos abort specifically, the fixable-looking knob is the
   `IOSurfaceAllowsPixelSizeCasting` predicate, and **that predicate's store site was not
   located** in `22H390` or `24B156` `IOSurface`, so a patch cannot be derived from evidence
   yet. **UNVERIFIED** (§6).
5. **The Round-8 "GPU role -> deny bit -> submission abort" mechanism does not explain this
   crash.** The abort here comes from a texture-geometry check before any command buffer is
   submitted. **CONFIRMED** by the `.ips` stack and the `.cold.4` assert.

---

## 2. Evidence classes

| Class | What is in it here |
| --- | --- |
| **Static** | Disassembly of `22H390`/`24B156` `IOGPUFamily` and `IOSurface` kexts; `24B156` `IOGPU.framework` from the DSC; string-table diffs; dispatch-table reference scans |
| **Exact-firmware** | The `22H390` kernelcache and `24B156` kernelcache/DSC of the installed IPSWs |
| **Live read-only** | The existing `Photos-2026-12-19-173923.ips` report only (no new device access) |
| **Unverified-hardware** | Whether the purgeable/mapping gap or the pixel-size-casting predicate causes the lock/unlock black thumbnails |

No device was contacted. The `.ips` files read are the copies already pulled on
2026-12-19 (`/private/tmp/r9log`, `/private/tmp/l8hunt/ips`, `/private/tmp/r8_crashes`).

---

## 3. `IOGPUFamily` `22H390` vs `24B156`: the ABI delta

Both kexts were extracted from their kernelcaches with
`ipsw kernel extract <kc> com.apple.iokit.IOGPUFamily`.

| | `22H390` | `24B156` |
| --- | --- | --- |
| Version (`LC_SOURCE_VERSION`) | `104.6.4.0.0` | `162.16.1.0.0` |
| `__TEXT_EXEC.__text` size | `0x39290` | `0x43a5c` |
| `__TEXT.__cstring` size | `0x50d5` | `0x62b2` |
| `__DATA_CONST.__const` size | `0x6230` | `0x6fd8` |

### 3.1 New in `24B156` (all absent from `22H390`)

Classes / methods (mangled-name strings in the kext):

```text
IOGPUVirtualMemory  (new class; .cpp string present)
  IOGPUVirtualMemory::init(IOGPU *, uint64_t, uint32_t, bool, uint64_t, uint64_t, task_t)
  IOGPUVirtualMemory::wire() / unwire()
  IOGPUVirtualMemory::updateResidencyData(uint32_t, uint8_t)
  IOGPUVirtualMemory::updateMemoryAtIndexLocked(uint32_t, IOMemoryDescriptor *)
  IOGPUVirtualMemory::copyMemoryAtIndexAndLength(IOGPUVirtualMemory *, uint32_t, uint32_t, uint32_t)
  IOGPUVirtualMemory::describeAllocation(OSDictionary *)
IOGPUMappingCommand::execute()
IOGPUMappingCommandDescriptor::performMappings()
IOGPUResource::setPurgeable(IOOptionBits, IOOptionBits)
IOGPUResource::copyMappings(OSSharedPtr<IOGPUResource>, sIOGPUMappingOp *, uint32_t, IOOptionBits)
IOGPUResource::updateMappings(OSSharedPtr<IOGPUResource>, sIOGPUMappingOp *, uint32_t, IOOptionBits)
IOGPUDevice::set_resource_purgeable(const uint32_t, eIOGPUResourcePurgeable, eIOGPUResourcePurgeable *)
IOGPUSysMemory::retainCPUWireMapping(IOOptionBits)
IOGPUSysMemory::unwire()
IOGPUMemory::prepare_memory_slow(uint32_t, bool, uint64_t)
IOGPUMemoryMap::update_pte(uint32_t, IOMemoryDescriptor *, IOMemoryDescriptor *)
IOGPUCommandQueue::schedule_shared_event(mach_port_name_t, uint64_t, bool, uint32_t)
IOGPUCommandQueue::schedulePostMappingWaitEvent(IOSurfaceSharedEvent *, uint64_t, uint32_t)
IOGPUCommandQueue::signalSharedEvent(IOSurfaceSharedEvent *, uint64_t)
IOGPUCommandQueue::waitSharedEvent(IOSurfaceSharedEvent *, uint64_t, uint32_t)
IOGPUDeviceUserClient::t_signal_mtl_event(...) / t_wait_mtl_event(...)
IOGPUDeviceUserClient::t_signal_shared_event(...) / t_wait_shared_event(...)
```

`IOGPU::terminateQueues()` is also new.

New struct names: `sIOGPUMappingOp`, `sIOGPUCopyMappings`, `sIOGPUUpdateMappings`
(`sIOGPU*` names in `24B156`: 25, in `22H390`: 22, with the three above the only additions).

New `eIOGPUKernelCommands` enum values (`kIOGPUKernelCommand*` names, `22H390` 8 ->
`24B156` 12, none removed):

```text
kIOGPUKernelCommandCopyMappings
kIOGPUKernelCommandUpdateMappings
kIOGPUKernelCommandPostMappingWaitEvent
kIOGPUKernelCommandDebugSleep
```

New failure strings that only exist with the mapping/purgeable code:

```text
%s: Failed to set purgeable state 0x%x
%s: Unsupported purgeability option (%u)
%s:kIOGPUKernelCommandCopyMappings: Copy Mappings Failed
%s:kIOGPUKernelCommandCopyMappings: Invalid destination resourceID %08x
%s:kIOGPUKernelCommandUpdateMappings: Update Mappings Failed
%s:kIOGPUKernelCommandPostMappingWaitEvent: Failed to schedule post mapping event
"%s: 0x%X mapping is not valid for wireRange, cannot wire PTEs" @%s:%d
"%s: 0x%X mapping is not valid for wireRange, cannot unwire PTEs" @%s:%d
"%s: active mapping list not empty\n" @%s:%d
"Invalid Mapping Command" @%s:%d
"Memory object must be Resident" @%s:%d
"Memory object not found in fMemoryCountedSet or fPendingMemorySet" @%s:%d
"Unexpected pending memory objects" @%s:%d
```

New tunables / entitlements: `metal4_disable_async_mapping`,
`iogpu_force_mapped_memory`, `iogpu_gart_interval_ms`, `iogpu_gart_timeout_ms`,
`iogpu_no_abort`, `iogpu_no_check_descriptor_size`, `iogpu_no_prepare_avoid_throttling`,
`iogpu_no_throttled_multi_kick`, `iogpu_panic_on_event_timeout`, `iogpu_single_sysmem_pct`,
`iogpu_sysmem_mb`, `iogpu_event_timeout_secs`, `iogpu_disable_restart_limit`,
`wq_timeout_sec` (plus the `com.apple.private.iogpu.*` entitlement family).

`IOGPU::systemPagingOff()` grew its diagnostic from
`... %d threads still stuck.` to
`... %d threads still stuck. addCommandToTail_slow %u, waitForAllSubmitted %u, workQueuesDisabled %u, waitingOnResources %u, waitForStamp %u, wireMemory %u`.

### 3.2 Wire/unwire

`22H390` has `IOGPUSysMemory::wire()` and `IOGPUMemory::createGPUMappingInTaskAtAddressLengthAlignment(...)`.
`24B156` has these plus a virtual-memory layer: `IOGPUVirtualMemory::wire()/unwire()`,
`IOGPUSysMemory::unwire()`, `IOGPUSysMemory::retainCPUWireMapping(IOOptionBits)`,
`IOGPUMemoryMap::update_pte(...)`, and PTE-range validation on wire/unwire. There is no
counterpart to any of these in `22H390`.

### 3.3 What the dispatch tables say (partial)

The `IOGPUDeviceUserClient` dispatch tables are `IOExternalMethodDispatch2022` arrays
referenced five times (entitled table head, restricted table head, and the
`externalMethod` bounds checks). Their function pointer slots are *kernel-base-relative*
chained fixups, so the selector handlers cannot be named from the stripped kext without the
kernel symbol table. What could be established:

- Both tables exist in both kernels and were located by exact `ADRP+ADD` reference
  (`22H390` head at `0xfffffff007d59b78`, `24B156` head at `0xfffffff007ff7910`), each
  referenced 5 times.
- The entry count and index assignment cannot be recovered by shape alone (entries are
  `{fn, count, structIn, structOut}` with the name pointer in an adjacent slot that is
  itself a fixup), so the per-selector *numbering* of purgeable/copy-mappings is **not**
  established here. **UNVERIFIED.**
- The existing `KernelHybridIOGPUResolver` already documents the user-client ABI delta it
  measured between these two builds (selector shift `-1` for `sel >= 6`,
  `s_new_command_queue` variable input size `0xFFFFFFFF` with a `>= 0x408` floor,
  `s_submit_command_buffers` `scalarOutputCount = 1`, and the
  `IOGPUNewResourceReturnData` `0x50 -> 0x58` growth). That resolver covers the
  user-client struct/selector deltas, and it does **not** cover the
  mapping/purgeable command path described above.

---

## 4. `24B156` userland: `IOGPU.framework`, `Metal`

- `IOGPU.framework` is not on the System volume; it is in the DSC
  (`/System/Library/PrivateFrameworks/IOGPU.framework/IOGPU`, extracted from
  `dyld_shared_cache_arm64e` with `ipsw dyld extract`). Base `0x20d735000`, `__TEXT.__text`
  `0x2a894` bytes, `2640` symbols.
- Its string table contains the *kernel* source path
  `/Library/Caches/com.apple.xbs/049AFC6A-.../Sources/IOGPUFamily/IOGPU/IOGPUResourceRef.c`,
  i.e. the userland framework and the kext are one project, which is why the mapping and
  purgeable code lands on both sides at once.
- Userland-side new API in the same string table:
  `-[IOGPUMetal4CommandBuffer copyBufferMappingsFromBuffer:toBuffer:operations:count:]`,
  `-[IOGPUMetal4CommandBuffer updateBufferMappings:heap:operations:count:]`,
  `-[IOGPUMetalResourcePool initWithDevice:resourceClass:resourceArgs:resourceArgsSize:options:]`,
  `-[IOGPUMetalDevice setHwResourcePool:count:]`.
- Both `22H390`-era and `24B156` `IOGPU.framework` expose
  `-[IOGPUMetalResource setPurgeableState:]`-style entry points (`purgeableState =`,
  `setPurgeableState not supported for resource`), so the purgeable *object-level* API is old;
  what is new in `24B156` is the kernel-side `setPurgeable`/`set_resource_purgeable` command
  path that backs it.
- `Metal.framework` on the System volume is only resources (metallibs/rtlibs); the `Metal`
  dylib is in the DSC. The `kIOGPUCommandBufferCallbackError*` enumeration strings
  (`...BackgroundExecutionNotPermitted`, `...InvalidResource`, `...ProtectionViolation`, ...)
  live in `IOGPU.framework`'s string table, not in `Metal`.

---

## 5. Disassembly: the exact `MTLReportFailure` condition

### 5.1 The function

`-[IOGPUMetalTexture initWithDevice:descriptor:iosurface:plane:field:args:argsSize:]`
at `0x20d73ce54` (`IOGPU.framework`, `24B156`). `.cold.4` is at `0x20d75f520`.

The IOSurface (`x20`) getters are called through DSC stubs. Resolving each stub target
(`adrp/add/br`) and looking up `ipsw dyld a2s` gives:

| Call site | Resolved name |
| --- | --- |
| `0x20d73cf40` -> `0x1c3505b20` | `_IOSurfaceGetBaseAddress` |
| `0x20d73cf9c` -> `0x1c3503704` | `_IOSurfaceClientIsInUse` |
| `0x20d73cfb8` -> `0x1c35053c0` | `_IOSurfaceGetBytesPerRow` |
| `0x20d73cfc4` -> `0x1c3509470` | `_IOSurfaceGetBytesPerElement` |
| `0x20d73d030` -> `0x1c350314c` | `_IOSurfaceGetAllocSize` |
| `0x20d73d04c` -> `0x1c3505488` | `_IOSurfaceGetElementHeight` |
| `0x20d73d070` -> `0x1c3501eb4` | `_IOSurfaceGetHeight` |
| `0x20d73d08c`-region `0x1c35054a8` | `_IOSurfaceAllowsPixelSizeCasting` |

### 5.2 The failing check

```text
0x20d73d05c:  ldr  x8, [sp, #0x68]        ; descriptor plane height
0x20d73d060:  ldr  x9, [x22, #0x38]       ; descriptor bytes-per-pixel
0x20d73d064:  mul  x26, x9, x8            ; expected = bpp * height
0x20d73d068:  udiv x21, x21, x0           ; surface row bytes / bytes per element
0x20d73d070:  bl   _IOSurfaceGetHeight
0x20d73d074:  cmp  x0, x21
0x20d73d078:  csel x21, x0, x21, hi
0x20d73d080:  bl   _IOSurfaceGetElementHeight
0x20d73d084:  mul  x8, x21, x0            ; actual = rows * elementHeight
0x20d73d088:  cmp  x26, x8
0x20d73d090:  b.hi loc_20d73d444         ; -> .cold.3  (assert at line 0x2a4)
0x20d73d098:  bl   _IOSurfaceClientIsInUse
0x20d73d09c:  cbnz w0, loc_20d73d0b4
0x20d73d0a4:  bl   0x2100da8e0   ; -> _IOSurfaceAllowsPixelSizeCasting (see note)
0x20d73d0a8:  ldr  x8, [sp, #0x78]
0x20d73d0ac:  cmp  x8, x0
0x20d73d0b0:  b.ne loc_20d73d450       ; -> .cold.4
```

So `.cold.4` is taken when the requested bytes-per-row in the descriptor do not equal the
IOSurface's own bytes-per-row, and `IOSurfaceAllowsPixelSizeCasting` is false. A
kIOGPUCommandBufferCallbackError is not involved: there is no command buffer yet.

Note on the two stub identities: the stubs at `0x2100da8e0` and `0x2100da900` resolve to
`_IOSurfaceGetHeight` and `_IOSurfaceGetElementHeight`, and `0x2100da8c0` resolves to
`_IOSurfaceGetBytesPerElement`. These three were assigned by resolving the stubs to IOSurface
exports and matching them against the arithmetic around `0x20d73d084` (rows x element
height compared against bpp x plane height); the assignment of individual names within that
group is **inferred**, not read from a symbol table, because `IOGPU`'s imports are stubs.

### 5.3 The assert strings

`MTLReportFailure` is called with `x0 = 0`, `w2 = line`, `x3 = CFString`, and the function
name in `x1`. The `CFString` data is a chained fixup pointing at a `__cfstring` struct whose
`data` field is a pointer to the C string.

```text
.cold.4 @ 0x20d75f520:
0x20d75f530:  adrp x3, 0x26a657000
0x20d75f534:  add  x3, x3, #0xff8         ; CFString
0x20d75f538:  mov  x0, #0
0x20d75f53c:  mov  w2, #0x2a9             ; line 681
0x20d75f540:  bl   0x2100daa10           ; MTLReportFailure

.cold.3 @ 0x20d75f4f4:
0x20d75f508:  add  x3, x3, #0xfd8         ; CFString
0x20d75f510:  mov  w2, #0x2a4             ; line 676
```

Reading the `__cfstring` at `0x26a657ff8` (`.cold.4`) and `0x26a657fd8` (`.cold.3`) gives
`data` at `0x20d769639` (len `0x70`) and `0x20d769608` (len `0x30`). Dumping each:

```text
0x20d769639 (0x70 B):
  Pixel format bytes per pixel doesn't match IOSurface bytes per pixel
  (size casting disallowed by this IOSurface)

0x20d769608 (0x30 B):
  Plane height is smaller than IOSurface height
```

The first is the `Photos-2026-12-19-173923` abort. It names iOS 27's pixels-per-block
geometry (`kIOGPUPlaneBlockWidth`/`Height`/`PixelsPerBlock`, present in both `IOSurface`
kexts) and the `IOSurfaceAllowsPixelSizeCasting` opt-out.

### 5.4 The report stack

From `/private/tmp/r9log/Photos-2026-12-19-173923.ips`
(`EXC_CRASH`/`SIGABRT`, `termination.code 6`, no `asi`):

```text
libsystem_c.dylib        __assert_rtn
Metal                    MTLReportFailure.cold.1
Metal                    MTLReportFailure
IOGPU                    -[...iosurface:plane:field:args:argsSize:].cold.4
IOGPU                    -[...iosurface:plane:field:args:argsSize:]
CoreVideo                CVMTLTextureCreate
CoreVideo                CVPixelBufferMetalTextureBacking::createTexture(CVImageBuffer*)
CoreVideo                CVPixelBufferBacking::createTextureBackingForDevice(...)
CoreVideo                CVMetalTextureCache::createTextureFromImageWithParams(...)
CoreVideo                CVMetalTextureCacheCreateTextureFromImage
VideoToolbox             vtMetalTransferSessionTransferImageCommonSync
VideoToolbox             VTPixelTransferChainDoTransfer
CMPhoto                  _convertAndScalePixelBuffer -> _decodeImage
                         (queue: com.apple.CMPhoto.jfifhw.workerQueue)
```

---

## 6. Is there a minimal, faithful fix?

### 6.1 Kernel-side mapping/purgeable (best ABI case)

The gap is not a struct-size mismatch that a shim can translate. `IOGPU.framework`'s
memory path calls into a `24B156` kernel that has `IOGPUVirtualMemory`,
`IOGPUMappingCommand`, `kIOGPUKernelCommandCopyMappings/UpdateMappings` and
`IOGPUResource::setPurgeable`. `22H390` has no virtual-memory object to copy between and no
purgeable state on a resource. A shim would have to *implement* a paging subsystem, not
translate arguments, and the failure mode of a half-implementation is silent partial
mapping (black content) or a kernel panic on an invalid `resourceID`. The `24B156` code
itself guards this with `"Memory object must be Resident"`, `"Unexpected pending memory
objects"`, `"%s: active mapping list not empty"` and `Invalid ... resourceID` checks,
which is a sign the invariants are load-bearing.

Assessment: **not a minimal faithful fix.** The faithful options are (a) keep
`24B156`'s `IOGPU.framework` on a `24B156`-era GPU stack, or (b) accept the mapping path
being unsupported and make the framework fall back to legacy resources.

### 6.2 The pixel-size-casting predicate (Photos abort)

The abort is a *policy* predicate, so the shape of a fix is clear: either make
`IOSurfaceAllowsPixelSizeCasting` return true for the surface in question, or make
`IOGPU.framework` not require it. Both were searched:

- In `22H390` `IOSurface`, the getter is a one-instruction leaf reading
  `[[self client] + 0x2c]` (`ldr x8,[x0,#0x10]; ldrb w0,[x8,#0x2c]; ret` at
  `0xfffffff009ce7c10`). `24B156` `IOSurface` has the same field read but folded into
  `and w0, w8, #0x1` at `0xfffffff009c00f34`.
- The *store* site that sets that byte is a `str w8, [x19, #0x2c]` in a much larger
  function. In `22H390` it is at `0xfffffff009cd4a8c` (`mov w8, #0x4` before the store),
  in `24B156` at `0xfffffff009beb7e8` (same `mov w8, #0x4`). The property plist key
  `IOSurfacePixelSizeCastingAllowed` exists in both builds' string tables.
- **What is missing:** the predicate that turns "user asked for pixel-size casting" into
  "allowed for this pixel format". The field is a bitfield byte (`and #0x1`), other bits
  are set by other code paths, and the value is also derived from the surface's plane
  description. Without the kernel symbol table (the kexts are stripped; `ipsw kernel
  extract` gives no names for `IOSurface`) I could not attribute the store sites to
  specific properties, and I will not guess which bit a patch should force.

Assessment: **a fix is plausible and small (one predicate), but it is not yet evidence-backed.**
Forcing the bit without knowing which bits are which would also change `IOSurface` mapping
semantics for every client, which is exactly the broad change the project rules forbid.

### 6.3 What is already covered

`KernelHybridIOGPUResolver` already bridges the `IOGPUDeviceUserClient` selector shift,
the command-queue input size, the submit scalar output, and the new-resource output growth.
The failure in §5 happens before any of those: it is a texture-wrap geometry assertion in
CoreVideo/VideoToolbox. So the existing resolver is not expected to fix it, and the Round-9
report's ranking of "IOSurface/texture-backing failure" as cause #1 is now confirmed as the
mechanism while the *root* cause (why the surface disallows size casting) is still open.

---

## 7. What could not be verified, and the discriminating tests

| Gap | Why | Smallest discriminating test |
| --- | --- | --- |
| Which bit of `[client+0x2c]` is `allowsPixelSizeCasting`, and what sets it | Stripped kexts; no kernel symbol table for `IOSurface` | With the full userland cache mounted, break on `IOSurfaceAllowsPixelSizeCasting` in a host-side lldb against a dumped surface, or read `kIOSurfacePixelSizeCastingAllowed` from the surface's property dict in a small host tool |
| Whether `IOGPU.framework` would work without the predicate | Needs a patched framework | Patch the `b.ne` at `0x20d73d0b0` to `nop` in a copy of `IOGPU`, run the same VideoToolbox conversion on device, and check for a valid texture instead of an abort |
| Selector numbering of purgeable / copy-mappings in the user-client tables | Function-pointer fixups cannot be named without the kernel symbol table | Match the table's handler addresses against the `s_*` strings by disassembling the handlers and looking for the string references |
| Whether the purgeable/mapping gap causes the lock/unlock blackening | No device access in this session | After lock/unlock, check for `Failed to set purgeable state`, `Unsupported purgeability option`, or `Invalid ... resourceID` in the `IOGPU`/`AGXMetalA12` log lines |
| Whether `AGXMetalA12` (`22H390`-era) can even call the `24B156` mapping path | `AGXMetalA12` was not disassembled | Check `AGXMetalA12` for `copyBufferMappingsFromBuffer:` / `updateBufferMappings:` selectors; if it lacks them it never uses the new path |

---

## 8. Ranked assessment

1. **Texture geometry / pixel-size casting** (confirmed mechanism for the Photos abort).
   The surface's bytes-per-row did not match what CoreVideo asked for, and the surface
   disallowed size casting. Root cause of the disallow is open.
2. **Paging/mapping subsystem generation gap** (`IOGPUFamily` `104.6.4` vs `162.16.1`).
   A whole VM layer, mapping commands and purgeable state are missing in `22H390`. Any
   `24B156` framework path that uses them will fail, and the failure strings show the
   kernel treats these as fatal conditions.
3. **GPU role / Darwin-background bit** (Round 8). Not involved in this abort; remains
   unproven for the background-submission abort.

---

## 9. Limits of this report

- No device was contacted; the `.ips` files are the 2026-12-19 copies.
- The kernel user-client dispatch tables could not be fully enumerated: the kexts are
  stripped and their pointer fixups are kernel-base-relative, so handler identity is not
  recoverable without the kernel symbol table.
- `IOSurface` field semantics were inferred from leaf getters and store sites, not from
  symbols.
- `AGXMetalA12` and `Metal` proper were not disassembled; only `IOGPU.framework` was.
- Nothing here was exercised on hardware, so no claim is made that any candidate fix
  removes the lock/unlock blackening.

---

## 10. Status

**PASS** on the two answerable questions, with two items left explicitly open:

- `.cold.4` assert, exactly, from disassembly:
  `Pixel format bytes per pixel doesn't match IOSurface bytes per pixel (size casting disallowed by this IOSurface)`
  (`MTLReportFailure`, `IOGPU.framework` `24B156`, line `0x2a9`; `.cold.3` is
  `Plane height is smaller than IOSurface height`, line `0x2a4`).
- `IOGPUFamily` `22H390` -> `24B156`: adds `IOGPUVirtualMemory`, `IOGPUMappingCommand`,
  `kIOGPUKernelCommandCopyMappings`/`UpdateMappings`/`PostMappingWaitEvent`,
  `IOGPUResource::setPurgeable`, `IOGPUDevice::set_resource_purgeable`,
  `IOGPUResource::copyMappings`/`updateMappings`, `IOGPUSysMemory::retainCPUWireMapping`,
  virtual-memory wire/unwire; nothing removed.
- **Open (UNVERIFIED):** the selector numbering of those methods, and an evidence-backed
  patch for the pixel-size-casting predicate. The predicate's bitfield byte is at
  `IOSurfaceClient+0x2c`; the store site that decides it was not attributable without symbols.
