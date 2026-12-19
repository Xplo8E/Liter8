# Hybrid iOS 27 Round 7: Weather Map, Moon Card & Metal / `AGXCompilerCoreG9G12` Investigation

- **Date:** 2026-12-19
- **Track:** `weather-metal-r7` (Phase 1, read-only; zero source files modified; zero persistent device edits)
- **Target:** `iPhone11,6` (`d331pap`, A12 `applegpu_g11p`), `24B156` (iOS 27.2.1) userland on `22H390` (iOS 18.7.12) kernel/SEP (live boot `2026-12-19 19:39:52`, `2,051`-record build)
- **Device identity verified:** `/System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12` matches `hybrid-bundle/donor-overlay` SHA-256 `803d032e8e379fc96e8c5906986080449617299c73ba1205c96813a3286ceaab` (`4,985,568` B, patched with `_apply_agx_hybrid27_abi_patches`: `AGXCompilerCoreG9G12`, `storageMode #0xd0`, `pixelFormat lsr #42`).
- **Evidence hygiene:** All temporary device probes were uploaded to `$JB/var/tmp/`, executed over dedicated port `2253`, and removed (`sftp rm` also cleared the first `/var/tmp/metal_r7_probe`); `iproxy 2253` exited cleanly (`pgrep -fl "iproxy 2253"` -> `none`); `/tmp/agx_{disasm,ll}_r7.txt` removed. No ECIDs, serials, tickets, or credentials recorded.

---

## Executive Summary

| Question / Finding | Evidence Level | Result |
| --- | --- | --- |
| Does `22H390` `AGXMetalA12` + `24B156` `AGXCompilerCoreG9G12` / `MTLCompilerService` reject `air64_v29` metallibs? | **Disproven live** | **NO.** `VectorKit`, `WeatherUI`, `WeatherMaps`, `NanoUniverse`, `ClockKitUI`, `QuartzCore`, and `AlloyCommonLibrary` load and JIT-compile via `MTLCompiler upgrade pass forced to use air version 2.7`. |
| Does `AGXMetalA12` / `IOGPUMetalCommandBuffer` / `AGXAcceleratorG11P` silently drop draw calls or clear to black? | **Disproven live (`uid=0` and `uid=501`)** | **NO.** Clear, solid/textured/indexed/cull/viewport/scissor draws, `ASTC`, `swizzle`, `2DArray`, `Cube`, `12/12` pixel formats, blend ops/factors/writeMasks, `stencil`, `LoadActionLoad`, `MRT`, `MSAA 4x + Depth32F_Stencil8 + Resolve`, `MTLHeap`, `MTLFence`, `MTLSharedEvent` (2 queues), `MTLArgumentEncoder`, `IOSurface` `BGRA8_sRGB`, and `CAMetalLayer` offscreen drawables (`pf=80,81,552,554,115`) all pass with exact expected readback pixels. |
| Does `VectorKit` itself render black on this boot? | **Disproven live (`com.apple.MapKit.SnapshotService`)** | **NO.** `MKMapSnapshotter` rendered bright, non-black `768x768` maps across **all 6 tested modes** (`std_light_2d`, `std_dark_2d`, `muted_dark_2d`, `sat_dark_2d`, `sat_globe_3d`, `std_dark_3d_pitch60`) even with `DYLD_INSERT_LIBRARIES=/usr/lib/lhook:/usr/lib/l8hybrid27.dylib`. |
| `air.simd_*` / `air.quad_*` unlowered-intrinsic failures (`22H390` `AGXMetalA12` × `24B156` `AGXCompilerCoreG9G12`) | **Resolved — NOT a regression (live + `22H390`/`24B156` static RE)** | **Expected stock A12 (`g11p`, `Apple5`) behavior.** Live `MTLDevice` reports `supportsQuadShufflesAndBroadcast=1` and `0` for `supportsQuadReduction`, `supportsSIMDReduction`, `supportsSIMDShuffleAndFill`, `supportsSIMDShufflesAndBroadcast`, `supportsSIMDGroup`, `Apple6`. Both `22H390` `AGXCompilerCore` and `24B156` `AGXCompilerCoreG9G12` map `0x1000b` (`g11p`) to the quad-shuffle-only vtable (`0x1cb4e68f0` / `0x217012d88`); `simd_*` and `quad_sum` lowering (`0x1cb4f7b9c` / `0x217023fb0`) starts at `g12p` (`0x1000c`, A13). **Do NOT patch `_apply_agx_hybrid27_abi_patches`.** See §5. |
| Exact cause of **Weather map (`VectorKit`) pure black** and **Weather Moon (`aegir_*`) tilted pure black square** | **Not yet reproduced offline — unverified on-screen** | **Not explained by `air.{simd,quad}_*`** (`Weather`, `FindMy`, and `Photos` live `libraries.data` contain **0** `air.quad_*`/`air.simd_*` intrinsics; `Weather` compiled `aegir_pass_vsh`, `aegir_luna_fsh`, `aegir_threshold_fsh`, `aegir_post_fsh`, `Polygon*`, `wind_*`, and `WeatherV136DefaultBackground_shader_227::vfx_fragment` cleanly at `22:14`). Requires unlocked live capture on the `CAMetalLayer` / `RenderServer` / `MoonView` presentation path (see §4). |

---

## 1. Live `AGXMetalA12` / `AGXCompilerCoreG9G12` / `air64_v29` Probe Matrix

All probes built with `xcrun -sdk iphoneos clang -arch arm64e -mios-version-min=18.0` and ad-hoc signed.

### 1.1 Descriptor ABI Audit (`AGXMetalA12` `803d032e...`)
- Disassembly of all 42 `_descriptorPrivate` (`0x45bc80`) / `descriptorPrivate` (`0x45cde0`) call sites confirmed:
  - All 16 `MTLRenderPipelineAttachmentDescriptorPrivate.pixelFormat` shifts read `lsr x21, x8, #42` (patched cleanly); blending/writeMask go through ObjC getters.
  - `initImplWithDevice` (`0x3f46b0..0x3f4c5c`) reads `MTLTextureDescriptorPrivate` at `+0x08`, `+0x48`, `+0x54`, `+0x60`, `+0x68`, `+0x70`, `+0x80`, `+0x98`, `+0xa8` (`colorSpaceConversionMatrix`), and `+0xd0` (`storageMode`); live `24B156` ivar dump confirms `instanceSize = 232` (`_private off=16`) matches those offsets (note: `resolvedUsage` moved `+0xb0 -> +0xc0` and `cpuCacheMode` moved `+0xb8 -> +0xc8`, not directly loaded at `0x3f46b0..0x3f5200`).
  - **Gap (not completed):** full automated `22H390` vs `24B156` `Metal.framework` `_private` struct diff script hit DSC chained-pointer decoding on `objc_classlist` (`Found 0`); `mnt22_metal_r353tgz5` was detached cleanly (`-force`).
- Live `MTLRenderPipelineColorAttachmentDescriptorPrivate` bitfield positions (`24B156`): `blendingEnabled` b0..1, `rgbBlendOp` b2..4, `alphaBlendOp` b5..7, `srcRGB` b8..12, `srcAlpha` b13..17, `dstRGB` b18..22, `dstAlpha` b23..27, `writeMask` b32..36, `logicOpEnabled` b37, `logicOp` b38..41, `pixelFormat` b42..63. All tested `writeMask` (`None`/`Red`/`Green`/`All`), `blendOp` (`Add`/`Max`/`Min`/`RevSub`), and `blendFactor` (`SrcA`/`One`/`DstC`/`1-DstC`) draws passed.

### 1.2 Rendering, Texture, Sync & Presentation Tests (All Passed)
- **Inline MSL + Core draw (`uid=0` and `uid=501`):** clear blue `(0,0,255,255)`, solid red `RGBA8Unorm`/`RGBA8_sRGB`/`BGRA8Unorm`, blended `(128,0,128,255)`, depth-tested, `vertexDescriptor`, texture sample, `compute` buffer write (`0xdeadbee0..3`), `Private` RT + blit readback.
- **12/12 pixel formats (clear blue -> draw red):** `R8Unorm(10)`, `RGBA8Unorm(70)`, `RGBA8_sRGB(71)`, `BGRA8Unorm(80)`, `BGRA8_sRGB(81)` (also tested `float4(1,0.5,0,1)` -> `BGRA=(0,188,255,255)`), `RGB10A2(90)`, `RG11B10F(92)`, `RGBA16F(115)`, `BGRA10_XR(552)`, `BGRA10_XR_sRGB(553)`, `BGR10_XR(554)`, `BGR10_XR_sRGB(555)`.
- **Advanced textures & state:** `ASTC_4x4_sRGB(186)`, `ASTC_4x4_LDR(204)`, `ASTC_8x8_sRGB(190)`, `ASTC_8x8_LDR(208)`, `swizzle_R->B` (view & direct descriptor), `2DArray` slice 1, `Cube +X`, `BGRA8_sRGB` Private & `IOSurface` RT, `MRT` (`RGBA8` + `BGRA8`), `stencil=7`, `LoadActionLoad` + `wmRed`, `MSAA 4x + Depth32F_Stencil8 + Memoryless + Resolve`, `drawIndexedPrimitives` + `viewport` + `scissor` + `cull`, `MTLArgumentEncoder` (argbuf). *(Expected validation assert: `MTLTextureCompressionTypeLossy` is unsupported on A12.)*
- **Sync & `CAMetalLayer`:** `MTLHeap` + `MTLFence` + `TextureView` + mipmaps + blit (`255,128,64,255`); `MTLSharedEvent` cross-queue signal/wait (`0x42424242`, `sigVal=1`); `CAMetalLayer` `nextDrawable` returns valid `IOSurface`-backed drawables for `pf={80,81,552,554,115}`; offscreen `presentDrawable:` readback returned `BGRA=(0,0,255,255)`.
- **`air64_v29` (`MTLB` ver `2.9`, `32023.922.4`) metallibs:**
  - `VectorKit/default.metallib` (`340` funcs): `3/3` compute OK (`downscaleTexture`, `clearTexture`, `DaVinci::resetLM` incl. tile PSO), `6/6` sampled V/F PSOs OK (`Stars`, `FlyoverOverlay`, `FlyoverMorph`, `ARCameraImage`, `DaVinci::ground_base`, `DaVinci::ground_depth`). `AlloyCommonLibrary.metallib`: `13` funcs loaded.
  - `WeatherUI/default.metallib` (`26` funcs): `3/3` compute OK, `9/9` tested V/F PSOs OK (`aegir_pass_vsh` + `aegir_luna_fsh`/`aegir_threshold_fsh`/`aegir_post_fsh`/`aegir_display_fsh`/`aegir_starfield_fsh`, `droplets`, `frost`, `weather_material_match`). `ForegroundEffectShaders.metallib`: `5` funcs, PSO OK.
  - `WeatherMaps/WeatherMapsMetalLib.metallib` (`11` funcs): `1/1` compute OK, `4/4` V/F PSOs OK.
  - `ClockKitUI/default.metallib` (`3` funcs): `3/3` compute OK.
  - `NanoUniverse/default.metallib` (`67` funcs): `10/11` tested V/F PSOs OK (only synthetic mismatched pair `calliope_pass_vsh` + `calliope_luna_fsh` rejected), `2/3` compute OK. `NUNICalliopeShadersCompanion.metallib` is a binary archive (no `applegpu_g11p` slice; `NUNICalliopeRenderer` cleanly falls back to JIT in `9.8 ms`).

### 1.3 Live `VectorKit` (`MKMapSnapshotter`) & `NanoUniverse` Renders
- **`MKMapSnapshotter` (`com.apple.MapKit.SnapshotService`, PID `426`, running with `DYLD_INSERT_LIBRARIES=/usr/lib/lhook:/usr/lib/l8hybrid27.dylib`):**
  - `std_light_2d`: `768x768 mean=(186.7,219.1,224.6) nz=589824/589824`
  - `std_dark_2d`: `768x768 mean=(54.6,79.5,112.9) nz=589824/589824`
  - `muted_dark_2d`: `768x768 mean=(34.2,55.1,84.3) nz=589824/589824`
  - `sat_dark_2d`: `768x768 mean=(88.4,102.2,90.7) nz=589824/589824`
  - `sat_globe_3d`: `768x768 mean=(58.7,76.2,74.7) nz=589049/589824`
  - `std_dark_3d_pitch60`: `768x768 mean=(70.3,84.7,109.2) nz=589824/589824`
- **`NUNIAegirRenderer` (`style=2`) / `NUNICalliopeRenderer` (`style=3`) standalone:**
  - `cb=4 err=none`; rendered starfield pixels (`aegir_pf81`: `nz=696/16384`, `aegir_luna_focused`: `nz=365/65536 maxBGRA=(255,57,254,59)`, `calliope_pf81`: `nz=705/16384 firstNZ_BGRA=(158,55,158,55)`).
  - Caveat: standalone probe passed `~iphone` rather than `WeatherUI`'s `c4a-aegir.art` / `c4n-aegir.art` (`1,769,640` B, header `0b00090b80048004`, `1152x1152`) delegate, emitting `AegirResourceManager: missing artwork`; note also the magenta tint (`R≈B, G≈A`) on the starfield pixels should be re-checked with `WeatherUI`'s `MoonView` assets loaded.

---

## 2. Investigated & Cleared: Unlowered `air.simd_*` & `air.quad_*` Intrinsics (`AGXMetalA12` × `AGXCompilerCoreG9G12`)

- **Corrected conclusion (see §5 for full `#46` RE proof):** Initially flagged against `MTLGPUFamilyApple5 == 1`, but live selector queries confirm A12 (`applegpu_g11p`) does **not** advertise SIMD-group/quad reductions or SIMD shuffle-and-fill (`supportsQuadShufflesAndBroadcast = 1`; `supportsQuadReduction`, `supportsSIMDReduction`, `supportsSIMDShuffleAndFill`, `supportsSIMDShufflesAndBroadcast`, `supportsSIMDGroup`, `MTLGPUFamilyApple6` are all `0`). Both `22H390` `AGXCompilerCore` and `24B156` `AGXCompilerCoreG9G12` map `0x1000b` (`g11p`) to the quad-shuffle-only intrinsic table (`0x217012d88`), matching stock iOS 18.
- **Live inline MSL matrix (`metal_r7_simd`, 11/12 failed):**
  - **FAIL:** `FRAG` `quad_sum.f16`, `quad_sum.f32`, `simd_sum.f32`, `simd_min.f32`, `simd_shuffle_xor.f32`, `simd_broadcast_first.f32`; `COMP` `quad_sum.f16`, `simd_sum.f32`, `simd_min.f32`, `simd_shuffle_xor.f32`, `simd_shuffle_and_fill_down.f32`.
  - **PASS:** `FRAG` `quad_shuffle_xor.f32`.
- **Live shipping-metallib impact (expected on A12, non-SIMD fallbacks exist):**
  - **`QuartzCore.framework/default.metallib`: `16/52` non-const compute/tile kernels FAIL** (`ok=36 fail=16`):
    - `compute_simd_blur_{5,7,11,15,19,23,27}` (`7`) -> `air.simd_shuffle_and_fill_down.v4f16`
    - `tile_simd_blur_{5,7,11,15,19,23,27}` (`7`) -> `air.simd_shuffle_and_fill_down.v4f16`
    - `tile_average_luma` -> `air.simd_sum.v2f32` (fallback `tile_average_luma_quad` exists)
    - `compute_apl_fast` -> `air.simd_sum.v3f32` (fallback `compute_apl` exists)
  - **`NanoUniverse.framework/default.metallib`: `1/3` compute/tile kernels FAIL:** `calliope_bloom_downsample_tsh` -> `air.quad_sum.f16` (fallbacks `calliope_bloom_downsample_{vsh,fsh}` exist).
  - **`VectorKit` (`3/3`), `WeatherUI` (`3/3`), `WeatherMaps` (`1/1`): `0` failures.**
- **Note:** Because `24B156` dropped A12 (`iPhone11,x`), `QuartzCore`'s runtime guard for `compute_simd_blur_*` on A12 was not fully disassembled (zero `QuartzCore` crashes and zero `air.simd_*`/`air.quad_*` cache entries observed on the `19:39:52+` boot).

---

## 3. Live App `com.apple.metal` Caches & Environment (`19:39:52+` Boot)

- **Zero crashes** for `Weather`, `WeatherWidget`, `WeatherPoster`, `AegirPoster`, `FindMy`, `Photos`, or `MTLCompilerService` on the current `19:39:52+` boot.
- **All three apps actively compiled shaders on the current boot:**
  - `Weather` (`22:14`, `functions.data` `1,048,576` B, `32023/libraries.data` `999,424` B): `aegir_pass_vsh`, `aegir_luna_fsh`, `aegir_threshold_fsh`, `aegir_post_fsh` (NOT `calliope_bloom_downsample_tsh`), `VectorKit` `Polygon*`/`Tile::*`/`Label::*`, `WeatherMaps` `wind_intensity_*`/`wind_particle_blend_*`, `WeatherV136DefaultBackground_shader_227::vfx_fragment` (note: contains `air.barycentric_coord`, not tested in isolation). `0` `air.quad_*`/`air.simd_*` intrinsics.
  - `FindMy` (`22:21`, `functions.data` `442,368` B): `DaVinci::ground_base_vertex`/`ground_fragment`, `Icon::shadow_*`, `Label::*`. `0` `air.quad_*`/`air.simd_*` intrinsics.
  - `Photos` (`22:10`, `functions.data` `360,448` B): `PXGSprite*`, `PXGTextureUniforms`, `ci_clamp_to_alpha_*`. `0` `air.quad_*`/`air.simd_*` intrinsics.
- **`TweakInject` note:** `SpeedAds2k26.dylib` filters `com.apple.UIKit` (`SpeedAds2k26.dylib.roothidepatch -> /usr/lib/DynamicPatches/AutoPatches.dylib`, touched `22:27`); `SnapshotService` is NOT a `com.apple.UIKit` process, whereas `Weather`, `FindMy`, and `Photos` all are. `MTLCompilerService` also loads `lhook` + `l8hybrid27.dylib`.
- **Historical context:** `Weather`'s `MapOverlays` cache populated at `22:14` (`1.29 MB` `Cache.db`), confirming network tile fetches ran.

---

## 4. What Remains Unverified & Discriminating Next Steps

No speculative patch to `VectorKit`, `WeatherUI`, `NanoUniverse`, or `AGXMetalA12` should be applied for the black Weather map/Moon yet — our probes ruled out `air64_v29` rejection and generic `AGXMetalA12`/`IOGPU` draw drops, leaving **three** discriminating live tests (requiring an unlocked device / Phase 2 go-ahead):

1. **On-screen `CAMetalLayer` / `RenderServer` / `UIKit` path vs `SnapshotService`:** Open Weather (map + Moon card), Find My, and Photos Library while capturing live `idevicesyslog` (filtering `Weather`, `FindMy`, `Photos`, `MTLCompilerService`, `backboardd`, `QuartzCore`, `Aegir`, `VectorKit`, `PSO error`, `AGX`). Also A/B test with `SpeedAds2k26.dylib` temporarily disabled (and note whether Weather's animated sky VFX renders blue while only Map/Moon are black).
2. **Weather Moon `c4a-aegir.art` + `NUNIAegirRenderer` live trace:** Confirm whether `WeatherUI` `MoonView` loads `c4a-aegir.art`/`c4n-aegir.art` successfully (and whether the magenta `R≈B, G≈A` tint seen in standalone `NUNIAegirRenderer` reproduces or is solely from missing artwork), and check whether `WeatherV136DefaultBackground`'s `air.barycentric_coord` compiles/executes cleanly.
3. ~~`AGXMetalA12` × `AGXCompilerCoreG9G12` `simd_*`/`quad_*` lowering RE~~ — **Closed in §5** (expected A12 `g11p` behavior; no `_apply_agx_hybrid27_abi_patches` fix warranted). Remaining optional check: confirm `24B156` `QuartzCore` still skips `compute_simd_blur_*` on A12 and does not drop an A12 fallback path, and complete the `22H390` vs `24B156` `Metal.framework` `_private` struct diff if another rendering mismatch surfaces.
4. **Separate note:** `MTLCompilerService` currently loads `lhook` + `l8hybrid27.dylib` (`ElleKit loaded`); worth verifying whether keeping `MTLCompilerService` uninjected (`kHardDeny` candidate) avoids overhead/interference (no crash observed on this boot).

---

## 5. Follow-up `#46`: Root Cause of `air.simd_*` / `air.quad_*` Unlowered Intrinsics

**Verdict:** **NOT a `22H390 AGXMetalA12` × `24B156 AGXCompilerCoreG9G12` ABI bug, and NOT a target for `_apply_agx_hybrid27_abi_patches`.** The 16 `QuartzCore` compute/tile kernels, `calliope_bloom_downsample_tsh`, and the 11/12 inline `simd_*`/`quad_*` intrinsics fail because **A12 (`applegpu_g11p`, `MTLGPUFamilyApple5`) genuinely lacks SIMD-group/quad reductions and SIMD shuffles/broadcasts/fill** — both in `AGXMetalA12` capability queries and in **both** `22H390` `AGXCompilerCore` and `24B156` `AGXCompilerCoreG9G12`. Spoofing `gpu_id` (`0x1000b -> 0x1000c`) in `AGXMetalA12` would emit `g12p` (A13) instructions unsupported on A12 silicon.

### 5.1 Live `AGXMetalA12` Capability & 18-Intrinsic Split (`d331pap`, `2253`)
- `device=Apple A12 GPU arch=applegpu_g11p`
  - `supportsQuadShufflesAndBroadcast = 1`
  - `supportsNonUniformThreadgroupSize = 1`
  - `supportsFamily(Apple4=1004) = 1`, `supportsFamily(Apple5=1005) = 1`
  - `supportsQuadReduction = 0`
  - `supportsSIMDReduction = 0`
  - `supportsSIMDShuffleAndFill = 0`
  - `supportsSIMDShufflesAndBroadcast = 0`
  - `supportsSIMDGroup = 0`
  - `supportsShaderBarycentricCoordinates = 0`
  - `supportsFunctionPointers = 0`
  - `supportsFamily(Apple6=1006) = 0`, `supportsFamily(Apple7=1007) = 0`, `Metal3(5001) = 0`, `Metal4(5002) = 0`
- **18/18 exact match to vtable split (default AND `MTL_FORCE_AIR_VERSION=2_9` -> `Using MTLAIRVersion2_9`):**
  - **7/7 Group 1 (`0x217012d88`) PASS:** `quad_broadcast`, `quad_shuffle`, `quad_shuffle_up`, `quad_shuffle_down`, `quad_shuffle_xor`, `quad_shuffle_rotate_up`, `quad_shuffle_rotate_down`.
  - **11/11 Group 2 (`0x217023fb0`) FAIL (`Encountered unlowered function call`):** `simd_broadcast`, `simd_shuffle`, `quad_sum`, `quad_min`, `simd_sum`, `simd_ballot`, `quad_ballot`, `simd_all`, `quad_all`, `quad_is_first`, `simd_is_first`.
- **`MTL_FORCE_AIR_VERSION=2_9` ruled out the `air version 2.7` log hypothesis:** `MTLCompiler.framework/Versions/32023/MTLCompiler` (`0x28ff56e9c`, caller `0x28ff570b4: ldp w2, w3, [x23, #0x28]`, filled by `0x28ff56d84` from `[x20+0x30]`) logs `"MTLCompiler upgrade pass forced to use air version %d.%d"`; forcing `MTLAIRVersion2_9` (and `2.8`/`2.9` on `metal_r7_qc`, which still printed `MTLAIRVersion2_0` due to dot syntax) did not change lowering. *(Note: `MTL_FORCE_AIR_VERSION=2_9` affects `Metal.framework`'s frontend version global; it was not verified whether `MTLCompilerService` XPC also changed `[x20+0x30]` to `2.9`, though the static vtable proof below makes AIR version irrelevant.)*

### 5.2 Static Proof in `24B156 AGXCompilerCoreG9G12` vs `22H390 AGXCompilerCore`
- **`24B156 AGXCompilerCoreG9G12` (`0x216ea2000`):**
  - `_MTLCompilerCreate` (`0x216eaa0c4` -> `0x216ea7a28`) passes `x24 = *(uint32_t *)input` (`gpu_id`) to target factory `0x216ff0d0c`.
  - `0x216ff0d0c` selects:
    - `0x10009`, `0x1000a`, `0x1000b`, `0x10017` (all G11 / A12 family; `22H390 AGXMetalA12` `0x3fb0cc` selects `0x1000b` or `0x10017` -> `"g11p"` at `0x6a110`/`0x42a6af`) -> `0x216ff0e50` -> `vt = 0x26aee4bb0` -> `vt+0xe8 = 0x217012d88` (**Group 1: `quad_broadcast`/`quad_shuffle*` only**; `vt+0x230 = 0x216ff2588` = bare `ret`!).
    - `0x1000c` (`g12p-a0`, A13) -> `0x216ff11ec` -> `vt = 0x26aee5340` -> `vt+0xe8 = 0x217023fb0` (**Group 2: calls `0x217012d88` + registers `simd_*`, `quad_sum`, `quad_min`, `quad_ballot`, `simd_ballot`, `*_all`, `*_is_first`, `simd_shuffle_and_fill_*`**; `vt+0x230 = 0x21702c920`).
    - `0x1000e` (`g13p-a0`, A14) / `0x10010` / `0x10019` -> `vt = 0x26aee5bb0` -> `vt+0xe8 = 0x217023fb0` (same Group 2).
    - `g11p` (`0x26aee4bb0`) and `g12p` (`0x26aee5340`) differ in **28 vtable slots** (not just `+0xe8`), confirming distinct GPU target backends.
- **`22H390 AGXCompilerCore` (`0x1cb377000`, mounted read-only from `094-33029-046.dmg`, detached cleanly):**
  - Identical split: **3** `QUAD_ONLY` vtables (`0x1cb4e68f0`) and **6** `SIMD+QUAD_SUM` vtables (`0x1cb4f7b9c`).
  - `0x1cb4ced78` (`0x10009`/`0x1000a`/`0x1000b`) initializes via `0x1cb4cf800..0x1cb4cf9a4` -> `vt = 0x1f4eaa6e0` -> `vt+0xe8 = 0x1cb4e68f0` (**the same `QUAD_ONLY` vtable**).
- **`AGC_*` env forwarding table note:** `AGXMetalA12` (`0x478550`) vs `24B156 AGXMetalA13` (`0x1e0939bf0`, `0x138 = 39` entries) only lists env var names propagated to `MTLCompilerService`; A13 adds `AGC_HFP8_ENABLE_SATURATE`, `AGC_ENABLE_TEXTURE_ATOMICS_EMU`, and `MTL_COMPAT_NO_OOB_FAULT` — none affect `simd_*` lowering.
- **Fallbacks present in `24B156` frameworks:**
  - `QuartzCore`: contains `compute_apl` alongside `compute_apl_fast`, and `tile_average_luma_quad` alongside `tile_average_luma` (kernel pointers in `__AUTH_CONST`, e.g. `0x1e2265f90`, `0x1e2266310`, `0x1e2266730`).
  - `NanoUniverse`: contains `calliope_bloom_downsample_{vsh,fsh}` and `calliope_bloom_chain_{downsample,upsample}_csh` alongside `calliope_bloom_downsample_tsh` (`0x2d373c378`).
- **Remaining gap / unverified:** Disassembly of `24B156` `QuartzCore`'s exact runtime guard selecting `compute_simd_blur_*` (and whether any `QuartzCore` blur path fails silently on A12 without crashing), plus the exact reason `0x1000b` is labeled `g11p` in `22H390 AGXMetalA12` (`0x6a110`) vs `g11g-a0` in `24B156 AGXCompilerCoreG9G12` (`0x216ea7c8c` — both still map to the same G11 `QUAD_ONLY` vtable). Also note `22H390` `QuartzCore` had no `compute_blur_*` string difference checked here; verify against `22H390` `QuartzCore` only if an actual blur glitch appears on device.
