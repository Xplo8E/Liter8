# iOS 27.2.1 (`24B156`) vs iOS 18.7.12 (`22H390`) `IOMobileFramebuffer::SwapEnd` ABI Diff

> **Scope & Provenance:** Binary evidence measured directly against the real `22H390` (`iPhone11,6` / `d331pap`) kernelcache (`kernelcache.release.iPhone11,2_4_6`), `24B156` (`iPhone12,5` / `d431ap`) kernelcache (`kc24.bin`), and `24B156` `IOMobileFramebuffer.framework` (`extracted/IOMobileFramebuffer`).

---

## 1. Selector & Struct Size Mismatch (`IOMobileFramebufferUserClient` Selector `5`)

- **Userland (`24B156` `IOMobileFramebuffer` `_kern_SwapEnd` at `0x22d459334`):**
  - Calls `IOConnectCallStructMethod(conn, selector=5, inputStruct=fb+0x18, inputStructCnt=0x6e0, NULL, NULL)` (`1,760` bytes).
  - `_kern_SwapBegin` (`0x22d4591cc`) zero-initializes `0x6e0` bytes at `fb+0x18`, writes `swap_id` at `fb+0xb0` (struct offset `+0x98`), and `_kern_SwapSetLayer` (`0x22d4598f4`) populates `surface_ids[4]` at `fb+0xb4` (struct offset `+0x9c`).
- **Kernel Dispatch (`IOExternalMethodDispatch` `sel[5]`):**
  - `22H390` (`0xfffffff007d82898`, FO `0xd7e898`): `scalarIn=0`, **`structIn=0x514` (`1,300` bytes)**, `scalarOut=0`, `structOut=0` → handler FO `0x2b79a9c` (`s_swap_end`) → tail-call FO `0x2b77c20` (`cmp w2, #0x514`, returns `kIOReturnError` `0xe00002bc` on mismatch; `IOExternalMethodDispatch` returns `kIOReturnBadArgument` `0xe00002c2`).
  - `24B156` (`0xfffffff00802f528`, FO `0x102b528`): **`structIn=0x6e0` (`1,760` bytes)** → handler FO `0x2a71e78` (`s_swap_end`) → tail-call FO `0x2a70204`.

---

## 2. Exact Field-by-Field Layout Comparison (`22H390` `0x514` vs `24B156` `0x6e0`)

Measured across `s_swap_end` (`0x2b79a9c` vs `0x2a71e78`) and `IOMobileFramebuffer::swap_submit` (`0x2b86e60` `x23` vs `0x2a806e8` `x22`):

| Struct Offset Range | `22H390` (`0x514`) | `24B156` (`0x6e0`) | Delta / Translation |
| --- | --- | --- | --- |
| `+0x000 .. +0x351` (`850` B) | `+0x008`, `+0x038`, `+0x098` (`swap_id`), `+0x09c` (`surface_ids[4]`), `+0x0ac`, `+0x0ec`, `+0x0fc`, `+0x10c`, `+0x14c`, `+0x150`, `+0x154`, `+0x15c`, `+0x16c`, `+0x17c`, `+0x180`, `+0x188`, `+0x198`, `+0x298`, `+0x2cc`, `+0x336`, `+0x337`, `+0x338`, `+0x34d`, `+0x34e`, `+0x34f`, `+0x351` | **100% identical offsets** (`+0x008` through `+0x351`) | `memcpy(dst, src, 0x352)` |
| `s_swap_end` entitlement flag (`uint8_t`) | `+0x3f0` (`ldrb w8, [x19, #0x3f0]` at `0x2b79ac0`) | `+0x3f2` (`ldrb w8, [x19, #0x3f2]` at `0x2a71ea0`) | `dst[0x3f0] = src[0x3f2]` (`+2` B shift) |
| Per-layer boolean flag array (`uint8_t[4]`, copied to `[swap+0x229+layer]`) | `+0x50c .. +0x50f` (`add x8, x23, #0x50c` at `0x2b8737c` → `0x2b874d8`) | `+0x52e .. +0x531` (`add x8, x22, #0x52e` at `0x2a80bc8` → `0x2a80ce8`) | `memcpy(dst + 0x50c, src + 0x52e, 4)` (`+0x22` B shift) |
| Remaining bytes in `[0x352 .. 0x514)` | Optional/zero-default fields | Shifted/extended iOS 27 fields (`+0x544..+0x6df`) | Zero-initialized (`memset(dst, 0, 0x514)` before field copies) |

---

## 3. Shim Design (`device/hybrid27fix/l8hybrid27.c`)

- Strictly PPL-safe (`DYLD_INTERPOSE` on `IOConnectCallStructMethod` and `IOConnectCallMethod`), strictly opt-in behind the trusted root-owned hybrid marker.
- Always calls stock first. Only when stock returns `kIOReturnBadArgument` (`0xe00002c2`) or `kIOReturnError` (`0xe00002bc`) **and** `selector == 5` **and** `inputStruct != NULL` **and** `inputStructCnt == 0x6e0` **and** the connection conforms to `IOMobileFramebufferUserClient` / `IOMobileFramebuffer`:
  1. Zero-initializes a stack `uint8_t translated[0x514]`.
  2. Copies `translated[0x000..0x351]` from `src[0x000..0x351]`.
  3. Copies `translated[0x3f0] = src[0x3f2]`.
  4. Copies `translated[0x50c..0x50f]` from `src[0x52e..0x531]`.
  5. Retries the stock IOKit call once with `(translated, 0x514)`.
- Hardware display rendering (`backboardd` / `SpringBoard` + `AGXMetalA12.bundle` donor overlay) remains **hardware-unverified** until an operator-directed device boot.
