# Round 15: Apple Music lossless `-42650` fixed via `FairPlayIOKit` AOCP query bridge

- **Date:** 2026-12-29
- **Device:** `iPhone11,6` (`d331pap`), `24B156` userland on `22H390` kernel (`xnu-11417.140.69.706.66~1/PATCHED_ARM64_T8020`), RootHide, `--with-sep`.
- **Base commit:** `dc9ec4a`
- **Evidence labels:** `[HW]` live device run, `[LOG]` filtered `oslog --info` capture, `[STATIC]` binary/disassembly/manifest inspection, `[EMU]` offline ARM64 stub emulation.
- **Scope:** No ECIDs, nonces, serials, TSS tickets, session/tunnel keys, account identifiers, or raw captures are recorded here.

## Summary

Every Apple Music lossless failure (`-42650`) on the hybrid `24B156`/`22H390` boot was caused by a single missing `24B156` `FairPlayIOKit` `SendFPMessage` opcode: **`0x708616208c871d43`** (`op 0x1b6e`), a pure read-only, non-cryptographic AOCP policy status query.

`KernelHybridFairPlayAOCPQueryResolver` (`kernel-hybrid-fairplay-aocp`, 97 patch records; `boot-hybrid-sep` 2,223 -> **2,320**) bridges only that opcode to `22H390`'s untouched response builder and `sel 0x6` tunnel encryption, returning the truthful non-AOCP context enum `0x8b7c14b14a36d434`. On the first hardware boot of that kernelcache, Apple Music lossless playback succeeded with **0** `-42650` / `-4275x` errors and `err:0` across `FigPKDCPECryptorSetKeyRequestResponse` and `keyManager_processOfflineKeyInternal`.

## 1. Diagnostic isolation (`[HW]` / `[LOG]`)

A temporary, non-repository diagnostic kernelcache (`Kernelcache.diag.im4p`, SHA-256 `d83542343e1974f2e32aad3efbb4d33490de3634639b59662c37b2eb9156f0f9`, 492 changed bytes over the 2,223-record base `4ae9e25d…`) mapped the 7 remaining `24B156`-only `SendFPMessage` opcodes (beyond the already-shimmed `0xf4272de7756d1401`) to distinct sentinel error codes `-42751..-42757` (and `-42750` for any other unknown opcode) while leaving valid `22H390` opcodes and non-`-42650` errors untouched:

| `24B156`-only opcode | Sentinel | Live hits |
| --- | --- | --- |
| `0x08ea7b521936e30b` | `-42751` | 0 |
| **`0x708616208c871d43`** | **`-42752`** | **1,353** |
| `0x83c618a501e9931a` | `-42753` | 0 |
| `0x9273a192b15e9f05` | `-42754` | 0 |
| `0xc5af4fd67b80334b` | `-42755` | 0 |
| `0xd2554867f82d7e7f` | `-42756` | 0 |
| `0xf74d65343fc20c68` | `-42757` | 0 |
| Any other unknown opcode | `-42750` | 0 |
| Original `-42650` | `-42650` | 0 |

The 1,353 `-42752` hits spanned `FigPKDCPECryptorSetKeyRequestResponse`, `FigPKDKeyManager keyManager_processOfflineKeyInternal`, `ICMusicContentKeySession`, `FigStreamPlayer`, and `AVPlayer`.

## 2. Static protocol analysis (`[STATIC]` / `[EMU]`)

In `24B156` `com.apple.driver.FairPlayIOKit` (`0xfffffff009536778` -> `0xfffffff00956cbe8`):

- `0x708616208c871d43` (masked `0x19e0f0addd939a7f`) is a read-only, non-cryptographic AOCP policy query.
- Response is `outlen1 = 40`, `outlen2 = 48`: identical `0x1c`-byte prefix as `0xae7bfed0b1336992`, followed at `+0x1c..+0x27` by the 12-byte TLV `BE16(0xe257) || BE16(0x0008) || LE64(enum)`.
- Possible enum values:
  - `0x8b7c14b14a36d434`: non-AOCP context (`e257000834d4364ab1147c8b`).
  - `0xa500655982c538d1`: AOCP-eligible context when global `*(0xfffffff00afa9490) == 0` (AOCP absent).
  - `0x0051e5a5f4a5fe8d`: AOCP active (**never** return on `22H390`).

## 3. Production resolver (`Sources/Liter8Core/Resolvers/Kernel/KernelHybridFairPlayAOCPQueryResolver.swift`)

- **Plan wiring:** `KernelBootHybridSEPResolver` (`boot-hybrid-sep`), immediately after `KernelHybridFairPlayCreateResolver` (`2,223 + 97 = 2,320` records, 2,320 unique offsets).
- **Cave placement:** 95-word combined shim in `com.apple.kernel.__TEXT_EXEC,__text` zero padding (`0xe49d20..0xe49e9b`, immediately after `KernelHybridFairPlayCreateResolver`'s `0xe49cc8..0xe49d1b`; `headSlackWords = 1122`, `tailReserveWords = 50`).
- **Site A (`0xfffffff00971f768`):** unique 10-word prefix ending before `mov x17, #0x425; braa x9, x17`. Only when `[x25,#0x30] == 0x19e0f0addd939a7f`, sets `w25 = 0x42a` and branches to `22H390`'s `0xfffffff0096dc82c` (`0xae7b`, allocates `0xc00`-byte response buffer and populates the `0x1c`-byte prefix). Non-matching opcodes restore `x10`, `x11`, `NZCV`, and `sp`, replay `mov x17, #0x425`, and branch to `braa x9, x17` (`x8` is dead at `0xfffffff00973ff28: mov w8, #0x67d5`).
- **Site B (`0xfffffff0096fc370`):** unique 8-word prefix ending before `sub w8, w4, #0x3cf` (preserving `bti j` at `0xfffffff0096fc36c`). Saves `x6..x17` and `NZCV`, checks workspace `ws = [orig_sp+0x1618]` is non-null kernel pointer with `[ws,#0x30] == 0x19e0f0addd939a7f`, checks `dst_va` and mask tables `[orig_sp+0x13b0/13b8/13c0]`, writes the 12-byte masked TLV `e257000834d4364ab1147c8b` using `22H390`'s own byte mask, sets `w3 = 0x28` (40 B -> 48 B padded), restores all registers/`NZCV`/`sp`, replays `sub w8, w4, #0x3cf`, and resumes stock `Pass1` + `Pass2` CBC encryption.

## 4. Verification

### Static, emulation, and host tests

- `liter8 apply kernel boot-hybrid-sep`: exit `0`, 2,320 records, 2,320 unique offsets, 367 changed bytes vs the 2,223-record base (zero diffs outside `0xe49d20..0xe49e9c`, `0x271b768`, `0x26f8370`).
- `[EMU]` Exact emitted shim bytes executed in `emu_lite`: 12/12 passed (Site A match/misses, Site B `0x7086` 12-byte rewrite, `0xae7b`/`0xf427` pass-through, null/non-kernel guards, register/`NZCV`/`sp` preservation).
- `Kernelcache.im4p` round-trip verified (`krnl`, 18,963,429 bytes, SHA-256 `305e3a2f912dfedcec5a7c03109d73f3533c27351a53e497c4131a27f8930bb8`; raw output SHA-256 `04f153304e0aa1742002f91b199b61e6399b162ccb6555d0c733480ea4ac07e4`).
- `swift test -c release` against real `22H390` fixture root (`LITER8_FIXTURE_ROOT=.../22H390/fixture-root`) and real `24B156` `kc24.bin`:
  - `KernelHybridDeveloperModeResolverTests`: 1/1 passed.
  - `KernelHybridFairPlayAOCPQueryResolverTests`: 2/2 passed (0 skipped; resolution, `GuardedPatchApplier` idempotency, re-resolution idempotency, tampered Site B fail-closed, real `24B156` `MH_FILESET` fail-closed).
  - `KernelHybridFairPlayCreateResolverTests`: 1/1 passed.

### Hardware boot (`[HW]` / `[LOG]`)

- Booted `work-d331pap-hybrid27/Ramdisk` (`Kernelcache.im4p` `305e3a2f…`) via `liter8 fw boot --board d331pap --fresh-ticket` (`BOOT_RC=0`). Rollback set `Ramdisk-r15-2223-bak` (`4ae9e25d…`) kept untouched.
- Core daemons running (`SpringBoard`, `backboardd`, `lockdownd`, `audiomxd`, `medialibraryd`, `Music`, `mediaplaybackd`, `musicd`, `lskdd`) with zero new daemon crashes in CrashReporter.
- Brief early-boot USB reconnect recovered automatically before playback testing.
- **Operator confirmed:** Apple Music lossless track playback works.
- **Filtered `oslog --info` capture** (7.2 MB across launch and playback):
  - `-42650`: **0** (down from 436+ in Round 14 live capture).
  - `-42750..-42757`: **0** (down from 1,353 `-42752` hits in the diagnostic boot).
  - `-4266[0-9]`, `-42690`, `-42975`: **0**.
  - Key/decrypt lines (`22:11:45`–`22:12:01`):
    - `keyManager_createMovieIDInternal`: `err=0`.
    - `keyManager_processOnlineKeyInternal`: consumed key response and created decrypt context; `FigPKDCPECryptorSetKeyRequestResponse`: `err:0`; `contentKeyRequestDidSucceed` (`status:1`).
    - `keyManager_processOfflineKeyInternal`: created decrypt context with offline key, `err:0`.
    - `AudioConverterService`: `FigPKDCPELimitedCryptorCreateForBufferedAirPlay` succeeded; subsequent `FigPKDCPECryptorSetKeyRequestResponse`: `err:0`.
  - One earlier `fpfs_StopPlayingItem` logged `CoreMediaErrorDomain Code=-15697` at `22:11:58` prior to the `22:12:00` playback start; zero non-zero `err` values appeared on `FigPKD`, `FigCPECryptor`, `lskdd`, `FairPlay`, or `contentKey` lines.

## Known limits and unverified paths

- The shim does not currently perform `22H390`'s active `ctx_id` hash-table lookup before returning `0x8b7c14b14a36d434` for an encrypted `0x708616208c871d43` message passing `hdr[8..11] == len - 16`.
- Only one lossless playback session on one boot was verified here; repeat boots, offline downloads, video DRM, AirPlay playback, and Hi-Res/Dolby Atmos paths were not separately tested in this run.
- `0x8b7c14b14a36d434` worked directly, so trying the alternate non-AOCP enum `0xa500655982c538d1` was not necessary.
