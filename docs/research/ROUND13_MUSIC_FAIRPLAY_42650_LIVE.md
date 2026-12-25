# Round 13: Music lossless `-42650` captured in `FairPlayIOKit` selector `0x12`

Device: iPhone XS Max (`iPhone11,6`, `d331pap`, A12), hybrid 27.2.1 userland on
22H390 boot chain, RootHide. Live hardware capture with a minimal RSP client and
`l8-debugserver16 --waitfor=lskdd`; no source changes.

## Result

**The `-42650` is written by the 22H390 `com.apple.driver.FairPlayIOKit` user-client
selector `0x12` output structure in the failing Music request.**

| Observation | Evidence |
| --- | --- |
| `lskdd` calls `IOConnectCallStructMethod` selector `0x12` with `inputCnt=0xc18` and `outputCnt=0xc18` during the lossless key request. | Three calls at 12:10:21 and 12:10:24 captured; input structs mostly zero with 12 nonzero leading bytes (`in4/in6` begin `60 05 41 04 05 00 00 00 30 00 00 00`; `in5` begins `d0 27 40 04 05 00 00 00 30 00 00 00`). |
| `IOConnectCallStructMethod` returns `kIOReturnSuccess` (`x0=0`), but the kernel-filled 3096-byte output struct ends in `66 59 ff ff` at offsets 3092..3095. | Little-endian `0xffff5966` = **-42650**; all other output bytes are zero. Saved `ioc_out_4/5/6.bin`. |
| `lskdd` then replies to `mediaplaybackd` with an XPC dictionary: `key='data'` length 4096 starting `ff ff 59 66 00 00 00 00` and all remaining bytes zero; `key='status'` int64 = 0. | Captured at `xpc_dictionary_set_data`; caller LR offset in lskdd `0x184cd8`; saved `reply_4096.bin`. |
| The same selector `0x12` call during lskdd startup succeeds with real output data (nonzero bytes at output offsets 12..99) and no trailing error. | Startup call captured at 10:51:37 and saved as `ioc_out_3.bin`; `IOConnectCallStructMethod` return also `x0=0`. |
| So the failure is not `mediaplaybackd` generating the error or a failed outer `IOUserClient` return. | `lskdd` propagates the trailing selector-`0x12` error into its reply blob; `mediaplaybackd` logs the same -42650 from `ojnLk5...`. |

## Interpretation / boundary

The outer FairPlayIOKit selector table is unchanged, but the **22H390 kernel
FairPlayIOKit** (72.13) returns -42650 inside selector `0x12` output for the request
issued by **24B156 userland lskdd**. This matches the earlier Round 12 candidate:
inner LSKD / `StashedContext` / `PersistResumeParams` drift between the 22H390 kernel
kext and 24B156 userland. It is not caused by the app-certificate cache, the
EnhancedAudioSharedKeys file, lock state, or fpassetmanagerd.

## Next

1. Compare selector `0x12` in the extracted 22H390 and 24B156 FairPlayIOKit kexts to
   identify the exact inner check that returns -42650 and whether a stock-compatible
   kext pairing or narrow, fail-closed compatibility fix is viable.
2. Do not weaken FairPlay checks or fabricate output; any fix must keep the stock
   cryptographic result path intact.

## Addendum: static `SendFPMessage` analysis and live caller trace

Follow-up static analysis of the local 22H390 and 24B156 FairPlayIOKit kexts,
concrete ARM64 emulation, and a live caller breakpoint narrowed the `-42650`
root cause. No captured request was decrypted and no session key was extracted.

- `SendFPMessage` (`IOConnectCallStructMethod` selector `0x12`) uses an
  AES-CBC encrypted 64-bit-opcode `FPMessage` RPC, not the kernel-to-kernel
  `0x1bXX` TLV framing. After the decrypted header length check, the 22H390
  opcode BST has 26 entries and returns `-42650` on a miss at
  `0xfffffff00973ff20`.
- Three `24B156`-only 1-attribute / 48-byte opcodes fit the failing request:
  - `0xf4272de7756d1401` creates a handle in a new 1024-slot × 24-byte pool
    (`0xfffffff00afa94a0..0xfffffff00afafca2`) that is absent from 22H390;
    synthetic output lengths are `(36, 48)`.
  - `0x9273a192b15e9f05` destroys a handle from that pool; output `(28, 32)`.
  - `0x708616208c871d43` (`op 0x1b6e`) queries AOCP policy for an existing
    `ctx_id`; output `(40, 48)`.
- Live logs show only one successful 80-byte startup call before the failing
  48-byte calls, with no prior `CryptBeginParams` or context creation. This
  makes the Create-handle opcode the leading semantic candidate (about 70–80%
  confidence, unconfirmed); the AOCP query remains possible (about 20–30%).
- The failing 48-byte request comes through the sole `IOConnectCallStructMethod`
  selector `0x12` site (`lskdd` static `0x100bafee0`, via trampoline
  `0x100bb3b7c`). A live breakpoint at the upper trampoline `lb+0x74676c`
  showed the request entering the generic `com.apple.lskdd.xpc` client RPC
  dispatcher (`0x10051c800`, return offset `0x18bf84`). Startup uses separate
  direct call sites, so this caller alone does not distinguish the opcodes.

The 22H390 kext has no pool matching the 24B156 handle table and no large
zero-byte code cave; a narrow compatibility patch has not been written or
deployed. A definitive opcode discriminator is the plaintext selector-`0x12`
output lengths `(36,48)` vs `(40,48)` vs `(28,32)` on a 24B156 kernel.

Boundary unchanged: do not weaken FairPlay checks or fabricate cryptographic
output; any future fix must retain the stock cryptographic result path.
