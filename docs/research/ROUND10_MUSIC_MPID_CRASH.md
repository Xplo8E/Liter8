# Round 10: Music `MPIdentifierSet` crash investigation

Date: 2026-12-22. Device: iPhone XS Max (`iPhone11,6`, `D331pAP`), iOS 27.2.1 build `24B156` on `22H390` base. Firmware analyzed: local `24B156` iPhone12,3/iPhone12,5 IPSW DSC. Device and firmware source trees were read-only; only this report was written in the repo. No private IDs, account data, DB rows, or tokens are reproduced.

## Evidence classes

- **[DEV]** Read-only device observation via `tools/sshdev`.
- **[CRASH]** Fields and stack from the downloaded `.ips` report (crash address and object pointer omitted).
- **[STATIC-24B156]** Local, extracted `24B156` dyld shared-cache image/disassembly and ObjC metadata.
- **[STATIC-TWEAK]** Static inspection of the loaded tweak binary.
- **[INFER]** Interpretation, not directly observed runtime state.
- **[UNKNOWN]** Not established with available evidence.

## Result

**Status: ISSUES — crash is verified; exact bad value/source is not.** This is a real app crash, but the evidence does not prove an Apple framework defect, corrupted library row, tweak causation, hybrid-userland ABI drift, or malformed account response. Do not patch MediaPlayer or delete/reset Music data based on this crash alone.

The exact decoded exception is `NSInvalidArgumentException: -[__NSDictionaryM length]: unrecognized selector`. The relevant stack is:

```text
CoreFoundation forwarding / doesNotRecognizeSelector
-[MPIdentifierSet personalizedStore] + 32
-[MPIdentifierSet msv_jsonValue] + 808
MediaPlaybackCore (three anonymous frames)
-[MPCModelGenericAVItem _updateContentItemIncludingPlaybackState:] + 344
-[MPAVItem contentItem]
-[_MPCMediaRemotePublisher(PlaybackQueue) nowPlayingInfoCenter:contentItemForID:]
MPNowPlayingInfoCenter content-item construction
```

**[CRASH]** This is the exact recorded call chain on the main thread while producing Now Playing content, not a FairPlay/DRM daemon frame. `Music` is version `3.1` (`4026.210.3`); the exception report records iOS `24B156`.

## What the local binary proves

**[STATIC-24B156]** The local `24B156` images match the crash report UUIDs:

- `MediaPlayer`: `94EA7729-6FB1-38CC-8807-5598289EBB4D`
- `MediaPlaybackCore`: `ACB6D24F-341B-3904-83B9-2817C6A0EA53`
- `MediaServices`: `2B91C498-E651-37B0-A84C-353F26773C0D`

**[STATIC-24B156]** `MPIdentifierSet` has `_personID` as an `NSString` ivar; ObjC metadata also declares the `personID` property as `NSString`. Other personalized-store identifier fields include integer `cloudID` and string `cloudAlbumID`, `cloudArtistID`, and `recommendationID`. `msv_jsonValue` serializes the nested `personalized` object, including the `person-id` field, and the accessor `personalizedStore` consults identifier-set state. These facts make `personID` a plausible candidate for a string/length mismatch, but do **not** prove it is the object that was a dictionary at runtime.

**[STATIC-24B156 + CRASH] Exact field.** In the UUID-matched `MediaPlayer` disassembly, `-[MPIdentifierSet personalizedStore]` begins by loading `self + 0x30` and calling the selector stub for `length` (function entry `0x1a77a22d0`; `ldr x0, [x0,#0x30]` at `+0x18`, `bl` at `+0x1c`). ObjC ivar metadata maps offset `0x30` to `_personID`, declared `NSString *`. The crash's `personalizedStore` frame has symbol location `+32` (`+0x20`), exactly the call immediately after that load. Therefore the receiver of the failing `length` send is **`MPIdentifierSet._personID`**, not a guessed nested key. At runtime that field contains an `__NSDictionaryM` where this accessor expects a string-like person ID.

**[INFER] Meaning of `-length`.** This is a concrete dynamic type-contract violation: `_personID` is populated with a mutable dictionary despite its declared `NSString *` contract. This proves the bad field, not how the dictionary arrived. The producer may be malformed input, model/cache/database conversion, tweak side effect, or framework bug; the crash evidence alone does not distinguish these.

## Candidate-source assessment

| Candidate | Finding |
| --- | --- |
| (a) Apple `24B156` framework bug | **[UNKNOWN]** The exact 24B156 images are in the stack, but one crash with a malformed `_personID` does not establish a deterministic framework bug. No clean-device/control comparison or known-good input was available. |
| (b) MediaLibrary DB/cache/plist | **[UNKNOWN]** No DB rows, cache contents, or Music preference values were read. No evidence links this particular object to `MediaLibrary.sqlitedb`. A malformed metadata value could propagate in principle, but that remains a hypothesis. |
| (c) `SpeedAds2k26.dylib` | **[DEV]** The crash report lists this image in Music's loaded images; Apple frames are the recorded fault path. **[STATIC-TWEAK]** Read-only binary strings show WebKit/AVFoundation ad/video behavior and embedded JavaScript modifying HTML media timing/playback. A search of readable strings showed no MPIdentifierSet/personalized-store selectors or explicit MediaPlayer API reference. **[UNKNOWN]** Static strings cannot exclude arbitrary runtime interaction; no A/B run with the tweak disabled was performed. It is a reasonable first isolation variable, not a proven cause. |
| (d) `l8hybrid27.dylib` | **[DEV]** Loaded in Music. **[CRASH]** No Liter8 frame appears in the stack. **[UNKNOWN]** Absence from the stack does not prove no indirect influence, though there is no evidence in this crash tying it to `MPIdentifierSet`. |
| (e) malformed response/account dictionary | **[UNKNOWN]** No response/account payload was inspected, intentionally. Nothing in the crash report identifies a network/account response as the source. |

**[DEV] Other Music crash reports:** read-only listing of the specified DiagnosticReports directory found exactly one matching `Music*.ips`: `Music-2026-12-21-223310.ips`. No other Music-named report was present there at inspection time.

## Fix recommendation / next discriminating test

1. **Do not mutate data or patch Apple code.** No evidence justifies DB/cache/plist cleanup, account changes, or a MediaPlayer shim.
2. **Isolate `SpeedAds2k26` first**, using the tweak manager/operator's normal reversible disable for a controlled Music launch, then re-enable and compare with the same ordinary playback action. This is a controlled diagnostic, not a change made during this investigation. Keep `l8hybrid27` unchanged for this first comparison so only one variable changes. Capture a new crash report if the crash recurs.
3. If it reproduces with SpeedAds disabled, compare a fresh known-good content item and a local/library item, then gather a redacted Apple stack/log trace. Do not export library rows or account identifiers. Determine whether this is stable by item, by content source, or general.
4. Only if the crash is reproducible without third-party tweak influence and with a controlled input should it be escalated as an Apple `24B156` framework issue. A proper software-side fix would need to validate/normalize the malformed value at its verified producer boundary; there is not enough evidence to select that boundary or safely implement a shim now.

## Scope limitations

- **[NOT DONE]** No device framework binary was copied or disassembled; its filesystem framework paths exposed bundle metadata rather than executable images. The local firmware DSC images were disassembled instead and UUID-matched to the crash.
- **[NOT DONE]** No full runtime disassembly of MediaServices was needed to establish the crash chain; no claim about it producing the value is made.
- **[NOT DONE]** No MediaLibrary database or personal library data was read, and no device state was changed.
- **[NOT DONE]** No clean-device, tweak-disabled, or repeatable item-level reproducer was run.
