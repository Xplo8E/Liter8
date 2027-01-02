# Round 8: Apple Music gets stuck on a Lossless track (hybrid iOS 27 userland on 18.7.12 base)

Date: 2026-12-20
Device: iPhone XS Max (`iPhone11,6`, `D331pAP`, T8020), `24B156` userland on the `18.7.12` base, kernel `Darwin 24.6.0` (`xnu-11417`, `PATCHED_ARM64_T8020`), booted 2026-12-20 08:47.
Access: read-only SSH (`tools/sshdev`). No daemon was booted out or killed, no Apple path was written, no restore/boot/provision command was run.
Known-good paths were not re-tested, and no live `Music.app` UI repro was possible in this session, so nothing here is a confirmed root cause.

Read alongside: [Round 7 Apple Music Lossless](./2026-12-19-hybrid27-round7-apple-music-lossless.md), [Round 6 Audio](./2026-12-19-hybrid27-round6-audio.md), [Round 8 daemon hunt](./ROUND8_DEVICE_HUNT_DAEMONS.md).

## Paths on this device (important)

- `/` is the RootHide overlay. Real system and data files are under `/rootfs/...`.
- A shell process can `stat`/`ls` a path that later open fails on, so a silent `head`/`dd` is ambiguous. `cat` plus a pipe is the reliable read form.

## 1. Method

Read-only commands over the device shell: `ls`, `find`, `cat`, `ps ax`, `launchctl print`, `ioreg`, `sysctl kern.boottime`, `sha256sum`, `plutil`, and `grep -a` over the persistent unified-log files in `/rootfs/private/var/db/diagnostics/Persist/*.tracev3` and the crash reports in `/rootfs/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.osanalytics/DiagnosticReports/`.

Limits of the tooling:

- No `log`/`oslog` on the device: `/usr/bin/log` is absent and the installed `/var/root/oslog` only prints usage. The streamed log is unavailable (same finding as the Round 8 daemon hunt), so all log evidence below is on-disk `tracev3` text.
- No `otool`/`nm`/`strings` on the device: Mach-O inspection is limited to `grep -a` over binaries and the dyld shared-cache symbols file.

## 2. What the decode path looks like on this device

Codec code is not a separate bundle tree here. There is no `/usr/lib/AudioCodecs`, no `Audio/Plug-Ins/Components`, and no `EmbeddedAudioCodecs` framework: 27.2.1 ships codecs inside the dyld shared cache (the cache lives under `/rootfs/private/preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld/`, 6.9 GB, 82 files), and the converter runs out-of-process in `AudioConverterService`.

Decoder symbols present in `dyld_shared_cache_arm64e.symbols` (so the lossless decoders exist in this userland):

| Symbol family | Count | Meaning |
| --- | --- | --- |
| `ACAppleLosslessDecoder*` / `ACAppleLosslessCodec*` / `ACAppleLosslessEncoder*` | 15 / 12 / 18 | ALAC decoder, codec and encoder |
| `ACFLACDecoder*` / `ACFLACCodec*` | 18 / 13 | FLAC decoder and codec |
| `ACMP4AACBaseDecoder*` | 29 | AAC (the non-lossless control) |
| `AudioConverterOOP*` / `AudioConverterService` | 35 / 12 | out-of-process converter used by `mediaplaybackd` |

The `AudioToolbox` framework tree on this device has no main binary (shared cache), only resources and `XPCServices/` (`AudioConverterService.xpc`, `AudioConverterHardenedService.xpc`, `AudioConverterHighCapacityService.xpc`). `AVFAudio.framework` likewise has only resources and `XPCServices`.

## 3. Evidence collected

### 3.1 Audio HAL is in the patched state, not stock

- `/rootfs/Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin/VirtualAudio` is the Round 6 patched build: SHA-256 `71bab925e0491462cd6a8b29461d6a361385e05befed0cd44ef2fc286473988e`, 7,973,072 B, mtime Dec 19 19:36. That is the same hash the Round 7 report recorded as live and healthy.
- `audiomxd` runs from `/usr/libexec/audiomxd` (pid 731) and maps `l8hybrid27.dylib` and the patched `VirtualAudio` (see the crash report in 3.6).

### 3.2 The persistent log shows real Apple Music sessions and a FairPlay key handshake

Log segments in `Persist/` (file numbers `d1`..`104`, Dec 16 to Dec 20) contain, among others:

- `MPCPlayerResponse`, `MPCRemoteController`, `MPCMediaRemote`, `Music(2214)` audio-session entries with `mediaplaybackd(655)` as sibling. The Music UI and the playback daemon were both active.
- Key-system entries for the FairPlay streaming path, for stream URLs of the form `skd://itunes.apple.com/p<redacted>/s1/e1`:
  - `The FairPlay key system`
  - `CBCS-mode per-sample AES encryption`
  - key entries with UUIDs, lease-expiry fields and a `Cryptor` object
- So the lossless/FairPlay key request path does execute (at least `CBCS` = `cbcs` FairPlay streaming). The asset hashes in those URLs are redacted here on purpose.

### 3.3 Key renewal fails in the same era

In `Persist/00000000000000f8.tracev3` (mtime Dec 20 10:23):

| Text | Reading |
| --- | --- |
| `-[AVContentKeySession renewExpiringResponseDataForRequest:]` → `Error Domain=AVFoundationErrorDomain Code=-11862 "Cannot renew key that was previously canceled or failed"` | The content-key session cannot renew a key |
| `Error Domain=CoreMediaErrorDomain Code=-42650` | Underlying CoreMedia error carried by the AVFoundation error |
| `EICErrorCode=-7101 "Fingerprint check failed"` context | A key blob was rejected by a check |
| `VirtualAudioQueue client request to stop IO ... VAD [vlqd] AggDev 4` | The audio queue did start and stop, i.e. the HAL was reachable |

The same segment also contains a `POSIX 2` ("No such file or directory") underlying error, so some of these failures are ordinary missing-file errors, not key errors. The `-42650`/`-11862` pairing is the lossless-relevant one because it is on the `AVContentKeySession` renewal path.

### 3.4 SEP key operations failed earlier (`SecKey` / AKS)

Also in `Persist/`, dated Dec 16 19:04 (setup era, before the hybrid 24B156 boot):

```text
SecKeyCreateSignature   NSOSStatus -25308  "<sepk:p256(d) kid=...>: unable to sign digest"
                                                  UserInfo = { AKS = -536870174 }
SecKeyCreateRandomKey   NSOSStatus -25308  "Failed to generate keypair"
                                                  UserInfo = { AKS = -536870174 }
```

`AKS = -536870174` is `0xE0000232`. Per [E04 securityd classkey provider](../aks-research/E04-securityd-classkey-provider.md) the AKS status `0xE0000232` maps to `-25308` "keychain is locked". FairPlay `cbcs` key exchange signs with a device p256 key, so a locked/unusable SEP-backed key class can break key acquisition while local ALAC decoding stays fine. This is the same family as the current keybag state (`/rootfs/private/var/keybags/usersession.kb` rewritten Dec 20 16:43) and is not proven for the current boot.

### 3.5 Daemons and assets involved in the lossless key path

| Item | State |
| --- | --- |
| `/usr/sbin/absd` (Apple FairPlay Streaming SDK, `absinthed`) | Installed, `launchctl print` shows `runs = 0`, `state = not running`, `(never exited)`: it has never been started on this install |
| `lskdd` | Runs, exits with `JETSAM_REASON_MEMORY_*` idle exits, holds `FairPlayIOKitUserClient` |
| `fairplaydeviceidentityd` | Runs, same idle-exit pattern, holds `FairPlayIOKitUserClient` |
| `fairplayd.H2` | Runs, holds `FairPlayIOKitUserClient` |
| `com.apple.driver.FairPlayIOKit` | Registered and active in `ioreg` |
| `/rootfs/private/var/mobile/Media/EnhancedAudioSharedKeys/ic-key-*.dat` | One file, mtime Dec 17 21:25, i.e. created before the 24B156 hybrid boot |
| `/rootfs/private/var/mobile/Media/Music/Downloads` and `/Cache` | Empty |
| `com.apple.mobileipod.plist` (mtime Dec 20 14:18) | Contains `EnhancedAudioAvailable`, `ShowLosslessAudio`, `MusicDownloadResolution`, and `MusicHighBandwidthResolution`; the high-bandwidth (Wi-Fi streaming) value is still the 256 kbps value, so the stream stays AAC unless the quality setting is switched to Lossless |

Injection is not currently the cause: `h27-spawn.log` shows `AudioConverterService ... inj=0`, and `lskdd`, `fairplaydeviceidentityd`, `adid` and `absd` are in `kHardDeny` (`device/launchdhook/lhook.c`).

### 3.6 audiomxd aborts on a CoreMotion assertion

`audiomxd-2026-12-20-085501.ips` (Dec 20 08:55, this boot): `EXC_CRASH`/`SIGABRT`, `__assert_rtn` on the `com.apple.CoreMotion.CMWakeGesturePhonePrivateQueue`, loaded images include `l8hybrid27.dylib`, `/usr/libexec/audiomxd` and the patched `VirtualAudio`. This is not lossless-specific (it is a CoreMotion wake-gesture assertion) but it is a real `audiomxd` abort on this boot and could mask the lossless failure.

### 3.7 Absent reports

Across 666 `.ips` files in the DiagnosticReports directory there are no `bug_type` 288/308 (hang/spin) reports at all, and no report for `Music`, `lskdd`, `absd`, `fairplayd.H2`, `fairplaydeviceidentityd`, `AudioConverterService`, `mediaplaybackd` or `mediaparserd`. The `audiomxd` report in 3.6 is the only audio-daemon report. So the "stuck" symptom leaves no crash or hang artifact on disk; it has to be caught from the log while it happens.

## 4. Ranked causes

| Rank | Cause | Why | Discriminating test |
| --- | --- | --- | --- |
| 1 | **Lossless key acquisition (absd / FairPlay Streaming)** | `absd` has never run, the FPS SDK strings exist in it, and key renewal fails with `-11862`/`-42650` while the ALAC decoder itself is present and proven for unencrypted HLS | Start `absd` (`launchctl kickstart -k system/com.apple.absd`, a write action, **unverified**) and replay a lossless track; or grep the newest `Persist` file for `absd`/`fpssdk`/`skd://` errors right after the hang |
| 2 | **SEP/AKS key class unusable for FairPlay's p256 key** | `SecKeyCreateSignature`/`RandomKey` fail with `-25308` + `AKS 0xE0000232` | A tiny `SecKeyCreateRandomKey`/`SecKeyCreateSignature` p256 probe, or check whether keybag state is `noPin`/unlocked at the moment of the hang; a passcode-set device would change this |
| 3 | **Stale `EnhancedAudioSharedKeys` (`ic-key-*.dat`, Dec 17)** | The key file predates the 24B156 boot, and lossless uses it where AAC uses `sinfs` | Move the file aside and let Music re-fetch it (a write to mobile data, needs operator approval), **unverified** |
| 4 | **Repro is not actually lossless** | `MusicHighBandwidthResolution` is still the 256 kbps setting, and Downloads/Cache are empty | Switch Settings > Music > Audio Quality to Lossless (or download one lossless track) before the repro; if the hang disappears, the trigger was the quality switch |
| 5 | **audiomxd abort (CoreMotion assert)** | 3.6 | Play anything else after the hang; if `audiomxd` is dead (`launchctl print`), the lossless symptom is downstream of this abort |

Not implicated: the `VirtualAudio` product table (the deployed binary is the Round 6 patched build and the ALAC path was proven healthy for unencrypted HLS in Round 7), and ElleKit injection into the FairPlay/converter processes (`inj=0`, hard-denied).

## 5. How to reproduce and capture (operator steps)

1. Open Settings > Music > Audio Quality and set Wi-Fi Streaming (or Downloads) to Lossless. Confirm with `tools/sshdev 'cat /rootfs/private/var/mobile/Library/Preferences/com.apple.mobileipod.plist | LC_ALL=C tr -c "[:print:]" "\n" | grep -a -E "Resolution|Bandwidth"'`.
2. Note the current log tip: `tools/sshdev 'ls -t /rootfs/private/var/db/diagnostics/Persist | head -3'`.
3. Play one lossless track until it hangs.
4. Read the new segments: `tools/sshdev 'for f in $(ls -t /rootfs/private/var/db/diagnostics/Persist | head -3); do cat /rootfs/private/var/db/diagnostics/Persist/$f | LC_ALL=C tr -c "[:print:]" "\n" | grep -a -E "42650|11862|25308|lskdd|absd|fpssdk|skd://|ACAppleLossless|AudioConverter|VirtualAudioQueue|err=" | cut -c1-200 | head -40; done'`.
5. Also check `launchctl print system/com.apple.absd` and `ps ax -o pid,comm | grep -E "absd|lskdd|mediaplaybackd|audiomxd"` right after the hang.

The decisive string is which layer logs first: a `skd://`/`lskdd`/`absd`/`fpssdk` error means key acquisition (causes 1-3); `ACAppleLossless*` or `AudioConverter*` without a key error means decode/converter; `VirtualAudioQueue`/`AggDev`/`nort` means output.

## 6. Proper fix and repo files

No root cause is confirmed, so no patch is justified yet. Depending on the capture:

- Key acquisition / `absd`: no repo code applies directly; it would be a device-side service fix, documented in this file first.
- SEP/AKS key failure (`-25308`, `0xE0000232`): `device/sepctkd/` and `device/keychainprobe/`, plus the AKS notes in `docs/aks-research/`.
- Injection into a FairPlay process: `device/launchdhook/lhook.c` deny lists and `Tests/lhook-*-tests.py`.
- `audiomxd` CoreMotion abort: a separate track; it is a daemon assert, not a Liter8 patch.
- `VirtualAudio`: not touched; `scripts/hybrid_virtualaudio_fix.py` is not implicated by this evidence.

## 7. Verification boundary

- Verified statically and from on-disk logs: codec symbols exist, HAL is the patched Round 6 build, FairPlay `cbcs` key handshake happens, key renewal fails with `-11862`/`-42650`, SEP key ops failed with `-25308`/`0xE0000232` earlier, `absd` never ran, no hang report exists, one `audiomxd` abort exists.
- Unverified: the actual hang moment. There is no live capture, no unified log stream, and no Music UI repro in this session. The causal link between the logged key-renewal failure and the stuck track is a hypothesis, not a measurement.
