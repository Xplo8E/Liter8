# Round 10: Apple Music / FairPlay stack live IPC, filesystem, tweak and daemon audit

Date: 2026-12-21 (audit window 21:53 to 00:30 local)
Repo HEAD: `630ba94`
Device: iPhone XS Max (`iPhone11,6`, `D331pAP`, T8020), `24B156` userland on the `22H390` base, kernel `Darwin 24.6.0` (`xnu-11417`, `PATCHED_ARM64_T8020`), booted 2026-12-21 21:23:47 (`kern.boottime`), boot session `92414F83-…`.
Access: `tools/sshdev` only, strictly read-only. No daemon was launched, killed or restarted, no Apple path was written, and no key, DSID, token, certificate, ECID, serial or UDID is reproduced here.

Evidence classes used throughout:

- **[DEV]** measured live on this boot with `ps`, `launchctl print/procinfo`, `ioreg`, `stat`, `otool`, `dmesg`, `lhookctl`.
- **[LOG]** decoded from the on-device unified-log Persist store (see section 4 for the decode limits).
- **[STATIC]** binary or plist inspection (no execution).
- **[SRC]** Liter8 repository source.
- **[UNVERIFIED]** plausible but not proven by this session.

Read alongside: [ROUND9_MUSIC_LOSSLESS.md](./ROUND9_MUSIC_LOSSLESS.md), [ROUND9_DEEP_AKS_SEL43.md](./ROUND9_DEEP_AKS_SEL43.md), [ROUND10_MUSIC_LOSSLESS_FP.md](./ROUND10_MUSIC_LOSSLESS_FP.md), [ROUND10_MUSIC_PKD_DISASS.md](./ROUND10_MUSIC_PKD_DISASS.md).

## 1. Answer first

| # | Question | Answer |
| --- | --- | --- |
| 1 | Is any Liter8 tweak or shim loaded into the Music / FairPlay / attestation processes? | **Yes, but only the generic ones.** `lhook` + `l8hybrid27.dylib` are in `Music`, `mediaplaybackd`, `musicd`, `MusicWidgets`, `audiomxd`, `akd`, `ctkd`, `itunescloudd`, `itunesstored`, `featureaccessd`, `fpassetmanagerd`, `medialibraryd`, `appstored`. **No** process-injection dylib (`l8keychain`, `l8ctkd`, `l8usermanager`, `l8localauth`) is loaded into any FairPlay daemon. `fairplayd.H2`, `adid`, `lskdd`, `absd` carry **no** injection at all. |
| 2 | Are any of those binaries patched with `LC_LOAD_WEAK_DYLIB`? | Only two in the whole stack: `securityd` -> `/usr/lib/l8keychain.dylib` and `usermanagerd` -> `/usr/lib/l8usermanager.dylib` **[STATIC]**. `Music`, `fairplayd.H2`, `lskdd`, `adid`, `absd`, `mediaplaybackd`, `audiomxd`, `keybagd`, `ctkd`, `akd`, `itunescloudd`, `itunesstored` have **no** Liter8/ElleKit/TweakInject load command. |
| 3 | Could a Liter8 shim break `keyManager_createMovieIDInternal`, `lskdd`, `fairplayd.H2` or iTunesCloud? | **No evidence of it, and a plausible mechanism was checked and rejected.** `l8hybrid27` interposes `IOConnectCall*Method` but only retries for `AppleKeyStore` selector 12 (`unlock_bag`, 5 -> 4 -> 3 scalars) and `IOMobileFramebuffer` selector 5; every other connection and selector is passed straight to stock **[SRC]** `device/hybrid27fix/l8hybrid27.c:951-1055`. FairPlay's user client is not `AppleKeyStore`, so no retry can happen on it. `l8keychain` is active in `securityd` (marker present) and only serves keychain classes 6..12 and 38..44 on the **device** keybag, translating AKS `0xe00002e2` into "drop" **[SRC]** `device/keychainprobe/l8keychain.m:226-250,700-760`; it does not touch FairPlay, `lskdd`, or movie IDs. **Residual risk [UNVERIFIED]:** if iTunesCloud/MediaLibrary keys live in those served classes, the drop translation changes how a stale row is handled (drop-and-remint instead of a lock error). That is a keychain-item behaviour change, not a DRM key change. |
| 4 | Why did `absd` show `runs = 0` in Round 9? | **It was not disabled.** On this boot `absd` did run: launched by IPC demand at 21:25:32 (pid 4099), then idle-exited; `launchctl` now reports `runs = 1`, last exit `JETSAM_REASON_MEMORY_LONGIDLE_EXIT` **[DEV][LOG]**. Its plist exists (`/System/Library/LaunchDaemons/com.apple.absd.plist`, `MachServices` = `com.apple.absd` + `com.apple.absinthed`, `RunAtLoad`, `POSIXSpawnType Adaptive`, `EnablePressuredExit`) **[STATIC]**. `runs = 0` in Round 9 therefore means "no client asked for it since that boot", not "missing dependency". Nothing in the Music key chain called it. |
| 5 | `mediaserverd`? | **It does not exist in this userland.** No binary, no `com.apple.mediaserverd.plist`, no launchd service **[DEV]**. `audiomxd` (pid 145) is the audio server here. Any Round 9/10 statement that treats `mediaserverd` as present should be corrected. |
| 6 | Is the stale `EnhancedAudioSharedKeys` file the trigger? | **Still the strongest single suspect, and it was not refreshed.** The one `ic-key-*.dat` is unchanged (`mobile:mobile 644`, 5140 B, mtime **2026-12-17 21:25:55**) after two Music launches on this boot (21:27:55 and 22:33:03) **[DEV]**. Meanwhile `IC-Info.sids` in `/var/mobile/Library/FairPlay/iTunes_Control/iTunes/` **was** rewritten at 21:29:00, and `lskdd` was spawned at 21:27:59, so the key session did reach the FairPlay/iTunes layer **[DEV][LOG]**. |
| 7 | New failure on this boot? | **Yes, and it is not DRM:** `Music` pid 40331 aborted at 22:33:06 with `NSInvalidArgumentException -[__NSDictionaryM length]: unrecognized selector`, thrown inside `-[MPIdentifierSet personalizedStore]` -> `-[MPIdentifierSet msv_jsonValue]` -> `MediaPlaybackCore` `-[MPCModelGenericAVItem _updateContentItemIncludingPlaybackState:]` **[DEV]** `Music-2026-12-21-223310.ips`. |

## 2. Process and job inventory

Sampled 21:53 to 23:xx on boot session `92414F83-…` (`launchctl print system/<label>`, `ps ax`) **[DEV]**.

| Service | State | pid | runs | Notes |
| --- | --- | --- | --- | --- |
| `com.apple.fairplayd.H2` | running | 105 | 1 | never exited; holds `com_apple_driver_FairPlayIOKitUserClient` |
| `com.apple.adid` | running | 311 | 1 | holds a `FairPlayIOKitUserClient` |
| `com.apple.lskdd` | running at check time | 59955 | 3 | on-demand; spawned 21:27:59 (4211), 22:33:14 (40358), later 59955; holds a `FairPlayIOKitUserClient`; last exit reason `JETSAM_REASON_MEMORY_LONGIDLE_EXIT` |
| `com.apple.absd` | not running | - | 1 | ran 21:25:32 (4099), idle-exited; holds `com.apple.absd` + `com.apple.absinthed` endpoints, `watching = 1` |
| `com.apple.fairplaydeviceidentityd` | not running | - | 1 | spawned 21:24:24 (504), idle-exited |
| `com.apple.fpassetmanagerd` | not running | - | 1 | idle-exited |
| `com.apple.mobile.keybagd` | running | 51941 | 3 | `AppleKeyStoreUserClient` holder |
| `com.apple.mediaplaybackd` | running | 4151 | 1 | 29 active services in `user/501` |
| `com.apple.audiomxd` | running | 145 | 1 | 34 active services |
| `com.apple.akd` | running | 224 | 1 | `AppleKeyStoreUserClient` holder |
| `com.apple.ctkd` | running | 259 (later 51400) | 1 | |
| `com.apple.securityd` | running | 131 | 1 | weak-loads `l8keychain.dylib` |
| `com.apple.mobile.usermanagerd` | running | 113 | 1 | weak-loads `l8usermanager.dylib` |
| `com.apple.itunescloudd` | running | 272 (later 51383) | 1 | |
| `com.apple.itunesstored` | running | 353 (later 51351) | 1 | |
| `com.apple.featureaccessd` | running | 314 (later 51523) | 1 | |
| `com.apple.appstored` | not running at first check, later 51435 | - | - | |
| `com.apple.storekitd` | not running | - | 1 | idle-exited |
| `Music` | app | 40354 | - | 21:27:55 (4204) killed from app switcher 21:36:39; 21:37:14 (4990) exited(0) 21:53:58; 22:33:03 (40331) **SIGABRT**; 22:33:08 (40354) still running |
| `musicd` | running | 4205 | - | |
| `mediaserverd` | **absent** | - | - | no binary, no plist, no service |

Jobs that are "not running" here are on-demand services after an idle exit, not disabled jobs (`active count = 0`, `state = not running`, `last exit reason = JETSAM_REASON_MEMORY_LONGIDLE_EXIT`). `absd` and `lskdd` both prove they can be triggered.

## 3. Injection surface

### 3.1 Runtime environment (`launchctl procinfo <pid>` -> `DYLD_INSERT_LIBRARIES`) **[DEV]**

| Process | Injected libraries |
| --- | --- |
| `Music` (40354), `mediaplaybackd` (4151), `musicd` (4205), `MusicWidgets` (4095) | `/usr/lib/lhook:/usr/lib/l8hybrid27.dylib` |
| `audiomxd` (145), `akd` (224), `ctkd`, `itunescloudd`, `itunesstored`, `featureaccessd`, `fpassetmanagerd`, `medialibraryd`, `appstored` | `/usr/lib/l8hybrid27.dylib` |
| `fairplayd.H2` (105), `adid` (311), `absd`, `lskdd`, `keybagd`, `usermanagerd` (113), `securityd` (131), `fairplaydeviceidentityd` | none |

`lhookctl status` **[DEV]**: `enabled for this boot (roothide: …/.jbroot-E8CAE29F5E2392B0)`, `blacklist: mode=blacklist file_entries=0 plist=present plist_blocked=2 plist_allowed=0`.

### 3.2 Hard deny list **[SRC]** `device/launchdhook/lhook.c:140-168`

`lskdd`, `fairplaydeviceidentityd`, `adid`, `absd`, `AudioConverterService` are in `kHardDeny`; `fairplayd` and `fairplayd.H2` are in `kDefaultDeny`. So no dylib injection into the FairPlay daemons is possible by design, and none was observed. `mediaplaybackd` is in `kHybrid27BootCritical`, which is why it receives `l8hybrid27` even under `DISABLE_TWEAKS`.

### 3.3 ElleKit TweakInject filters (`<jbroot>/usr/lib/TweakInject/*.plist`) **[STATIC]**

Relevant targets only: `l8ctkd` -> `ctkd`; `l8icloud`/`l8cdp` -> `akd`, `accountsd`, `Preferences`, `Setup`; `l8persona` -> `installd`, `installcoordinationd`, `appstored`; `l8usermanager` -> `usermanagerd`; `l8localauth` -> `SpringBoard`, `Preferences`, `coreauthd`, `LocalAuthenticationUIService`; `l8roothidehooks` -> `SpringBoard`, `lsd`; `l8cfprefshook` -> `cfprefsd`. Nothing targets `Music`, `mediaplaybackd`, `fairplayd`, `lskdd`, `adid`, `absd`, `keybagd`, `securityd`, `itunescloudd`, `itunesstored` or `storekitd`.

Markers **[DEV]**: `/var/jb/.liter8-localauth` present; `/usr/lib/.liter8-keychain` present; `/var/jb/.liter8-hybrid27` present; `/private/var/jb/.liter8-sep-ctkd` **absent** (only `.liter8-sep-ctkd.pre-provision`); `/usr/lib/.liter8-usermanager` and `/private/var/jb/.liter8-usermanager` **absent**. So `l8ctkd` is dormant, `l8usermanager` is dormant, `l8keychain` is active in `securityd`, and `l8localauth` is active only in its four processes.

### 3.3a Third-party tweak

`SpeedAds2k26.dylib` (filter `Bundles = com.apple.UIKit`) is loaded in `Music` **[DEV]** (crash report image 6). It is not a Liter8 payload and its behaviour was not reviewed here; it is listed only because it is a non-Liter8 injection in the crashing process.

## 4. Unified log

The on-device unified log was read from `/private/var/db/diagnostics/Persist` (52 segments, 523 MB) plus `timesync` and `uuidtext`, decoded host-side with `log show` against a synthesized archive. It could **not** be read live (`/private/var/root/oslog` streams only, no history, and it returned nothing for the Music/FairPlay processes).

Results **[LOG]**:

- Of 2,603,862 decoded lines on this boot, **2,331,169 (89.5%) are `<compose failure [UUID]>` or `<compose failure [shared UUID]>`**: most image UUIDs of this boot are not resolvable from the device's `uuidtext` set, and the dyld shared cache segments are only partly present. Kernel messages are not in the archive at all.
- What does decode on this boot: launchd job lifecycle, and a few process messages.
  - `adid` 21:24:07, `fairplaydeviceidentityd` 21:24:24, `absd` 21:25:32, `mediaplaybackd` 21:26:14, `lskdd` 21:27:59 and 22:33:14 (both spawns on demand, `ipc (mach)`).
  - `Music` 4204 spawned 21:27:55; `Music` 4990 21:37:14; `Music` 40331 22:33:03, SIGABRT 22:33:06; `Music` 40354 22:33:08.
  - `com.apple.coremedia.admin` lookup failures (21:24 to 22:33) from `Photos`, `Discord`, `mediaanalysisd`, `Music` and a probe. This endpoint is not present in either domain on this boot, and the same failure hits non-Music processes, so it is **not** Music-specific.
- **Not recoverable on this boot:** any `sel: 43`, `e00002e2`, `-42650`, `FigPKDKeyManager`, `EnhancedAudioSharedKeys`, `skd://` or `coremedia:DRM` payload. Their image text is among the unresolvable UUIDs. Round 9's decoded Music key chain came from an `idevicesyslog archive` capture, not from this Persist store, so it cannot be re-verified from the device alone.
- `l8keychain` / `l8ctkd` / `l8hybrid27` os_log payloads also did not decode, so the shims' own messages are not available as evidence on this boot.

Host-side log access is therefore a hard requirement for the next round; the on-device store alone is not enough.

## 5. Filesystem metadata (no file contents for keys/credentials)

**Path-view caveat [DEV]:** in the SSH session, `/var` -> `/private/var` -> `/rootfs/private/var/mobile/Containers/Shared/AppGroup/.jbroot-E8CAE29F5E2392B0/var` (RootHide jail view). The real Data volume is reachable as `/rootfs/private/var`. Every path below is therefore quoted via `/rootfs`, and any "file missing" claim made through `/var` would be wrong.

| Path | Owner:group | Mode | Size | mtime |
| --- | --- | --- | --- | --- |
| `Media/EnhancedAudioSharedKeys/` | `mobile:mobile` | 755 | - | 2026-12-17 21:25:55 |
| `Media/EnhancedAudioSharedKeys/ic-key-<redacted>.dat` | `mobile:mobile` | 644 | 5140 | **2026-12-17 21:25:55** (unchanged) |
| `Media/iTunes_Control/` | `mobile:mobile` | 755 | - | 2026-12-17 10:23 |
| `Media/iTunes_Control/iTunes/` | `mobile:mobile` | 755 | - | 2026-12-21 21:28 |
| `.../iTunes/MediaLibrary.sqlitedb` | `mobile:mobile` | 644 | 1,708,032 | 2026-12-20 08:52 |
| `.../iTunes/MediaLibrary.sqlitedb-wal` | `mobile:mobile` | 644 | 2,150,672 | 2026-12-21 21:48 |
| `.../iTunes/IC-Info.sidf`, `IC-Info.sidv` | `mobile:mobile` | 664 / 644 | 2560 / 1140 | 2026-12-18 13:59 / 2026-12-17 10:23 |
| `Library/FairPlay/iTunes_Control/iTunes/IC-Info.sidb` | `mobile:mobile` | 664 | 8148 | 2026-12-18 13:59 |
| `Library/FairPlay/iTunes_Control/iTunes/IC-Info.sids` | `mobile:mobile` | 664 | 1888 | **2026-12-21 21:29:00** |
| `Library/FairPlay/iTunes_Control/iTunes/IC-Info.sidt` | `mobile:mobile` | 664 | 56 | 2026-12-18 13:59 |
| `Library/FairPlay/iTunes_Control/iTunes/IC-Info.sisb` | `mobile:mobile` | 664 | 8148 | 2026-12-18 03:05 |
| `var/db/fpsd/` | `mobile:mobile` | 750 | - | 2026-12-19 15:05 |
| `var/db/fpsd/dvp/fpassetmanager/` | `mobile:mobile` | 755 | - | 2026-12-19 15:05 |
| `var/Keychains/keychain-2.db` | `_securityd:wheel` | 600 | 18,595,840 | 2026-12-21 23:14 |
| `var/Keychains/l8keychain.master` | `_securityd:wheel` | 600 | 32 | 2026-12-16 20:46 |

Bounded searches (`ls` per directory, no recursive scan) under `/rootfs/private/var/db`, `/rootfs/private/var/root/Library`, `/rootfs/private/var/mobile/Library` and the System container roots found **no** `lskdd`, `absd`, `adid` or extra `fairplay` state directory. The only FairPlay state is the `fpsd/dvp/fpassetmanager` tree and `Library/FairPlay/iTunes_Control`. There is no `Library/Application Support/lskdd`.

Ownership and modes are what the stock layout would predict (`mobile:mobile` for the media/iTunes key stores, `_securityd` for the keychain), and `ic-key-*.dat` at 644 is world-readable, which is Apple's own layout choice, not a Liter8 change. **No path was modified by this audit**, verified by mtime before and after.

## 6. IOKit

`ioreg` bounded queries **[DEV]** (no ECID, serial, UDID or key material reproduced):

- `com_apple_driver_FairPlayIOKit` is present and active, with `IOUserClientClass = com_apple_driver_FairPlayIOKitUserClient`. Open user clients on this boot: `fairplayd.H2` (105), `adid` (311), `lskdd` (59955). `AppleFairplayTextCrypter` is also present.
- `AppleKeyStore` user clients include `securityd`, `akd`, `keybagd`, `backboardd`, `audiomxd`, `wifid`, `powerd`, `nfcd` and others. `AppleSEPManager` is present and matched.
- `IODeviceTree:/chosen` shows the hybrid identity: `ephemeral-storage = 1`, `no-effaceable-storage = 1`, `effective-production-status-sep = 1`. These are the two flags Round 9's selector-43 analysis cites for "SEP has no persistent class key".

No IOKit property was changed and no user client was opened by this audit.

## 7. Daemon-specific findings

1. **Music crash is not DRM.** `Music-2026-12-21-223310.ips` **[DEV]**: `EXC_CRASH/SIGABRT`, `NSInvalidArgumentException`, `-[__NSDictionaryM length]: unrecognized selector sent to instance 0x…`, thrown from `-[MPIdentifierSet personalizedStore]` (`MediaPlayer`) via `-[MPIdentifierSet msv_jsonValue]`, `MediaPlaybackCore` `-[MPCModelGenericAVItem _updateContentItemIncludingPlaybackState:]`, `-[MPAVItem contentItem]`, `-[_MPCMediaRemotePublisher(PlaybackQueue) nowPlayingInfoCenter:contentItemForID:]`, `MPNowPlayingInfoCenter`. This is a MediaPlayer/MediaPlaybackCore type mismatch while building the Now Playing content item, on a `24B156` Music (`3.1`, build `4026.210.3`) with `24B156` MediaPlayer/MediaPlaybackCore. Whether `SpeedAds2k26` (loaded in the same process) contributes is **[UNVERIFIED]**; the frames are all Apple code.
2. **`lskdd` is alive and reachable.** It was spawned on demand three times today, holds a `FairPlayIOKitUserClient`, and runs uninjected. `fairplayd.H2` and `adid` also hold user clients. Nothing here shows a dead FairPlay daemon.
3. **`absd` is not blocked.** It ran at 21:25:32 and idle-exited. Round 9's `runs = 0` was a "not yet triggered" observation, not a missing dependency.
4. **`mediaserverd` does not exist** in this userland; `audiomxd` is the audio server. Process lists that include `mediaserverd` are inaccurate for this device.
5. **`keybagd` is running (root, 51941)** and holds an `AppleKeyStoreUserClient`. No selector-43 or `e00002e2` line could be decoded on this boot (section 4).
6. **Attestation chain.** `akd` (224) and `ctkd` (259) both run, both carry `l8hybrid27` only, and `ctkd`'s `l8ctkd` tweak is dormant because its marker is absent. No BAA/Anisette error text decoded this boot, so the `-25308`/`e00002e2` chain of Round 9 is **not** re-observed here, neither confirmed nor contradicted.
7. **`itunescloudd` / `itunesstored` / `storekitd` / `appstored`** run uninjected by any process tweak (`l8hybrid27` only). `storekitd` and `appstored` idle-exit and are re-triggered on demand. `itunesstored` preferences show `TLSLastSampleDate = 2026-12-21 21:25:17` with `TLSLastSampleResult = False` **[DEV]** (binary plist field; its exact semantics are Apple-internal and **[UNVERIFIED]**).

## 8. Network / key-renewal check

- A raw TCP connect to `itunes.apple.com:443` from the device succeeded (`bash /dev/tcp`) **[DEV]**, so DNS and reachability are fine.
- **No TLS verification was possible:** the device has no `curl`, `openssl`, `ping`, `nc`, `dig` or `nslookup`. `openssl` is not even in the bootstrap. So a certificate/trust failure on the SKD renewal cannot be tested from the device shell in this session; only the app-side `NSURLSession` path could show it, and that text did not decode (section 4).
- `com.apple.mobileipod.plist` **[DEV]** (binary plist, read via `plistlib`): `EnhancedAudioAvailable = True`, `ShowLosslessAudio = True`, `MusicDownloadResolution = 48000`, `MusicHighBandwidthResolution = 48000`. These match the expected lossless values, so the configuration is lossless and not the blocker. The file is being rewritten by `Music` (mtime 21:43, 22:43, 23:46), which shows the app is writing settings normally.

## 9. Summary of anomalies

| # | Anomaly | Class | Impact |
| --- | --- | --- | --- |
| 1 | `Music` aborts in `MPIdentifierSet personalizedStore` / `msv_jsonValue` (ObjC type mismatch) | [DEV] | App crash, unrelated to DRM keys; may mask or mimic key failures |
| 2 | `EnhancedAudioSharedKeys/ic-key-*.dat` never refreshed after two Music launches | [DEV] | Keeps the stale-key hypothesis alive |
| 3 | 89.5% of the unified log is undecodable; no DRM/SEP evidence recoverable | [LOG] | Round 9 key-chain claims cannot be re-verified on-device |
| 4 | `absd` `runs = 1` now, not 0; triggered by IPC, idle-exited | [DEV][LOG] | Round 9 statement was incomplete, not a defect |
| 5 | `mediaserverd` absent from userland | [DEV] | Must be dropped from the process model |
| 6 | `/var` in the SSH shell is the AppGroup jail view; real Data is `/rootfs/private/var` | [DEV] | Can produce false "missing file" conclusions |
| 7 | `l8keychain` active in `securityd`, mapping AKS `0xe00002e2` -> drop for keychain classes | [SRC][DEV] | Behaviour change on keychain items; not on the FairPlay path |
| 8 | `l8hybrid27` interposed in all FairPlay-adjacent daemons; retries only AKS sel 12 / IOMFB sel 5 | [SRC] | No plausible effect on FairPlay selectors; residual risk only via sel-12 AKS callers |
| 9 | `TLSLastSampleResult = False` in `itunesstored` prefs | [DEV] | Weak hint of a TLS/network sample failure; semantics unverified |

## 10. What to do next (ranked, smallest first)

1. **Re-launch Music once and re-stat the shared key** (read-only, under two minutes): `tools/sshdev 'stat -c "%s %y" /rootfs/private/var/mobile/Media/EnhancedAudioSharedKeys/ic-key-*'`. Unchanged mtime after a lossless attempt means the renew never wrote, which points at the movie-ID path rather than the cache.
2. **Move the single `ic-key-*.dat` aside** (operator-approved write) and retry lossless. It is the only discriminating test for rank-1 of Round 9 and is reversible.
3. **Host-side `idevicesyslog archive` + `log show -A` capture during one lossless attempt.** The on-device store cannot decode these subsystems; without this, no further progress on `-42650` is possible.
4. Only after that: a pass-through `lskdd`/`libCoreLSKD` probe that logs selector and return code (a `device/` change with negative tests), not a patch.

## 11. Verification boundary

- **Verified on device this session [DEV]:** the process/job inventory, the `absd`/`lskdd` on-demand spawns, the `mediaserverd` absence, `DYLD_INSERT_LIBRARIES` per process, marker presence, `lhookctl status`, IOKit user-client creators, filesystem metadata, `com.apple.mobileipod.plist` values, the TCP reachability of `itunes.apple.com:443`, and the Music crash report contents.
- **Verified statically [STATIC]:** the `LC_LOAD_WEAK_DYLIB` sets (`securityd` -> `l8keychain`, `usermanagerd` -> `l8usermanager`, none elsewhere in the stack), the TweakInject filter targets, the `absd`/`lskdd` launchd plists, and the entitlements summaries (`fairplayd.H2`: `adi-client`, `lskd-client`, FairPlay user-client access; `lskdd`: `fairplay-client`, `fpsd` client; `absd`/`adid`: FairPlay user-client access).
- **Not verified:** whether a fresh shared key makes lossless play, whether the selector-43 SEP refusal recurs on this boot (no decodable log evidence), whether `SpeedAds2k26` contributes to the Music abort, the semantics of `TLSLastSampleResult`, and any TLS trust failure on the SKD renewal.
- **No hardware action was taken, no daemon was launched or killed, no Apple file was written, and no key material was read or printed.**
