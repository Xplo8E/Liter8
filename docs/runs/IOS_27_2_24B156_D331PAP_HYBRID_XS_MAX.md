# iPhone XS Max hybrid iOS 27.2.1 run (`22H390` base + `24B156` userland)

First recorded normal-boot run of the `iphone11,6-d331pap-22H390+24B156` hybrid
pairing on an iPhone XS Max (`iPhone11,6`, `d331pap`, board ID `0x1A`, chip ID
`0x8020`, ECID withheld). The host ran the release build of the tree at
`8b3526f` with the `boot-hybrid-sep` kernel plan.

The phone booted into the iOS 27.2.1 (`24B156`) userland and the operator
confirmed it was in use. The host did not see the iPhone enumerate on USB
during the checks that followed the boot command, so the host-side live checks
in the runbook remain unrecorded for this boot.

## Artifacts

`boot-hybrid-sep` produced 2,115 kernel patch records. The signed boot set in
the work directory has these identities:

| Artifact | Bytes | SHA-256 |
| --- | --- | --- |
| `Kernelcache.im4p` | 18,962,766 | `ffb0a1f969f433b1bf92c8712581eb66518cf06f922f09e413fdbb93a8252bdf` |
| `DeviceTree.im4p` | 36,356 | `f0ab59df0f014f1c63868e59c2a5ea1976debd30b53509dfc74992e69b67ecb1` |
| `iBSS.raw` | 2,192,904 | `78b921092373fc795bd63c2e135a49f970be8ce962ea14078be3a506b69ead9d` |
| `iBEC.im4p` | 1,513,573 | `f08429125afc96e123da65d5de405f9bd34ab563666c6696c233f6dae6dca0c2` |
| `LLB.raw` | 2,192,904 | `53f5171fa86a0953065ec16b971bd0e861497cf042e071801d55d83ef275c22c` |

The boot record uses the normal boot arguments
`-v debug=0x2014e launchd_unsecure_cache=1 wdt=-1` and fresh-ticket signing.
The profile identity recorded in `Ramdisk/liter8-boot.json` is
`iphone11,6-d331pap-22H390` with `kernelPlan: boot-hybrid-sep` and
`hybridIos27: true`.

## Host build and SSHRD deployment

1. Built the `boot-hybrid-sep` normal-boot set and staged it under
   `Ramdisk/`. Earlier working sets were kept for rollback
   (`Ramdisk-r9-2105-bak`).
2. Booted SSHRD from pwn DFU and mounted the System (`/mnt1`), Data (`/mnt2`)
   and Preboot (`/mnt6`) volumes.
3. Saved pre-deployment copies to `/mnt2/tmp/liter8-r11-sshrd-bak/` for the
   System binaries and `/tmp/l8-r11-pre13.bak` for the shared cache subcache.
4. Deployed and verified by full SHA-256 readback:
   - `/mnt1/usr/lib/lhook` (`304,720` bytes, `3e364ff1...`)
   - `/mnt1/usr/lib/l8usermanager.dylib` (`204,240` bytes, `e8e0eeeb...`)
   - `/mnt1/usr/local/bin/lhookctl` (`219,360` bytes, `74ea69d4...`)
   - `/mnt1/usr/local/bin/pfwatch` (`204,112` bytes, `2e579b66...`)
   - Preboot shared cache subcache `dyld_shared_cache_arm64e.13` (`131,530,752` bytes, `40f32110...`)
5. Unmounted the SSHRD volumes cleanly (`UMOUNT_RC=0`).

## Normal boot

The phone was reset to pwn DFU and `fw boot --fresh-ticket` sent the
`2,115`-record `boot-hybrid-sep` set. `bootx` exited with status 0. The
device was slow to enumerate on the host USB bus after that, and the host's
`ioreg`/`idevice_id` checks at that time showed no iPhone. The operator
confirmed the phone had booted normally and was using it.

## State after this run

As of `2026-12-30`, **`iPhone11,6` / `d331pap` hybrid
(`22H390` + `24B156`) is feature complete and promoted to `.reviewed`** in
`HybridWorkflowRegistry` based on hardware and reboot-verified daily-use checks
below (`--board d331pap` is still required on multi-board IPSWs, while
`--experimental` is no longer required for this hybrid profile; standalone
`iphone12,5-d431ap-24B156` remains `.experimental`). Remaining untested
sub-cases and known platform gaps remain explicitly recorded per row (fresh
blank-state `--with-sep` Setup and blank-`.jbroot-*` clean install, stored-DDI
reboot test, APNs push delivery, Octagon circle join, `Irisin v5.1.11`, Music
offline downloads/video DRM/AirPlay, hardware SEP passcode/APFS Content
Protection/Apple Pay, and cellular data/VoLTE).

## Hybrid bug status summary (as of 2026-12-30)

| Subsystem / bug | Status | Fix / resolution | Remaining unverified scope |
| --- | --- | --- | --- |
| Camera 2x telephoto fallback | **Fixed (`[HW]`)** | `5cf0fc3`: `teleExposureLimitsDisabled = true` in `D331p/AVCaptureSession.plist`; preview stays live with top lens covered | Unrelated still-image gaps (`UB.bundle`, E5RT `err=9`, AF estimator `-12783`) |
| Camera `1x <-> 2x` switch timing | **Explained (`[LOG]`)** | Switch 1 takes `459 ms` (stock `BWBravoStreamSelector` slave-rate elevation `3 -> 7` fps); Switches 2–6 take `< 1 ms`; no override added | — |
| Photos / Contacts profile avatar | **Fixed (`[HW]`)** | Backed up `AddressBookImages.sqlitedb*`, deleted two stale pre-`d990e9c` `ABThumbnailImage` `format=0` rows, re-saved contact photo | — |
| Apple Music lossless (`-42650`) | **Fixed (`[HW]`, repeat boot)** | `79c4abf`: `KernelHybridFairPlayAOCPQueryResolver` bridges `0x708616208c871d43` to `0x8b7c14b14a36d434`; `0` `-42650`/`-4275x` hits in `oslog --info`; re-verified playing after fresh `2026-12-30` reboot | Offline downloads, video DRM, AirPlay |
| Wi-Fi auto-join | **Fixed (`[HW]`)** | `5e4e5cb`: `KernelHybridPPMResolver` bridges `24B156` legacy `libPPM` selector `12` to `22H390` `sMethods[12]`; `en0` auto-joins without opening Settings | Wake/unlock transitions and long-uptime repeat boots |
| `D431` jetsam product type (`"iPhone12,5"` -> `"D431"`) | **Fixed (`[HW]`)** | `3bdc1f9`: deployed updated `lhook.dylib` and `l8hybrid27.dylib`; live `launchctl print` confirms real `D431.plist` priorities and limits; `8h 45m` uptime with `0` daemon crashes | Reboot test with stored `ddi-bak-20261229233924` restored |
| Early-boot domestic passcode | **Fixed (`[HW]`)** | `3bdc1f9`: `lhook.c` directly `dlopen`s `l8localauth.dylib` before `.lhook_enabled` matches the boot session; prompt appeared immediately while stale | Repeat boots and host test coverage for RootHide `DATA_RW` / `xpcproxy` `g_saved_tokens` reuse |
| `--with-sep` / iCloud shims (`.liter8-sep-ctkd`, `.liter8-icloud`) | **Fixed & reboot-verified (`[HW]`)** | Deployed combined `l8usermanager.dylib` (`86d797dc…`, Piece A + Piece B, readback verified) over SSHRD. Fresh reboot auto-allocated `id=200 (type=4, uid=501, Liter8System)` and `id=201 (type=6, uid=501, Liter8SystemProxy)` (`cloudd` -> `200`, `akd`/`familycircled`/`ScreenTime*`/`FamilyControlsAgent`/`fileproviderd` -> `201`); `0` `fileproviderd` crashes; operator confirmed iCloud, Family, Screen Time, and lossless playback | APNs push delivery, Octagon circle join, and `accountsd`/`backupd`/`Preferences` early-boot persona timing |
| iCloud Family Sharing & ScreenTime (`--with-sep`) | **Fixed & reboot-verified (`[HW]`)** | `device/userland_fixups.py` and `device/sshrd_provision.sh` keep all 5 `SCREEN_TIME_LABELS` explicitly enabled (`false`) in `disabled.plist` under `--with-sep` (SEP-less keeps all 5 disabled). Persisted across fresh reboot (`familycircled` `243`, `ScreenTimeAgent` `230`, `ScreenTimeSettingsAgent` `328`, `FamilyControlsAgent` `357`, `0` crashes); operator confirmed both Settings -> iCloud -> Family and Settings -> Screen Time work (`com.apple.familynotificationd` is a dead key; actual label `com.apple.familynotification` was already loaded) | Fresh `--with-sep` SSHRD provision/Setup round-trip from blank state |
| OwnGoal Stripe `1900` APT alignment | **Verified (`[HW]`)** | Deployed missing `owngoal-procursus.gpg` (`839ccffa…`) and updated `procursus.sources` (`c7efa0b4…`) over SSHRD without downgrading `3` newer packages or wiping `dpkg/status`; `7/7` core binaries matched byte-for-byte; `apt-get update` exited `0` verifying `InRelease` | Fresh clean-install provisioning test on a blank `.jbroot-*` |

## Verified follow-up fixes (2026-12-29)

- **Camera 2x:** verified live with `teleExposureLimitsDisabled = true` in
  `D331p/AVCaptureSession.plist`; selecting 2x and covering the top lens keeps
  the telephoto stream live.
- **Photos profile avatar:** verified fixed after backing up
  `AddressBookImages.sqlitedb*`, deleting the two stale pre-`d990e9c`
  `ABThumbnailImage` `format=0` rows, and re-saving the contact photo in
  Contacts.
- **Apple Music lossless:** verified playing on the first boot of the
  `2,320`-record `boot-hybrid-sep` set (`Kernelcache.im4p` `305e3a2f…`) with
  `KernelHybridFairPlayAOCPQueryResolver` bridging `0x708616208c871d43` to
  honest non-AOCP status `0x8b7c14b14a36d434` (`0` `-42650`/`-4275x` hits in
  filtered `oslog --info`; `FigPKDCPECryptorSetKeyRequestResponse` and
  `keyManager_processOfflineKeyInternal` logged `err:0`). See
  [ROUND15_FAIRPLAY_AOCP_QUERY](../research/ROUND15_FAIRPLAY_AOCP_QUERY.md).
  Repeat boot, offline downloads, video DRM, and AirPlay remain unverified on
  this build.
- **Wi-Fi auto-join:** verified on the first clean boot of the `2,396`-record
  `boot-hybrid-sep` set (`Kernelcache.im4p` `c7201323…`) with
  `KernelHybridPPMResolver` bridging `24B156` legacy `libPPM` selector `12` to
  `22H390` `sMethods[12]` (`en0` auto-joined without opening Settings,
  `lastAutoJoined=2026-12-29 16:44:17 UTC`, `WiFiNetworkIsAutoJoined=True`, `0`
  `autoJoinNotAllowedReason` / `admissionCheck failed` hits). See
  [ROUND16_WIFI_AUTOJOIN_PPM](../research/ROUND16_WIFI_AUTOJOIN_PPM.md), which
  also records the separate stored-DDI `launchd` Jetsam overlay abort
  (`ddi-bak-20261229233924`). Repeat boot, wake/unlock auto-join, and media
  regression checks remain unverified on `c7201323…`.

## Verified follow-up fixes (2026-12-30)

- **`D431` jetsam product type:** replaced `"iPhone12,5"` with `"D431"` in
  `device/launchdhook/lhook.c` and `device/hybrid27fix/l8hybrid27.c` and
  deployed both universal dylibs over SSHRD (`/mnt1/usr/lib/lhook`
  `3a5928ca…`, `/mnt1/usr/lib/l8hybrid27.dylib` `08559648…`, clean unmount).
  Live `launchctl print` confirmed `com.apple.jetsamproperties.D431.plist` is
  now active (`mobileassetd` `140 / 80 MB / 30 MB`, `assetsubscriptiond`
  `40 / 10 MB / 8 MB`, `cameracaptured` `140 / 1900 MB / 50 MB`, `audiomxd`
  `140 / 200 MB / 65 MB`, `SpringBoard` `160 / 500 MB / 500 MB`, `wifid`
  `140 / 21 MB / 15 MB`, `OSLogRateLimit => 64`), with `0` `ABORT`/`SIGNAL`
  lines across all 40 heartbeats and Wi-Fi auto-join intact. Re-testing with
  stored `ddi-bak-20261229233924` restored remains pending.
- **Rear camera switching (`1x <-> 2x`):** live `idevicesyslog` measured
  `459 ms` on Switch 1 only (stock `BWBravoStreamSelector` slave-rate elevation
  from `3` to `7` fps) and `< 1 ms` on Switches 2–6; no override added.
- **Early-boot domestic passcode:** `lhook.c` now directly `dlopen`s
  `l8localauth.dylib` for `SpringBoard`, `LocalAuthenticationUIService`, and
  `coreauthd` (including via `xpcproxy`) before `.lhook_enabled` matches the
  current boot session. Verified on hardware while `.lhook_enabled` still held
  the prior boot UUID (`A94E19EA…` vs `A245302C…`, `SpringBoard` pid `40`,
  `coreauthd` pid `133`): the domestic passcode prompt appeared immediately and
  worked, after which `l8boot` updated `.lhook_enabled` and restarted
  `SpringBoard` (`4431`) and `coreauthd` (`4440`). See
  [ROUND17_DDI_JETSAM_CAMERA_EARLY_LOCALAUTH](../research/ROUND17_DDI_JETSAM_CAMERA_EARLY_LOCALAUTH.md).
- **8h 45m uptime & `--with-sep` / iCloud check (`2026-12-30 09:26 +07`):**
  - Armed root-owned `0644` `<jbroot>/.liter8-sep-ctkd` and
    `<jbroot>/.liter8-icloud` (keeping `.pre-provision` originals intact) and
    restarted `akd` (`5203`), `accountsd` (`5205`), `cdpd` (`5207`), `ctkd`
    (`5209`), `cloudd` (`5231`), and `Preferences` (`5228`). All stayed alive
    continuously for `~6h` with `0` crashes; `Accounts3.sqlite-wal` updated
    (`3.5 MB`, `06:41`, metadata only). Existing iCloud session remained signed
    in; fresh sign-out -> sign-in, Octagon circle join, and APNs push delivery
    remain unverified on hybrid `24B156`/`22H390`.
  - Under enforced `D431.plist` limits, `wifid`, `cameracaptured`, `backboardd`,
    `audiomxd`, `SpringBoard`, `mobileassetd`, `identityservicesd`, `securityd`,
    and `apsd` stayed alive uninterrupted for `8h 20m–8h 45m` (`load 1.54 /
    1.60 / 1.63`), with only overnight `knowledgeconstructiond.cpu_resource`
    (`04:15`) and `logd.cpu_resource` (`04:48`) reports.
  - Also switched the RootHide bootstrap flow to unpinned latest **OwnGoal
    Stripe `1900`** with `vphone-cli` `ensureRootHideBase` alignment and
    isolated on-device extraction/`dyld`/`gpgv` verification; see
    [ROOTHIDE_MODE.md](../ROOTHIDE_MODE.md).
- **iCloud sign-out/sign-in & OwnGoal Stripe `1900` alignment (`2026-12-30`, Round 18):**
  - **Piece A (`kpersona_info(PERSONA_ID_NONE)` fallback, deployed):** added
    `__DATA,__interpose` for `kpersona_info` in
    `device/usermanagerfix/l8usermanager.m` (strictly when armed, marker-valid,
    `id == UINT32_MAX`, `ESRCH`, v2 struct, and readback from the verified
    `uid=501` personal persona matches `type=5, id >= 1000`). Deployed Piece A
    (`87f4778f…`, `204,576` B, `0755 root:wheel`, readback verified; backup
    `/mnt2/root/Library/Liter8/r18-sshrd-bak/l8usermanager.dylib.orig`
    `e8e0eeeb…`) over SSHRD. On normal boot, `usermanagerd` logged
    `Successful Persona Observer registration of machServiceName` with `0`
    `"NO PERSONAL PERSONA found"` / `"Failed to look up user UID"` lines, and
    `backupd` progressed past `nil personaAttributes for 0 persona`.
  - **Piece B (`PERSONA_SYSTEM=4` / `PERSONA_SYSTEM_PROXY=6` for `uid=501`,
    live-proven; SSHRD deploy pending):** `22H390` XNU `bank.c` sets
    `bt_flags |= 1` only when `(p_type & ~2) == 4`, and `24B156` `launchd`
    selects `type=4` for `SystemPersonaServices` and `type=6` otherwise,
    filtering `uid=501`. Without them, `mach_voucher_persona_for_originator`
    failed with `KERN_INVALID_ARGUMENT (4)`, blocking CloudKit adoption and
    iCloud sign-out. Seeding runtime personas `197 (type=4, uid=501)` and
    `199 (type=6, uid=501)` (`uid=0` slots `196`/`198` went unused) and
    restarting `cloudd` + `backupd` unblocked `cloudd` (`Adopted cached Voucher
    for personaUniqStr`) and the operator confirmed full iCloud **sign-out and
    sign-in** worked. `l8um_ensure_system_persona()` adds best-effort runtime
    allocation for `type=4`/`6` (`uid=501`, IDs `200..999`, preserving
    `persona.kb` and existing `99`/`199`). Combined build (`86d797dc…`, fat
    `arm64+arm64e`, zero entitlements, `__DATA,__interpose` `0x20`, `9/9` host
    tests passed) was deployed over SSHRD to `/mnt1/usr/lib/l8usermanager.dylib`
    (`204,688` B, `0755 root:wheel`, stage + final readback matched; Piece A
    backed up to `r18-sshrd-bak/l8usermanager.dylib.pieceA`). On the fresh
    `boot-hybrid-sep` reboot (`c7201323…` / `27765e66…`), XNU automatically
    held `id=200 (type=4, uid=501, Liter8System)` and
    `id=201 (type=6, uid=501, Liter8SystemProxy)` with no manual script:
    `cloudd` (`168`) attached to `200`, and `akd` (`162`), `ScreenTimeAgent`
    (`230`), `familycircled` (`243`), `ScreenTimeSettingsAgent` (`328`),
    `fileproviderd` (`340`), and `FamilyControlsAgent` (`357`) attached to
    `201` (`0` `fileproviderd` crashes, vs `7` crashes before `197`/`199` on
    the prior boot). `accountsd` (`41`, started before `usermanagerd`),
    `backupd` (`235`), and `Preferences` (`449`) showed `ESRCH`, as on the
    prior boot where sign-out/sign-in succeeded. Operator confirmed iCloud,
    Family Sharing, Screen Time, and Apple Music lossless playback all work on
    this reboot.
  - **OwnGoal Stripe `1900` APT alignment (deployed & verified):** compared
    live `.jbroot-*` against OwnGoal Stripe `1900` (`7/7` core binaries
    byte-identical, `0` missing base packages, `3` packages newer on device:
    `ca-certificates`, `gpgv`, `libintl8`). Installed missing
    `owngoal-procursus.gpg` (`839ccffa…`) and updated `procursus.sources`
    (`c7efa0b4…`, backup in `r18-sshrd-bak/procursus.sources.orig`) over SSHRD
    without overwriting `dpkg/status`; `apt-get update` exited `0` verifying
    `https://stripe.owngoal.dev 1900 InRelease`.
  - **iCloud Family Sharing & ScreenTime labels (enabled live & persisted under
    `--with-sep`):** `com.apple.familycircled` was disabled in
    `/private/var/db/com.apple.xpc.launchd/disabled.plist` because
    `device/userland_fixups.py` listed all 5 `SCREEN_TIME_LABELS` for the
    SEP-less Setup deadlock (`com.apple.familynotificationd.plist` actually uses
    label `com.apple.familynotification`, so it stayed loaded). Backed up
    `disabled.plist` to `r18-sshrd-bak/disabled.plist.before-family`, enabled
    and bootstrapped `com.apple.familycircled` (`pid 5391`, `0` crashes;
    operator confirmed Settings -> iCloud -> Family Sharing loads), then also
    enabled and bootstrapped `com.apple.ScreenTimeAgent` (`pid 5455`),
    `com.apple.ScreenTimeSettingsAgent` (`pid 5459`), and
    `com.apple.FamilyControlsAgent` (`pid 5463`) plus cleared the dead
    `com.apple.familynotificationd` key. All 4 daemons stayed `running`
    (`runs = 1`, `last exit code = (never exited)`, `0` new crashes). Updated
    `device/userland_fixups.py` and `device/sshrd_provision.sh` so `--with-sep`
    keeps all 5 `SCREEN_TIME_LABELS` set to `false` (SEP-less keeps all 5 set
    to `true`). Stock iOS disabled keys (`bootpd`, `dhcp6d`,
    `magicswitchd.companion`, `security.otpaird`, `companioninferenceserviced`)
    were left untouched. Operator confirmed Settings -> Screen Time works both
    before and after the fresh reboot with `disabled.plist` persisted (`0`
    crashes). Fresh `--with-sep` SSHRD re-provisioning/Setup from a blank state
    remains pending.
