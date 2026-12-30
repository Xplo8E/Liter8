# RootHide Bootstrap, Packaging, Signing, & Compatibility Matrix

> **Update (2026-12-30):** Liter8's RootHide bootstrap (`device/install_bootstrap.sh`, `scripts/device_provision.py`) now fetches the **latest OwnGoal Stripe `1900`** archive over HTTPS (`https://stripe.owngoal.dev/bootstraps/1900/bootstrap-iphoneos-arm64e.tar.zst`, `owngoal-dev/owngoal-stripe`, `0BSD`) **unpinned by default** (optional `LITER8_ROOTHIDE_BOOTSTRAP_SHA256`), using version-independent structural guards (`zstd` magic, root-relative paths, core `7` setuid binaries, `launchctl` weak-import check, `roothide_fixlinks.py`, `owngoal-procursus.gpg`) and matching `vphone-cli`'s `ensureRootHideBase` base-layout steps (`dev -> /dev`, `rootfs -> /`, `pwd.db`/`spwd.db`, `id root`, `ssh-keygen -A`). Snapshot observed 2026-12-30: `20,979,653` B, SHA-256 `217da066…febe24`, `6,644` entries, `70` pkgs, `400/400` Mach-O files `flags=0x2`. See [ROOTHIDE_MODE.md](../ROOTHIDE_MODE.md). The ledger below preserves the original Nov 2026 research measurements.

- **Target Document:** `docs/research/ROOTHIDE_BOOTSTRAP_AND_PACKAGING.md`
- **Scope:** Primary-source investigation of upstream RootHide bootstraps, `ellekit`, `Sileo`, `RootHideManagerApp`, `RootHidePatcher`, and `Bootstrap-basebin`; comparison against Liter8's existing Procursus rootless (`/var/jb`) pipeline; execution & code-signing analysis for Liter8's two target hardware families (**A13 / `T8030` TXM** and **A12 / `T8020` PPL**); and a hash-pinned, offline-testable integration recommendation.
- **Verification Boundary:** Upstream repository metadata, tarballs, `.deb` archives, Mach-O headers, load commands, `CodeDirectory` flags, XML entitlements, and APT metadata were directly fetched, SHA-256 verified, and inspected offline. Liter8 host scripts, kernel resolvers, and firmware profiles were read directly from this worktree. **On-device RootHide execution on A13 iOS 27 and any post-`SSHRD` boot/injection execution on A12 iOS 18.7.12 (`22H390`) are hardware-unverified** and explicitly separated from measured facts below.

---

## 1. Upstream RootHide Repositories, Releases, & Verified Artifact Ledger

### 1.1 Upstream GitHub Repositories (`gh api`, directly verified)

Nine RootHide packages (`ellekit`, `RootHidePatcher`, `Sileo-roothide`, `RootHideManagerApp`, etc.) publish **0 GitHub Releases**; their compiled `.deb` binaries live in the `https://roothide.github.io/` APT repository or inside the `Bootstrap` / `Dopamine-roothide` application bundles.

| Repository | Branch | Verified HEAD Commit SHA | Commit Timestamp (UTC) | GitHub Release / Asset Status |
| --- | --- | --- | --- | --- |
| `roothide/Bootstrap` | `main` | `053072440b88c9533c43df8cdcceb693d7a78ba4` | `2026-10-12T17:48:55Z` | Latest w/ asset: tag `2.2.1` (`2026-06-12T06:25:10Z`, `Bootstrap.tipa`, `55,704,386` B); tag `2.2.2` (`2026-10-25T13:49:01Z`) has `assets=[]` |
| `roothide/Bootstrap-basebin` | `main` | `7a466ed0e63cb99f3a0b020c6251801fec6f9db0` | `2026-10-12T16:11:46Z` | 0 releases |
| `roothide/Procursus-roothide` | `main` | `7dfa18ef09d18028f4e2bca01ce28c3e7e0db227` | `2026-11-09T17:48:46Z` | Builds bootstraps published to `roothide.github.io/procursus/` |
| `roothide/Dopamine-roothide` | `3.x` | `9617d75f476423fdfd33477299c8a1349eb6f375` | `2026-11-06T02:17:10Z` | Latest: tag `30` (`3.0.13-30`, `2026-11-06T02:18:04Z`, `Dopamine-roothide-3.0.13-30.ipa` / `.tipa`, `55,348,740` B) |
| `roothide/ellekit` | `main` | `16e3e7ed223c24c86ca2aaab6e78ad7d8d5c1d2e` | `2026-10-23T21:44:05Z` | 0 releases (`.deb` hosted on `roothide.github.io/debfiles/`) |
| `roothide/RootHidePatcher` | `master` | `80c16e08da33fecd27c0ff35777f37afd171868b` | `2026-02-25T04:26:11Z` | 0 releases (`.deb` hosted on `roothide.github.io/debfiles/`) |
| `roothide/Sileo-roothide` | `main` | `36f1e2ffbe18e0e82ff48e412ee4322b6e3225c5` | `2026-11-07T18:32:43Z` | 0 releases (`.deb` hosted on `roothide.github.io/debfiles/` and bundled in `Bootstrap`/`Dopamine-roothide`) |
| `roothide/RootHideManagerApp` | `main` | `50047a98fcc1da219cbf04935982ac2fb09af6fb` | `2026-11-07T17:28:51Z` | 0 releases (`.deb` hosted on `roothide.github.io/debfiles/` and bundled as `roothideapp.deb`) |
| `roothide/libroothide` | `main` | `cb236f9cf1c5e2ac932611328998a62b4b133e33` | `2026-11-06T08:42:50Z` | 0 releases |
| `roothide/roothide.github.io` | `main` | `6ff51f2012b268335bf30c1c29476a4315ce1aeb` | `2026-11-10T14:32:50Z` | Commit msg: `"add bootstraps"`; hosts APT repos & `procursus/bootstraps/{1800,1900}/` |
| `roothide/Palera1n-roothide` | `main` | `a4f4365f560ec905e59df5a48be112fecf818a80` | `2026-09-08T06:57:45Z` | — |
| `Sileo/Sileo` | `main` | `c9f70158a037dc76b91c450e72af2de0514dd3ee` | `2024-10-08T08:05:10Z` | Upstream rootless `2.5.1` source (`org.coolstar.sileo_2.5.1_iphoneos-arm64.deb`) |

### 1.2 Directly Downloaded & SHA-256 Verified Artifacts

Every URL, byte count, and SHA-256 digest below was measured directly from downloaded artifacts or the checked-in `device/bootstrap_1900.tar.zst` binary.

| Artifact | Verified Source URL / Path | Exact Size (Bytes) | Verified SHA-256 | Key Characteristics |
| --- | --- | ---: | --- | --- |
| Procursus-roothide `1900` bootstrap (Nov 2026) | `https://roothide.github.io/procursus/bootstraps/1900/bootstrap.tar.zst` | `20,760,617` | `73beee2f377199b522dc5cb201c913119bd80be8aa481d8a7cb1ef4d5b417eb6` | `108,625,920` B tar, `6,597` entries; `69` pkgs (`64 iphoneos-arm64e`, `5 all`); iOS 26 SDK; `launchctl=1:1.2.0`; `dpkg=1.22.6`; `apt=2.9.4-1`; `all 403 Mach-O slices flags=0x2` |
| Procursus-roothide `1800` bootstrap (Nov 2026) | `https://roothide.github.io/procursus/bootstraps/1800/bootstrap.tar.zst` | `20,671,641` | `adb9737fdeaf16fce190d408f609e17ded47af17ba6ad422aea37317c97ded16` | Suite `1800` Nov 2026 rebuild |
| Dopamine-roothide `1900` bootstrap | `https://raw.githubusercontent.com/roothide/Dopamine-roothide/3.x/Application/Dopamine/Resources/bootstrap_1900.tar.zst` | `19,431,572` | `0c9d3a78814526188ca380cc656b3bfb0ceca4d01641951561a33b8593aa5bed` | `95,938,560` B tar, `6,525` entries; `70` pkgs (`65 iphoneos-arm64e`, `5 all`); `roothide=0.1.0`; `launchctl=1:1.2.0`; `dpkg=1.21.21`; `apt=2.6.0-2`; `7` setuids (`newgrp` absent); `all 366 slices flags=0x2` |
| Bootstrap app `1900` bootstrap | `https://raw.githubusercontent.com/roothide/Bootstrap/main/strapfiles/bootstrap-1900.tar.zst` | `19,768,482` | `420f72d1a62c9f884733cdefc596728469482a48858ec7ceca43d3ab2d3cba56c` | `97,740,800` B tar, `6,673` entries; `70` pkgs; `roothide=0.0.9`; **`launchctl=1:1.1.1-2` (iOS 16.1 SDK, strong import — aborts on iOS 26/27)**; `.zst.zst` manpage defect |
| Bootstrap app / Dopamine `1800` bootstrap | `https://raw.githubusercontent.com/roothide/Bootstrap/main/strapfiles/bootstrap-1800.tar.zst` (byte-identical in `Dopamine-roothide/3.x/.../bootstrap_1800.tar.zst`) | `19,402,633` | `3350ed91d77163e0cd73f0f90185b5c9b87d9d294133e25ced3a29329e90370e` | `95,877,120` B tar, `6,525` entries |
| Liter8 local rootless `1900` bootstrap | [`device/bootstrap_1900.tar.zst`](../../device/bootstrap_1900.tar.zst) | `20,772,810` | `8354c3aa1ecdad8ebc47d9a76dfca6f830a2b757278068bd33b98bf1d638a9cb` | `108,103,680` B tar, `6,529` entries under `./var/jb/...`; `67` pkgs (`62 iphoneos-arm64`, `5 all`); `387` thin `arm64` Mach-Os (`0x2`); `8` setuids |
| `launchctl` `1:1.2.0` (`iphoneos-arm64e`) | `https://raw.githubusercontent.com/roothide/Dopamine-roothide/3.x/Application/Dopamine/Resources/launchctl_1_1.2.0_iphoneos-arm64e.deb` | `53,212` | `099b801916097498801d5d1981f07d4edbfa8b04273f9f196c19ed202e82d541` | Thin `arm64`, `cd_flags=0x2`, SDK `26.2`; `[weak-import]` on `_launch_active_user_switch` & `_launch_userspace_reboot_with_purpose` |
| `ellekit` `1.2-3` (`iphoneos-arm64e`) | `https://roothide.github.io/debfiles/ellekit_1.2-3_iphoneos-arm64e.deb` | `127,496` | `741d3ffd332290c12b06a28f12e79443132203876d5539c7dd92ad18ab6a14d3` | `arm64+arm64e(USR00)`, `cd_flags=0x0`, iOS 26.2 SDK; links `@loader_path/.jbroot/usr/lib/libroothide.dylib`; 6 absolute symlinks; no `pspawn.dylib`/`loader`/`rc.d` |
| `ellekit` `1.2` (`iphoneos-arm64e`) | `https://roothide.github.io/debfiles/ellekit_1.2_iphoneos-arm64e.deb` | `143,768` | `3f05acea159f0afe6295ae3da3f3cda56958bcff33a6a9abcbbf83ebc6abaa2c` | `arm64+arm64e(USR00)`, `cd_flags=0x0`, iOS 16 SDK |
| `ellekit` `1.2` (`iphoneos-arm64`, Liter8 pin) | `https://ellekit.space/pool/ellekit_1.2_iphoneos-arm64.deb` (pinned in [`device/ellekit.pin`](../../device/ellekit.pin#L11-L12)) | `331,444` | `e21dc91bdc1be193dc915daecfff45256239b4fe583a36861e662ab1f43906dc` | Rootless `/var/jb`; includes `pspawn.dylib`, `ellekit/loader`, `rc.d/ellekit-loader` |
| `Sileo` `2.5.1-14` (`iphoneos-arm64e`, Dopamine) | `https://raw.githubusercontent.com/roothide/Dopamine-roothide/3.x/Application/Dopamine/Resources/sileo.deb` | `3,794,664` | `ba1e5c2f07e58aadba1acfcff946472de74eb8a7d34fcc79f54101e6c22ff636` | Built w/ iOS 26.2 SDK (`UIKit 9126.2.4`); `Sileo` thin `arm64`, `cd_flags=0x0`, `get-task-allow=true`, links `@loader_path/.jbroot/usr/lib/libroothide.dylib` |
| `Sileo` `2.5.1-12` (`iphoneos-arm64e`, Bootstrap) | `https://raw.githubusercontent.com/roothide/Bootstrap/main/sileo.deb` | `3,947,388` | `e85ab12f8d98da9a5350293647266b898282b0d766df2397526ab253d84eede3` | `Sileo` & `giveMeRoot` thin `arm64`, `cd_flags=0x0`, `get-task-allow=true`, links `@loader_path/.jbroot/usr/lib/libroothide.dylib` |
| `Sileo` `2.5.1` (`iphoneos-arm64`, Liter8 pin) | `https://github.com/Sileo/Sileo/releases/download/2.5.1/org.coolstar.sileo_2.5.1_iphoneos-arm64.deb` ([`device/fetch_payloads.sh`](../../device/fetch_payloads.sh#L68-L71)) | — | `8e3c90e5a7d32f4ca207a0ac30d3cfa8a13dca86a2b4e11cb3f9e5c68d7bc97a` | Rootless `/var/jb`; Liter8 patches `.installed_xina15` -> `.installed_usbl8r` and `mobile:mobile` -> `000501:000501` |
| `com.roothide.manager` `1.3.9` (`Bootstrap`) | `https://raw.githubusercontent.com/roothide/Bootstrap/main/roothideapp.deb` | `754,942` | `b8f075e1844709845962900b22fe71136a66369a2c35bb1201087f2fd9476b7d` | `arm64+arm64e(USR00)`, `cd_flags=0x0`, `chmod +s` in `postinst` |
| `com.roothide.manager` `1.4.0` (`Dopamine`) | `https://raw.githubusercontent.com/roothide/Dopamine-roothide/3.x/Application/Dopamine/Resources/roothideapp.deb` | `756,344` | `51c2b92260921908bd281bc06285196a2ae73e4d51258fe5f2db10dd5d21dca7` | `arm64+arm64e(USR00)`, `cd_flags=0x0`, no `chmod +s` in `postinst`; note APT repo has newer `1.4.1` (`761,380` B, SHA-256 `0ece665e49d20b214944492c2711ca1c497017ef8c0477c58e1b99feb717615e`) |
| `com.roothide.patcher` `2.1.4-1+debug` | `https://roothide.github.io/debfiles/com.roothide.patcher_2.1.4-1+debug_iphoneos-arm64e.deb` | `1,202,360` | `40b9aaddd4bd3a294337cc7694c57dbd3496714c3871c6c1c4646c72abc1ee86` | `Patcher` (`arm64`) links `libroothide`; bundled `install_name_tool`/`otool`/`strings` (`arm64`) link `libvrootapi`; bundles `patch.sh` |
| `libkrw0-dummy` | `https://raw.githubusercontent.com/roothide/Bootstrap/main/libkrw0-dummy.deb` | `844` | `2e0054419a379ba3ca8d42f5769cbdcd1b85e5e753a73cf1204039472e0388b4` | Satisfies `libkrw0` dependency offline |
| `zebra` `1.1.37-27+debug` (`Dopamine`) | `https://raw.githubusercontent.com/roothide/Dopamine-roothide/3.x/Application/Dopamine/Resources/zebra.deb` | `5,120,110` | `41aa4cd37d2397a4d22e549b6d3e3125fea417dd741d4efb31fd6d41b68f8caa` | Optional alternative package manager in Dopamine bundle |
| `fix_bootstrap_symlinks.sh` | `https://raw.githubusercontent.com/roothide/roothide.github.io/main/fix_bootstrap_symlinks.sh` | `637` | `ec64c143c64d82f759f7325b922b83dba0aeecd05d9f41c4b6e98066f998063a` | `fish` recovery script recreating `.jbroot` links and `sh -> dash` links inside `.jbroot-*` |

Note also that `roothide.github.io` `Packages` advertises `org.coolstar.sileo` `2.5.1-15` (`3,792,496` B) as newer than `Dopamine-roothide`'s `2.5.1-14`; that `2.5.1-15` `.deb` was not downloaded in full during this pass and therefore has no pinned SHA-256 listed above.

---

## 2. Bootstrap Tarball Architecture, Internal Layout, & Upstream Divergences

### 2.1 Root-Relative Layout vs `/var/jb` and `.jbroot-<jbrand>` Mechanics

1. **Extraction root (`./` vs `./var/jb/`):**
   - Liter8's [`device/bootstrap_1900.tar.zst`](../../device/bootstrap_1900.tar.zst) wraps every path under `./var/jb/...` and is unpacked into `/mnt2/_bsstage` before moving `/mnt2/_bsstage/var/jb` to `/mnt2/jb` (`== /var/jb` on booted iOS; [`device/install_bootstrap.sh`](../../device/install_bootstrap.sh#L23-L254)).
   - **All upstream RootHide tarballs omit `var/jb` completely.** They extract root-relative (`./bin/...`, `./etc/...`, `./usr/...`, `./var/...`, `./Library/...`, `./Applications/...`, `./prep_bootstrap.sh`, `./.procursus_strapped`, `./.jbroot`) directly into the target `.jbroot` directory:
     ```text
     /var/containers/Bundle/Application/.jbroot-<16-UPPERCASE-HEX-JBRAND>/
     ├── .jbroot -> .
     ├── .procursus_strapped
     ├── prep_bootstrap.sh
     ├── Applications/
     ├── bin/
     │   ├── .jbroot -> ../.jbroot
     │   └── ...
     ├── etc/apt/sources.list.d/procursus.sources
     ├── usr/
     │   ├── bin/.jbroot -> ../../.jbroot
     │   ├── lib/.jbroot -> ../../.jbroot
     │   ├── lib/libroothide.dylib
     │   ├── lib/libvroot.dylib
     │   ├── lib/libvrootapi.dylib
     │   ├── lib/roothideinit.dylib
     │   └── ...
     └── var/   (at runtime, upstream relocates var & var/tmp -> shared AppGroup container)
     ```
2. **JBRand XOR Checksum & Self-Discovery (`libroothide`):**
   - From `roothide/libroothide` (`jbroot.c`, `common.h`) and `roothideinit`: a valid RootHide directory MUST match `.jbroot-<16-hex>` (uppercase ASCII hex) under `/var/containers/Bundle/Application/`, and its 64-bit `jbrand` integer must pass `is_jbroot_name()` where `(uint8_t)val == ((val >> 8) ^ (val >> 16) ^ (val >> 24) ^ (val >> 32) ^ (val >> 40) ^ (val >> 48) ^ (val >> 56))`.
   - `roothideinit.dylib` uses `dladdr()` on itself, verifies the enclosing directory passes `is_jbroot_name()`, and establishes `/var/containers/Bundle/Application/.jbroot-<jbrand>` as `JBROOT`.
3. **Runtime `/var` Relocation (`AppGroup` Shared Data Container):**
   - Upstream RootHide bootstraps relocate `/var` and `/var/tmp` to `/var/mobile/Containers/Shared/AppGroup/.jbroot-<jbrand>/var` (and remove any leftover `/var/jb` symlink/directory). That split keeps immutable/executable tree artifacts in the Bundle container while placing writable state (`dpkg`, `apt` archives/lists, temp files) under a shared Data container accessible to sandboxed apps if granted/exposed.

### 2.2 Side-by-Side Comparison of Bootstrap Tarballs

| Metric | Procursus-roothide `1900` (Nov 2026) | Dopamine-roothide `1900` | Bootstrap `1900` (`strapfiles`) | Liter8 Rootless `1900` (Current) |
| --- | --- | --- | --- | --- |
| SHA-256 | `73beee2f...5b417eb6` | `0c9d3a78...93aa5bed` | `420f72d1...d3cba56c` | `8354c3aa...d638a9cb` |
| Uncompressed tar / entries | `108,625,920` B / `6,597` | `95,938,560` B / `6,525` | `97,740,800` B / `6,673` | `108,103,680` B / `6,529` |
| Root prefix in archive | `./` (root-relative) | `./` (root-relative) | `./` (root-relative) | `./var/jb/` |
| `dpkg` architecture | `iphoneos-arm64e` | `iphoneos-arm64e` | `iphoneos-arm64e` | `iphoneos-arm64` |
| Packages (`arch: count`) | `69` (`64 arm64e`, `5 all`) | `70` (`65 arm64e`, `5 all`) | `70` (`65 arm64e`, `5 all`) | `67` (`62 arm64`, `5 all`) |
| Key versions | `roothide=0.1.0`, `launchctl=1:1.2.0`, `dpkg=1.22.6`, `apt=2.9.4-1`, `sudo=1.9.15p5`, `uikittools=2.1.8`, `ca-certificates=20261105` | `roothide=0.1.0`, `launchctl=1:1.2.0`, `dpkg=1.21.21`, `apt=2.6.0-2`, `sudo=1.9.12p2`, `uikittools=2.1.8` | `roothide=0.0.9`, **`launchctl=1:1.1.1-2`**, `uikittools=2.1.6-4` | `dpkg`/`apt` rootless; **ships broken `launchctl 1:1.1.1`** (patched post-extract in `install_bootstrap.sh`) |
| Mach-O binary count & slices | `399` (`395` thin `arm64`, `4` fat `arm64+arm64e(USR00)`) | `362` (`358` thin `arm64`, `4` fat `arm64+arm64e(USR00)`) | `362` (`358` thin `arm64`, `4` fat `arm64+arm64e(USR00)`) | `387` (`387` thin `arm64`, `0` fat) |
| Mach-O `CodeDirectory` `flags` | **All `403` slices `cs_flags=0x2` (ad-hoc)** | **All `366` slices `cs_flags=0x2` (ad-hoc)** | All `366` slices `cs_flags=0x2` (ad-hoc) | All `387` slices `cs_flags=0x2` (ad-hoc) |
| Entitled binaries | `294` | Checked (`present`) | Checked (`present`) | `289` |
| Setuid binaries | `8` (`sudo`, `su`, `passwd`, `login`, `chpass`, `newgrp`, `quota`, `shshd`) | `7` (**lacks `newgrp`**) | `8` | `8` |
| `libroothide` / `libvrootapi` links | Yes (all Procursus-roothide bins use `@loader_path/.jbroot/...`) | Yes | Yes | `0` (`@rpath` -> `/var/jb/usr/lib`) |
| Known packaging defects | Absolute symlinks require `updatelink`/rewrite; `usr/lib/ellekit/` has no `.jbroot` | Missing `newgrp`; older `dpkg`/`apt`/`sudo` vs Nov 2026 rebuild | **`launchctl 1:1.1.1-2` aborts on iOS 26+** (`_launch_active_user_switch` strong import); `.zst.zst` manpages | Pre-broken `launchctl` replaced at install time (`device/install_bootstrap.sh#L266-L299`) |

### 2.3 Critical Packaging Traps in RootHide Tarballs

1. **`@loader_path/.jbroot` Resolution & Missing Subdirectory Symlinks:**
   - Every compiled Mach-O inside `Procursus-roothide` (`dpkg`, `apt`, `dash`, `zsh`, etc.) sets `LC_RPATH` to `@loader_path/.jbroot/usr/lib` and/or imports `@loader_path/.jbroot/usr/lib/{libvrootapi,libroothide}.dylib`.
   - Upstream tarballs embed **62** pre-created `.jbroot` symlinks across standard directories (`.jbroot -> .`, `bin/.jbroot -> ../.jbroot`, `usr/bin/.jbroot -> ../../.jbroot`, etc.).
   - **Trap without `dyldhook`:** On upstream jailbreaks (`Bootstrap`, `Dopamine-roothide`), `dyldhook` (`roothider.c`) intercepts dyld path resolution so `@loader_path/.jbroot` / rooted paths resolve transparently even in subdirectories that lack a physical `.jbroot` symlink on disk. **Without `dyldhook`**, any subdirectory created by a package (for example `usr/lib/ellekit/`, `usr/lib/TweakInject/`, or `Library/PreferenceBundles/Foo.bundle/`) will **not** have a physical `.jbroot` symlink, causing `dyld` to fail loading `@loader_path/.jbroot/usr/lib/libroothide.dylib` with `Library not loaded`!
2. **Absolute Symlinks Inside Tarballs and `.deb` Packages:**
   - Upstream RootHide tarballs and `.deb`s still contain absolute symlinks (e.g. `ellekit_1.2-3` ships `TweakLoader.dylib -> /usr/lib/ellekit/libinjector.dylib`) because upstream expects `updatelink` / `updatelinks.sh` (using `libvroot` at jailbreak runtime) to convert `/usr/...` symlinks into `.jbroot`-rooted links.
   - If unpacked statically from SSHRD without `updatelink` or a post-extract/post-dpkg path fixer, every absolute symlink points to `/usr/...` on the sealed System volume instead of `.jbroot-<jbrand>/usr/...`.
3. **`launchctl` ABI Compatibility (`1:1.1.1-2` vs `1:1.2.0`):**
   - `Bootstrap/main/strapfiles/bootstrap-1900.tar.zst` still ships `launchctl 1:1.1.1-2` built against the iOS 16.1 SDK with a **strong** import of `_launch_active_user_switch`, which dyld rejects on iOS 26/27 (exact same issue documented in [`device/install_bootstrap.sh`](../../device/install_bootstrap.sh#L37-L39)).
   - Both the Nov 2026 **`roothide.github.io/procursus/bootstraps/1900/bootstrap.tar.zst`** (`73beee2f...`) and **`Dopamine-roothide/.../bootstrap_1900.tar.zst`** (`0c9d3a78...`) already include `launchctl 1:1.2.0` (iOS 26.2 SDK) where `_launch_active_user_switch` and `_launch_userspace_reboot_with_purpose` are `[weak-import]`.
4. **UID `0` and `501` Preservation:**
   - All upstream `1900` tarballs contain both UID `0` (`root`) and UID `501` (`mobile`). (Note for parity: [`device/install_bootstrap.sh`](../../device/install_bootstrap.sh#L221-L225) prints `awk '{print $2}'` from `tar tvzf`, which reads BSD `tar`'s hardlink count `0` rather than column `$3` owner `root`/`501`; Liter8's own `bootstrap_1900.tar.zst` also actually contains UIDs `[0, 501]`.)
5. **Default Upstream APT Sources:**
   - Upstream RootHide bootstraps & apps (`sources.h` in `roothide/Bootstrap`) configure three RootHide-specific APT repositories alongside standard tweak repos:
     - `deb https://roothide.github.io/ ./` (contains `com.roothide.manager`, `com.roothide.patcher`, `ellekit`, `org.coolstar.sileo`, etc.)
     - `deb https://roothide.github.io/procursus iphoneos-arm64e/<cfversion> main` (plus `testing` suite on `roothide.github.io/procursus`, i.e., `1900/main` & `1900/testing`)
     - `deb https://github.com/roothide/roothide.github.io/releases/download/<cfversion>/ ./`

---

## 3. Upstream RootHide Ecosystem Components

### 3.1 `roothide/ellekit` (`ellekit_1.2-3_iphoneos-arm64e.deb`) vs Rootless Pin

Verified directly from `https://roothide.github.io/debfiles/ellekit_1.2-3_iphoneos-arm64e.deb` (`127,496` B, SHA-256 `741d3ffd332290c12b06a28f12e79443132203876d5539c7dd92ad18ab6a14d3`):

- **Architecture & SDK:** Built with the **iOS 26.2 SDK**; all three Mach-O dylibs are universal **`arm64` + `arm64e (CPU_SUBTYPE_ARM64E_ABI_V2 / USR00)`**.
- **Code Signature Flags:** **All slices ship with `cd_flags = 0x0`** (not `0x2` `CS_ADHOC`); relies on upstream `autosign` / `fastPathSign`.
- **Packaged Files (Stripped Injector Package):** Contains **only** `MobileSafety.dylib`, `libinjector.dylib`, and `libellekit.dylib` under `./usr/lib/`. Unlike rootless `ellekit 1.2` (`e21dc91b...` in [`device/ellekit.pin`](../../device/ellekit.pin#L38-L43)), it contains **no** `pspawn.dylib`, **no** `usr/libexec/ellekit/loader`, and **no** `etc/rc.d/ellekit-loader`.
- **Linkage & Install Names (`otool -L`):**
  - `usr/lib/ellekit/MobileSafety.dylib` and `usr/lib/ellekit/libinjector.dylib` link **`@loader_path/.jbroot/usr/lib/libroothide.dylib`**.
  - Their `LC_ID_DYLIB` install names are `/usr/local/lib/...`.
- **6 Absolute Symlinks + Missing `.jbroot` Hazard:**
  - Ships 6 absolute symlinks (`TweakLoader.dylib -> /usr/lib/ellekit/libinjector.dylib`, `TweakInject.dylib -> /usr/lib/ellekit/libinjector.dylib`, `libsubstrate.dylib -> /usr/lib/libellekit.dylib`, `libhooker.dylib -> /usr/lib/libellekit.dylib`, `libblackjack.dylib -> /usr/lib/libellekit.dylib`, and `Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate -> /usr/lib/libellekit.dylib`).
  - Furthermore, `./usr/lib/ellekit/` has **no** `.jbroot` symlink inside the deb, so without `dyldhook` or a post-install/staging fix (`usr/lib/ellekit/.jbroot -> ../../../.jbroot` + relative symlinks), `dlopen("<jbroot>/usr/lib/TweakLoader.dylib")` **fails twice** (broken `/usr/lib/ellekit/...` symlink AND unresolvable `@loader_path/.jbroot/usr/lib/libroothide.dylib`).
- **Injector (`roothide/ellekit`, `injector/injector.c`):** Resolves `TweakInject` and blacklist/safe-mode paths via `jbroot()` from `libroothide`, loads `MobileSafety.dylib` in safe mode, and optionally loads `OldABI.dylib` for legacy slices (`ellekit.space` also serves `oldabi` packages for `arm64`, though `roothide` `Bootstrap`/`RootHideManagerApp` specifically eliminated old-ABI `arm64e` slices in favor of `USR00`).

### 3.2 `roothide/Sileo-roothide`

- **Observed Packages:** `org.coolstar.sileo` `2.5.1-12` (`Bootstrap/main/sileo.deb`, `e85ab12f...`), `2.5.1-14` (`Dopamine-roothide/.../sileo.deb`, `ba1e5c2f...`, iOS 26.2 SDK `UIKit 9126.2.4`), and `2.5.1-15` in `roothide.github.io` APT repo.
- **RootHide Integration (`RootWrapper.swift`, `CommandPaths.swift`, `Bootstrap.swift`):**
  - Detects bootstrap via `.procursus_strapped` and prefixes `CommandPaths` using `jbroot()`.
  - Escalates privileges via `posix_spawnattr_set_persona_np(99, ...)` (UID 0 persona 99) or `giveMeRoot`.
- **Binary Properties & Entitlements (`2.5.1-12` & `2.5.1-14`):**
  - Both `Sileo` and `giveMeRoot` are **thin `arm64` (`cd_flags = 0x0`)**, with `Sileo` linking **`@loader_path/.jbroot/usr/lib/libroothide.dylib`**.
  - Upstream embeds `DER` entitlements (~`2899` B in `2.5.1-12`) including **`get-task-allow = true`** (`Sileo-iOS.entitlements`). Per Liter8's measured check in [`device/fetch_payloads.sh`](../../device/fetch_payloads.sh#L20-L26), leaving `get-task-allow` on an ad-hoc System-volume binary causes AMFI `SIGKILL`, and shipping `cd_flags=0x0` without a trust cache causes `blocked by sandbox`.

### 3.3 `RootHideManagerApp`, `RootHidePatcher`, & `Bootstrap-basebin`

- **`roothide/RootHideManagerApp` (`com.roothide.manager`, `1.3.9` / `1.4.0` / `1.4.1`):**
  - Universal **`arm64 + arm64e (USR00)`**, `cd_flags=0x0`. Manages per-app RootHide blacklists/var-cleaner state and links/unlinks `.jbroot` app-enabler tweaks (`Bootstrap/AppEnabler.m`).
  - Note behavioral drift across versions: `1.3.9` (`Bootstrap/main`) runs `chmod +s` in `postinst`, whereas `1.4.0` (`Dopamine-roothide`) dropped `chmod +s` from `postinst`.
- **`roothide/RootHidePatcher` (`com.roothide.patcher` `2.1.4-1+debug`, `40b9aadd...`):**
  - Converts rootless/rootful `.deb` tweaks for RootHide by rewriting `/var/jb` paths and binary `@rpath`/dylib references to `@loader_path/.jbroot/...` and `libroothide`.
  - Contains `Patcher` (`arm64`, links `libroothide`), bundled `cctools` (`install_name_tool`, `otool`, `strings` — `arm64`, link `libvrootapi`), and `patch.sh`. Useful for repacking unmodified third-party rootless `.deb` packages offline or on-device.
- **`roothide/Bootstrap-basebin` (`autosign`, `fixsuid`, `platformhook`, `exechook`, `common/dyldhook`, `bsctl/resign`, `bootstrapd`):**
  - In upstream RootHide-over-Bootstrap setups (no full custom CFW kernel/TXM patchset), `bootstrap.c` + `autosign.m` dynamically ad-hoc/fastPath-sign binaries (`ldid -M -S... + fastPathSign`), `fixsuid.c` bypasses setuid limits via persona, `dyldhook` resolves `.jbroot` paths, and `bootstrapd` acts as daemon coordinator.
  - **Crucial Distinction for Liter8:** Liter8 already owns PID 1 (`lhook.dylib`), boot setup (`l8boot`), kernel/TXM/PPL trust caches and permissive flags, and `tweaksign`. Pulling in `Bootstrap-basebin`'s `dyldhook`/`bootstrapd` verbatim would conflict with Liter8's `lhook`/kernel model unless explicitly architected; Liter8 only needs RootHide's **`libroothide` / `libvrootapi` Procursus-roothide bootstrap + `ellekit` + `Sileo` + `RootHidePatcher`** (plus `.jbroot` resolution via either host/dpkg link repair or a minimal scoped hook).

---

## 4. Audit of Liter8's Current Rootless Payload, Pinning, & Install Pipeline

| Stage | Owning Files | Current Behavior & Invariants (Directly Observed) | Rootless Assumptions (`RootHide` Impact) |
| --- | --- | --- | --- |
| **1. Bootstrap pin & verify** | [`scripts/device_provision.py`](../../scripts/device_provision.py#L34-L36), [`device/install_bootstrap.sh`](../../device/install_bootstrap.sh#L34-L299) | Hardcodes `BOOTSTRAP_SHA256=8354c3aa...`, decompresses `.zst` -> `.tar.gz` (ramdisk has no `zstd`), checks entry count `6529` & `8` setuids (`awk '{print $2}'` bug checks link count instead of `$3` UID), extracts via `/mnt2/_bsstage/var/jb` -> `/mnt2/jb`, replaces `usr/bin/launchctl` (`LAUNCHCTL_SHA=c46e1431...`), `chown 501:501` on `apt/archives` & `sileolists`, creates `.installed_usbl8r`, writes `99-sileo-unsigned-repos`. | Hardcodes `/mnt2/jb`, `./var/jb` archive prefix, `6529` entries, `/var/jb/.installed_usbl8r`, and replaces `launchctl` (not needed if pinning `procursus/1900` `launchctl=1:1.2.0`). |
| **2. Host payload fetch & signing** | [`device/ellekit.pin`](../../device/ellekit.pin#L1-L44), [`device/fetch_payloads.sh`](../../device/fetch_payloads.sh#L68-L501) | Pins `Sileo 2.5.1` (`8e3c90e5...`), `uicache27`, `debugserver-16`, `trollstorehelper27`, `ellekit 1.2` (`e21dc91b...`, BSD license `cmp -s` against `ELLEKIT-LICENSE`). Patches `Sileo` (`xina15` -> `usbl8r`, `mobile:mobile` -> `000501:000501`), strips 34 entitlements & re-signs w/ 8-entitlement profile (`ldid -I... -S... -Cadhoc` + `CodeResources` reseal + `codesign --force --sign -`), extracts ONLY `libinjector.dylib` + `MobileSafety.dylib` + `LICENSE` (explicitly rejecting symlinks!), asserts both `arm64`+`arm64e` + `__init_offsets`/`__mod_init_func`, re-signs `0x0 -> 0x2` (`ldid -S -Cadhoc`), verifies all bins + custom ObjC tweaks (`l8localauth`, etc.). | All extraction member paths (`./var/jb/Applications/Sileo.app`, `./var/jb/usr/lib/ellekit/...`) and `l8localauth` `-install_name /var/jb/usr/lib/TweakInject/...` ([`device/localauthfix/build.sh`](../../device/localauthfix/build.sh#L67)) are hardcoded to `/var/jb`. Sileo deb URL is rootless (`Sileo/Sileo`). |
| **3. System & SSHRD provisioning** | [`device/launchdhook/build.sh`](../../device/launchdhook/build.sh#L41-L98), [`device/launchdhook/lhook.c`](../../device/launchdhook/lhook.c#L36-L129), [`device/boothelper/l8boot.c`](../../device/boothelper/l8boot.c#L42-L65), [`device/sshrd_provision.sh`](../../device/sshrd_provision.sh#L1560-L1660,L1941-L1977) | `launchdhook/build.sh` compiles `lhook.dylib`, `systemhook.dylib`, `sbextissue`, `lhookctl` as universal `arm64 + arm64e`, signs `ldid -S -Cadhoc`, asserts zero entitlements & `__interpose`. `lhook.c` grants sandbox tokens (`com.apple.app-sandbox.read` + `com.apple.sandbox.executable`) for `kGrantRoot = "/private/var/jb"` and dlopens `/var/jb/usr/lib/TweakLoader.dylib`. `l8boot.c` recreates `/tmp/bin -> /var/jb/usr/bin` and `/tmp/usr/bin -> /var/jb/usr/sbin`. `sshrd_provision.sh` deploys `Sileo.app` to `/mnt1/Applications/Sileo.app` (`giveMeRoot` `4755`) and verifies `tweaks` (`flags=0x2(adhoc)`, both slices, 0 ents) into `/mnt2/jb/usr/lib/...`. | `lhook.c` hardcodes `/var/jb/usr/lib/TweakLoader.dylib`, `/private/var/jb`, `/var/jb/etc/lhook.deny`, `/var/jb/tmp/lhook.log`; `l8boot.c` hardcodes `/var/jb/*`; `sshrd_provision.sh` hardcodes `/mnt2/jb` and puts `Sileo.app` on `/mnt1/Applications/`. |
| **4. Post-boot finalization & `tweaksign`** | [`device/finalize.sh`](../../device/finalize.sh#L81-L890), [`device/tweaksign/tweaksign.sh`](../../device/tweaksign/tweaksign.sh#L1-L86) | Runs `/var/jb/bin/sh /var/jb/prep_bootstrap.sh`, installs `ellekit.deb` via `dpkg -i` (readback SHA-256 verified against `ellekit.pin`), diverts `ellekit-loader`, enforces `ELLEKIT_FILE_MODES` + 6 symlink targets (`EK_LINKS`), installs `tweaksign` dpkg post-invoke hook (`ldid -S -Cadhoc` for any `flags=0x0` dylib in `/var/jb/usr/lib/TweakInject` while preserving identifier & entitlements), installs `/var/jb/usr/bin/l8reboot`, creates `.lhook_autoenable`, runs one-time `uicache -a` (refusing if container `.app`s already exist at `mindepth 2 maxdepth 2` under `/var/containers/Bundle/Application`!), resprings. | Hardcodes `/var/jb`, old `ellekit` file list (which includes `pspawn.dylib` & `loader` absent in `roothide` `ellekit 1.2-3`), and checks `find /var/containers/Bundle/Application -name '*.app'` (`mindepth 2 maxdepth 2` skips `.jbroot-*` itself, good, unless `Sileo.app` sits inside `.jbroot-*/Applications/`). |

---

## 5. Execution & Code-Signing Compatibility Matrix (`A13 TXM` vs `A12 PPL`)

### 5.1 Hardware & Kernel Patch Profiles in Liter8

1. **A13 (`T8030` — `iPhone12,1`/`n104ap`, `iPhone12,3`/`d421ap`, `iPhone12,5`/`d431ap`, iOS 27.x):**
   - [`TXMBootPermissiveResolver`](../../Sources/Liter8Core/Resolvers/TXM/TXMPlanResolvers.swift#L50-L65) + [`TXMPermissiveFlagsResolver`](../../Sources/Liter8Core/Resolvers/TXM/TXMPermissiveFlagsResolver.swift#L12-L100) enables TXM's permissive config flags (`skip-trust-any-signature`, `local-signing`, `profile-trust`, `cs-enforcement-task-for-pid` via `MOV X0, #-1`) plus the two address-space mark branches (`errors 29/30`), leaving `txm.debug-mapping.caller-entitlement` (`error 37`) stock because the `task_for_pid` flag byte clears it.
   - [`KernelBootJITResolver`](../../Sources/Liter8Core/Resolvers/Kernel/KernelPlanResolvers.swift#L80-L90) composes normal boot + `KernelExceptionPortResolver` (`KernelCodeSigningResolver` and `KernelPPLRestrictedEntitlementsResolver` opt-ins return `[]` on A13 profiles in [`Sources/Liter8Core/Profiles/FirmwareProfile.swift`](../../Sources/Liter8Core/Profiles/FirmwareProfile.swift#L165-L403) because TXM enforces code signing rather than legacy PPL `pmap_cs`).
2. **A12 (`T8020` — `iPhone11,6`/`d331pap` & `iPhone11,4`/`d331ap`, iOS `18.7.12` `22H390`, `xnu-11417.140.69.706.66~1/RELEASE_ARM64_T8020`):**
   - `DeviceWorkflowRegistry` marks both `22H390` entries `validationState: .experimental` ([`Sources/Liter8Core/Firmware/IPSWManifest.swift`](../../Sources/Liter8Core/Firmware/IPSWManifest.swift#L920-L963)); no completed restore, provision, or normal boot has been recorded ([`Sources/Liter8Core/Profiles/FirmwareProfile.swift`](../../Sources/Liter8Core/Profiles/FirmwareProfile.swift#L120-L123)).
   - **No TXM / SPTM:** `optionalPassthroughFirmware: ["Ap,SecurePageTableMonitor", "PMP"]`, `normalBootUsesStaticTrustCache: true`.
   - **Enabled PPL Patches:** `KernelPPLTrustCacheResolver` (`t8020-loaded-trust-cache-xnu11417-v1` / `loaded-trust-cache-true-v1`: forces PPL loaded-trust-cache lookup to return true for ad-hoc CDHashes) + `KernelPPLRestrictedEntitlementsResolver` (`t8020-pmap-cs-devmode-xnu11417-v1` / `allow-restricted-entitlements-v1`: NOPs `tbz w8, #0, <ce_checks>` so `PMAP_CS` allows `task_for_pid-allow` and `com.apple.system-task-ports.control` without `SIGKILL`; [`Sources/Liter8Core/Resolvers/Kernel/KernelPPLTrustCacheResolver.swift`](../../Sources/Liter8Core/Resolvers/Kernel/KernelPPLTrustCacheResolver.swift#L5-L275)).
   - **CRITICAL GAP — Missing `kernel-codesign-invalid` on `22H390`:** Profile `ios18_7_12-22H390-d331` ([`Sources/Liter8Core/Profiles/FirmwareProfile.swift`](../../Sources/Liter8Core/Profiles/FirmwareProfile.swift#L124-L163)) does **not** register `KernelCodeSigningResolver.variantKey` (`"kernel-codesign-invalid"`). Per [`Sources/Liter8Core/Resolvers/Kernel/KernelCodeSigningResolver.swift`](../../Sources/Liter8Core/Resolvers/Kernel/KernelCodeSigningResolver.swift#L3-L9):
     > *"...the AMFI PPL trust-cache stub alone lets an ad-hoc binary launch, but the first time a tweak rewrites an instruction in a signed page the process dies with `CODESIGNING / Invalid Page` unless these three decisions are relaxed (`KernelPPLAllowInvalidResolver`, `KernelVMFaultCSBypassResolver`, `KernelVMMapProtectResolver`)."*
   - **Implication for `22H390`:** Objective-C method swizzling (e.g. `l8localauth`'s `method_setImplementation` modifying ObjC metadata / heap IMP pointers) does **not** write executable text pages, whereas any C-level function hook via `libellekit`'s **`MSHookFunction` (including substrate/hooker tweaks) will likely crash with `CODESIGNING / Invalid Page`** unless `kernel-codesign-invalid` is ported & verified for `xnu-11417` (**hardware-unverified**).

### 5.2 `arm64` vs `arm64e (ABI v2 / USR00)` & Signing Flags (`0x0` vs `0x2`)

1. **Architecture Slices:**
   - Upstream `Procursus-roothide` (`1900`) ships `395` CLI tools/libraries as thin **`arm64` (`0x0`)**, and ONLY `4` core RootHide runtime dylibs (`libroothide.dylib`, `libvroot.dylib`, `libvrootapi.dylib`, `roothideinit.dylib`) as fat **`arm64 + arm64e (0x80000002 / USR00)`** (alongside `ellekit` & `RootHideManagerApp`). Zero upstream `1900` binaries ship legacy old-ABI `arm64e` (`0x00000002`).
   - Standalone child processes (`dpkg`, `apt`, `zsh`, `Sileo`) run as thin **`arm64`** natively on both A12 (`T8020`) and A13 (`T8030`) userland.
   - Any dylib loaded into Apple platform/UIKit processes (`launchd`, `SpringBoard`, `Preferences`, `coreauthd`, `ctkd`, `iconservicesagent`) **MUST be universal `arm64 + arm64e (USR00)`** — a thin `arm64` `libroothide.dylib`, `libinjector.dylib`, `libellekit.dylib`, or `TweakInject/*.dylib` will fail to `dlopen` inside `arm64e` system daemons (explicitly enforced in [`device/launchdhook/build.sh`](../../device/launchdhook/build.sh#L31-L55) and [`device/fetch_payloads.sh`](../../device/fetch_payloads.sh#L438-L446)).
2. **Code-Signing Flags (`cd_flags=0x0` vs `cd_flags=0x2 CS_ADHOC`) & Entitlements:**
   - Upstream `ellekit_1.2-3`, `Sileo`, and `com.roothide.manager` `.deb`s ship **`cd_flags = 0x0`** (because upstream runs `autosign`/`fastPathSign` or trust-cache injection at runtime). On A13 `n104ap 24B5099f`, Liter8 measured `SpringBoard` silently discarding `flags=0x0` dylibs while loading the identical binary re-signed with `ldid -S -Cadhoc` (`flags=0x2`; [`device/tweaksign/tweaksign.sh`](../../device/tweaksign/tweaksign.sh#L7-L10)). Meanwhile, all `403` slices inside `roothide.github.io/procursus/bootstraps/1900/bootstrap.tar.zst` already carry `cs_flags=0x2`.
   - `get-task-allow` causes AMFI `SIGKILL` on ad-hoc binaries ([`device/fetch_payloads.sh`](../../device/fetch_payloads.sh#L23-L25)), so upstream `Sileo.deb` (`get-task-allow=true`) **must** be re-signed with Liter8's sanitized 8-entitlement profile (`platform-application`, `no-sandbox`, `no-container`, `container-required=false`, `skip-library-validation`, `storage-exempt.heritable`, `persona-mgmt`, `spawn-subsystem-root`) before running without AMFI bypass.
3. **Sandbox Path Visibility Inside `.jbroot-<jbrand>`:**
   - App-Store / containerized daemons and UIKit apps cannot read or execute libraries inside `/var/containers/Bundle/Application/.jbroot-<16-hex>` unless `lhook` mints `com.apple.app-sandbox.read` + `com.apple.sandbox.executable` sandbox extension tokens (`_sandbox_extension_issue_file`) targeting `/private/var/containers/Bundle/Application/.jbroot-<jbrand>` (and, if `/var` is relocated there, `/private/var/mobile/Containers/Shared/AppGroup/.jbroot-<jbrand>`), mirroring [`device/launchdhook/lhook.c`](../../device/launchdhook/lhook.c#L62-L66).
   - If `Sileo.app` is installed inside `.jbroot-<jbrand>/Applications/Sileo.app` (on Data volume) rather than `/Applications/Sileo.app` (System volume), `uicache -a` must tolerate it (specifically: [`device/finalize.sh`](../../device/finalize.sh#L820-L824) runs `find /var/containers/Bundle/Application -mindepth 2 -maxdepth 2 -name '*.app'` — checking `mindepth 2 maxdepth 2`, so `.jbroot-*/Applications/Sileo.app` at depth 3 wouldn't trigger that `mindepth 2` guard on its own, though `uicache`'s Data-container vs System-app registration semantics must be validated on device!).

### 5.3 Consolidated Compatibility Matrix

| Artifact Class | Required Slices | Required `CodeDirectory` / Entitlements | A13 / iOS 27 (`T8030`, `TXM boot-permissive`) | A12 / iOS 18.7.12 `22H390` (`T8020`, `PPL` + `LoadedTrustCache` + `PMAP_CS` devmode) |
| --- | --- | --- | --- | --- |
| **Procursus-roothide CLI / tools (`dpkg`, `apt`, `zsh`, `dash`, `launchctl 1.2.0`)** | Thin `arm64` (`0x0`) | `flags=0x2` (already `0x2` in `1900` tarball); 294 entitled as shipped | **Expected Compatible** (`launchctl 1.2.0` avoids iOS 26/27 crash); *hardware-unverified in `.jbroot`* | **Unverified hypothesis:** PPL `loaded-trust-cache-true` + `PMAP_CS` devmode permits ad-hoc `arm64` CLI launch; *hardware-unverified* |
| **RootHide core shared libs (`libroothide`, `libvroot`, `libvrootapi`, `roothideinit`)** | Fat `arm64 + arm64e (USR00)` | `flags=0x2`, 0 ents (already `0x2` in `1900` tarball) | **Expected Compatible** once `@loader_path/.jbroot` symlinks exist in callers' dirs; *hardware-unverified* | **Unverified hypothesis:** Both slices match `arm64` CLI + `arm64e` daemons; *hardware-unverified* |
| **`ellekit 1.2-3` (`libinjector`, `MobileSafety`, `libellekit`)** | Fat `arm64 + arm64e (USR00)` | **MUST re-sign `0x0 -> 0x2`** (`ldid -S -Cadhoc`), 0 ents | **Expected Compatible** after `0x2` re-sign + fixing `ellekit/.jbroot` & 6 symlinks; *hardware-unverified* | **ObjC swizzles only** (via `libinjector`); **`MSHookFunction` (`libellekit`) BLOCKED / LIKELY `CODESIGNING / Invalid Page`** (missing `kernel-codesign-invalid`) — *hardware-unverified* |
| **`TweakInject/*.dylib` (tweaks)** | Fat `arm64 + arm64e (USR00)` for `arm64e` hosts | **MUST re-sign `0x0 -> 0x2`** via host `fetch_payloads` or device `tweaksign` hook | **Compatible in rootless `/var/jb`** (measured on `n104ap`); `.jbroot` needs `lhook` grant + `.jbroot` link / `dyldhook` | Same `MSHookFunction` PPL constraint (`kernel-codesign-invalid` absent on `22H390`) — *hardware-unverified* |
| **Sileo (`roothide` `2.5.1-14` / `15`)** | Thin `arm64` (`0x0`) | **MUST re-sign `0x0 -> 0x2`** + strip `get-task-allow` (use Liter8 8-entitlement profile); `giveMeRoot` `04755` `flags=0x2` | **Expected Compatible** with Liter8 8-entitlement `ldid` re-sign + `.jbroot` prefix support; *hardware-unverified* | **Unverified hypothesis:** Thin `arm64` runs on A12 under PPL stub + `PMAP_CS` devmode if `get-task-allow` is stripped; *hardware-unverified* |
| **`lhook.dylib`, `systemhook.dylib` (Liter8 System payloads)** | Fat `arm64 + arm64e (USR00)` | `flags=0x2`, 0 ents (`ldid -S -Cadhoc`) | **Hardware-verified on `n104ap`** (with rootless `/var/jb`); requires `kGrantRoot` / `kLoader` parameterization for `.jbroot` | **Hardware-unverified** (`22H390` `lhook`/SSHRD provisioning unvalidated on real device per `IPSWManifest.swift:908`) |

---

## 6. Recommended Hash-Pinned, Offline-Testable RootHide Strategy for Liter8

To preserve `AGENTS.md` ownership boundaries (**Swift** owns profile/mode validation & manifest integrity; **Python** orchestrates; **Device scripts** verify hashes/modes/ownership idempotently) without regressing default rootless (`/var/jb`) builds:

### 6.1 Pinned Upstream Input Set (Zero Fabricated Hashes)

Opt into RootHide explicitly (e.g. a distinct mode gated in Swift/Python rather than silent `/var/jb` fallback):

1. **Bootstrap archive:** `https://roothide.github.io/procursus/bootstraps/1900/bootstrap.tar.zst`
   - Size: `20,760,617` B | SHA-256: `73beee2f377199b522dc5cb201c913119bd80be8aa481d8a7cb1ef4d5b417eb6`
   - Eliminates `launchctl` replacement (already ships `1:1.2.0` iOS 26 SDK with weak imports), ships all `403` Mach-O slices at `cs_flags=0x2`, includes `dpkg 1.22.6`, `apt 2.9.4-1`, `uikittools 2.1.8`, `roothide 0.1.0`, and all `8` setuids.
2. **Injector package (`iphoneos-arm64e`):** `https://roothide.github.io/debfiles/ellekit_1.2-3_iphoneos-arm64e.deb`
   - Size: `127,496` B | SHA-256: `741d3ffd332290c12b06a28f12e79443132203876d5539c7dd92ad18ab6a14d3`
   - Tracked in a dedicated `device/ellekit-roothide.pin` (preserving `device/ellekit.pin` untouched for rootless) with BSD `LICENSE` byte-comparison and `arm64 + arm64e (USR00)` + `cd_flags=0x2` host re-signing before provisioning.
3. **Package manager (`Sileo` `iphoneos-arm64e`):** `https://raw.githubusercontent.com/roothide/Dopamine-roothide/3.x/Application/Dopamine/Resources/sileo.deb` (`2.5.1-14`)
   - Size: `3,794,664` B | SHA-256: `ba1e5c2f07e58aadba1acfcff946472de74eb8a7d34fcc79f54101e6c22ff636`
   - Re-signed on host via `ldid` with Liter8's 8-entitlement profile (`get-task-allow` stripped!), `cd_flags=0x2`, `giveMeRoot` `4755`, and `CodeResources` resealed (matching [`device/fetch_payloads.sh`](../../device/fetch_payloads.sh#L231-L296)). (If bumping to `2.5.1-15` later, download and verify its full SHA-256 first.)
4. **Offline dependency closure (`libkrw0-dummy` + optional `RootHidePatcher`):**
   - `libkrw0-dummy.deb` (`844` B, SHA-256: `2e0054419a379ba3ca8d42f5769cbdcd1b85e5e753a73cf1204039472e0388b4`) satisfies `libkrw0` during offline `dpkg` installs without network access.
   - `com.roothide.patcher_2.1.4-1+debug_iphoneos-arm64e.deb` (`1,202,360` B, SHA-256: `40b9aaddd4bd3a294337cc7694c57dbd3496714c3871c6c1c4646c72abc1ee86`) enables offline or on-device conversion of existing rootless tweaks when needed.

### 6.2 Solving `.jbroot`, Symlink Normalization, and `lhook` Integration

1. **Deterministic / Validated `jbrand` Generation (`is_jbroot_name()`):**
   - Swift/Python generates (or reads from a root-owned marker inside the mounted Data volume) an explicit 64-bit random `jbrand` satisfying `(uint8_t)jbrand == XOR(bytes 1..7)`, formatting `.jbroot-%016llX` (16 uppercase hex digits) under `/mnt2/containers/Bundle/Application/` (`== /var/containers/Bundle/Application/` on device).
   - Never fall back to scanning arbitrary directories or guessing an unvalidated path (`AGENTS.md` containment & identity invariant); record `.jbroot-<jbrand>` explicitly and reject traversal or symlinks at `/mnt2/containers/Bundle/Application/.jbroot-*`.
2. **Dynamic Runtime Discovery in `lhook` & `l8boot` Without Hardcoding Offsets:**
   - Rather than baking a per-device random `.jbroot-<jbrand>` into System-volume `lhook.dylib` (which would force re-provisioning System per `.jbroot`), have `lhook` / `l8boot` discover the unique validated `.jbroot-<16-HEX>` directory under `/private/var/containers/Bundle/Application` passing `is_jbroot_name()` (failing closed if 0 or >1 valid `.jbroot-*` directories exist, and never matching `.jbroot-*` when operating in rootless mode if `/var/jb` is the active configuration).
   - `lhook` mints `com.apple.app-sandbox.read` and `com.apple.sandbox.executable` tokens targeting both the resolved `/private/var/containers/Bundle/Application/.jbroot-<jbrand>` and `/private/var/mobile/Containers/Shared/AppGroup/.jbroot-<jbrand>` (if `/var` is placed in the shared AppGroup container), and `dlopen`s `<jbroot>/usr/lib/TweakLoader.dylib`.
3. **Resolving `@loader_path/.jbroot` + Absolute Symlinks Without Conflicting `dyldhook`:**
   - **Critical architectural choice:** Because `roothide` `ellekit_1.2-3` binaries and all `iphoneos-arm64e` tweaks link `@loader_path/.jbroot/usr/lib/libroothide.dylib` and ship absolute `/usr/...` symlinks:
     - *(Minimum viable for pinned Liter8 payloads + Procursus)*: Normalize all absolute symlinks inside the staged bootstrap and `ellekit_1.2-3` deb to **relative targets** (`usr/lib/TweakLoader.dylib -> ellekit/libinjector.dylib`), AND synthesize missing `.jbroot` symlinks in every staged/installed Mach-O directory (`usr/lib/ellekit/.jbroot -> ../../../.jbroot`, `usr/lib/TweakInject/.jbroot -> ../../../.jbroot`) both in `sshrd_provision` and inside an expanded `dpkg` `post-invoke` hook alongside `tweaksign`.
     - *(Caveat for arbitrary APT tweaks)*: Third-party `iphoneos-arm64e` `.deb` tweaks that create new bundle directories (e.g. `Library/PreferenceBundles/Tweak.bundle/Tweak` referencing `@loader_path/.jbroot/...`) will ALSO fail `dlopen` unless the `dpkg` post-invoke hook scans newly installed Mach-O parent directories inside `.jbroot` and creates relative `.jbroot` symlinks there too (and re-signs `0x0 -> 0x2` via `tweaksign`) — or unless a scoped `dyld` `.jbroot` path-resolver is added later.

### 6.3 Offline Host Verification & CI Matrix (Prior to Any Hardware Run)

Because private Apple images and hardware differ by board/build, validate every packaging invariant cleanly offline first:

1. **Bootstrap & Tarball Gate Tests (Swift/Python synthetic & pinned-blob tests):**
   - Assert exact SHA-256 (`73beee2f...`) before decompressing; parse tar entries via Python `tarfile` (NOT `awk '{print $2}'` on `tar tvf`!) verifying root-relative paths (`./bin/...`, zero path traversal/`..`), UIDs strictly in `{0, 501}`, `8` setuid binaries (`sudo`, `su`, `passwd`, `login`, `chpass`, `newgrp`, `quota`, `shshd`), and all `403` Mach-O slices `cs_flags == 0x2`.
2. **`jbrand` XOR Oracle & Discovery Tests:**
   - Unit-test `is_jbroot_name()` generation/validation across valid uppercase 16-hex strings, invalid checksums, lowercase hex, multiple `.jbroot-*` conflict (must fail closed), and symlink spoofing.
3. **Host Repackaged `ellekit_1.2-3` & `Sileo` Structural Gate Tests:**
   - Verify SHA-256 of upstream `.deb`s (`741d3ffd...`, `ba1e5c2f...`), BSD `LICENSE` equality, `arm64 + arm64e (USR00)` slices on all `ellekit` dylibs, `cd_flags == 0x2` after host `ldid -S -Cadhoc`, zero leftover `get-task-allow` on `Sileo`, exact 8-entitlement equality, `giveMeRoot` `04755`, and **non-dangling target resolution** of all 6 converted `ellekit` symlinks + `usr/lib/ellekit/.jbroot` in a host temporary staging directory (confirming `@loader_path/.jbroot/usr/lib/libroothide.dylib` resolves to a real `arm64 + arm64e (USR00)` Mach-O!).
4. **Rootless Non-Regression & Negative Tests:**
   - Assert default rootless workflow (`device/bootstrap_1900.tar.zst`, `device/ellekit.pin`, `/var/jb` paths) remains byte-identical when RootHide opt-in is disabled; test offline `dpkg` simulation / `install_bootstrap` fail-closed guards against stale/wrong-mode states.
5. **Hardware Discrimination Tests (Explicitly Unverified Today):**
   - **A13 `n104ap` iOS 27 (`TXM boot-permissive`):** Verify `Sileo.app` launch, `SpringBoard` loading re-signed `ellekit_1.2-3` (`flags=0x2`) + `libroothide.dylib` via `.jbroot` symlink + `lhook` sandbox grants, and clean disable via `lhookctl` / reboot.
   - **A12 `d331pap` iOS `18.7.12` (`22H390`, `PPL`):** First complete `l8localauth`-style ObjC-swizzle smoke test (`no MSHookFunction`) on `22H390` **before** attempting `libellekit` inline function hooks; verify whether missing `kernel-codesign-invalid` triggers `CODESIGNING / Invalid Page` when `MSHookFunction` runs.
