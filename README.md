<div align="center">

# Liter8

Tethered jailbreak for iPhone 11 (iOS 27) and iPhone XS Max (iOS 18.7.12).

![iOS](https://img.shields.io/badge/iOS-18.7.12%20%7C%2027.0%20to%2027.4-2ea043?style=flat-square) ![Device](https://img.shields.io/badge/devices-iPhone%2011%20%28n104ap%29%20%7C%20iPhone%20XS%20Max%20%28d331pap%29%20%7C%20iPhone%20SE%202nd%20gen%20%28d79ap%29-555?style=flat-square) ![Boot](https://img.shields.io/badge/boot-tethered-orange?style=flat-square) [![Buy me a coffee](https://img.shields.io/badge/Buy%20me%20a%20coffee-support-yellow?style=flat-square&logo=buymeacoffee)](https://buymeacoffee.com/xplo8e)
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/images/hero-dark.png">
  <img src="./docs/images/hero-light.png" alt="iPhone 11 on iOS 27.2.1: fastfetch over root SSH, Sileo, and the home screen with Sileo and TrollStore Lite">
</picture>

</div>

> [!IMPORTANT]
> **Tethered.** Userspace reboots (`l8reboot` on device, or `liter8 fw userspace-reboot`) keep the patched kernel and jailbreak without the Mac or RP2350, and are **hardware-unverified** (the userspace-reboot path is unverified on every device; see [the userspace reboot runbook](docs/runs/UNTETHERED_RUNBOOK.md)). When `lhook` injection is enabled, **Settings > General > Userspace Reboot** (`l8rebootui.dylib` + `pfwatch`) also triggers a userspace reboot on device (hardware-unverified). A **full reboot** (power-off, battery drain, kernel panic, DFU) drops the patched kernel and requires `fw boot` from pwn DFU with the Mac and RP2350 (whether a provisioned device can cold-boot stock iOS is unverified).
>
> **Hardware-tested devices:** iPhone 11 (`iPhone12,1`, `n104ap`, A13 on iOS 27) and iPhone XS Max (`iPhone11,6`, `d331pap`, A12 on iOS `18.7.12` / `22H390`, requiring `--board d331pap` for the multi-board IPSW). Other listed boards (`d331ap`, `d421ap`, `d431ap`) are experimental and unconfirmed on hardware.

## Status

### Works

- **Boot**: normal boot to the home screen, root SSH, apt and Sileo, TrollStore, apps launch
- **Live hardware SEP (`--with-sep`)**: keeps hardware SEPOS active with native `SecKey*` operations and real hardware SIK attestation via stock `ctkd` + `l8ctkd.dylib` and a persistent SEPOS keybag (`/private/var/jb/etc/l8sepbag.kb`). Hardware-verified on iPhone XS Max (`iPhone11,6` / `d331pap`, iOS `18.7.12` / `22H390`); other boards and builds are unverified
- **Real Apple activation, APNs push, and iCloud (`--with-sep`)**: genuine `albert.apple.com` activation (`activation_record.plist`, FairPlay `IC-Info.sisv`, `AAAbsintheSigner`), live `apsd` push connection, Settings iCloud sign-in, Octagon circle join (`CliqueStatusIn`), PCS, and iCloud Keychain sync. Hardware-verified on iPhone XS Max (`iPhone11,6` / `d331pap`, iOS `18.7.12` / `22H390`); iCloud sign-out/sign-in, **Family Sharing**, and **Screen Time** are also reboot-verified on hybrid `24B156` on `22H390` via deployed `l8usermanager.dylib` (`86d797dc…`, Piece A + Piece B) and `--with-sep` keeping all five ScreenTime/FamilyControls/Family labels enabled (fresh `--with-sep` Setup round-trip, APNs push delivery, and Octagon circle join remain pending verification on hybrid)
- **App Store**: Apple ID sign-in and app installs
- **Tweaks**: ElleKit injection with ObjC hooks (`%hook`, `MSHookMessageEx`) and `__DATA,__interpose` across supported builds, plus C function hooks (`MSHookFunction` / `%hookf`) on A13 / iOS 27 (TXM, device-tested on iPhone 11 `24B5099f`; A12 / iOS 18.7.12 uses PPL without runtime code-page patching, so `MSHookFunction` faults without `kernel-codesign-invalid`). Both default rootless (`/var/jb`) and opt-in `--jb-mode roothide` are **device-tested**. See [using the tweak loader](docs/USING_TWEAKS.md) and [RootHide mode](docs/ROOTHIDE_MODE.md)
- **RootHide mode (`--jb-mode roothide`, opt-in)**: **device-tested** with full feature parity with rootless mode (boot, SSH, apt/Sileo, ElleKit tweaks, `--with-sep`, domestic passcode, cellular/WiFi Calling, developer tools), placing the jailbreak inside a randomized dual-container `.jbroot-<16-UPPERCASE-HEX>` + AppGroup `/var` layout with zero `/var/jb` or `/tmp/bin` paths, pure-C `RootHideConfig.plist` blacklist/whitelist, `SpringBoard`/`lsd`/`cfprefsd` hiding hooks, `libroot.dylib`, and `fw roothide` (`status`, `blacklist`, `varclean`, `rerandomize`). See [RootHide mode](docs/ROOTHIDE_MODE.md)
- **Keychain**: software class-key provider (`l8keychain.dylib`, including iOS 18 extended classes and RFC 3394 compact wrap)
- **Domestic software passcode (opt-in)**: PBKDF2-HMAC-SHA256 software passcode via `l8localauth.dylib` (gated by `/private/var/jb/.liter8-localauth`, scoped to `SpringBoard`, `Preferences`, and `coreauthd`) with native Settings Turn On / Change / Turn Off, dynamic Lock Screen keypad styles, non-locking Notification Center, `--with-sep` iCloud/CDP isolation, and instant SSH recovery (`rm /private/var/jb/.liter8-localauth`). Hardware-verified on iPhone XS Max (`iPhone11,6` / `d331pap`, iOS `18.7.12` / `22H390`, `--with-sep`); iPhone 11 / iOS 27 and System-volume SSHRD re-provisioning of updated `l8coreauth`/`l8boot` are host-tested only
- **tfp0**: kernel read/write for `libkrw0-tfp0`, with `fw get-boot --tfp0` (iPhone 11 on iOS 27; iPhone XS Max/XS on 22H390, resolver-verified but hardware runtime unverified; combinable with `--with-sep` as `boot-sep-tfp0` on supported profiles)
- **Cellular**: no flags needed. SIM ready, carrier bundle matched, registered on the network
- **Calls and SMS**: over IMS, carried by WiFi Calling, so they need WiFi connected *and* WiFi Calling on
- **Developer tools**: USB lockdown pairing, same-boot RemoteXPC reconnect, QuickTime capture, and CoreDevice process listing and screenshots once the DeveloperDiskImage jobs are up

### Doesn't work yet

- **Hardware SEP device passcode**: domestic software passcode works opt-in via `/private/var/jb/.liter8-localauth` (see [using the tweak loader](docs/USING_TWEAKS.md)), but hardware SEP passcode enrollment, APFS Content Protection encryption, and hardware Apple Pay remain unsupported because `/private/var` runs unencrypted, including on `--with-sep` boots
- **Live SEP & Apple services on A13 / iOS 27**: `--with-sep` is only hardware-validated on iPhone XS Max (`d331pap`, iOS `18.7.12` / `22H390`). Default SEP-less iOS 27 boots remain without SEP, APNs push, or iCloud (the App Store is the exception, see above)
- **SEP**, and passcode with it
- **Home button on the SE 2nd generation** (d79ap), and navigation with it. The haptic button reports through the SEP, which this boot does not run, and a Touch ID board has no gesture navigation, so Setup cannot be dismissed without AssistiveTouch. Finalize enables it for this board; measured on the [port run](docs/runs/IOS_27_2_24B156_D79AP_SE2020.md)
- **Cellular data**, and VoLTE with it. The bearer comes up with a real carrier address and the modem acknowledges every instruction, but nothing ever comes back. Narrowed to inside the baseband, with everything above it ruled out: [the blocker, and what was eliminated](docs/CELLULAR_DATA_BLOCKER.md)
- **MobileBackup2**. Both clients reach the service and negotiate, then the backup fails because the boot has no normal persona state

PRs welcome on any of these, especially validating `--with-sep` on A13 / iOS 27, hardware SEP passcode, and cellular data.

## Supported firmware

| Firmware          | Build               | iPhone 11 (`n104ap`) | 11 Pro (`d421ap`) | 11 Pro Max (`d431ap`) | SE 2nd gen (`d79ap`) | XS Max (`d331pap`) | XS Max (`d331ap`) |
| ----------------- | ------------------- | -------------------- | ----------------- | --------------------- | -------------------- | ------------------ | ----------------- |
| iOS 18.7.12       | `22H390`            | -                    | -                 | -                     | -                    | run                | experimental      |
| iOS 27.0 beta 4   | `24A5390f`          | run                  | -                 | -                     | -                    | -                  | -                 |
| iOS 27.0 RC       | `24A435`            | run                  | -                 | -                     | -                    | -                  | -                 |
| iOS 27.0          | `24A437`            | -                    | experimental      | experimental          | -                    | -                  | -                 |
| iOS 27.0.1        | `24A446`            | run                  | experimental      | experimental          | -                    | -                  | -                 |
| iOS 27.2 beta 1   | `24B5084k`          | run                  | -                 | -                     | -                    | -                  | -                 |
| iOS 27.2 beta 2   | `24B5089g`          | run                  | -                 | -                     | -                    | -                  | -                 |
| iOS 27.2 beta 3   | `24B5099f`          | run                  | -                 | -                     | -                    | -                  | -                 |
| iOS 27.2 beta 4   | `24B5110a`          | run                  | -                 | -                     | -                    | -                  | -                 |
| iOS 27.2          | `24B119`            | run                  | experimental      | experimental          | -                    | -                  | -                 |
| iOS 27.2.1        | `24B156`            | run                  | experimental      | experimental          | experimental         | -                  | -                 |
| iOS 27.2.1 hybrid | `22H390` + `24B156` | -                    | -                 | -                     | -                    | feature complete   | -                 |
| iOS 27.3 beta 1   | `24C5037i`          | run                  | experimental      | experimental          | -                    | -                  | -                 |
| iOS 27.3          | `24C69`             | experimental         | experimental      | experimental          | -                    | -                  | -                 |
| iOS 27.3.1        | `24C101`            | run                  | experimental      | experimental          | -                    | -                  | -                 |
| iOS 27.4 beta 1   | `24D5036h`          | experimental         | experimental      | experimental          | -                    | -                  | -                 |

**run**: erase-restored, booted normally, and rebooted back up on real hardware. iPhone XS Max (`iPhone11,6` / `d331pap`) on iOS `18.7.12` (`22H390`) is `.reviewed` and hardware-tested including `--with-sep` live SEPOS, real Apple activation, APNs push, iCloud sign-in/Keychain sync, the opt-in domestic software passcode, and RootHide mode; because `22H390` is a multi-board IPSW, pass `--board d331pap` (no `--experimental` required).

**feature complete** (operator-verified on `iPhone11,6` / `d331pap`, `22H390` + `24B156` hybrid, `.reviewed` in `HybridWorkflowRegistry`): daily-use features are hardware-verified across reboots — boot, USB SSH, Wi-Fi auto-join, Camera 2x telephoto, Photos/Contacts avatar regeneration, Apple Music lossless (`-42650`), `D431` jetsam product-type selection, early-boot domestic passcode loading, iCloud sign-out/sign-in (`l8usermanager.dylib` `86d797dc…`, Piece A + Piece B), **iCloud Family Sharing & Screen Time** (`SCREEN_TIME_LABELS` kept enabled under `--with-sep`), and OwnGoal Stripe `1900` APT alignment. `--board d331pap` is still required for the multi-board IPSW, while `--experimental` is no longer needed for the hybrid profile (standalone `iphone12,5-d431ap-24B156` remains `.experimental`). See [the hybrid run record](docs/runs/IOS_27_2_24B156_D331PAP_HYBRID_XS_MAX.md) for evidence and remaining untested sub-cases/known platform gaps (fresh blank-state `--with-sep` Setup / blank-`.jbroot-*` clean install, stored-DDI reboot test, APNs push delivery, Octagon circle join, `Irisin v5.1.11`, Music offline downloads/video DRM/AirPlay, hardware SEP passcode/Apple Pay, and cellular data/VoLTE).

**experimental**: resolves and requires `--experimental` (and `--board` for multi-board IPSWs). The 11 Pro and Pro Max entries have not been run on those devices. The iPhone SE 2nd generation `24B156` entry has completed one contributor device run, including erase restore, finalization and repeat boot, but remains experimental pending maintainer review and broader validation. If you own one and try it, report back and the tag can be updated.

> [!WARNING]
> `fw restore-cfw` pulls a fresh APTicket from Apple during the restore, so once Apple stops signing a build you can't install it anymore. A row stays in the table because I tested it, not because you can still use it today. Check signing first.

A build that isn't in the table extracts for research only, and `make-cfw`, restore, boot and provision all refuse it. The profiles don't carry offsets either, so adding a build isn't a matter of pasting numbers in. The resolvers work them out at runtime.

## Install

You need macOS 14 or newer, Xcode command line tools with Swift 6, and Homebrew.

```sh
brew install \
  sevenzip blacktop/tap/ipsw gnu-tar coreutils zstd ldid-procursus sshpass autoconf automake libtool pkg-config \
  libimobiledevice libimobiledevice-glue libirecovery libusbmuxd libplist libtatsu libzip curl libusb
```

```sh
git clone --recurse-submodules https://github.com/Xplo8E/liter8.git
cd liter8
make setup
make release
```

The binary ends up at `.build/release/liter8`.

## Usage

Everything lands in one work directory: `WORK_DIR`, or `--work-dir`, or the directory you're standing in if you set neither. For multi-board targets such as iPhone XS Max (`d331pap`, `22H390`), pass `--board d331pap` on every `fw` command (add `--experimental` only for experimental boards such as `d331ap`, `d421ap`, or `d431ap`, or for `--hybrid-ios27`).

Run the steps in order, every time. Each one eats the output of the one before it. Coming back to a phone days later, restart from `fw make-cfw` rather than guessing where you left off.

> [!CAUTION]
> Step 3 wipes the phone. Erase restore, everything gone, no undo. Read the IPSW path, the device, the build, the board and the work dir twice before you hit enter.

### 1. Prepare the IPSW

```sh
export WORK_DIR="$PWD/.liter8"
.build/release/liter8 fw prepare --file /path/to/firmware.ipsw
```

The build comes from `BuildManifest.plist`, not the file name. `IPSW_FILE` works in place of `--file`.

### 2. Build the CFW

```sh
.build/release/liter8 fw make-cfw
```

### 3. Restore it

Phone in pwn DFU, then:

```sh
.build/release/liter8 fw restore-cfw
```

It checks the CFW over, starts a local TSS proxy to catch the restore ticket on its way through, and shuts the proxy down once `idevicerestore` exits.

### 4. Boot the SSH ramdisk

Back to pwn DFU.

```sh
.build/release/liter8 fw get-rd
.build/release/liter8 fw boot-rd
```

`get-rd` patches the containers and publishes them unsigned. `boot-rd` reads the APNonce the phone presents, mints a ticket for it through the same local TSS proxy, signs and checks each container, then sends `setenv boot-args` and `bootx`. It therefore needs network access at boot time, and it needs a phone in recovery.

### 5. Provision

The phone is in the SSH ramdisk now.

```sh
.build/release/liter8 fw bootstrap --check
.build/release/liter8 fw bootstrap
.build/release/liter8 fw prepare-rootfs
.build/release/liter8 fw provision --check
.build/release/liter8 fw provision
.build/release/liter8 fw unmount-rootfs
```

### 6. Boot iOS

pwn DFU again.

```sh
.build/release/liter8 fw get-boot
.build/release/liter8 fw boot
```

> [!TIP]
> Take the SIM out before going through Setup on a fresh restore. Cellular data doesn't work, so Setup can hang waiting on the network. Put it back once you're on the home screen.

### 7. Finish the bootstrap

Wait until you can SSH into the booted OS, then:

```sh
.build/release/liter8 fw finalize --check
.build/release/liter8 fw finalize
.build/release/liter8 fw finalize --check
```

The second `--check` is just so you can see it went through. Once finalized, `liter8 fw userspace-reboot [--check]` (or `sudo /var/jb/usr/bin/l8reboot` on device) triggers a userspace reboot without the Mac or RP2350; this path is **hardware-unverified**, while a full reboot always requires `fw boot` from pwn DFU.

<details>
<summary><b>Build options</b>: <code>--serial</code>, <code>--fresh-ticket</code>, <code>--tfp0</code>, <code>--with-sep</code>, and TXM / PPL</summary>

<br>

**`--serial`** on `fw make-cfw`, `fw get-rd` and `fw get-boot` writes `serial=3` into the boot args, which moves the kernel console onto the UART. Useful when a boot dies early. The downside is the phone screen goes quiet, no boot log on the device anymore. It's off by default, and because it gets baked in at build time you have to pass it to each command separately. For `fw boot-rd` and `fw boot --fresh-ticket`, `--serial` must match the flag used to build that boot set (`fw boot --serial` is only valid with `--fresh-ticket`).

**`--fresh-ticket`** on `fw get-boot` and `fw boot` switches normal boot from offline saved-ticket signing (the default, using `--ticket` or `apticket.im4m`) to live TSS signing. `fw get-boot --fresh-ticket` publishes patched, unsigned intermediates (cannot be combined with `--ticket`), and `fw boot --fresh-ticket` reads the APNonce the device presents at boot time and mints a fresh APTicket over the network before uploading.

**`--tfp0`** on `fw get-boot` adds the tfp0 kernel patches used by `libkrw0-tfp0`. Supported on iPhone 11 for every build in the table except 27.0 beta 4, and on iPhone XS Max/XS `22H390` (resolver-verified; hardware runtime unverified). Off by default. The slide is handed out only when the kernel task is the one being asked about, so every other process keeps its real `TASK_DYLD_INFO` and lldb still sees a module list.

**`--with-sep`** (opt-in, off by default; combinable with `--tfp0` on tfp0-supported profiles, which selects `boot-sep-tfp0`; unsupported profiles still fail closed) keeps hardware SEPOS live on normal boot and wires up stock `ctkd`, a persistent SEPOS keybag (`/private/var/jb/etc/l8sepbag.kb`), real `albert.apple.com` activation (`IC-Info.sisv` + APNs), and iCloud/Octagon/Keychain shims across provisioning, first-boot finalization, and repeat boots:

```sh
.build/release/liter8 fw provision --with-sep
.build/release/liter8 fw get-boot --with-sep --fresh-ticket
.build/release/liter8 fw boot --fresh-ticket
.build/release/liter8 fw finalize --with-sep
```

On iPhone XS Max (`d331pap`, iOS `18.7.12` / `22H390`), also pass `--board d331pap` to each `fw` command (no `--experimental` required). Hardware-validated on `iPhone11,6` / `d331pap` (`22H390`); other boards and builds remain unverified. Hardware SEP device passcode enrollment remains unsupported on unencrypted `/private/var` (for a userspace lock screen and Settings passcode, see the opt-in domestic software passcode under Optional below).

**TXM and PPL**: on A13 / iOS 27 builds that carry TXM, `fw get-boot` always builds TXM with its code-signing policy flags on (any signature, unrestricted local signing, relaxed profile trust, CS enforcement disabled, unrestricted task_for_pid) plus the patches C function hooks need. CoreTrust stays enforced. The boot manifest records it as `txmPlan: boot-permissive`. On A12 / iOS `18.7.12` (`22H390`), PPL takes the place of TXM and is handled by the T8020 PPL trust-cache and `task_for_pid`/entitlements patches in the kernel plan, with `StaticTrustCache` uploaded on normal boot.

</details>

<details>
<summary><b>Optional</b>: domestic software passcode, debugger, TrollStore, package manager, and RootHide</summary>

<br>

**Domestic software passcode** (opt-in, off by default). `l8localauth.dylib` stays dormant until its root-owned marker exists:

```sh
ssh -p 2222 root@localhost \
  'touch /private/var/jb/.liter8-localauth && chmod 644 /private/var/jb/.liter8-localauth && killall coreauthd SpringBoard && (killall Preferences 2>/dev/null || true)'
```

On subsequent boots, `l8boot` restarts `coreauthd` automatically when `/private/var/jb/.liter8-localauth` is present. The passcode verifier is stored with PBKDF2-HMAC-SHA256 (100,000 iterations, no plaintext on disk) at `/var/mobile/Library/Preferences/com.liter8.passcode.db` (`0600`), and injection is scoped strictly to `SpringBoard`, `Preferences`, and `coreauthd` so `--with-sep` iCloud/CDP and `dropbear` SSH stay unaffected. This is a userspace lock only (not hardware SEP / APFS Content Protection). For instant emergency unlock over SSH without the passcode or a reboot:

```sh
ssh -p 2222 root@localhost 'rm /private/var/jb/.liter8-localauth'
```

Then swipe up on the Lock Screen. See [using the tweak loader](docs/USING_TWEAKS.md) and the [domestic software passcode design](docs/superpowers/specs/2026-12-17-domestic-passcode-design.md).

**Debugger and TrollStore** (not part of the jailbreak; the device needs internet because apt resolves the dependencies on the phone):

```sh
.build/release/liter8 fw setup-debugger
```

Installs `debugserver`, re-signed so hardware breakpoints work, plus the TrollStore Lite helper. Then:

```sh
ssh -p 2222 root@localhost \
  'nohup /var/jb/usr/bin/debugserver-16 127.0.0.1:1237 --attach=<pid> >/var/root/ds.log 2>&1 &'
ssh -N -L 1237:127.0.0.1:1237 -p 2222 root@127.0.0.1

lldb -o 'platform select remote-ios' -o 'process connect connect://127.0.0.1:1237'
(lldb) breakpoint set -H -n <symbol>
```

`-H` is not optional: software breakpoints are silently dropped on this platform. Attaching to a daemon also needs a DeviceSupport tree for your exact build, or lldb hangs on connect. Both are explained in [debugging platform daemons](docs/design/DEBUGGING_PLATFORM_DAEMONS.md).

**Package manager (`--pkg-manager <sileo|irisin|both>`)**. Accepted on `fw bootstrap`, `fw provision`, `fw hybrid-provision`, and `fw finalize`. Defaults to `irisin` (`Lakr233/Irisin` `v5.1.11`, **hardware-unverified**) on **iOS 27** and **hybrid iOS 27** (`24B156` on `22H390`), and `sileo` on **homogeneous iOS 18** (`22H390`). Pass `--pkg-manager sileo` for Sileo only or `--pkg-manager both` to install both. On-device Irisin `v5.1.11` execution (`Applications/irisin.app`, Mach XPC `wiki.qaq.irisind`, and `irisin-install`) remains **hardware-unverified**; see [Irisin research](docs/research/IRISIN_PACKAGE_MANAGER.md).

**RootHide mode (`--jb-mode roothide`, opt-in, device-tested)**. Rootless (`/var/jb`) remains the default, and opt-in RootHide mode is **device-tested** with full feature parity with rootless mode. Passing `--jb-mode roothide` to `fw bootstrap`, `fw provision`, `fw hybrid-provision` (requires `--experimental`), `fw finalize`, `fw setup-shell`, `fw setup-debugger`, and `fw userspace-reboot` (alongside `fw roothide`) places the jailbreak inside a randomized dual-container `/private/var/containers/Bundle/Application/.jbroot-<16-UPPERCASE-HEX>` + AppGroup `/var` split with no `/var/jb`, `/Applications/Sileo.app`, or `/tmp/bin` symlinks; preloads canonical `roothideinit.dylib` and mints `read`/`executable`/`read-write` Seatbelt grants in PID 1 `lhook`; dynamically resolves `<jbroot>/.liter8-hybrid27` in `l8hybrid27.dylib` and `lhook` with zero `/var/jb` leaks (`fw hybrid-provision --rollback` disarms both System and `<jbroot>` markers); adds pure-C `RootHideConfig.plist` + whitelist mode (`lhookctl blacklist`), pure-ObjC PPL-safe `SpringBoard`/`lsd` hiding hooks (`l8roothidehooks.dylib`), marker-gated `cfprefsd` preference redirection (`l8cfprefshook.dylib`), a `jbserver`-free `libroot.dylib` shim, optional sanitized `RootHide.app` & `Patcher.app`, `/usr/local/bin/l8roothide` (`status`, `varclean`, `rerandomize`), and host `liter8 fw roothide` management commands. (Hybrid iOS 27 has one recorded normal boot on iPhone XS Max and remains experimental; Irisin `v5.1.11` execution remains **hardware-unverified**.) See [RootHide mode](docs/ROOTHIDE_MODE.md) and [the hybrid iOS 27 runbook](docs/runs/IPHONE11_6_IOS27_HYBRID_RUNBOOK.md).

</details>

## How it works

Liter8 doesn’t ship offset tables. Each time you build, it opens the actual binaries (iBoot, the kernel, TXM, a few userland daemons and the DeviceTree) and finds every patch site from scratch using strings, cross-references, control flow and the instructions around it. If an anchor can’t be found, or turns up in more than one place, it stops rather than take a guess.

A patch is three things: where to write, the bytes that should already be there, and the bytes that replace them. Nothing gets written until every patch in the plan has been checked. If a site still has its original bytes, the patch gets applied. If it already has the new bytes, it’s left alone. If it has anything else, the whole plan is rejected. So a plan either goes in completely or not at all, and running it a second time won’t break anything.

The Swift side does all of this. It also works out which firmware you gave it by reading BuildManifest.plist, and it handles IMG4, IM4P and APTickets. The Python side is mostly plumbing. It moves disk images around, stages files, runs idevicerestore and the USB tools, and takes the phone through each stage. Whenever a binary needs patching, Python hands it to the Swift binary, so you won’t find any patch logic or offsets in the Python code.

Firmware profiles don’t contain offsets either. A profile only decides which signature and payload variants match a given kernel. Every step that talks to the phone also checks the firmware identity again for itself instead of trusting an earlier check.

For the source layout and how execution moves through it, see [CODEBASE_GUIDE.md](CODEBASE_GUIDE.md).

## Docs

**Using it**
- [Using the tweak loader](docs/USING_TWEAKS.md)
- [RootHide mode (`--jb-mode roothide`)](docs/ROOTHIDE_MODE.md)
- [Device provisioning, `--with-sep` shims, and domestic passcode](device/README.md)
- [Debugging platform daemons](docs/design/DEBUGGING_PLATFORM_DAEMONS.md)

**Design**
- [Architecture and onboarding](CODEBASE_GUIDE.md)
- [Firmware and device support guide](docs/FIRMWARE_SUPPORT_GUIDE.md)
- [Normal boot handoff](docs/design/NORMAL_BOOT_HANDOFF.md)
- [Fresh-ticket TSS signing](docs/design/TSS_FRESH_TICKET_SIGNING.md)
- [Domestic software passcode design](docs/superpowers/specs/2026-12-17-domestic-passcode-design.md)
- [Bootstrap and provisioning status](docs/design/BOOTSTRAP_JB_STATUS.md)
- [How the cellular patches work](docs/design/CELLULAR_PATCHES.md): what each patch targets, changes and verifies
- [Performance backlog](docs/BACKLOG.md)

**Research and device runs**
- [Cellular data blocker](docs/CELLULAR_DATA_BLOCKER.md): why data still doesn't flow, what's been ruled out, and what's worth researching next
- [Baseband and cellular](docs/design/BASEBAND_AND_CELLULAR.md): how each problem was found, and what failed
- [iPhone XS Max / XS iOS 18.7.12 (`22H390`) runbook](docs/runs/IPHONE11_6_22H390_RUNBOOK.md)
- [iPhone XS Max hybrid iOS 27.2.1 (`22H390` + `24B156`) run](docs/runs/IOS_27_2_24B156_D331PAP_HYBRID_XS_MAX.md) (feature complete; `.reviewed`)
- [iPhone XS Max hybrid iOS 27.2.1 (`22H390` + `24B156`) runbook](docs/runs/IPHONE11_6_IOS27_HYBRID_RUNBOOK.md) (operator-only; `--board d331pap`, no `--experimental` required)
- [Userspace reboot runbook (iPhone XS Max d331pap 22H390)](docs/runs/UNTETHERED_RUNBOOK.md) (operator-only; userspace-reboot path hardware-unverified)
- [iOS 27 `24A435` resolver and device evidence](docs/plans/IOS_27_24A435_RC_PATCHES.md)
- [iPhone 11 beta 4 device run](docs/runs/IOS_27_BETA4_IPHONE11.md)
- [iPhone 11 `24C101` device run](docs/runs/IOS_27_3_1_24C101_N104AP.md)
- [iPhone SE 2nd generation `24B156` port run](docs/runs/IOS_27_2_24B156_D79AP_SE2020.md)
- [iPhone 11 `24A446` pairing and watchdog research](docs/runs/IOS_27_24A446_PAIRING_AND_WATCHDOG.md)
- tfp0 kernel read/write on [`24A446`](docs/runs/IOS_27_24A446_TFP0.md) and [`24C5037i`](docs/runs/IOS_273_24C5037i_TFP0.md)

## Contributing and support

Start with [CONTRIBUTING.md](docs/CONTRIBUTING.md). If you're porting a firmware, read [ADDING_FIRMWARE_SUPPORT.md](docs/ADDING_FIRMWARE_SUPPORT.md) too.

`main` is the stable branch for ordinary users. Contributors start from upstream `dev` and select `dev` as the base when opening a PR. For a fork, where `origin` is your fork:

```sh
git clone https://github.com/YOU/Liter8.git
cd Liter8
git remote add upstream https://github.com/Xplo8E/Liter8.git
git fetch upstream dev
git switch -c docs/fix-link upstream/dev
# Make the focused change, then commit it.
git push -u origin docs/fix-link
```

Choose `Xplo8E/Liter8:dev` as the PR base on GitHub. The [contribution guide](docs/CONTRIBUTING.md) has the review and evidence expectations.

PRs are welcome on anything under [Doesn't work yet](#doesnt-work-yet), especially validating `--with-sep` on A13 / iOS 27, hardware SEP passcode, and cellular data. The 11 Pro, 11 Pro Max, and `d331ap` XS Max are open too: if you own one and want to test or take the port on, help is welcome. Or if you'd rather help on the hardware side, there's a [coffee link](https://buymeacoffee.com/xplo8e) and that's what it'd go towards. Either route is fine, and so is neither.

## Credits

None of this starts without these people.

- [wh1te4ever](https://github.com/wh1te4ever): [usbliter8-fun](https://github.com/wh1te4ever/usbliter8-fun), the beta 2/3 CFW and ramdisk work
- [34306](https://github.com/34306/usbliter8-fun) (Huy Nguyen): the fork, tutorial and original `patches/`
- [Procursus](https://github.com/ProcursusTeam): rootless bootstrap
- [khanhduytran0](https://github.com/khanhduytran0): DeviceTree and USB restriction ideas
- [tihmstar](https://github.com/tihmstar): `img4`, `img4tool`, APTicket signing
- [m1stadev](https://github.com/m1stadev), [doronz88](https://github.com/doronz88): `pyimg4`, `pymobiledevice3`
- [Lakr233](https://github.com/Lakr233): [vphone-cli](https://github.com/Lakr233/vphone-cli), `trollvnc`, USB device control
- [sayaome](https://github.com/sayaome): the iPhone SE 2nd generation (d79ap) port, iOS 27.2.1 device run
- [tretrauit](https://github.com/tretrauit): iPhone XS Max (`d331pap`) 22H390 port, iOS 27.2.1 hybrid bring-up and device runs

## License

MIT, see [LICENSE](LICENSE). Submodules, tools and payloads keep their own licenses.

## Star History

<a href="https://www.star-history.com/?repos=xplo8e%2Fliter8&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=xplo8e/liter8&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=xplo8e/liter8&type=date&legend=top-left" />
   <img alt="Star History Chart" src="https://api.star-history.com/chart?repos=xplo8e/liter8&type=date&legend=top-left" />
 </picture>
</a>
