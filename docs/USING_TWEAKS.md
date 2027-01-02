# Using the tweak loader

ElleKit is registered with dpkg, so a package declaring `Depends: mobilesubstrate`
configures and PreferenceLoader panes render.

ObjC hooks (`%hook`) and C function hooks (`MSHookFunction`, `%hookf`, `EKHook`)
both work. Stock TXM refuses to let a patched code page execute again; every boot
`fw get-boot` builds carries TXM that allows it, with TXM's code-signing policy
flags on (CoreTrust stays enforced). Device-tested on iPhone 11 (n104ap) 24B5099f
only. No other build has been boot-tested with a C hook.

| works | doesn't |
|---|---|
| `%hook`, `MSHookMessageEx` | C hooks on tiny functions (see below) |
| `MSHookFunction` / `%hookf` | |
| PreferenceLoader panes, AppSync | |

Tiny functions: ElleKit needs 4 instructions before the target's first `ret` or
`b` to fit its jump. Shorter ones (`mov ; ret`, one-line wrappers) get a jump that
cannot reach the tweak, and the host crashes.

Signing: Theos signs tweaks `flags=0x0`. SpringBoard once silently refused those
here, but a later test on the same build loaded a plain Theos build fine, and why
it was refused is still unknown. `fw finalize` installs a dpkg hook that re-signs
TweakInject dylibs ad-hoc after every install anyway, so repo tweaks work as-is.
Your own Theos builds can do the same with `<TweakName>_CODESIGN_FLAGS = -S -Cadhoc`.

Three of the shipped tweaks are gated by root-owned marker files under
`/private/var/jb` in rootless mode, or under `<jbroot>/`
(`/private/var/containers/Bundle/Application/.jbroot-<16HEX>`) in RootHide mode
(`fw finalize` arms `.liter8-persona` and `.liter8-lsrebuild` automatically;
`.liter8-localauth` remains opt-in):

```sh
# domestic software passcode (and SEP-less ACM -3 -> -5 translation when unset)
# Rootless:
ssh -p 2222 root@localhost \
  'touch /private/var/jb/.liter8-localauth && chmod 644 /private/var/jb/.liter8-localauth'
# RootHide (then re-run `fw finalize --jb-mode roothide` or restart coreauthd/Preferences/SpringBoard):
tools/sshdev \
  'set -- /private/var/containers/Bundle/Application/.jbroot-*; [ "$#" -eq 1 ] && [ -d "$1" ] && [ ! -L "$1" ] && touch "$1/.liter8-localauth" && chown 0:0 "$1/.liter8-localauth" && chmod 644 "$1/.liter8-localauth" && killall -9 coreauthd Preferences SpringBoard'

# app installs, App Store downloads, and SpringBoard Remove App (armed by fw finalize)
ssh -p 2222 root@localhost \
  'touch /private/var/jb/.liter8-persona && chmod 644 /private/var/jb/.liter8-persona'

# TrollStore Lite Rebuild Icon Cache preservation for /var/jb/Applications (armed by fw finalize)
ssh -p 2222 root@localhost \
  'touch /private/var/jb/.liter8-lsrebuild && chmod 644 /private/var/jb/.liter8-lsrebuild'
```

- `.liter8-localauth` arms `l8localauth.dylib` (scoped strictly to `SpringBoard`,
  `Preferences`, `coreauthd`, and `LocalAuthenticationUIService`): enables native Settings Turn Passcode On,
  Change Passcode, Turn Passcode Off, and Lock Screen passcode unlock backed by
  a PBKDF2-HMAC-SHA256 verifier at
  `/private/var/jb/var/mobile/Library/Preferences/com.liter8.passcode.db`
  (or `<jbroot>/var/mobile/Library/Preferences/com.liter8.passcode.db` in RootHide mode,
  `0600`, with `l8acm.master` stored alongside at
  `/private/var/jb/var/mobile/Library/l8acm.master` or
  `<jbroot>/var/mobile/Library/l8acm.master` and legacy fallback from
  `/var/mobile/Library/Preferences/com.liter8.passcode.db`), while
  translating SEP-less ACM `-3` to `-5` when no domestic passcode is set. This
  is a userspace software lock (not hardware SEP / APFS Data Protection).
  Emergency unlock over SSH never requires the passcode or a reboot: run
  `rm /private/var/jb/.liter8-localauth` (or
  `rm -f /private/var/containers/Bundle/Application/.jbroot-*/.liter8-localauth`
  in RootHide mode) and swipe up.
- `.liter8-persona` arms `l8persona.dylib` (scoped to `installd`,
  `installcoordinationd`, and `appstored`, which links
  `InstalledContentLibrary.framework` and resolves personas in-process): lets
  app installs, App Store downloads, and SpringBoard app removal fall back to
  the primary container persona when no personal persona exists (both SEP-less
  and `--with-sep` boots, where `/private/var/keybags/persona.kb` contains only
  System and Default personas). `fw finalize` verifies `l8persona.{dylib,plist}`,
  arms `/private/var/jb/.liter8-persona` (`0644 root:wheel`), and restarts
  `installd`, `installcoordinationd`, and `appstored` when injection is enabled;
  `l8boot` restarts those early-boot daemons on subsequent boots once
  `.lhook_enabled` is published.
- `.liter8-lsrebuild` arms `l8lsrebuild.dylib` (scoped to `trollstorehelper`
  and `TrollStoreLite`): hooks LaunchServices database rebuilds via
  `method_setImplementation` and synchronously re-registers non-colliding
  `/var/jb/Applications/*.app` bundles via `/var/jb/usr/bin/uicache -p` while
  skipping any bundle ID present in `/Applications` (so System
  `/Applications/Sileo.app` is never shadowed).

All three must be root-owned and not group or world writable, or the tweak ignores them.
Remove the file to turn any of them off.

Three things to remember:

1. Injection is enabled by default, because `fw finalize` creates
   `/var/jb/.lhook_autoenable`. At every boot, once SpringBoard has been up for
   20 s, the boot job enables injection and resprings once so SpringBoard tweaks
   load. Manual control for the current boot:

   ```sh
   lhookctl disable    # off until enabled again or the next boot; respring to unload
   lhookctl enable     # on again; respring so SpringBoard picks tweaks up
   ```

   To stop the boot-time enable, `rm /var/jb/.lhook_autoenable` (re-running
   `fw finalize` puts it back). If a tweak misbehaves, SSH still works:
   `lhookctl disable`, then respring.
2. Tweaks on the Data volume are free to change: drop a dylib and plist in
   `/var/jb/usr/lib/TweakInject/` and respawn the target. No DFU needed.
3. Anything in `/usr/lib` or `/sbin` costs a DFU cycle, because the System volume
   is sealed once booted.

SSH commands see the bootstrap: `ssh root@… dpkg -i …` (and Theos's `make install`)
works without exporting PATH. Dropbear's fixed PATH names `/tmp/bin` and
`/tmp/usr/bin`, and the boot job links them to `/var/jb/usr/bin` and
`/var/jb/usr/sbin` every boot.

## RootHide mode (`--jb-mode roothide`, device-tested)

> [!NOTE]
> Rootless (`/var/jb`) remains the default. `--jb-mode roothide` is an explicit
> opt-in (`fw bootstrap`, `fw provision`, `fw hybrid-provision`, `fw finalize`,
> `fw setup-shell`, `fw setup-debugger`, `fw userspace-reboot`) that is
> **device-tested** with full feature parity with rootless mode. See
> [RootHide mode](ROOTHIDE_MODE.md) for full architecture, pinned SHA-256 inputs,
> and workflow steps.

When provisioned with `--jb-mode roothide`:

- **Dynamic `<jbroot>`, dual-container AppGroup `/var`, and zero `/var/jb` or `/tmp/bin` links:** Everything lives
  under `/private/var/containers/Bundle/Application/.jbroot-<16-UPPERCASE-HEX>`
  (with writable `/var` bridged to the matching-`jbrand` AppGroup container
  `/private/var/mobile/Containers/Shared/AppGroup/.jbroot-<16-UPPERCASE-HEX>/var`,
  and `<jbroot>/Applications/Sileo.app` and `<jbroot>/usr/lib/TweakInject/` inside
  `<jbroot>`). Neither `/var/jb` nor `/tmp/bin` symlinks are created. Interactive
  SSH shells resolve `<jbroot>` into `PATH`; non-interactive SSH commands should
  use `tools/sshdev '<cmd>'` or explicit `<jbroot>` paths.
- **Per-app blacklist / whitelist (`lhookctl blacklist` & `RootHideConfig.plist`):** PID 1 `lhook` excludes apps
  via `<jbroot>/var/mobile/Library/RootHide/RootHideConfig.plist` (`blacklist`,
  `whitelist`, or `off`) and `<jbroot>/etc/roothide.blacklist` (matched by
  `CFBundleIdentifier`, `<Name>.app`, or exact executable path), strips injection
  variables and Seatbelt tokens from denied/blacklisted spawns, and honors
  `_SafeMode=1` / `_MSSafeMode=1` / `<jbroot>/.safe_mode`:
  ```sh
  lhookctl blacklist mode [blacklist|whitelist|off]
  lhookctl blacklist list
  lhookctl blacklist add com.example.app
  lhookctl blacklist check com.example.app
  lhookctl blacklist remove com.example.app
  ```
- **Daemon hiding hooks, `cfprefsd` redirection, `libroot.dylib`, & host management (`fw roothide`):**
  Pure-ObjC, PPL-safe `l8roothidehooks.dylib` (targeting only `SpringBoard` and
  `lsd`, gated per-call by `<jbroot>/.liter8-roothide-hooks`) redirects snapshot
  paths and hides jailbreak apps/URL schemes from blacklisted apps. RootHide-only
  `l8cfprefshook.dylib` (targeting only `cfprefsd`, gated by
  `<jbroot>/.liter8-cfprefsd-hook` and automatically dormant on A12 `T8020` PPL)
  redirects non-Apple tweak plists into `<jbroot>/var/<user>/Library/Preferences/`
  while denying blacklisted clients. `<jbroot>/usr/lib/libroot.dylib` exposes
  `libroot_*` symbols without `jbserver`. On-device `/usr/local/bin/l8roothide`
  and host `liter8 fw roothide` expose `status`, `blacklist`,
  `varclean [--check]`, and atomic `rerandomize [--check] [--reboot]`.
- **A13 TXM vs A12 `22H390` PPL hooking limit:** A13 / iOS 27 (`n104ap` TXM
  `boot-permissive`) supports ObjC hooks, `__DATA,__interpose`, and
  `MSHookFunction` / `%hookf`. A12 / iOS 18.7.12 (`22H390`, `ios18_7_12-22H390-d331`)
  does **not** register `kernel-codesign-invalid`, so runtime `__TEXT` patching
  (`MSHookFunction`, `%hookf`, `DobbyHook`) faults (`CODESIGNING / Invalid Page`)
  under PPL; deploy only ObjC hooks (`%hook`, `MSHookMessageEx`,
  `method_setImplementation`) or `__DATA,__interpose` on `22H390`.
- **dpkg hooks & apps:** `roothide-fixlinks` and `tweaksign` run after
  package installs to maintain `@loader_path/.jbroot` symlinks and re-sign
  `usr/lib/TweakInject`, `usr/lib/ellekit`, `usr/lib/libellekit.dylib`, and
  `Library/PreferenceBundles` (`flags=0x0 -> 0x2`). `Sileo.app` (and optional
  pinned `RootHide.app` / `Patcher.app`) are installed, sanitized (`flags=0x2`,
  `get-task-allow` stripped), and held via `apt-mark hold` inside
  `<jbroot>/Applications/`.
- **Debugger:** `fw setup-debugger --jb-mode roothide` installs and re-signs
  `debugserver-14` from RootHide APT into `<jbroot>/usr/bin/debugserver-14` and
  skips TrollStore Lite.
- **Markers & emergency SSH recovery:** `.lhook_autoenable`,
  `.liter8-roothide-hooks`, `.liter8-cfprefsd-hook`, `.liter8-localauth`,
  `.liter8-persona`, and `.liter8-lsrebuild` move to `<jbroot>/` (and the
  domestic passcode verifier moves to
  `<jbroot>/var/mobile/Library/Preferences/com.liter8.passcode.db`). To
  recover over SSH without rebooting or knowing a domestic passcode:
  ```sh
  tools/sshdev 'lhookctl disable && killall SpringBoard'
  ssh -p 2222 root@localhost 'rm -f /private/var/containers/Bundle/Application/.jbroot-*/.liter8-roothide-hooks /private/var/containers/Bundle/Application/.jbroot-*/.liter8-cfprefsd-hook /private/var/containers/Bundle/Application/.jbroot-*/.liter8-localauth'
  ```
