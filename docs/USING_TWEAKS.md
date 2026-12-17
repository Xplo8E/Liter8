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
`/private/var/jb` (`fw finalize` arms `.liter8-persona` and `.liter8-lsrebuild`
automatically; `.liter8-localauth` remains opt-in):

```sh
# domestic software passcode (and SEP-less ACM -3 -> -5 translation when unset)
ssh -p 2222 root@localhost \
  'touch /private/var/jb/.liter8-localauth && chmod 644 /private/var/jb/.liter8-localauth'

# app installs, App Store downloads, and SpringBoard Remove App (armed by fw finalize)
ssh -p 2222 root@localhost \
  'touch /private/var/jb/.liter8-persona && chmod 644 /private/var/jb/.liter8-persona'

# TrollStore Lite Rebuild Icon Cache preservation for /var/jb/Applications (armed by fw finalize)
ssh -p 2222 root@localhost \
  'touch /private/var/jb/.liter8-lsrebuild && chmod 644 /private/var/jb/.liter8-lsrebuild'
```

- `.liter8-localauth` arms `l8localauth.dylib` (scoped strictly to `SpringBoard`,
  `Preferences`, and `coreauthd`): enables native Settings Turn Passcode On,
  Change Passcode, Turn Passcode Off, and Lock Screen passcode unlock backed by
  a PBKDF2-HMAC-SHA256 verifier at
  `/private/var/jb/var/mobile/Library/Preferences/com.liter8.passcode.db`
  (`0600`, with legacy fallback from
  `/var/mobile/Library/Preferences/com.liter8.passcode.db`), while
  translating SEP-less ACM `-3` to `-5` when no domestic passcode is set. This
  is a userspace software lock (not hardware SEP / APFS Data Protection).
  Emergency unlock over SSH never requires the passcode or a reboot: run
  `rm /private/var/jb/.liter8-localauth` and swipe up.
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
