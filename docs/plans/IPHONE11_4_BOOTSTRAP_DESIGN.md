# iOS 18.7.12 / A12 device-stack bootstrap design (22H390)

**Status: design note for the port wave.** Complements
`IPHONE11_4_IOS18_PORT_DESIGN.md`; it does not re-open anything decided there.
Nothing here authorizes a device workflow. Measured on the decrypted 22H390
System volume (`94c8b3a0…` OS.dmg, see the bootstrap report for per-file
hashes), not assumed.

Scope: the device-side stack that was validated on iPhone 11 / iOS 27 —
Procursus bootstrap, ElleKit, the launchd `posix_spawn` hook, per-boot jobs,
the Setup patch. Each gap below records what broke, the approaches considered,
what was chosen, and what it costs.

## What the audit found

Most of the stack is version-independent and the pins are loadable on iOS 18:

| Component | Evidence (minOS / shape) | Verdict |
| --- | --- | --- |
| Procursus `bootstrap_1900` | `dpkg`, `apt` arm64, minos 16.0 | loadable |
| ElleKit 1.2 | all five dylibs minos 14.0, no `firmware` dependency in control | loadable |
| `payloads/ssh.tar.gz` | supplies `/bin/sh`, `/bin/cat`, `/bin/ls`, which 22H390 `/bin` lacks (`df`, `ps` only) | needed, unchanged |
| launchd service cache | `/System/Library/xpc/launchd.plist`, 2 047 835 B, VersionNumber 7, 628 `LaunchDaemons`, `com.apple.logd` present | shape identical |
| `launchd_unsecure_cache=1` | string present in 22H390 `/usr/libexec/launchd_cache_loader` | mechanism works |
| daemon paths in `sshrd_provision.sh` | `/usr/sbin/wifid`, `LocalAuthentication.framework/Support/coreauthd`, `CryptoTokenKit.framework/ctkd`, `CoreTelephony.framework/Support/CommCenter`, `/usr/libexec/{lockdownd,securityd,trustd,remotepairingdeviced,mobileactivationd}` all exist | all satisfied |
| userland shim slack | securityd 192, wifid 256, CommCenter 600, lockdownd 192, mobileactivationd 120, remotepairingdeviced 44 160, trustd 48 (needs exactly 48), coreauthd 56 (needs exactly 56) | all fit |

## G1 — `/sbin/launchd` cannot carry the hook load command (blocking)

22H390 `/sbin/launchd` (577 296 B, thin **arm64e**, `libxpc-2894.140.12.703.2`)
has **16 bytes** between the end of its load commands (`0xc78`) and the first
`__TEXT` section (`0xc88`). A `LC_LOAD_WEAK_DYLIB` naming `/usr/lib/lhook` is
**40 bytes**; the smallest possible dylib command is 24. So the load-command
route is not merely tight, it is arithmetically impossible, and today
`fetch_payloads.sh` dies there before Dropbear is installed — the whole
provisioning step, not just injection.

Approaches considered:

1. **Code cave + `dlopen` stub.** `__TEXT` has 0x297c bytes of zero tail after
   `__unwind_info` (file offset `0x6d684`), reachable from `LC_MAIN`'s entry by a
   direct `b`. Costs: resolve `dlopen` through `__auth_stubs`, write a
   PAC-preserving prologue over the most boot-critical four instructions in the
   system, and a verifier that can reason about a branch patch. Highest risk of
   the three, and no size change either way.
2. **Hook a different binary instead.** `/usr/libexec/xpcproxy` has 24 bytes of
   slack — still short of 40 — and launchd can spawn without it ("service will
   attempt to elide xpcproxy"), so coverage would change too. Rejected on both
   counts.
3. **Reclaim optional metadata commands.** `LC_FUNCTION_STARTS` and
   `LC_DATA_IN_CODE` are 16 bytes each and describe __LINKEDIT tables that only
   symbolication reads. Dropping both makes 16 + 32 = 48 bytes available, which
   holds the 40-byte command with 8 to spare, changes no segment, no section and
   no file offset, and leaves the file size identical. The signature work is the
   same page-0 rehash `resign_pagehashes.py` already does.

**Chosen: 3.** It keeps the load-command mechanism that is device-proven on the
reference build, needs no PAC/BTI reasoning, is reversible (the untouched
commands' data stays in __LINKEDIT), and its only real cost is that the stock
launchd image loses function-start symbolication for PID 1 — which matters for
crash annotation, not for spawning.

Cost when wrong: if dyld or a crash reporter needs either table from launchd,
the symptom is degraded symbolication in a PID 1 crash, not a boot failure. The
discriminating test is a normal boot with `boot-args -v` and an
`oslog`-collected `launchd` log; without a device this stays **unverified**.

Implementation (in this wave): `patch_launchd.py --reclaim-metadata` (strict by
default, reclaims only when it must), `verify_diff.py` extended to prove the
reclaimed shape byte for byte, and `fetch_payloads.sh` passing the flag.

## G2 — `uicache27` is pinned by feature name, not by OS floor (device-gated)

`UICACHE_VER=v1.0.0-ios27` is `Xplo8E/uikittools-ng`'s iOS 27 transport.
Measured: fat arm64+arm64e, **minos 15.0**, sdk 26.5, links only
Foundation/MobileCoreServices/CoreServices/CoreFoundation/libobjc/libSystem. So
it *loads* on 18.7.12; whether its containerized registration does the right
thing for iOS 18 LaunchServices is a different question and cannot be settled
statically.

Approaches: (a) keep the pin and verify on device with `uicache --help` plus a
container-registration readback; (b) pin an iOS 18 build if upstream publishes
one; (c) ship Procursus `uicache` from the bootstrap. **Chosen for now: (a)**
with an explicit device check, because replacing it needs a device anyway and
(b) does not exist today. Cost: one DFU trip per iteration if it is wrong.

## G3 — `payloads/oslog` parses an iOS 27 message layout (device-gated)

`device/README.md` documents an "iOS 27 message layout fix" in the checked-in
reader. On iOS 18 `logd`'s message layout is the older one, so the pinned reader
may format headers wrong or skip entries. No replacement binary exists in the
repo and the layout is a struct inside `libsystem_trace`, not something to
reverse for a read-only convenience tool.

Approaches: (a) keep it and record whether `tools/logdev --info` decodes a known
boot on 18.7.12; (b) fall back to `sysdiagnose` from `/usr/bin` for the first
runs. **Chosen: (a), with (b) as the documented fallback**, because oslog is a
diagnostic convenience, not a boot dependency. Cost: one wrong-looking log is
mistaken for a real fault; the report records the discriminator.

## G4 — `trollstorehelper27` is iOS-27-only (documented, no change)

`TROLLSTORE_VER="2.1.1-ios27+2"` and its helper is patched for iOS 27
registration (`registerApplicationDictionary:` is a stub in stock). It is **not
in the default WANT set** — only `fw setup-debugger` pulls it — so it cannot
affect a normal boot. No change proposed: it needs an iOS 18 TrollStore build
with its own provenance, and that is a separate, optional deliverable.

## G5 — Setup patch: not this slice

`device/patch_setup.py` discovery is recorded incompatible with the iOS 18 Setup
`controllerNeedsToRun` shape in `IPHONE11_4_22H390_PHASE_A.md`. That is the
guard slice's finding and stays there; this note only records the measured fact
that `/Applications/Setup.app/Setup` exists at the usual path.

## Re-pinning rule for this port

A pinned payload may be re-pinned only with source URL, upstream version,
licence and full SHA-256 in this note, plus a measured minOS no newer than
18.7.12. Nothing in this wave re-pins: every pin either already satisfied that
bar (Procursus, ElleKit) or is a device-gated item recorded above
(`uicache27`, `oslog`, TrollStore).
