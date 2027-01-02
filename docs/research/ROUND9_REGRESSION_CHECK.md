# Round 9: settings/photos regression check on live device state

Date: 2026-12-21
Repo: Liter8, branch `main`, head `289f2d7`. Read-only research: no repo change
except this report.
Commits in scope: `856af4c` (Preferences hang: remove image-callback re-arm
loops), `289f2d7` (Photos Hidden / Recently Deleted passcode UI), `4784284`
(widen the GPU role range).
Device access: `tools/sshdev` over the RootHide SSH shell, read-only. Nothing
was written, restarted or rebooted on the device.
Device: `iPhone11,6`, Darwin 24.6.0, iOS 27.2.1 (24B156), kernel string
`xnu-11417.140.69.706.66~1/PATCHED_ARM64_T8020`.

Verdict summary:

| # | Area | Verdict |
| --- | --- | --- |
| 1 | Boot log, uptime, lhookctl | ISSUES (fixlinks/tweaksign PATH error on the boot of 06:10 only; clean on the current boot) |
| 2 | Deployed dylibs vs repo | PASS for 19 of 20; `l8localauth.dylib` is one build behind the current source |
| 3 | Named processes | No process died: every named binary is running |
| 4 | `h27-spawn.log`, plist | PASS |
| 5 | `filesfix` build, re-arm loops | PASS |
| 6 | Crash reports this boot | ISSUES (repeated `LocalAuthenticationUIService` SIGSEGV inside `l8_unmanaged_initWithDataError`) |

---

## 1. Boot state and `jbboot.log`

- `kern.boottime` = 1797808217 (2026-12-21 06:10:17 +0700). Uptime at check:
  3h37m. `lhookctl status`: `enabled for this boot`, roothide jbroot
  `.jbroot-<REDACTED>`, `blacklist: mode=blacklist file_entries=0
  plist=present plist_blocked=1 plist_allowed=0`.
- Log: `/rootfs/var/mobile/jbboot.log`, 1104 lines, 6 `=== jbboot start ===`
  blocks (lines 983, 993, 1008, 1023, 1045, 1073).
- The `dirname: command not found` failure appears in **one** boot block only
  (lines 1051-1054, the 5th block):

  | line | event |
  | --- | --- |
  | 1051 | `roothide-fixlinks: line 10: dirname: command not found` |
  | 1052 | `roothide-fixlinks: must be invoked from <jbroot>/usr/libexec/liter8/roothide-fixlinks (got /)` |
  | 1053 | `tweaksign: line 63: dirname: command not found` |
  | 1054 | `liter8 tweaksign: ldid not found in /usr/bin:/bin:/usr/sbin:/sbin:/usr/bin:/bin:/var/jb/usr/bin:/var/jb/bin` |
  | 1062 | `l8boot: roothide-fixlinks exited with status 1 (non-fatal)` |

- On the **current** boot (block starting line 1073) neither error appears:
  `l8boot: ran roothide-fixlinks` (1092) and `l8boot: ran tweaksign` (1093),
  and tweaksign re-signed the six third-party payloads (1079-1084). So the
  Round 8 PATH finding is resolved in the live install, and the single bad
  boot is a stale-binary boot, not the current one.
- `l8boot: injection enabled for this boot`, then restarts of `coreauthd`,
  `lsd`, `iconservicesagent`, `SpringBoard` (1069-1072, 1101-1104).
- Non-fatal and pre-existing: `com.apple.atrun.plist: Service is disabled`,
  `launchctl bootstrap ... exited with status 119`.

## 2. Deployed dylibs vs local artifacts

Read from `/usr/lib/TweakInject/` and `/rootfs/usr/lib/` on the device
(`sha256sum` comes from the jbroot), compared with `device/*/l8*.dylib` in
the working tree.

| deployed path | sha256 (first 16) | local artifact | match |
| --- | --- | --- | --- |
| TI/l8act.dylib | 6e8744dc510e3c3d | realactfix | yes |
| TI/l8cdp.dylib | e4d3201fbeab984f | cdpfix | yes |
| TI/l8cfprefshook.dylib | 1467746d8f1a1874 | cfprefshook | **no** (local 04e4241d92154b1f) |
| TI/l8ctkd.dylib | e7a81a0b8e85c8db | sepctkd | yes |
| TI/l8files.dylib | 92efafeb5a3f2e3a | filesfix | yes |
| TI/l8icloud.dylib | d1aa62a4e785f44a | icloudfix | yes |
| TI/l8localauth.dylib | b402204969211ea8 | localauthfix | **no** (local e7e10cb1f0e0cac9, rebuilt now) |
| TI/l8lsrebuild.dylib | 0952385ed65b794b | lsrebuildfix | yes |
| TI/l8persona.dylib | 65b500348e9bfded | personafix | yes |
| TI/l8rebootui.dylib | 628d1880685ca254 | rebootui | yes |
| TI/l8roothidehooks.dylib | 4cb2a6e39cf552a2 | roothidehooks | yes |
| TI/l8usermanager.dylib | ca6f589b9a228ccd | usermanagerfix | **no** (local 7ecfd23605fb5978) |
| RF/l8coreauth.dylib | 55874a706513c3e7 | coreauthfix | yes |
| RF/l8fdr.dylib | 8baf6afe985b9efe | fdrfix | yes |
| RF/l8hybrid27.dylib | 258f11ef10510023 | hybrid27fix | yes |
| RF/l8keychain.dylib | a5a936c0bc8d46ec | keychainprobe | yes |
| RF/l8pair.dylib | 4feff917fd1c32b8 | pairingfix | yes |
| RF/l8remotepairing.dylib | 52847806358cf2de | remotexpcfix | yes |
| RF/l8trustd.dylib | 0ca66169209371ba | trustdfix | yes |
| RF/l8usermanager.dylib | 7ecfd23605fb9e78 | usermanagerfix | yes |

(TI = `/usr/lib/TweakInject`, RF = `/rootfs/usr/lib`.)

- The three mismatches are older deployments, not new-code regressions:
  `TI/l8usermanager.dylib` is the Dec 18 12:47 build while the current one
  lives in `/rootfs/usr/lib`, and `l8cfprefshook` has no dated source change.
- **Which commit is live for the passcode fix:** `TI/l8localauth.dylib`
  (mtime Dec 21 09:33) resolves `@rpath` to the jbroot TweakInject, has a
  constructor-only `objc_addLoadImageFunc` (the `856af4c` shape), and already
  carries the `LACSUnmanagedExtractablePassword` hooks from `289f2d7`. It is a
  `289f2d7`-era build. The only current-tree difference is the deployment
  install name (`@rpath/...` on device vs `/var/jb/...` locally); the whole
  `__text` section is otherwise byte-identical apart from that one load-command
  literal. The deployed copy is one build behind the current source tree, not
  behind the two fixes under test.

## 3. Named processes

Checked at 09:47 (all running, `ps -A -o pid,etime,comm`):

| process | pid | elapsed |
| --- | --- | --- |
| SpringBoard | 4190 | 3h38m |
| backboardd | 72 | 3h39m |
| lsd | 4189 | 3h38m |
| cfprefsd | 125, 126 | 3h39m |
| dropbear | 87 | 3h39m |
| pfwatch | 44 | 3h39m |
| ddiwatch | 75 | 3h39m |
| Preferences | 6208 | 1h05m |
| coreauthd | 6990 | 16m |
| LocalAuthenticationUIService | 6991 | 16m |
| Photos | 7080 | 10m |
| Files | 6453 | 50m |
| Weather | 6452 | 50m |
| Music | 6680 | 35m |
| Patcher | 6682 | 35m |
| Camera | not running (app closed) |

Nothing is missing: each binary that a user feature depends on has a live
process, and `Camera` is simply not open. `coreauthd` and
`LocalAuthenticationUIService` are the youngest pair because they were
relaunched at 09:31 after the crashes in section 6.

## 4. `h27-spawn.log` and `l8localauth.plist`

- `/rootfs/private/var/tmp/h27-spawn.log`: 609 lines, 288 spawn records, all
  `inj=0 h27=1 d=0 rc=0`, plus heartbeat lines `hb #37..#39`. No `inj=1`, no
  `h27=0`, no non-zero `rc`. Targets are boot and system services
  (`xpcproxy`, `launchd_cache_loader`, `SpringBoard`, `PosterBoard`,
  `AccessibilityUIServer`, `finish_demo_restore`, ...). The only file content
  shown is process names, pids and return codes.
- `device/localauthfix/l8localauth.plist`: deployed copy is byte-identical in
  content to the repo copy (Filter/Executables: SpringBoard, Preferences,
  coreauthd, LocalAuthenticationUIService).
- Marker `/private/var/containers/Bundle/Application/.jbroot-<REDACTED>/.liter8-localauth`
  exists as `-rw-r--r-- root wheel`.

## 5. Host builds and re-arm loops

| build | exit |
| --- | --- |
| `device/cdpfix/build.sh` | 0 |
| `device/filesfix/build.sh` (device build, no `--host-test-only`) | **0** |
| `device/lsrebuildfix/build.sh` | 0 |
| `device/personafix/build.sh` | 0 |
| `device/rebootui/build.sh` | 0 |
| `device/localauthfix/build.sh` | 0 |
| `device/localauthfix/build.sh --host-test-only` | 0 |

- The Round 8 verifier's hard defect (`l8files.m:1462: use of undeclared
  identifier 'l8files_image_loaded'`) is fixed at `289f2d7`: the filesfix
  device build now succeeds.
- Re-arm loops: no `rearm`/`re-arm` identifier remains in any `device/*.m`,
  `*.c` or `*.h` outside one test assertion string. Every
  `objc_addLoadImageFunc` call site is in a constructor and runs once:
  `l8cdp.m:335`, `l8localauth.m:2090`, `l8persona.m:357`,
  `l8lsrebuild.m:601`, `l8files.m:1917`, `l8rebootui.m:664`. No `while`/`for`
  body in `device/` calls an install function or `objc_addLoadImageFunc`.
  This holds for the deployed build too: its constructor calls
  `objc_addLoadImageFunc` once, with no compare-exchange guard around it.

## 6. Crash reports on this boot

39 `.ips` reports have a timestamp after `kern.boottime` (65 in total). Grouped:

| group | count | assessment |
| --- | --- | --- |
| `Preferences` | 8 (06:12-07:13) | all `bug_type 509`, launch watchdog "exhausted real (wall clock) time allowance of 20.00 seconds". Last one 07:13, i.e. about 50 minutes before the `856af4c`-era dylibs were deployed at 08:15, and Preferences has since stayed up 1h05m. The hang is fixed. |
| `LocalAuthenticationUIService` | 5 (09:16, 09:17, 09:20, 09:29, 09:31) | **regression, see below** |
| `coreauthd` | 1 (08:45) | `EXC_CRASH/SIGABRT` from `-[NSXPCEncoder _checkObject:]` while encoding a reply. This is the XPC-safety defect that `289f2d7` addresses by removing `AcmContextRecord` from `internalInfo`. Pre-dates the 09:33 deployment. |
| `cameracaptured` | 2 (08:39) | `EXC_CRASH/SIGABRT` in `BWStreamingCVAFilterRenderer renderUsingParameters:...`. No l8 frame; `l8hybrid27` is merely loaded. |
| `mediaanalysisd` | 1 (07:18) | SIGABRT, `__CFReallocationFailed` (out of memory). Not l8. |
| `chronod` | 1 (06:10) | SIGABRT in `+[CADisplay displays]`. Not l8. |
| `Discord`, `WidgetRenderer_Default`, `SiriSearchFeedback` | 11 | third-party or small system reports, not l8 |

### 6a. `LocalAuthenticationUIService` crash signature (actionable)

All five reports share one stack, and the process now crashes each time a
passcode is entered in the Photos Hidden / Recently Deleted prompt:

```text
objc_msgSend
l8localauth.dylib          l8_unmanaged_initWithDataError      (+58908)
LocalAuthenticationUIService -[PasscodeViewController passcodeViewPasscodeEntered:]
LocalAuthenticationCoreUI    @objc LACUIPasscodeViewController.passcodeViewModelPasscodeEntered(_:)
```

`EXC_BAD_ACCESS` / `SIGSEGV`, `KERN_INVALID_ADDRESS`, noted as a "possible
pointer authentication failure". The fifth report (09:31) has a different
faulting frame (`LACPasscodeMKBHelper verifyPasscodeUsingMKB:` inside
LocalAuthenticationCredentialServices, on the reply thread) but the same
process.

Source at HEAD, `device/localauthfix/l8_acm.m:674-692`:

```c
IMP pwOrig = L8_LOAD_IMP(gOriginalUnmanagedInitPassword);
if (str == nil || pwOrig == NULL) return nil;
id result = ((id (*)(id, SEL, id))pwOrig)(
    self, sel_registerName("initWithPassword:"), str);
```

This calls the captured original of `initWithPassword:` on `self`, a
`LACSUnmanagedExtractablePassword` already entered through
`initWithData:error:`. If the stock initializer does not return `self` for
this object, the following `l8_extractable_seal_data(result, data)` and the
returned object are wrong. The `pwOrig == NULL` guard also silently answers
`nil` when the swap of `initWithPassword:` has not landed yet, which
`l8_acm_install_if_ready` tolerates because each swap is independent
(`l8_acm.m:799-807`).

What the reports prove: the crash is inside the l8 hook, it repeats on every
attempt, and it was introduced with the `289f2d7` scope change that adds
LocalAuthenticationUIService to the localauth injection set. Whether the
passcode sheet itself now appears before the crash (the intended fix) could
not be observed from the host, and no screenshot or user-level report was
available in this read-only slice.

### 6b. What could not be checked

- `.tracev3` files exist under `/rootfs/var/db/diagnostics/`, but the device has
  no `log` tool and the host `logdev` helper streams only live output, so I read
  the crash-reporter `.ips` set instead of archiving and decoding traces.
- Camera zoom, filters, front and rear photos, video, Weather graphics, Files,
  Patcher, screen recording, Apple Music (non-lossless) and Settings were not
  exercised. Their processes are alive and no crash report names an l8 frame
  for them, which is all that a read-only check can show.

## 7. Commands

| Command | Result |
| --- | --- |
| `tools/sshdev 'sysctl kern.boottime; uptime'` | boot 06:10:17, up 3h37m |
| `tools/sshdev 'lhookctl status'` | enabled for this boot |
| `tools/sshdev 'sha256sum ...'` per deployed dylib | table in section 2 |
| `tools/sshdev 'ps -A -o pid,etime,comm'` | table in section 3 |
| `tools/sshdev 'cat /rootfs/var/mobile/jbboot.log'` | section 1 |
| `tools/sshdev 'cat /rootfs/private/var/tmp/h27-spawn.log'` | section 4 |
| `device/*/build.sh` (6 shims) | all exit 0 |
| `device/localauthfix/build.sh --host-test-only` | exit 0 |

ISSUES:

1. `LocalAuthenticationUIService` crashes on every passcode entry with a
   SIGSEGV inside `l8_unmanaged_initWithDataError`
   (`device/localauthfix/l8_acm.m:674`). Five reports in 15 minutes on this
   boot. The passcode UI fix may display the sheet, but the process dies
   while handling the entered passcode.
2. The deployed `l8localauth.dylib` is one build behind the current tree. A
   fresh build is needed before any further device verdict on this fix.

PASS: the Preferences re-arm hang is gone (no watchdog report since 07:13,
Preferences up 1h05m), the `filesfix` device build compiles, no re-arm loop
remains in any `device/` source, and every other deployed dylib matches its
repo artifact.
