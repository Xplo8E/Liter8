# Round 10: code-quality, dead-code and correctness audit of the Round 8/9 changes

- **Date:** 2026-12-21
- **Agent:** research sub-agent, read-only. No repo source file was modified; the only repo change is this report.
- **Repository:** Liter8, `main`, head `630ba94`
- **Scope:** files touched by the last 20 commits (`66b5215`, `100656d`, `dc34dcb`, `289f2d7`, `e650a09`, `856af4c`, `40f34e7`, `77dbd64`, `d18631c`, `eae0c9b`, `6efb220`, `f6d948b`, `2300115`, `3f6cd61`, `4784284`)
- **Inputs:** `AGENTS.md`, `worker.md`, the git history above, and the host self-tests of `usermanagerfix`, `filesfix`, `localauthfix`, `personafix`, `lsrebuildfix`, `cdpfix` and `Tests/logdev-tests.py`.
- **Fixture note:** `LITER8_FIXTURE_ROOT` is set, so the private-fixture Swift tests (`KernelHybridBatteryPackResolverTests.testReal22H390Kernelcache`, `ReleaseFixtureTests`) are runnable but were not run here (no Swift build in this pass).

Evidence classes: **[STATIC]** source reading, **[TEST]** host self-test actually executed here, **[UNVER]** not checkable host-side.

---

## 1. Verdict

`ISSUES` (no correctness defect found in the three named low-severity items; two real cleanup findings and several stale evidence strings)

| # | Item asked about | Verdict |
| --- | --- | --- |
| 1 | `batteryDataTailBranchOffsetFromEnd` | **Dead** [STATIC] |
| 2 | `locateIOServicePlaneGlobal` / `locateMetaCastCStr` | **Used, but only for string evidence that is now stale** [STATIC] |
| 3 | `O_NONBLOCK` FIFO hardening in `l8usermanager.m` | **Confirmed gap, real block** [STATIC] + reproduced on host |
| 4 | Other Round 8/9 files | Two more stale evidence strings, one un-run test suite, one unverified injection filter |
| 5 | `Tests/` stale assertions | `python-workflow-tests.py:2387` asserts a string that is no longer the default |

---

## 2. Findings, by priority

### F1 - `l8um_read_regular_file` can block forever on a FIFO (medium)

- **Path:** `device/usermanagerfix/l8usermanager.m:351`
- **Trigger:** `/private/var/keybags/usersession.kb` (or `persona.kb`) exists as a FIFO, or is replaced by one, before `usermanagerd` runs.
- **Why the current guard does not stop it:** `open(path, O_RDONLY | O_NOFOLLOW)` happens *before* `fstat` (line 357) and before the `S_ISREG` check (line 362). `O_NOFOLLOW` only rejects a symlink. On a FIFO, `O_RDONLY` blocks until a writer opens it.
- **Consequence:** `usermanagerd` hangs in its constructor instead of failing closed with `EFTYPE`. That is a boot-path stall, not a rejected file.
- **Evidence [TEST]:** on this host, `os.open('/tmp/fifo-probe/f', os.O_RDONLY)` blocked until killed by a 2 s timeout, while `os.open(..., O_RDONLY | O_NONBLOCK)` returned an fd that `fstat` correctly reports as `S_ISFIFO`.
- **Minimal fix:**
  ```c
  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
  ...
  /* after the S_ISREG check succeeds */
  (void)fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) & ~O_NONBLOCK);
  ```
  (`O_NONBLOCK` is meaningless for a regular file, so clearing it only matters for correctness on other types, which are rejected anyway.)
- **Test:** in `test_l8usermanager.m`, `mkfifo(usersession_path)` and assert `!l8um_ensure_personal_persona_and_kernel(true)` returns rather than hangs; run it under an alarm or the existing test harness timeout.
- **Note:** every other marker/request reader in the repo already uses `O_NONBLOCK` (`lhook.c:267`, `lhook_blacklist.h:290`, `l8hybrid27.c:706`, `l8roothide.c:605`, `pfwatch_reboot.h:155`). This reader is the outlier.

### F2 - Dead `batteryDataTailBranchOffsetFromEnd` (low, dead code)

- **Path:** `Sources/Liter8Core/Resolvers/Kernel/KernelHybridBatteryPackResolver.swift:101`
- **Evidence [STATIC]:** `grep -rn batteryDataTailBranchOffsetFromEnd Sources Tests` returns only the declaration.
- **Consequence:** none at runtime. It misleads a reader into thinking `batteryDataTailBranch` is checked against a known offset. It is computed at line 1311 and stored in `BuiltShim.batteryDataTailBranchWord` (line 339), which is itself never read.
- **Minimal fix:** delete the constant. Optionally also delete `BuiltShim.insertMetaCtorBranchWord`, `asbStartDisplacedWord` and `batteryDataTailBranchWord` (lines 337-339): the three are assigned at 1339-1341 and read nowhere (`grep` confirms only those lines). The `precondition(...)` guards at the point of construction already cover what they were meant to expose.
- **Test:** none needed. `swift build` is the check.

### F3 - Stale patch evidence: `batteryDataShim` and `abaStartShim` still describe the removed Round 7 work (low)

- **Paths:**
  - `Sources/Liter8Core/Resolvers/Kernel/KernelHybridBatteryPackResolver.swift:271` - summary `"Publish PackIndex=0, PackID=0, BankID=0, and initial BatteryData on AppleBatteryAuth before registerService(0)."`
  - `:280` - evidence `"Copies BatteryData from retained parent via getParentIterator(+0x168) + copyProperty(+0x138)"`
  - `:290` - summary `"Mirror top-level VirtualTemperature into BatteryData and mirror BatteryData onto AppleSmartBatteryBank children."`
  - `:295-296` - evidence `"gIOServicePlane global: ..."`, `"OSMetaClassBase::metaCast(const char*): ..."`
- **Trigger:** any `liter8 resolve ... --records-out` (or `--json` evidence) at this head.
- **Consequence:** the emitted record set claims `PackID`/`BankID`/bank `BatteryData` exist. The shim publishes only `PackIndex` (`:298`, on-device `ioreg` in `ROUND10_R9_BOOT_VERIFY.md` §2 shows `AppleBatteryAuth` has `PackIndex` only). This is exactly the mismatch reported as Finding 2 in `ROUND10_R9_BOOT_VERIFY.md`, still open at `630ba94`.
- **Minimal fix:** update the two summaries and drop the `getParentIterator`/`copyProperty` evidence line; keep `batteryDataSymVA`/`virtualTempSymVA` (used by the shim), and drop or re-word the `gIOServicePlane`/`metaCast` lines (see F4).
- **Test:** the existing `testSyntheticResolvesAppliesAndReResolvesIdempotently` asserts record ids, not summaries. A one-line assertion that no record summary contains `"PackID"` or `"BankID"` would pin this.

### F4 - `locateIOServicePlaneGlobal` / `locateMetaCastCStr` are now resolved only to print stale evidence (low, dead weight)

- **Paths:** `...KernelHybridBatteryPackResolver.swift:452` and `:457` (call sites), `:1016` and `:1091` (definitions), `:325-326` (site fields), `:607-608` (initializer), `:1160` (alignment guard).
- **Evidence [STATIC]:** neither resolved VA is emitted as an instruction. `ioServicePlaneGlobalVA` appears only in the alignment guard and in the evidence string; `metaCastCStrVA` appears only in the evidence string.
- **Consequence:** two kext/kernel-wide semantic scans run on every resolve for no patch output, and they make the resolver fail closed (`noCandidate`) on inputs where the shim itself would be fine. Their synthetic tests (`includeIOServicePlane = false`, `includeMetaCast = false` at `KernelHybridBatteryPackResolverTests.swift:157-165`) now lock in failures for code the shim does not use.
- **Minimal fix:** delete both helpers, their fields, the `:1160` guard clause and their two evidence lines (F3), or - if they are kept as future anchors - keep them and fix the evidence wording to say `"(resolved, unused by the shim)"`. Prefer deletion: dead anchors that fail closed are worse than none.
- **Test:** remove or invert the two negative cases above.

### F5 - `Tests/python-workflow-tests.py:2387` asserts the old default path (low, stale assertion)

- **Path:** `Tests/python-workflow-tests.py:2387` - `self.assertIn("/var/root/oslog", logdev)`
- **Context:** `tools/logdev` now defaults to `/private/var/root/oslog` (`tools/logdev:15`), and `/var/root/oslog` survives only as a fallback inside the probe string (`:34`) and `FALLBACK_CANDIDATES` (`:16-19`).
- **Consequence:** the test still passes, but it no longer asserts the behaviour it names ("The host helper reads the device's log through the same path"). A future removal of the fallback would silently break it.
- **Minimal fix:** assert `"/private/var/root/oslog"` (the default) and keep a separate assertion for the fallback list.
- **Test:** none beyond running the suite.

### F6 - `Tests/logdev-tests.py` is not wired into `make integration` (low, coverage)

- **Path:** `Makefile:52-129` (`integration` target)
- **Evidence [STATIC]:** `grep -rn logdev Makefile` returns nothing, and no `*.sh` suite runs `Tests/logdev-tests.py`. It passes when run by hand (`python3 Tests/logdev-tests.py` -> `Ran 7 tests ... OK`).
- **Consequence:** the only behavioural tests for the Round 9 `logdev` change never run in CI or locally via the documented command.
- **Minimal fix:** add `python3 Tests/logdev-tests.py` next to the other `python3 Tests/...` lines in `integration`.
- **Test:** `make integration` (or `python3 Tests/logdev-tests.py`).

### F7 - `localauthfix` injection into `LocalAuthenticationUIService` is unverified (low, unverified claim)

- **Paths:** `device/localauthfix/l8localauth.plist:20`, `device/localauthfix/build.sh:23`, `device/finalize.sh:3293-3294`
- **Facts:** the plist has no `Mode`/`ProcessType`, so the filter is executable-name based (same shape as `coreauthd`, which is injected per `ROUND10_R9_BOOT_VERIFY.md` §5). `LocalAuthenticationUIService` is a system daemon, while `SpringBoard`/`Preferences` are not.
- **Consequence:** if a daemon needs a platform-application context that apps do not, injection may silently not happen, and the Round 9 crash fix stays unexercised. `ROUND10_R9_BOOT_VERIFY.md` §5 already records this as `[UNVER]` (no `vmmap`/`dyld` listing available).
- **Minimal fix:** none in code. Add a one-line device check to the runbook: after arming, `sh_dev "cat /proc/<pid>/maps"`-style dylib listing, or `vmmap` on a dev kernel, recorded in the Round 10 report.
- **Test:** enter a passcode once with the marker armed, and confirm no `LocalAuthenticationUIService` `.ips` appears.

### F8 - `build.sh:23` plist check is a source-text assertion, not a behaviour check (low)

- **Path:** `device/localauthfix/build.sh:23-28`
- **What it does:** greps the raw plist for `<string>$proc</string>`. It cannot tell a `Filter/Executables` entry from a comment or any other array.
- **Consequence:** it passes on a plist whose executable entries were moved out of `Filter`, and it fails on a valid reformat (`<string>coreauthd</string>` on one line is required).
- **Minimal fix:** parse it instead, e.g. `plutil -extract Filter.Executables json -o - l8localauth.plist | grep -q "\"$proc\""`.
- **Test:** the build script itself is the test.

---

## 3. Checked and clean

| Area | Result |
| --- | --- |
| `KernelHybridBatteryPackResolver` record/word counts | `shimWordCount = 126` is asserted inside `buildShim` (`:1326`) and in tests (`KernelHybridBatteryPackResolverTests.swift:24,146`); `batteryDataShimWordCount = 33` is a test-only mirror of `[74..106]` [STATIC] |
| Cave overlap guard | `isUnclaimedCave` (`:1663`) rejects any existing branch target inside the exactly reserved range; negative tests at `Tests...:161-175` cover inside, last word and outside [STATIC] |
| `usermanagerfix` keybag guard | `st_uid != expected \|\| (st_mode & (S_IWGRP\|S_IWOTH))` at `:369` matches the Round 9 design (`ROUND9_R8_FINDINGS.md` §2 fix 2); symlink/dir/wrong-owner/0644/0600 all covered by `test_usersession_kb_file_guard` [TEST] |
| `l8_init_with_data_error` MRC | `:642`, `:649` release `self` only when nothing consumed it; `:665` releases `result` after `pwOrig` transferred `self`; `pwOrig` is called with an explicit `initWithPassword:` selector (`:654`), so the Round 9 ABI mismatch is fixed [STATIC] |
| Image-callback registration | After `856af4c` no shim re-registers from `deferred_install`; `cdpfix`, `personafix`, `lsrebuildfix`, `filesfix` register once in the constructor [STATIC] |
| `filesfix` shipped build | Both slices compile with `-Wall -Wextra -Werror` against the iPhoneOS 27.0 SDK (`arm64 exit=0`, `arm64e exit=0`) - the Round 8 §3a build break stays fixed [STATIC] |
| `tools/logdev` | `shlex.join` quotes forwarded args; probe is bounded by `timeout=15`; `TimeoutExpired`/`OSError` fall back without a traceback; 7/7 tests pass [TEST] |
| `KernelHybridGPURoleResolver` | Comment-only commits (`2300115`, `f6d948b`, `6efb220`); the `allowTail == denyTarget + 4` guard (`:271`) matches the corrected doc [STATIC] |
| `device/tweaksign/*.sh` | `SELF_DIR` from `$0` with no external tool, jbroot appended last, missing-tool loop before use, `--list` still exits 2 when `ldid` is absent [STATIC] |

## 4. Host self-tests run here

| Command | Result |
| --- | --- |
| `bash device/usermanagerfix/build.sh --host-test-only` | `ALL 6 l8usermanager host tests PASSED` |
| `bash device/filesfix/build.sh --host-test-only` | `PASS: all l8files host self-tests passed` |
| `bash device/localauthfix/build.sh --host-test-only` | `PASS: all l8localauth host tests passed` + rootless/roothide `l8_acm` suites passed |
| `bash device/personafix/build.sh --host-test-only` | `PASS` |
| `bash device/lsrebuildfix/build.sh --host-test-only` | `PASS: all l8lsrebuild host tests passed` |
| `bash device/cdpfix/build-host-test.sh` | `PASS: all l8cdp host tests passed` |
| `python3 Tests/logdev-tests.py` | `Ran 7 tests ... OK` |

Not run: `swift test`, `make test-fixtures`, `make integration` (F6 is exactly the missing wiring there).

## 5. What could not be verified

- Whether `LocalAuthenticationUIService` actually loads `l8localauth.dylib` on device (F7).
- Whether the FIFO hazard of F1 is reachable in practice: it needs a writer or a pre-existing FIFO at the keybag path, which would itself be a compromised or malformed Data volume.
- The Swift-side dead code (F2, F4) was checked by grep only, not by compiling with a `-Wunused` pass.
