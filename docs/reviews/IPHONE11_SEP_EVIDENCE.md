# iPhone 11 and Secure Enclave support

This fork review predates the local device runs. See the
[exact SEP code comparison](FORK_SEP_CODE_DIFF.md) and the
[current iPhone 11 checkpoint](../runs/SEP_24C101_CURRENT_STATE.md).

Reviewed 2026-12-26 for the December 27 handoff. This review covers checked-in source,
test definitions and device reports. No firmware was built and no phone was contacted.

**Verdict for iPhone 11 (`iPhone12,1`, `n104ap`, A13) on iOS 27: unverified.**
The fork includes a host test referencing an iOS 27 kernel. Its hardware claim
is scoped to an XS Max running iOS 18. A later XS Max report describes a
different operating system combination. None establishes that a native
iPhone 11 Liter8 boot can use Secure Enclave services. Feasibility remains open.

## What the fork means by working SEP

The fork describes a mixed configuration. It reports hardware-backed key
operations and device identity attestation alongside a software keychain
provider and an optional software lock screen. It separately reports activation,
an APNs connection, iCloud sign-in and iCloud Keychain sync. Those are distinct
claims with different evidence requirements.

In particular, the authors explicitly exclude hardware passcode enrollment,
APFS Content Protection and Apple Pay from the claimed result. A visible
passcode sheet establishes very little about protection of stored data.
The distinction between [Secure Enclave services](https://support.apple.com/guide/security/secure-enclave-sec59b0b31ff/web)
and [passcode-protected keybags](https://support.apple.com/en-in/guide/security/sec6483d5760/web)
also matters when interpreting a successful key operation.

## Separate the three environments

| Environment | Evidence in the checkout | What remains open |
| --- | --- | --- |
| Our iPhone 11, native iOS 27 | The [24B119 keychain study](../aks-research/SEPLESS-AKS-RESEARCH-STORY.md#6-the-scorecard) records Wi-Fi and keychain persistence on a SEP-less boot. The [24A446 pairing report](../runs/IOS_27_24A446_PAIRING_AND_WATCHDOG.md) explicitly excludes genuine SEP-backed passcode proof. | Neither study establishes hardware-backed credentials. The phone's current build was not measured in this review. |
| Fork XS Max, native iOS 18.7.12, `22H390` | The authors report live SEP, activation, APNs and iCloud on `d331pap`. The reboot runbook's missing-record note predates the board-specific report by two days. | The README, profile and board runbook repeat one maintainer claim. They do not establish independent reproductions. |
| Fork XS Max, iOS 27.2.1 userland, `24B156` | The hybrid profile pairs an iPhone 11 Pro Max userland with an A12 `22H390` kernel and SEP base. Round 7 recorded an activated state, a software-backed keychain, degraded CryptoTokenKit and iCloud, and inconclusive APNs. | This is a different configuration from the first XS Max report. It neither disproves that report nor establishes native A13 support. |

Two details change how much weight the later reports deserve.

- **Cached evidence.** Round 10 records a failed identity operation and a separate
  response returning cached certificates. Those observations can coexist. The
  cache hit cannot establish a fresh attestation in that session.
- **Device attribution.** Round 9 explicitly corrects a Round 8 report that
  identified an A12 phone as `n104ap`. A search hit for an iPhone 11 identifier
  can refer to a comparison, a donor, or a mistaken label.

## What happened to the software passcode

The native iOS 18 summary reports changes to the Lock Screen and Settings.
The hybrid reports below concern the user interface and its reliability.
They cannot establish hardware credential enrollment. The local baseline
is the [E07 passcode investigation](../aks-research/E07-passcode-milestone-recon.md),
which records Settings behavior on a SEP-less phone.

| Hybrid report under `docs/research/` | Observation | Interpretation |
| --- | --- | --- |
| `2026-12-19-hybrid27-round6-passcode.md` lines 9–14 and 178–180 | The passcode feature was inactive during the observation. The authors record a later host test pass. | The live observation predates verification of the revised UI. |
| `ROUND8_PHOTOS_AUTH.md` lines 9–15 and 132–138 | Photos now recognized a passcode. The report revises an earlier observation and leaves the actual Hidden album interaction unresolved. | Availability, an interactive prompt and successful authorization are different outcomes. |
| `ROUND9_HUNT_DAEMONS.md` lines 132–143 and 283 | The authors found repeated crashes in the authentication UI service. | A running process in a subsequent snapshot cannot establish an uninterrupted interaction. |
| `ROUND10_R9_BOOT_VERIFY.md` lines 185 and 194–198 | No matching crash appeared during this boot. The operator did not enter a passcode in that session. | The trigger was absent. The regression remains unverified in this run. |

For the same reason, record a declined or cancelled prompt separately from
a completed one. A crash, silent completion or missing prompt is an unresolved
authentication result even when the app remains open.

## What the implementation and tests establish

| Reviewed material | Observation | Evidentiary limit |
| --- | --- | --- |
| Swift workflow and profile declarations | The feature is optional. The XS Max profile comment records its claimed validation. The hybrid registry identifies separate boot and userland profiles and marks the pair experimental. | Accepting an option or matching a firmware profile only establishes software configuration. |
| Swift test definitions for the optional configuration | Five test methods. Two allow a fixture-dependent skip. One references a `24B119` kernel file and checks in-memory composition. | A successful composition check establishes a property of a file. It cannot observe the Secure Enclave on a running phone. |
| A12 variant test definitions | Fourteen test methods, including synthetic inputs. | These cover a different platform. |
| Python boot-artifact unit tests | Thirteen test methods with mocked orchestration. | These can check host behavior without a phone or a live Apple service. |
| Fork history since the common ancestor | Three new runbooks, no changes to the four inherited run notes and no changes under the existing `n104ap` fixture directories. | No new native iPhone 11 SEP run record found in that history. Existing fixture coverage remains separate from hardware evidence. |

These are source counts. No test pass, failure or skip is attributed to this review.
The [support guide](../FIRMWARE_SUPPORT_GUIDE.md#what-supported-means) distinguishes
resolver, artifact, workflow and device evidence. A general device run also needs
to identify the optional feature it actually exercised.

## December 27 follow-up on the validation diffs

This follow-up uses local `origin/dev` at `7f584e3` and the sibling fork at
`1d49a79`. The excerpts below compare each fork commit with its own parent.
They show where the host records intent, what the tests observe, and when the
maintainer changed the board's support status. None measures a live SEP.

### December 17, `0df67c5` · What wrote the JSON field?

In `scripts/boot_artifacts.py`, the manifest writer checks its inputs and
serializes a Boolean that the caller already supplied.

```diff
@@ -207,0 +232,2 @@ def write_boot_manifest(
+    if with_sep and mode != "normal":
+        raise WorkflowError("restore boot manifest cannot set withSep")
@@ -232,0 +259,2 @@ def write_boot_manifest(
+    if with_sep:
+        document["withSep"] = True
```

At the fork tip, the three literal `withSep` occurrences under `Sources/`,
`scripts/` and `device/` are two error messages and this assignment, all in
`scripts/boot_artifacts.py` at lines 261, 265 and 292. That search concerns
the serialized field only. It says nothing about other uses of the input option.

The same commit added `Tests/boot_artifacts_sep_tests.py`. Lines 82–86
show what the test supplies in place of actual component data.

```diff
+        for relative in components.values():
+            path = self.source / relative
+            path.parent.mkdir(parents=True, exist_ok=True)
+            path.write_bytes(f"fixture:{relative}".encode())
+        return _FakeContext(self.work, self.source, components)
```

Two different test cases check the default and selected states. The original
assertions are at lines 142 and 169, now 156 and 183 at `1d49a79`.

```diff
+        self.assertNotIn("withSep", manifest)
```

```diff
+        self.assertIs(manifest["withSep"], True)
```

The selected case reads a local JSON file at line 180 of the fork tip. A
successful assertion is possible with synthetic inputs and no connected phone.
This explains why even a genuine manifest from a real run cannot answer whether
a hardware key operation subsequently succeeded.

### December 19, `2ec8917` · Which board did the authors promote?

The registry records `d331pap` as reviewed in
`Sources/Liter8Core/Firmware/IPSWManifest.swift` at line 933. The matching
change to `Tests/Liter8CoreTests/Firmware/FirmwareProfileTests.swift` makes
the scope explicit.

```diff
@@ -797,3 +800,3 @@ final class FirmwareProfileTests: XCTestCase {
         })
-        XCTAssertEqual(pap.validationState, .experimental)
+        XCTAssertEqual(pap.validationState, .reviewed)
         XCTAssertEqual(ap.validationState, .experimental)
```

The lookups at lines 794–800 bind `pap` to `iphone11,6-d331pap-22H390`
and `ap` to `iphone11,4-d331ap-22H390`. The test reads the registry's
declared status. Neither lookup addresses our `iPhone12,1`.

Line history resolves the apparent conflict between the two runbooks.
`c691993` added the missing-record note on December 17. `2ec8917` added
the board-specific hardware report on December 19. The later report records
the authors' conclusion. It contains no per-operation trace tying a fresh
attestation to that boot.

### A control from our iPhone 11

The local [24C101 device report](../runs/IOS_27_3_1_24C101_N104AP.md#L67)
records `ActivationState=Activated`. Our [support list](../../README.md#L36)
still lists SEP as unavailable. Reading that state alone would classify our
own documented configuration as a success. For a new record, keep the build,
board and boot session together and distinguish a fresh hardware-backed result
from a stored activation state or a cached certificate. Leave the hardware
result unknown if the only evidence is a manifest, a profile, or a UI state.

## December 27 review checklist

The following checks use existing redacted records only. The first pass results
are included so the next review can focus on new evidence.

| Check | Control and decision rule | First pass |
| --- | --- | --- |
| 1. Attribute every claim to a specific build | Separate physical board, kernel build and userland build. Classify the hybrid report as A12 even when the UI reports iOS 27. Reject conflicting identities until resolved. | Round 9 corrects the misidentified Round 8 phone. No native A13 positive identified. |
| 2. Separate host coverage from device coverage | Read any saved test summary for executed and skipped cases. Keep fixture and mock results in separate columns from hardware observations. | The `24B119` case is conditional. No execution result for it was established here. |
| 3. Check freshness | Compare the event description with the timestamp and device identity of its supporting record. Mark cached certificates, existing account state and pre-existing activation separately from new events. | Round 10 explicitly records cached certificates. No fresh A13 attestation established. |
| 4. Check service outcomes separately | Record connection versus delivered notification, account sign-in versus completed sync, and passcode UI versus documented hardware Data Protection. Leave missing outcomes unknown. | The native XS Max summary reports a push connection and sync. The hybrid report leaves delivery unresolved. |
| 5. Check repeatability | Count distinct sessions with matching board, build and feature state. De-duplicate README, profile and runbook statements about the same session. | No repeated A13 result found. The XS Max summary reports a repeat boot without itemizing which services were rechecked. |

**Decision for tomorrow:** keep native A13 support unverified unless a record
ties a specific service outcome to an identified iPhone 11 build and session.
A claim of repeatability also needs a second independent observation. One service
result should update only its own row. No hardware or account action is required
for this review.

### Worksheet for new records

Use an arbitrary session label. Keep identifiers, account names, certificates,
tokens, signing material and raw logs out of this document.

| Session | Board | Kernel build | Userland build | Claimed outcome | Fresh, cached or unknown | Evidence reference | Repeat observed |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Pending | `n104ap` | Unknown | Unknown | No new observation | Unknown | None | Unknown |

## Audit trail

Local Liter8 `2dc09e96604d62d12f7d6f3f901bbfd28a485b94`. Sibling checkout
`untethered-xs-liter8` at `1d49a796ffab232d933751848dc83b532ce7b686`.
Common ancestor `b10c5df17082305bcbfcae047b5ba321f0164dba`. Paths below are
relative to that sibling revision. The sibling checkout is not a build dependency.

| Subject | Evidence at the pinned fork revision |
| --- | --- |
| Claimed features, scope and exclusions | `README.md` lines 26–32 and 38–45. `Sources/Liter8Core/Firmware/IPSWManifest.swift` lines 908–913. |
| Reported validation and earlier missing-record note | `docs/runs/IPHONE11_6_22H390_RUNBOOK.md` lines 134–141 came from `2ec8917`. The note at `docs/runs/UNTETHERED_RUNBOOK.md` lines 203–206 came from `c691993`. |
| Hybrid identity and observations | `Sources/Liter8Core/Firmware/HybridWorkflowProfile.swift` lines 43–51 and `docs/research/2026-12-19-hybrid27-round7-comms-services.md` lines 3–5 and 25–30. |
| Cache and identity caveats | `docs/research/ROUND10_MUSIC_LOSSLESS_FP.md` lines 119–128 and `docs/research/ROUND9_ICLEANER_PRO.md` line 42. |
| Test inventory | `KernelBootWithSEPResolverTests.swift` lines 10–79, `KernelSEPA12VariantTests.swift` lines 84–542 and `Tests/boot_artifacts_sep_tests.py` lines 1–363. Both Swift files are under `Tests/Liter8CoreTests/Resolvers/Kernel/`. |

Search scope was the 150 tracked files in the fork's `docs/runs` and
`docs/research` directories. Twenty-four contained `n104ap` or `iPhone12,1`
as a whole word, case-insensitive. Nine mentioned one of those identifiers
on the same line as SEP, SEPOS, APNs, attestation or iCloud. This was an index
for targeted reading. It can miss differently labeled or private runs.
