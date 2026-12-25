import Foundation

/// Widens the `setpriority(PRIO_DARWIN_*, pid, role)` GPU role test in `22H390`
/// XNU so an iOS 27 (`24B156`) `runningboardd` can apply the GPU roles it names.
///
/// ## Root cause
/// - `setpriority` is syscall 96. On `22H390` the handler is at
///   `0xfffffff008335550`; the GPU `which` case (`which == 5`) is entered at
///   `0xfffffff0083356c8`, and `w24` holds the requested role (`uap->prio`).
/// - The role test at `0xfffffff008335744` accepts exactly `{1, 2}`:
///   `cmp w24, #2 / b.eq -> mov w1, #1` (deny) and
///   `cmp w24, #1 / b.ne -> mov w23, #0x16` (EINVAL), then `mov w1, #0` and a
///   branch into the shared "set Darwin background state" call.
/// - On `24B156` (`xnu-13432`, handler `0xfffffff00a716eb0`, GPU case
///   `0xfffffff00a717128`) the same case first checks
///   `com.apple.private.set-gpu-role`, then tests the role with
///   `cmp w23, #7 / b.hi -> EINVAL`, so roles `0...7` are accepted and `8+`
///   still fail closed.
/// - `runningboardd` asks for roles `3` (`Backgrounds`), `6`
///   (`UserInteractives`) and `7` (`UserInteractiveFocals`); on `22H390` each
///   request returns `EINVAL` and the process keeps its previous (usually deny)
///   role, which is what aborts Metal command buffers with
///   `kIOGPUCommandBufferCallbackErrorBackgroundExecutionNotPermitted`.
///
/// ## Emitted patches
/// 1. `kernel.hybrid-gpu-role.accept-compare`: `cmp w24, #1` -> `cmp w24, #7`.
/// 2. `kernel.hybrid-gpu-role.accept-branch`: `b.ne <EINVAL>` -> `b.hi <EINVAL>`,
///    same target (imm19 preserved).
///
/// Together they turn "equals 1" into "unsigned <= 7". Role `2` is still taken
/// by the earlier `b.eq` to the deny path, roles `0...7` otherwise fall through
/// to the untouched `mov w1, #0`, and roles `8+` (including negative roles,
/// which are unsigned-large) still reach the untouched `mov w23, #0x16`.
///
/// ## Why this adds no new capability
/// This is a **range widening, not an ABI fix**, and it is not gated by an
/// entitlement: `22H390` consults no GPU-role entitlement at this site (the two
/// entitlement calls in this handler belong to the carplay and game-mode
/// `which` values). What a caller gains is still only the existing two-state
/// boolean:
/// - Both kernels' role-to-priority tables (`[0,1,7,6,2,5,8,1,4,0]` on
///   `22H390`, `[0,1,7,6,2,5,8,9,1,4]` on `24B156`) already give roles `4...7`
///   the same *allow* class as role `1`, which `22H390` accepts today, and
///   role `3` the same class as the accepted role `2`. So no role reaches a
///   GPU permission that `{1, 2}` did not already reach; only the priority
///   value fed to the policy call differs (a scheduling hint).
/// - The only field written is the Darwin background bit (`bit 4` of
///   `[proc+0x3f0]` via the shared helper, `bit 30` on the sibling path),
///   never a memory or code-execution permission. The credential check before
///   the role test is untouched.
/// - The 22H390 boolean is coarser than 24B156's mask-derived one: roles `3`,
///   `4` and `6` now take the allow path where `24B156` would set the
///   background bit. That is a throttling-policy difference, not an added
///   privilege, and role `3` previously changed nothing at all (`EINVAL`).
///
/// The entitlement gate cannot be preserved at this site without a code cave
/// and a call into the entitlement lookup, so it is not attempted here.
///
/// ## What this does and does not fix
/// `runningboardd`'s role requests (`3`, `6`, `7`) returned `EINVAL` on `22H390`
/// without this patch (measured on the pre-widening Round 8 boot), so this
/// removes that `setpriority` failure. It does not
/// make `IOGPUFamily` honour a GPU role: a scan of `com.apple.iokit.IOGPUFamily`
/// in both kernelcaches finds no access at `[proc+0x3f0]` or `[proc+0x3f1]` at
/// all, so the submission path does not read the Darwin background bit written
/// here, and the
/// `kIOAccelCommandBufferCallbackErrorBackgroundExecutionNotPermitted` abort
/// is not cleared by this widening alone
/// (see `docs/research/ROUND9_PHOTOS_LOCK_WALLPAPER_BLACK.md`).
///
/// ## Discovery (no fixed offsets)
/// Scans every executable range for the six-word accept test
/// `cmp wR, #2; b.eq; cmp wR, #1|#7; b.ne|b.hi; mov w1, #0; b` and requires the
/// surrounding case layout that identifies *this* site rather than a lookalike:
/// - both branches target inside the same executable range,
/// - the `b.ne`/`b.hi` target holds `mov wN, #EINVAL`,
/// - the `b.eq` target holds `mov w1, #1`, and the trailing `b` branches to
///   `denyTarget + 4` (the instruction after that `mov`), so the allow path
///   skips the deny `mov`.
/// Exactly one match is required; zero or several fail closed. Both edits must
/// be in the same state (both shipped or both applied), so a half-patched image
/// is rejected instead of silently producing a mixed plan.
public struct KernelHybridGPURoleResolver: Sendable {
    public static let name = "kernel-hybrid-gpu-role"

    private static let comparePatchID = "kernel.hybrid-gpu-role.accept-compare"
    private static let branchPatchID = "kernel.hybrid-gpu-role.accept-branch"

    /// `cmp w<Rd>, #<imm12>` (ARM64 `SUBS WZR, Wn, #imm12`, LSL #0).
    private static let compareWordMask: UInt32 = 0xFFE0_0000
    private static let compareWordBase: UInt32 = 0x7100_0000
    /// `b.cond` with imm19 and a four-bit condition in bits 0...3 (bit 4 is
    /// the condition's high bit, so it must stay in the mask).
    private static let conditionalBranchMask: UInt32 = 0xFF00_000F
    private static let conditionalBranchBase: UInt32 = 0x5400_0000
    /// `B` with imm26.
    private static let unconditionalBranchMask: UInt32 = 0xFC00_0000
    private static let unconditionalBranchBase: UInt32 = 0x1400_0000
    /// `MOVZ Wd, #imm16`.
    private static let movzWordMask: UInt32 = 0xFFE0_0000
    private static let movzWordBase: UInt32 = 0x5280_0000

    /// `EINVAL` (`22`), the errno the untouched rejection path writes.
    private static let einvalImmediate: UInt32 = 0x16
    /// `w1` carries the allow/deny boolean into the shared helper.
    private static let booleanRegister: UInt32 = 1
    private static let denyBoolean: UInt32 = 1
    private static let allowBoolean: UInt32 = 0
    /// `2` is the deny role and stays on its own branch in both kernels.
    private static let denyRole: UInt32 = 2
    /// `22H390` accepts only `1`; `24B156` accepts `0...7`.
    private static let originalRoleBound: UInt32 = 1
    private static let widenedRoleBound: UInt32 = 7
    /// `b.eq` (condition `0`), `b.ne` (condition `1`), `b.hi` (condition `8`).
    private static let conditionEqual: UInt32 = 0
    private static let conditionNotEqual: UInt32 = 1
    private static let conditionHigher: UInt32 = 8

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        guard !layout.executableFileRanges.isEmpty else {
            throw PatchfinderError.missingAnchor("executable text ranges")
        }

        let matches = try scanAcceptTests(in: image, layout: layout)

        guard !matches.isEmpty else {
            throw PatchfinderError.noCandidate(
                "\(Self.name): no setpriority GPU role accept test "
                    + "(cmp wR, #2; b.eq deny; cmp wR, #1; b.ne EINVAL), shipped or widened"
            )
        }
        guard matches.count == 1 else {
            throw PatchfinderError.noCandidate(
                "\(Self.name): \(matches.count) setpriority GPU role accept tests at "
                    + matches.map(\.site).map(\.hex).joined(separator: ", ")
            )
        }

        let match = matches[0]
        let originalCompare = Self.compare(register: match.roleRegister, immediate: Self.originalRoleBound)
        let replacementCompare = Self.compare(register: match.roleRegister, immediate: Self.widenedRoleBound)
        // Keep the exact imm19 target; only the condition changes NE -> HI.
        // The original is always the shipped b.ne, even when the scan found the
        // already-applied b.hi, so re-resolving a patched image yields the same
        // record and the applier reports .alreadyApplied instead of .applied.
        let originalBranch = (match.branchWord & ~0xF) | Self.conditionNotEqual
        let replacementBranch = (match.branchWord & ~0xF) | Self.conditionHigher

        return [
            PatchRecord(
                id: Self.comparePatchID,
                component: "kernelcache",
                offset: match.secondCompare,
                original: originalCompare,
                replacement: replacementCompare,
                summary: "Accept Darwin GPU roles up to 7 in setpriority like 24B156; the EINVAL path stays for roles above the table.",
                evidence: [
                    "accept test @ \(match.site.hex): cmp w\(match.roleRegister), #2 / b.eq \(match.denyTarget.hex)"
                        + " / cmp w\(match.roleRegister), #\(Self.originalRoleBound) / b.ne \(match.einvalTarget.hex)",
                    "\(match.einvalTarget.hex) holds mov wN, #\(Self.einvalImmediate.hex) (EINVAL); "
                        + "\(match.denyTarget.hex) holds mov w1, #\(Self.denyBoolean)",
                    "24B156 0xfffffff00a7175c8 uses cmp w23, #7 / b.hi -> EINVAL "
                        + "after the com.apple.private.set-gpu-role check",
                ]
            ),
            PatchRecord(
                id: Self.branchPatchID,
                component: "kernelcache",
                offset: match.secondCompare + 4,
                original: originalBranch,
                replacement: replacementBranch,
                summary: "Branch to the GPU-role EINVAL path only for roles above 7 (b.hi instead of b.ne), keeping the same target.",
                evidence: [
                    "replaces b.ne \(match.einvalTarget.hex) with b.hi \(match.einvalTarget.hex) (imm19 preserved, condition 1 -> 8)",
                    "unsigned compare also rejects negative roles, matching 24B156 b.hi",
                ]
            ),
        ]
    }

    // MARK: - Discovery

    private struct AcceptTestMatch {
        let site: UInt64
        let secondCompare: UInt64
        let roleRegister: UInt32
        let branchWord: UInt32
        let denyTarget: UInt64
        let einvalTarget: UInt64
    }

    private func scanAcceptTests(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> [AcceptTestMatch] {
        var matches: [AcceptTestMatch] = []

        for range in layout.executableFileRanges {
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            while cursor + 24 <= range.upperBound {
                if let match = try matchAcceptTest(at: cursor, range: range, in: image) {
                    matches.append(match)
                }
                cursor += 4
            }
        }
        return matches
    }

    private func matchAcceptTest(
        at cursor: UInt64,
        range: Range<UInt64>,
        in image: BinaryImage
    ) throws -> AcceptTestMatch? {
        // +0x00: cmp wR, #2  (the deny role keeps its own branch).
        // SUBS WZR, WR, #imm12: Rd is always WZR (31), the role lives in Rn.
        let w0 = try image.readUInt32(at: cursor)
        guard (w0 & Self.compareWordMask) == Self.compareWordBase,
              (w0 & 0x1F) == 31,
              Self.compareImmediate(w0) == Self.denyRole
        else { return nil }
        let roleRegister = (w0 >> 5) & 0x1F
        guard roleRegister < 31 else { return nil }

        // +0x04: b.eq <deny path>  (sets w1 = 1)
        let w1 = try image.readUInt32(at: cursor + 4)
        guard Self.isConditionalBranch(w1, condition: Self.conditionEqual),
              let denyTarget = ARM64.conditionalTarget(instruction: w1, at: cursor + 4),
              range.contains(denyTarget)
        else { return nil }

        // +0x08: cmp wR, #1 (shipped) or #7 (widened) - same register as w0
        let w2 = try image.readUInt32(at: cursor + 8)
        guard (w2 & Self.compareWordMask) == Self.compareWordBase,
              (w2 & 0x1F) == 31,
              ((w2 >> 5) & 0x1F) == roleRegister
        else { return nil }
        let shippedCompare = Self.compareImmediate(w2) == Self.originalRoleBound
        let widenedCompare = Self.compareImmediate(w2) == Self.widenedRoleBound
        guard shippedCompare || widenedCompare else { return nil }

        // +0x0c: b.ne <EINVAL> (shipped) or b.hi <EINVAL> (widened)
        let w3 = try image.readUInt32(at: cursor + 12)
        let shippedBranch = Self.isConditionalBranch(w3, condition: Self.conditionNotEqual)
        let widenedBranch = Self.isConditionalBranch(w3, condition: Self.conditionHigher)
        guard shippedBranch || widenedBranch,
              shippedCompare == shippedBranch,
              let einvalTarget = ARM64.conditionalTarget(instruction: w3, at: cursor + 12),
              range.contains(einvalTarget)
        else { return nil }

        // +0x10: mov w1, #0  (allow boolean)
        let w4 = try image.readUInt32(at: cursor + 16)
        guard Self.isMovz(w4),
              (w4 & 0x1F) == Self.booleanRegister,
              ((w4 >> 5) & 0xFFFF) == Self.allowBoolean
        else { return nil }

        // +0x14: b <shared background-state call>
        let w5 = try image.readUInt32(at: cursor + 20)
        guard (w5 & Self.unconditionalBranchMask) == Self.unconditionalBranchBase,
              let allowTail = ARM64.directBranchTarget(instruction: w5, at: cursor + 20),
              range.contains(allowTail)
        else { return nil }

        // EINVAL path: mov wN, #0x16
        let einvalWord = try image.readUInt32(at: einvalTarget)
        guard Self.isMovz(einvalWord),
              ((einvalWord >> 5) & 0xFFFF) == Self.einvalImmediate
        else { return nil }

        // Deny path: mov w1, #1, then falls through into the block the allow
        // path branches to (the allow tail skips that `mov`). A deny path that
        // jumps elsewhere is a different switch case, not this one.
        let denyWord = try image.readUInt32(at: denyTarget)
        guard Self.isMovz(denyWord),
              (denyWord & 0x1F) == Self.booleanRegister,
              ((denyWord >> 5) & 0xFFFF) == Self.denyBoolean,
              allowTail == denyTarget + 4,
              denyTarget != einvalTarget
        else { return nil }

        return AcceptTestMatch(
            site: cursor,
            secondCompare: cursor + 8,
            roleRegister: roleRegister,
            branchWord: w3,
            denyTarget: denyTarget,
            einvalTarget: einvalTarget
        )
    }

    // MARK: - Encoding

    /// `cmp w<register>, #<immediate>` as ARM64 `SUBS WZR, W<register>, #imm12`.
    private static func compare(register: UInt32, immediate: UInt32) -> UInt32 {
        compareWordBase | (immediate << 10) | (register << 5) | 31
    }
    private static func compareImmediate(_ word: UInt32) -> UInt32 {
        (word >> 10) & 0xFFF
    }

    private static func isConditionalBranch(_ word: UInt32, condition: UInt32) -> Bool {
        (word & Self.conditionalBranchMask) == (Self.conditionalBranchBase | condition)
    }

    private static func isMovz(_ word: UInt32) -> Bool {
        (word & Self.movzWordMask) == Self.movzWordBase
    }
}
