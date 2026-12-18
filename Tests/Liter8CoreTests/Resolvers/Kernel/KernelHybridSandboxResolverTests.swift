import Foundation
import XCTest
@testable import Liter8Core

final class KernelHybridSandboxResolverTests: XCTestCase {
    // MARK: - Plan metadata & opt-in contract

    func testHybridPlanIdentifiersAndOptInStatus() {
        XCTAssertEqual(KernelHybridSandboxResolver.name, "kernel-hybrid-sandbox")
        XCTAssertEqual(KernelBootHybridSEPResolver.name, "kernel-boot-hybrid-sep")
        XCTAssertNil(KernelOptInResolvers.optInKey(forResolver: KernelHybridSandboxResolver.name))
        XCTAssertNil(KernelOptInResolvers.optInKey(forResolver: KernelBootHybridSEPResolver.name))
    }

    // MARK: - Synthetic happy-path discovery & idempotency

    func testResolvesAndAppliesIdempotentlyWithUnchainedVAPointersAndWrapper() throws {
        let builder = SyntheticHybridSandboxKernel(
            pointerStyle: .unchainedVA,
            useBTIPads: false,
            directHookCall: false
        )
        let image = builder.build()

        let records = try KernelHybridSandboxResolver().resolve(in: image)
        XCTAssertEqual(records.count, 2)
        XCTAssertEqual(records.map(\.id), [
            "kernel.hybrid-sandbox.eval-allow",
            "kernel.hybrid-sandbox.skip-syscall-masks",
        ])
        XCTAssertEqual(records[0].offset, builder.evalCBZOffset)
        XCTAssertEqual(records[0].originalWord, builder.expectedEvalOriginalWord)
        XCTAssertEqual(records[0].replacementWord, builder.expectedEvalReplacementWord)
        XCTAssertEqual(records[1].offset, builder.syscallBranchOffset)
        XCTAssertEqual(records[1].originalWord, builder.expectedSyscallOriginalWord)
        XCTAssertEqual(records[1].replacementWord, builder.expectedSyscallReplacementWord)

        let first = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertEqual(first.dispositions, [
            "kernel.hybrid-sandbox.eval-allow": .applied,
            "kernel.hybrid-sandbox.skip-syscall-masks": .applied,
        ])

        let patched = BinaryImage(data: first.data)
        let secondResolve = try KernelHybridSandboxResolver().resolve(in: patched)
        XCTAssertEqual(secondResolve, records)

        let second = try GuardedPatchApplier.apply(secondResolve, to: patched)
        XCTAssertEqual(second.data, first.data)
        XCTAssertTrue(second.dispositions.values.allSatisfy { $0 == .alreadyApplied })
    }

    func testResolvesWithChainedFixupPointersDirectHookAndBTIPads() throws {
        let builder = SyntheticHybridSandboxKernel(
            pointerStyle: .chainedFixup,
            useBTIPads: true,
            directHookCall: true
        )
        let image = builder.build()

        let records = try KernelHybridSandboxResolver().resolve(in: image)
        XCTAssertEqual(records.count, 2)
        XCTAssertEqual(records[0].offset, builder.evalCBZOffset)
        XCTAssertEqual(records[1].offset, builder.syscallBranchOffset)

        let applied = try GuardedPatchApplier.apply(records, to: image)
        let reapplied = try GuardedPatchApplier.apply(records, to: BinaryImage(data: applied.data))
        XCTAssertEqual(reapplied.data, applied.data)
        XCTAssertTrue(reapplied.dispositions.values.allSatisfy { $0 == .alreadyApplied })
    }

    func testHybridSandboxPatchesAreDisjointFromCompatibilitySandboxPatches() throws {
        var builder = SyntheticHybridSandboxKernel(
            pointerStyle: .chainedFixup,
            useBTIPads: true,
            directHookCall: false
        )
        builder.includeCompatSandboxOps = true
        let image = builder.build()

        let compat = try KernelSandboxCompatibilityResolver().resolve(in: image)
        let hybrid = try KernelHybridSandboxResolver().resolve(in: image)

        let compatOffsets = Set(compat.map(\.offset))
        let hybridOffsets = Set(hybrid.map(\.offset))
        XCTAssertTrue(compatOffsets.isDisjoint(with: hybridOffsets))

        let combined = try GuardedPatchApplier.apply(compat + hybrid, to: image)
        XCTAssertEqual(combined.dispositions.count, compat.count + hybrid.count)
    }

    // MARK: - Negative tests: missing anchors, ambiguity, preimage corruption

    func testRejectsMissingSandboxStringAnchor() throws {
        var builder = SyntheticHybridSandboxKernel()
        builder.omitSandboxString = true
        assertPatchfinderError(try KernelHybridSandboxResolver().resolve(in: builder.build())) {
            if case .missingAnchor("Sandbox") = $0 { return true } else { return false }
        }
    }

    func testRejectsMissingPolicyDescriptionAnchor() throws {
        var builder = SyntheticHybridSandboxKernel()
        builder.omitDescriptionString = true
        assertPatchfinderError(try KernelHybridSandboxResolver().resolve(in: builder.build())) {
            if case .missingAnchor("Seatbelt sandbox policy") = $0 { return true } else { return false }
        }
    }

    func testRejectsAmbiguousMacPolicyConf() throws {
        var builder = SyntheticHybridSandboxKernel()
        builder.duplicatePolicyConf = true
        assertPatchfinderError(try KernelHybridSandboxResolver().resolve(in: builder.build())) {
            if case .ambiguousCandidate("Sandbox mac_policy_conf", _) = $0 { return true } else { return false }
        }
    }

    func testRejectsMissingEvalCandidate() throws {
        var builder = SyntheticHybridSandboxKernel()
        builder.omitEval = true
        assertPatchfinderError(try KernelHybridSandboxResolver().resolve(in: builder.build())) {
            if case .noCandidate("Sandbox central eval") = $0 { return true } else { return false }
        }
    }

    func testRejectsAmbiguousEvalCandidate() throws {
        var builder = SyntheticHybridSandboxKernel()
        builder.duplicateEval = true
        assertPatchfinderError(try KernelHybridSandboxResolver().resolve(in: builder.build())) {
            if case .ambiguousCandidate("Sandbox central eval", _) = $0 { return true } else { return false }
        }
    }

    func testRejectsMissingSyscallMaskLogAnchor() throws {
        var builder = SyntheticHybridSandboxKernel()
        builder.omitSyscallLogString = true
        assertPatchfinderError(try KernelHybridSandboxResolver().resolve(in: builder.build())) {
            if case .missingAnchor = $0 { return true } else { return false }
        }
    }

    func testRejectsAmbiguousSyscallMaskLogReference() throws {
        var builder = SyntheticHybridSandboxKernel()
        builder.duplicateSyscallLogRef = true
        assertPatchfinderError(try KernelHybridSandboxResolver().resolve(in: builder.build())) {
            if case .ambiguousCandidate("syscall mask failure log xref", _) = $0 { return true } else { return false }
        }
    }

    func testRejectsDamagedEvalAndSyscallPreimages() throws {
        var badEval = SyntheticHybridSandboxKernel()
        badEval.corruptEvalCBZ = true
        assertPatchfinderError(try KernelHybridSandboxResolver().resolve(in: badEval.build())) {
            if case .noCandidate("Sandbox central eval") = $0 { return true } else { return false }
        }

        var badSyscall = SyntheticHybridSandboxKernel()
        badSyscall.corruptSyscallAdd = true
        assertPatchfinderError(try KernelHybridSandboxResolver().resolve(in: badSyscall.build())) {
            if case .preimageMismatch(id: "kernel.hybrid-sandbox.skip-syscall-masks", _, _, _) = $0 {
                return true
            } else {
                return false
            }
        }
    }

    private func assertPatchfinderError<T>(
        _ expression: @autoclosure () throws -> T,
        file: StaticString = #filePath,
        line: UInt = #line,
        matches predicate: (PatchfinderError) -> Bool
    ) {
        XCTAssertThrowsError(try expression(), file: file, line: line) { error in
            guard let pfError = error as? PatchfinderError else {
                return XCTFail("expected PatchfinderError, got \(error)", file: file, line: line)
            }
            XCTAssertTrue(predicate(pfError), "unexpected PatchfinderError: \(pfError)", file: file, line: line)
        }
    }

    // MARK: - Private real 22H390 kernelcache verification

    func testResolvesHybridSandboxOnReal22H390Kernelcache() throws {
        let packageFixture = liter8PrivateFixtureRoot(from: #filePath)
            .appendingPathComponent("offsets/22H390/kernelcache.release.iphone11.bin")
        let fallbackURL = URL(
            fileURLWithPath: "/Users/tretrauit/Documents/code/firmware-research/22H390/fixture-root/offsets/22H390/kernelcache.release.iphone11.bin"
        )
        let kcURL = FileManager.default.fileExists(atPath: packageFixture.path)
            ? packageFixture
            : fallbackURL
        guard FileManager.default.fileExists(atPath: kcURL.path) else {
            throw XCTSkip("local 22H390 raw kernelcache is absent")
        }

        let image = try BinaryImage(contentsOf: kcURL)
        let hybridRecords = try KernelHybridSandboxResolver().resolve(in: image)
        XCTAssertEqual(hybridRecords.count, 2)
        XCTAssertEqual(hybridRecords.map(\.id), [
            "kernel.hybrid-sandbox.eval-allow",
            "kernel.hybrid-sandbox.skip-syscall-masks",
        ])

        let first = try GuardedPatchApplier.apply(hybridRecords, to: image)
        XCTAssertTrue(first.dispositions.values.allSatisfy { $0 == .applied })

        let patched = BinaryImage(data: first.data)
        let secondResolve = try KernelHybridSandboxResolver().resolve(in: patched)
        XCTAssertEqual(secondResolve, hybridRecords)

        let second = try GuardedPatchApplier.apply(secondResolve, to: patched)
        XCTAssertEqual(second.data, first.data)
        XCTAssertTrue(second.dispositions.values.allSatisfy { $0 == .alreadyApplied })
    }
}

// MARK: - Self-contained synthetic Mach-O builder

private struct SyntheticHybridSandboxKernel {
    enum PointerStyle {
        case unchainedVA
        case chainedFixup
    }

    static let execFileBase: UInt64 = 0x4000
    static let execVMBase: UInt64 = 0xFFFF_FFF0_0814_8000
    static let execFileSize: UInt64 = 0x4000

    static let dataFileBase: UInt64 = 0x8000
    static let dataVMBase: UInt64 = 0xFFFF_FFF0_1000_0000
    static let dataFileSize: UInt64 = 0x4000

    // Code offsets inside `__TEXT_EXEC`
    static let hookStubBase: UInt64 = execFileBase + 0x100
    static let compatStubBase: UInt64 = execFileBase + 0x200
    static let currentThreadRO: UInt64 = execFileBase + 0x400
    static let procBestName: UInt64 = execFileBase + 0x440
    static let evalWrapperOffset: UInt64 = execFileBase + 0x500
    static let evalOffset: UInt64 = execFileBase + 0x600
    static let dupEvalOffset: UInt64 = execFileBase + 0x800
    static let credCheckOffset: UInt64 = execFileBase + 0x980
    static let evalCleanupOffset: UInt64 = execFileBase + 0x9C0
    static let opLookupOffset: UInt64 = execFileBase + 0xA00
    static let sbUnpackSyscallMasksOffset: UInt64 = execFileBase + 0xB00
    static let sbUnpackProfileOffset: UInt64 = execFileBase + 0xC80
    static let dupSyscallRefOffset: UInt64 = execFileBase + 0xD40
    static let cavePredecessorOffset: UInt64 = execFileBase + 0xE00

    // Data offsets inside `__DATA_CONST`
    static let sandboxStringOffset: UInt64 = dataFileBase + 0x100
    static let descriptionStringOffset: UInt64 = dataFileBase + 0x120
    static let syscallLogStringOffset: UInt64 = dataFileBase + 0x160
    static let policyConfOffset: UInt64 = dataFileBase + 0x200
    static let dupPolicyConfOffset: UInt64 = dataFileBase + 0x240
    static let mpcOpsOffset: UInt64 = dataFileBase + 0x400
    static let dummyProcGlobalOffset: UInt64 = dataFileBase + 0x1800

    var pointerStyle: PointerStyle = .chainedFixup
    var useBTIPads = false
    var directHookCall = false
    var includeCompatSandboxOps = false

    var omitSandboxString = false
    var omitDescriptionString = false
    var duplicatePolicyConf = false
    var omitEval = false
    var duplicateEval = false
    var corruptEvalCBZ = false
    var omitSyscallLogString = false
    var duplicateSyscallLogRef = false
    var corruptSyscallAdd = false

    // Exact derived offsets in our synthetic eval/syscall functions
    var evalEntry: UInt64 { Self.evalOffset }
    var evalPrologue: UInt64 { useBTIPads ? Self.evalOffset + 4 : Self.evalOffset }
    var evalCBZOffset: UInt64 { evalPrologue + 4 * 4 } // pacibsp, mov x20,x2, bl credCheck, str w0, cbz w0
    var evalCleanupLabel: UInt64 { evalCBZOffset + 8 }  // cbz(+0), mov x23,#0x100000001(+4), cleanup(+8)
    var evalReturnLabel: UInt64 { evalCleanupLabel + 16 }
    var evalStockBodyTarget: UInt64 { evalReturnLabel + 12 } // mov x0,x23; add sp; retab -> +12
    var evalAllowTail: UInt64 { evalStockBodyTarget + 8 }

    var syscallPrologue: UInt64 { useBTIPads ? Self.sbUnpackSyscallMasksOffset + 4 : Self.sbUnpackSyscallMasksOffset }
    var syscallBranchOffset: UInt64 { syscallPrologue + 4 * 4 } // pacibsp, mov x19,x0, str [sp], str [x0], add x2,sp,#0x10
    var syscallEpilogueOffset: UInt64 { syscallBranchOffset + 8 * 4 }
    var syscallZeroTail: UInt64 { syscallEpilogueOffset + 2 * 4 }

    var expectedEvalOriginalWord: UInt32 {
        ARM64.encodeCompareBranch(like: 0x3400_0000, at: evalCBZOffset, target: evalStockBodyTarget)!
    }

    var expectedEvalReplacementWord: UInt32 {
        ARM64.encodeCompareBranch(like: 0x3400_0000, at: evalCBZOffset, target: evalAllowTail)!
    }

    var expectedSyscallOriginalWord: UInt32 {
        ARM64.encodeAddImmediate(destination: 2, source: 31, immediate: 0x10)!
    }

    var expectedSyscallReplacementWord: UInt32 {
        ARM64.encodeDirectBranch(link: false, instructionOffset: syscallBranchOffset, target: syscallZeroTail)!
    }

    func virtualAddress(_ fileOffset: UInt64) -> UInt64 {
        if fileOffset >= Self.dataFileBase {
            return Self.dataVMBase + (fileOffset - Self.dataFileBase)
        }
        return Self.execVMBase + (fileOffset - Self.execFileBase)
    }

    private func encodedPointer(to fileOffset: UInt64, authenticated: Bool = false) -> UInt64 {
        switch pointerStyle {
        case .unchainedVA:
            return virtualAddress(fileOffset)
        case .chainedFixup:
            let tag: UInt64 = authenticated ? 0x8010_0000_0000_0000 : 0x0020_0000_0000_0000
            return tag | fileOffset
        }
    }

    func build() -> BinaryImage {
        var data = Data(count: Int(Self.dataFileBase + Self.dataFileSize))

        writeMachOHeader(into: &data)
        writeStrings(into: &data)
        writePolicyStructs(into: &data)
        writeHelperLeaves(into: &data)
        writeHookAndWrapper(into: &data)
        if !omitEval {
            writeEval(at: Self.evalOffset, ctxReg: 20, resReg: 23, tmpReg: 9, into: &data)
        }
        if duplicateEval {
            writeEval(at: Self.dupEvalOffset, ctxReg: 21, resReg: 24, tmpReg: 10, into: &data)
        }
        writeSbUnpackSyscallMasks(into: &data)
        writeSbUnpackProfile(at: Self.sbUnpackProfileOffset, target: Self.sbUnpackSyscallMasksOffset, into: &data)
        if duplicateSyscallLogRef {
            writeSbUnpackProfile(at: Self.dupSyscallRefOffset, target: Self.sbUnpackSyscallMasksOffset, into: &data)
        }
        if includeCompatSandboxOps {
            writeCompatSandboxExtras(into: &data)
        }

        return BinaryImage(data: data)
    }

    private func writeMachOHeader(into data: inout Data) {
        // mach_header_64 (32 bytes)
        store(UInt32(0xFEED_FACF), into: &data, at: 0)    // MH_MAGIC_64
        store(UInt32(0x0100_000C), into: &data, at: 4)    // CPU_TYPE_ARM64
        store(UInt32(2), into: &data, at: 8)              // CPU_SUBTYPE_ARM64E
        store(UInt32(2), into: &data, at: 12)             // MH_EXECUTE
        store(UInt32(2), into: &data, at: 16)             // ncmds
        store(UInt32(144), into: &data, at: 20)           // sizeofcmds = 2 * 72
        store(UInt32(0), into: &data, at: 24)
        store(UInt32(0), into: &data, at: 28)

        writeSegmentCommand(
            name: "__TEXT_EXEC",
            vmAddress: Self.execVMBase,
            fileOffset: Self.execFileBase,
            fileSize: Self.execFileSize,
            protection: 7, // VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE
            into: &data,
            at: 32
        )
        writeSegmentCommand(
            name: "__DATA_CONST",
            vmAddress: Self.dataVMBase,
            fileOffset: Self.dataFileBase,
            fileSize: Self.dataFileSize,
            protection: 3, // VM_PROT_READ | VM_PROT_WRITE
            into: &data,
            at: 104
        )
    }

    private func writeSegmentCommand(
        name: String,
        vmAddress: UInt64,
        fileOffset: UInt64,
        fileSize: UInt64,
        protection: UInt32,
        into data: inout Data,
        at commandOffset: UInt64
    ) {
        store(UInt32(0x19), into: &data, at: commandOffset) // LC_SEGMENT_64
        store(UInt32(72), into: &data, at: commandOffset + 4)
        var padded = Data(name.utf8)
        padded.append(Data(count: 16 - padded.count))
        data.replaceSubrange(Int(commandOffset) + 8..<Int(commandOffset) + 24, with: padded)
        store(vmAddress, into: &data, at: commandOffset + 24)
        store(fileSize, into: &data, at: commandOffset + 32)
        store(fileOffset, into: &data, at: commandOffset + 40)
        store(fileSize, into: &data, at: commandOffset + 48)
        store(protection, into: &data, at: commandOffset + 56)
        store(protection, into: &data, at: commandOffset + 60)
        store(UInt32(0), into: &data, at: commandOffset + 64)
        store(UInt32(0), into: &data, at: commandOffset + 68)
    }

    private func writeStrings(into data: inout Data) {
        if !omitSandboxString {
            writeCString("Sandbox", into: &data, at: Self.sandboxStringOffset)
        }
        if !omitDescriptionString {
            writeCString("Seatbelt sandbox policy", into: &data, at: Self.descriptionStringOffset)
        }
        if !omitSyscallLogString {
            writeCString(
                "failed to populate syscall masks for \"%s\": %d",
                into: &data,
                at: Self.syscallLogStringOffset
            )
        }
    }

    private func writePolicyStructs(into data: inout Data) {
        store(encodedPointer(to: Self.sandboxStringOffset), into: &data, at: Self.policyConfOffset)
        store(encodedPointer(to: Self.descriptionStringOffset), into: &data, at: Self.policyConfOffset + 8)
        store(UInt64(1), into: &data, at: Self.policyConfOffset + 0x18)
        store(encodedPointer(to: Self.mpcOpsOffset), into: &data, at: Self.policyConfOffset + 0x20)

        if duplicatePolicyConf {
            store(encodedPointer(to: Self.sandboxStringOffset), into: &data, at: Self.dupPolicyConfOffset)
            store(encodedPointer(to: Self.descriptionStringOffset), into: &data, at: Self.dupPolicyConfOffset + 8)
            store(encodedPointer(to: Self.mpcOpsOffset), into: &data, at: Self.dupPolicyConfOffset + 0x20)
        }

        // mpc_ops[1] = main hook (calling eval directly or via eval_wrapper)
        store(encodedPointer(to: Self.hookStubBase, authenticated: true), into: &data, at: Self.mpcOpsOffset + 8)
        if duplicateEval {
            store(
                encodedPointer(to: Self.hookStubBase + 0x40, authenticated: true),
                into: &data,
                at: Self.mpcOpsOffset + 16
            )
        }

        // Sentinel marking the end of mpc_ops unless compatibility slots extend it.
        if !includeCompatSandboxOps {
            store(UInt64(1), into: &data, at: Self.mpcOpsOffset + 24)
        }
    }

    private func writeHelperLeaves(into data: inout Data) {
        storeWords([ARM64.btiC, ARM64.movW0Zero, ARM64.ret], into: &data, at: Self.credCheckOffset)
        storeWords([ARM64.btiC, ARM64.ret], into: &data, at: Self.evalCleanupOffset)
        storeWords([ARM64.btiC, ARM64.movW0Zero, ARM64.ret], into: &data, at: Self.opLookupOffset)
    }

    private func writeHookAndWrapper(into data: inout Data) {
        let primaryTarget = directHookCall ? Self.evalOffset : Self.evalWrapperOffset
        var hookWords: [UInt32] = []
        if useBTIPads { hookWords.append(ARM64.btiC) }
        hookWords.append(ARM64.pacibsp)
        let blOffset = Self.hookStubBase + UInt64(hookWords.count * 4)
        hookWords.append(ARM64.encodeDirectBranch(link: true, instructionOffset: blOffset, target: primaryTarget)!)
        hookWords.append(0xD65F_0FFF) // retab
        storeWords(hookWords, into: &data, at: Self.hookStubBase)

        if !directHookCall {
            var wrapperWords: [UInt32] = []
            if useBTIPads { wrapperWords.append(ARM64.btiC) }
            wrapperWords.append(ARM64.pacibsp)
            let wBLOff = Self.evalWrapperOffset + UInt64(wrapperWords.count * 4)
            wrapperWords.append(ARM64.encodeDirectBranch(link: true, instructionOffset: wBLOff, target: Self.evalOffset)!)
            wrapperWords.append(0xD65F_0FFF)
            storeWords(wrapperWords, into: &data, at: Self.evalWrapperOffset)
        }

        if duplicateEval {
            var dupHookWords: [UInt32] = []
            if useBTIPads { dupHookWords.append(ARM64.btiC) }
            dupHookWords.append(ARM64.pacibsp)
            let blOff = (Self.hookStubBase + 0x40) + UInt64(dupHookWords.count * 4)
            dupHookWords.append(ARM64.encodeDirectBranch(link: true, instructionOffset: blOff, target: Self.dupEvalOffset)!)
            dupHookWords.append(0xD65F_0FFF)
            storeWords(dupHookWords, into: &data, at: Self.hookStubBase + 0x40)
        }
    }

    private func writeEval(at base: UInt64, ctxReg: UInt32, resReg: UInt32, tmpReg: UInt32, into data: inout Data) {
        var words: [UInt32] = []
        if useBTIPads { words.append(ARM64.btiC) }
        words.append(ARM64.pacibsp)
        words.append(0xAA02_03E0 | ctxReg) // mov x<ctxReg>, x2
        let blCredOff = base + UInt64(words.count * 4)
        words.append(ARM64.encodeDirectBranch(link: true, instructionOffset: blCredOff, target: Self.credCheckOffset)!)
        words.append(0xB900_1BE0) // str w0, [sp, #0x18]

        let cbzIdx = words.count
        words.append(0) // patched below once stockBodyTarget is known

        words.append(0xB200_03E0 | resReg) // mov x<resReg>, #0x100000001
        let cleanupIdx = words.count
        let cleanupLabelOff = base + UInt64(cleanupIdx * 4)
        words.append(0xB940_0400 | (ctxReg << 5) | tmpReg) // ldr w<tmpReg>, [x<ctxReg>, #4]
        words.append(0x3700_0060 | tmpReg)                 // tbnz w<tmpReg>, #0, +12 (returnLabel)
        words.append(0xAA00_03E0 | (ctxReg << 16))         // mov x0, x<ctxReg>
        let blCleanupOff = base + UInt64(words.count * 4)
        words.append(ARM64.encodeDirectBranch(link: true, instructionOffset: blCleanupOff, target: Self.evalCleanupOffset)!)

        words.append(0xAA00_03E0 | (resReg << 16)) // mov x0, x<resReg>
        words.append(0x9101_03FF)                  // add sp, sp, #0x40
        words.append(0xD65F_0FFF)                  // retab

        let bodyIdx = words.count
        let stockBodyOff = base + UInt64(bodyIdx * 4)
        words.append(0xF940_0C18 | (ctxReg << 5)) // ldr x24, [x<ctxReg>, #0x18]
        words.append(ARM64.nop)

        words.append(0xD280_0000 | resReg) // mov x<resReg>, #0
        let bCleanupOff = base + UInt64(words.count * 4)
        words.append(ARM64.encodeDirectBranch(link: false, instructionOffset: bCleanupOff, target: cleanupLabelOff)!)
        words.append(0xD65F_0FFF)

        let cbzOff = base + UInt64(cbzIdx * 4)
        words[cbzIdx] = corruptEvalCBZ
            ? ARM64.nop
            : ARM64.encodeCompareBranch(like: 0x3400_0000, at: cbzOff, target: stockBodyOff)!

        storeWords(words, into: &data, at: base)
    }

    private func writeSbUnpackSyscallMasks(into data: inout Data) {
        let base = Self.sbUnpackSyscallMasksOffset
        var words: [UInt32] = []
        if useBTIPads { words.append(ARM64.btiC) }
        words.append(ARM64.pacibsp)
        words.append(0xAA00_03F3) // mov x19, x0
        words.append(0xF900_0BFF) // str xzr, [sp, #0x10]
        words.append(0xF900_381F) // str xzr, [x0, #0x70]

        let branchIdx = words.count
        words.append(
            corruptSyscallAdd
                ? ARM64.nop
                : ARM64.encodeAddImmediate(destination: 2, source: 31, immediate: 0x10)!
        )
        words.append(0x5280_1321) // mov w1, #0x99
        let blLookupOff = base + UInt64(words.count * 4)
        words.append(ARM64.encodeDirectBranch(link: true, instructionOffset: blLookupOff, target: Self.opLookupOffset)!)
        let cbzIdx = words.count
        words.append(0) // cbz w0, continueLabel
        words.append(0x5280_0020) // mov w0, #1
        let bEpilogueIdx = words.count
        words.append(0) // b epilogueLabel

        let continueOff = base + UInt64(words.count * 4)
        words.append(0xF940_0BE8) // ldr x8, [sp, #0x10]
        words.append(ARM64.nop)

        let epilogueOff = base + UInt64(words.count * 4)
        words.append(0x9101_03FF) // add sp, sp, #0x40
        words.append(0xD65F_0FFF) // retab

        words.append(ARM64.movW0Zero)
        let bZeroEpiOff = base + UInt64(words.count * 4)
        words.append(ARM64.encodeDirectBranch(link: false, instructionOffset: bZeroEpiOff, target: epilogueOff)!)
        words.append(ARM64.nop)

        _ = branchIdx
        words[cbzIdx] = ARM64.encodeCompareBranch(like: 0x3400_0000, at: base + UInt64(cbzIdx * 4), target: continueOff)!
        words[bEpilogueIdx] = ARM64.encodeDirectBranch(link: false, instructionOffset: base + UInt64(bEpilogueIdx * 4), target: epilogueOff)!

        storeWords(words, into: &data, at: base)
    }

    private func writeSbUnpackProfile(at base: UInt64, target helper: UInt64, into data: inout Data) {
        let logVA = virtualAddress(Self.syscallLogStringOffset)
        var words: [UInt32] = [ARM64.pacibsp]
        let blOff = base + 4
        words.append(ARM64.encodeDirectBranch(link: true, instructionOffset: blOff, target: helper)!)
        words.append(0xAA00_03F4) // mov x20, x0
        let cbzOff = base + 12
        words.append(0) // cbz w0, skipLog
        let adrpOff = base + 16
        words.append(ARM64.encodeADRP(register: 3, instructionOffset: virtualAddress(adrpOff), target: logVA)!)
        words.append(ARM64.encodeAddImmediate(destination: 3, source: 3, immediate: UInt32(logVA & 0xFFF))!)
        let skipLogOff = base + UInt64(words.count * 4)
        words.append(0xD65F_0FFF) // retab
        words[3] = ARM64.encodeCompareBranch(like: 0x3400_0000, at: cbzOff, target: skipLogOff)!
        storeWords(words, into: &data, at: base)
    }

    private func writeCompatSandboxExtras(into data: inout Data) {
        // Populate compatibility slots [36, 87, 88, 91, 120, 258, 267] and
        // anchors required by `KernelSandboxCompatibilityResolver` (`proc_best_name`).
        let compatIndices = [36, 87, 88, 91, 120, 258, 267]
        for (i, slotIndex) in compatIndices.enumerated() {
            let fn = Self.compatStubBase + UInt64(i * 0x20)
            let words: [UInt32] = useBTIPads
                ? [ARM64.btiC, ARM64.pacibsp, ARM64.movX0Zero, ARM64.ret]
                : [ARM64.pacibsp, ARM64.movX0Zero, ARM64.ret]
            storeWords(words, into: &data, at: fn)
            let low = (fn) // KernelSandboxCompatibilityResolver reads low32 directly
            store(UInt64(0x8010_0000_0000_0000) | low, into: &data, at: Self.mpcOpsOffset + UInt64(slotIndex * 8))
        }
        // `KernelSandboxCompatibilityResolver` only resolves `proc_best_name` and slots `[36, 87, 88, 91, 120, 258]`.
        let procBestNameWords: [UInt32] = [
            0x9100_4408, // add x8, x0, #17
            0x3940_4409, // ldrb w9, [x0, #17]
            0x7100_013F, // cmp w9, #0
            0x9100_0009, // add x9, x0, #0
            0x9A89_1100, // csel x0, x8, x9, ne
            0xD65F_03C0, // ret
        ]
        storeWords(procBestNameWords, into: &data, at: Self.procBestName)
        let dummyVA = virtualAddress(Self.dummyProcGlobalOffset)
        let ctOffset = Self.currentThreadRO
        let adrp = ARM64.encodeADRP(register: 8, instructionOffset: virtualAddress(ctOffset + 5 * 4), target: dummyVA)!
        let add = ARM64.encodeAddImmediate(destination: 8, source: 8, immediate: UInt32(dummyVA & 0xFFF))!
        storeWords([
            0xD503_237F, 0xA9BF_7BFD, 0x9100_03FD, 0xD538_D080,
            0xF942_0401, adrp, add, 0xA940_2109,
        ], into: &data, at: ctOffset)
        store(UInt64(1), into: &data, at: Self.mpcOpsOffset + UInt64(268 * 8))
    }

    private func writeCString(_ string: String, into data: inout Data, at offset: UInt64) {
        var bytes = Data(string.utf8)
        bytes.append(0)
        data.replaceSubrange(Int(offset)..<Int(offset) + bytes.count, with: bytes)
    }

    private func storeWords(_ words: [UInt32], into data: inout Data, at offset: UInt64) {
        for (idx, word) in words.enumerated() {
            store(word, into: &data, at: offset + UInt64(idx * 4))
        }
    }

    private func store<T: FixedWidthInteger>(_ value: T, into data: inout Data, at offset: UInt64) {
        var le = value.littleEndian
        withUnsafeBytes(of: &le) { bytes in
            data.replaceSubrange(Int(offset)..<Int(offset) + MemoryLayout<T>.size, with: bytes)
        }
    }
}
