import Foundation
import XCTest
@testable import Liter8Core

final class KernelHybridSandboxBuiltinProfileResolverTests: XCTestCase {
    func testResolverIdentifierAndOptInStatus() {
        XCTAssertEqual(KernelHybridSandboxBuiltinProfileResolver.name, "kernel-hybrid-sandbox-builtin-profile")
        XCTAssertNil(KernelOptInResolvers.optInKey(forResolver: KernelHybridSandboxBuiltinProfileResolver.name))
    }

    func testResolvesAppliesAndReappliesIdempotently() throws {
        let builder = SyntheticBuiltinProfileKernel()
        let image = builder.build()

        let records = try KernelHybridSandboxBuiltinProfileResolver().resolve(in: image)
        XCTAssertEqual(records.count, 10)
        XCTAssertEqual(Set(records.map(\.offset)).count, 10)
        XCTAssertEqual(records.last?.id, "kernel.hybrid-sandbox-builtin-profile.hook")
        XCTAssertEqual(records.last?.offset, builder.lookupCallSiteOffset)
        XCTAssertEqual(records.last?.originalWord, builder.expectedStockBLWord)

        let expectedCave = builder.zeroRunOffset + KernelHybridSandboxBuiltinProfileResolver.headSlackWords * 4
        for i in 0..<9 {
            XCTAssertEqual(records[i].id, "kernel.hybrid-sandbox-builtin-profile.shim.\(i)")
            XCTAssertEqual(records[i].offset, expectedCave + UInt64(i * 4))
            XCTAssertEqual(records[i].originalWord, 0)
        }
        XCTAssertEqual(records[0].replacementWord, ARM64.pacibsp)
        XCTAssertEqual(records[1].replacementWord, 0xA9BF_7BFD)
        XCTAssertEqual(records[7].replacementWord, 0xA8C1_7BFD)
        XCTAssertEqual(records[8].replacementWord, 0xD65F_0FFF)

        let first = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertTrue(first.dispositions.values.allSatisfy { $0 == .applied })

        let patched = BinaryImage(data: first.data)
        let secondResolve = try KernelHybridSandboxBuiltinProfileResolver().resolve(in: patched)
        XCTAssertEqual(secondResolve, records)

        let second = try GuardedPatchApplier.apply(secondResolve, to: patched)
        XCTAssertEqual(second.data, first.data)
        XCTAssertTrue(second.dispositions.values.allSatisfy { $0 == .alreadyApplied })
    }

    func testFailsOnMissingFailureAnchor() {
        var builder = SyntheticBuiltinProfileKernel()
        builder.omitFailureString = true
        XCTAssertThrowsError(try KernelHybridSandboxBuiltinProfileResolver().resolve(in: builder.build())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("Expected missingAnchor, got \(error)")
            }
        }
    }

    func testFailsOnDuplicateFailureAnchor() {
        var builder = SyntheticBuiltinProfileKernel()
        builder.duplicateFailureString = true
        XCTAssertThrowsError(try KernelHybridSandboxBuiltinProfileResolver().resolve(in: builder.build())) { error in
            guard case PatchfinderError.ambiguousAnchor = error else {
                return XCTFail("Expected ambiguousAnchor, got \(error)")
            }
        }
    }

    func testFailsOnMissingFallbackProfileString() {
        var builder = SyntheticBuiltinProfileKernel()
        builder.omitFallbackString = true
        XCTAssertThrowsError(try KernelHybridSandboxBuiltinProfileResolver().resolve(in: builder.build())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("Expected missingAnchor, got \(error)")
            }
        }
    }

    func testFailsOnDuplicateFallbackProfileString() {
        var builder = SyntheticBuiltinProfileKernel()
        builder.duplicateFallbackString = true
        XCTAssertThrowsError(try KernelHybridSandboxBuiltinProfileResolver().resolve(in: builder.build())) { error in
            guard case PatchfinderError.ambiguousAnchor = error else {
                return XCTFail("Expected ambiguousAnchor, got \(error)")
            }
        }
    }

    func testFailsOnCorruptedLookupStanza() {
        var builder = SyntheticBuiltinProfileKernel()
        builder.corruptCBZX0 = true
        XCTAssertThrowsError(try KernelHybridSandboxBuiltinProfileResolver().resolve(in: builder.build())) { error in
            guard case PatchfinderError.noCandidate(let detail) = error,
                  detail.contains("stanza")
            else {
                return XCTFail("Expected noCandidate(stanza), got \(error)")
            }
        }
    }

    func testFailsOnModifiedCavePreimageWhenAlreadyHooked() throws {
        let builder = SyntheticBuiltinProfileKernel()
        let image = builder.build()
        let records = try KernelHybridSandboxBuiltinProfileResolver().resolve(in: image)
        var applied = try GuardedPatchApplier.apply(records, to: image).data
        // Corrupt word [4] (adrp inside cave)
        let corruptOff = Int(records[4].offset)
        applied[corruptOff] ^= 0xFF
        XCTAssertThrowsError(try KernelHybridSandboxBuiltinProfileResolver().resolve(in: BinaryImage(data: applied))) { error in
            guard case PatchfinderError.preimageMismatch = error else {
                return XCTFail("Expected preimageMismatch, got \(error)")
            }
        }
    }

    func testFailsWhenNoSufficientPaddingCaveExists() {
        var builder = SyntheticBuiltinProfileKernel()
        builder.kernelZeroRunWords = 1024
        XCTAssertThrowsError(try KernelHybridSandboxBuiltinProfileResolver().resolve(in: builder.build())) { error in
            guard case PatchfinderError.noCandidate(let detail) = error,
                  detail.contains("padding cave")
            else {
                return XCTFail("Expected noCandidate(padding cave), got \(error)")
            }
        }
    }

    func testReal22H390KernelcacheIfPresent() throws {
        let path = "/Users/tretrauit/Documents/code/firmware-research/22H390/22H390__iPhone11,6/kernelcache.release.iPhone11,2_4_6"
        guard FileManager.default.fileExists(atPath: path) else {
            throw XCTSkip("Private 22H390 kernelcache not available")
        }
        let image = try BinaryImage(data: Data(contentsOf: URL(fileURLWithPath: path)))
        let records = try KernelHybridSandboxBuiltinProfileResolver().resolve(in: image)
        XCTAssertEqual(records.count, 10)
        XCTAssertEqual(records.last?.offset, 0x2F8_E144)

        let applied = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertTrue(applied.dispositions.values.allSatisfy { $0 == .applied })

        // Verify exact decoded semantics on real 22H390:
        // - cave is strictly disjoint from Sysctl [64, 109) and IOMFB [256, 275) in 0xE48B98 run
        // - hook BL targets cave; cave primary/fallback BLs both target stock 0x2F9AB64
        // - cave ADRP+ADD resolves to NUL-terminated "temporary-sandbox"
        let layout = try MachOLayout(image: image)
        let caveOffset = records[0].offset
        let hookOffset = records[9].offset
        XCTAssertEqual(caveOffset, 0xE4_8E18)
        let hookVA = try XCTUnwrap(layout.virtualAddress(forFileOffset: hookOffset))
        let caveVA = try XCTUnwrap(layout.virtualAddress(forFileOffset: caveOffset))
        let hookOrig = try XCTUnwrap(records[9].originalWord)
        let hookRepl = try XCTUnwrap(records[9].replacementWord)
        let primaryBLWord = try XCTUnwrap(records[2].replacementWord)
        let cbnzWord = try XCTUnwrap(records[3].replacementWord)
        let adrpWord = try XCTUnwrap(records[4].replacementWord)
        let addWord = try XCTUnwrap(records[5].replacementWord)
        let fallbackBLWord = try XCTUnwrap(records[6].replacementWord)
        let stockTargetVA = try XCTUnwrap(ARM64.branchLinkTarget(instruction: hookOrig, at: hookVA))
        XCTAssertEqual(layout.fileOffset(forVirtualAddress: stockTargetVA), 0x2F9_AB64)
        let hookTargetVA = try XCTUnwrap(ARM64.branchLinkTarget(instruction: hookRepl, at: hookVA))
        XCTAssertEqual(hookTargetVA, caveVA)
        let primaryBLVA = try XCTUnwrap(layout.virtualAddress(forFileOffset: records[2].offset))
        let fallbackBLVA = try XCTUnwrap(layout.virtualAddress(forFileOffset: records[6].offset))
        XCTAssertEqual(ARM64.branchLinkTarget(instruction: primaryBLWord, at: primaryBLVA), stockTargetVA)
        XCTAssertEqual(ARM64.branchLinkTarget(instruction: fallbackBLWord, at: fallbackBLVA), stockTargetVA)
        let adrpVA = try XCTUnwrap(layout.virtualAddress(forFileOffset: records[4].offset))
        let pageVA = ARM64.adrpTarget(instruction: adrpWord, at: adrpVA)
        let addImm = UInt64((addWord >> 10) & 0xFFF)
        let strFileOff = try XCTUnwrap(layout.fileOffset(forVirtualAddress: pageVA + addImm))
        XCTAssertEqual(strFileOff, 0x82_12EA)
        let strBytes = Array("temporary-sandbox".utf8) + [0]
        XCTAssertEqual(try image.bytes(at: strFileOff, count: strBytes.count), Data(strBytes))
        XCTAssertEqual(records[0].replacementWord, ARM64.pacibsp)
        XCTAssertEqual(records[1].replacementWord, 0xA9BF_7BFD)
        let cbnzVA = try XCTUnwrap(layout.virtualAddress(forFileOffset: records[3].offset))
        let doneVA = try XCTUnwrap(layout.virtualAddress(forFileOffset: records[7].offset))
        XCTAssertEqual(ARM64.conditionalTarget(instruction: cbnzWord, at: cbnzVA), doneVA)
        XCTAssertEqual(records[7].replacementWord, 0xA8C1_7BFD)
        XCTAssertEqual(records[8].replacementWord, 0xD65F_0FFF)

        let reResolved = try KernelHybridSandboxBuiltinProfileResolver().resolve(in: BinaryImage(data: applied.data))
        XCTAssertEqual(reResolved, records)

        let reApplied = try GuardedPatchApplier.apply(reResolved, to: BinaryImage(data: applied.data))
        XCTAssertEqual(reApplied.data, applied.data)
        XCTAssertTrue(reApplied.dispositions.values.allSatisfy { $0 == .alreadyApplied })
    }
}

private struct SyntheticBuiltinProfileKernel {
    var omitFailureString = false
    var duplicateFailureString = false
    var omitFallbackString = false
    var duplicateFallbackString = false
    var corruptCBZX0 = false
    var kernelZeroRunWords = 3354

    let baseVA: UInt64 = 0xFFFF_FFF0_0700_0000
    let textFileOff: UInt64 = 0x4000
    let kernelExecFileOff: UInt64 = 0x8000
    let zeroRunOffset: UInt64 = 0x8100
    let sandboxExecFileOff: UInt64 = 0xC000
    let sandboxExecSize: UInt64 = 0x4000

    let lookupFnOffset: UInt64 = 0xC200
    let instantiateFnOffset: UInt64 = 0xC240
    let releaseFnOffset: UInt64 = 0xC280
    let lookupCallSiteOffset: UInt64 = 0xC044

    var expectedStockBLWord: UInt32 {
        ARM64.encodeDirectBranch(
            link: true,
            instructionOffset: baseVA + lookupCallSiteOffset,
            target: baseVA + lookupFnOffset
        )!
    }

    func build() -> BinaryImage {
        let totalSize = 0x10000
        var data = Data(count: totalSize)

        func writeU32(_ off: UInt64, _ val: UInt32) {
            var le = val.littleEndian
            withUnsafeBytes(of: &le) { data.replaceSubrange(Int(off)..<Int(off + 4), with: $0) }
        }
        func writeU64(_ off: UInt64, _ val: UInt64) {
            var le = val.littleEndian
            withUnsafeBytes(of: &le) { data.replaceSubrange(Int(off)..<Int(off + 8), with: $0) }
        }
        func writeCStr(_ off: UInt64, _ s: String) {
            let bytes = Array(s.utf8) + [0]
            data.replaceSubrange(Int(off)..<Int(off + UInt64(bytes.count)), with: bytes)
        }
        func writeFixedName(_ off: UInt64, _ s: String) {
            let bytes = Array(s.utf8.prefix(16))
            data.replaceSubrange(Int(off)..<Int(off + UInt64(bytes.count)), with: bytes)
        }

        // Top-level MH_FILESET header: 1 LC_SEGMENT_64 (__PRELINK_TEXT) + 2 LC_FILESET_ENTRY
        let kernelHeaderOff: UInt64 = 0x1000
        let sandboxHeaderOff: UInt64 = 0x2000
        let kernelExecSize: UInt64 = 0x4000
        // Leave `kernelZeroRunWords` zeros starting at `zeroRunOffset` (marker before/after).
        for off in stride(from: kernelExecFileOff, to: zeroRunOffset, by: 4) {
            writeU32(off, 0xD503_201F) // nop
        }
        let runEnd = min(kernelExecFileOff + kernelExecSize, zeroRunOffset + UInt64(kernelZeroRunWords * 4))
        for off in stride(from: runEnd, to: kernelExecFileOff + kernelExecSize, by: 4) {
            writeU32(off, 0xD503_201F)
        }

        let segCmdSize: UInt32 = 72
        let kEntryCmdSize: UInt32 = 48
        let sEntryCmdSize: UInt32 = 64
        writeU32(0, 0xFEED_FACF)
        writeU32(12, 0xC) // MH_FILESET
        writeU32(16, 4)
        writeU32(20, segCmdSize * 2 + kEntryCmdSize + sEntryCmdSize)

        // Outer LC_SEGMENT_64 #1: __TEXT (non-executable headers + strings, 0x0000..<0x8000)
        let segOff: UInt64 = 32
        writeU32(segOff, 0x19)
        writeU32(segOff + 4, segCmdSize)
        writeFixedName(segOff + 8, "__TEXT")
        writeU64(segOff + 24, baseVA)
        writeU64(segOff + 32, kernelExecFileOff)
        writeU64(segOff + 40, 0)
        writeU64(segOff + 48, kernelExecFileOff)
        writeU32(segOff + 56, 1) // VM_PROT_READ
        writeU32(segOff + 60, 1)

        // Outer LC_SEGMENT_64 #2: __TEXT_EXEC (executable kernel + sandbox, 0x8000..<0x10000)
        let execSegOff = segOff + UInt64(segCmdSize)
        let execSpanSize = UInt64(totalSize) - kernelExecFileOff
        writeU32(execSegOff, 0x19)
        writeU32(execSegOff + 4, segCmdSize)
        writeFixedName(execSegOff + 8, "__TEXT_EXEC")
        writeU64(execSegOff + 24, baseVA + kernelExecFileOff)
        writeU64(execSegOff + 32, execSpanSize)
        writeU64(execSegOff + 40, kernelExecFileOff)
        writeU64(execSegOff + 48, execSpanSize)
        writeU32(execSegOff + 56, 5) // VM_PROT_READ | VM_PROT_EXECUTE
        writeU32(execSegOff + 60, 5)

        // LC_FILESET_ENTRY for com.apple.kernel
        let kOff = execSegOff + UInt64(segCmdSize)
        writeU32(kOff, 0x8000_0035)
        writeU32(kOff + 4, kEntryCmdSize)
        writeU64(kOff + 8, baseVA + kernelHeaderOff)
        writeU64(kOff + 16, kernelHeaderOff)
        writeU32(kOff + 24, 28)
        writeCStr(kOff + 28, "com.apple.kernel")

        // LC_FILESET_ENTRY for com.apple.security.sandbox
        let sOff = kOff + UInt64(kEntryCmdSize)
        writeU32(sOff, 0x8000_0035)
        writeU32(sOff + 4, sEntryCmdSize)
        writeU64(sOff + 8, baseVA + sandboxHeaderOff)
        writeU64(sOff + 16, sandboxHeaderOff)
        writeU32(sOff + 24, 28)
        writeCStr(sOff + 28, "com.apple.security.sandbox")

        // Inner com.apple.kernel header with __TEXT_EXEC / __text
        writeU32(kernelHeaderOff, 0xFEED_FACF)
        writeU32(kernelHeaderOff + 16, 1)
        writeU32(kernelHeaderOff + 20, 72 + 80)
        let ksOff = kernelHeaderOff + 32
        writeU32(ksOff, 0x19)
        writeU32(ksOff + 4, 72 + 80)
        writeFixedName(ksOff + 8, "__TEXT_EXEC")
        writeU64(ksOff + 24, baseVA + kernelExecFileOff)
        writeU64(ksOff + 32, kernelExecSize)
        writeU64(ksOff + 40, kernelExecFileOff)
        writeU64(ksOff + 48, kernelExecSize)
        writeU32(ksOff + 56, 5) // VM_PROT_READ | VM_PROT_EXECUTE
        writeU32(ksOff + 60, 5)
        writeU32(ksOff + 64, 1) // nsects
        let ksect = ksOff + 72
        writeFixedName(ksect, "__text")
        writeFixedName(ksect + 16, "__TEXT_EXEC")
        writeU64(ksect + 32, baseVA + kernelExecFileOff)
        writeU64(ksect + 40, kernelExecSize)
        writeU32(ksect + 48, UInt32(kernelExecFileOff))

        // Inner com.apple.security.sandbox header with __TEXT_EXEC
        writeU32(sandboxHeaderOff, 0xFEED_FACF)
        writeU32(sandboxHeaderOff + 16, 1)
        writeU32(sandboxHeaderOff + 20, 72)
        let ssOff = sandboxHeaderOff + 32
        writeU32(ssOff, 0x19)
        writeU32(ssOff + 4, 72)
        writeFixedName(ssOff + 8, "__TEXT_EXEC")
        writeU64(ssOff + 24, baseVA + sandboxExecFileOff)
        writeU64(ssOff + 32, sandboxExecSize)
        writeU64(ssOff + 40, sandboxExecFileOff)
        writeU64(ssOff + 48, sandboxExecSize)
        writeU32(ssOff + 56, 5) // VM_PROT_READ | VM_PROT_EXECUTE
        writeU32(ssOff + 60, 5)

        // Strings in non-executable __PRELINK_TEXT area
        let failStrOff = textFileOff + 0x100
        let fallbackStrOff = textFileOff + 0x200
        if !omitFailureString {
            writeCStr(failStrOff, "failed to assign builtin profile")
        }
        if duplicateFailureString {
            writeCStr(failStrOff + 0x40, "failed to assign builtin profile")
        }
        if !omitFallbackString {
            writeCStr(fallbackStrOff, "temporary-sandbox")
        }
        if duplicateFallbackString {
            writeCStr(fallbackStrOff + 0x40, "temporary-sandbox")
        }

        // Sandbox helper stubs
        writeU32(lookupFnOffset, ARM64.pacibsp)
        writeU32(lookupFnOffset + 4, 0xD65F_0FFF)
        writeU32(instantiateFnOffset, ARM64.pacibsp)
        writeU32(instantiateFnOffset + 4, 0xD65F_0FFF)
        writeU32(releaseFnOffset, ARM64.pacibsp)
        writeU32(releaseFnOffset + 4, 0xD65F_0FFF)

        // Exact lookup stanza matching 22H390 Sandbox.kext (0x2f8e140..0x2f8e1b8)
        let movEinvalOff: UInt64 = 0xC0B0
        let failXrefOff: UInt64 = 0xC0B4
        writeU32(0xC040, 0xF940_0ED8) // ldr x24, [x22, #0x18]
        writeU32(lookupCallSiteOffset, expectedStockBLWord)
        let cbzWord = corruptCBZX0
            ? 0xB500_0340 // cbnz instead of cbz
            : ARM64.encodeCompareBranch(like: 0xB400_0000, at: baseVA + 0xC048, target: baseVA + movEinvalOff)!
        writeU32(0xC048, cbzWord)
        writeU32(0xC04C, 0xAA00_03F7) // mov x23, x0
        writeU32(0xC050, 0x9100_83E0) // add x0, sp, #0x20
        writeU32(0xC054, 0xAA17_03E1) // mov x1, x23
        writeU32(0xC058, 0xAA18_03E2) // mov x2, x24
        writeU32(0xC05C, ARM64.encodeDirectBranch(link: true, instructionOffset: baseVA + 0xC05C, target: baseVA + instantiateFnOffset)!)
        writeU32(0xC060, 0xAA00_03F8) // mov x24, x0
        writeU32(0xC064, 0xAA17_03E0) // mov x0, x23
        writeU32(0xC068, ARM64.encodeDirectBranch(link: true, instructionOffset: baseVA + 0xC068, target: baseVA + releaseFnOffset)!)
        writeU32(0xC06C, ARM64.encodeCompareBranch(like: 0x3500_0018, at: baseVA + 0xC06C, target: baseVA + failXrefOff)!)

        writeU32(movEinvalOff, 0x5280_02D8) // mov w24, #22
        let failVA = baseVA + failStrOff
        writeU32(failXrefOff, ARM64.encodeADRP(register: 8, instructionOffset: baseVA + failXrefOff, target: failVA)!)
        writeU32(failXrefOff + 4, ARM64.encodeAddImmediate(destination: 8, source: 8, immediate: UInt32(failVA & 0xFFF))!)

        return BinaryImage(data: data)
    }
}
