import Foundation
import XCTest
@testable import Liter8Core

/// Synthetic coverage for the xnu-11417 / A12 shapes of two kernel anchors.
///
/// These build a two-segment Mach-O instead of reading firmware, so the rule is
/// pinned without a private kernelcache. The executable segment's virtual
/// address deliberately differs from its file offset so a conflation of the two
/// cannot pass, and the data segment is non-executable so the exception-port
/// byte has to be found in a writable-looking segment rather than in code.
final class KernelXnu11417VariantTests: XCTestCase {
    private let execFileBase: UInt64 = 0x4000
    private let execVMBase: UInt64 = 0xFFFF_FFF0_0814_8000
    private let execFileSize: UInt64 = 0x4000
    private let dataFileBase: UInt64 = 0x8000
    private let dataVMBase: UInt64 = 0xFFFF_FFF0_1000_0000
    private let dataFileSize: UInt64 = 0x4000

    private func virtualAddress(_ fileOffset: UInt64) -> UInt64 {
        if fileOffset >= dataFileBase {
            return dataVMBase + (fileOffset - dataFileBase)
        }
        return execVMBase + (fileOffset - execFileBase)
    }

    /// `__TEXT_EXEC` (r-x) at `execFileBase` and `__DATA_CONST` (r--) at
    /// `dataFileBase`, with no sections: enough for every address conversion the
    /// resolvers use.
    private func syntheticKernel(
        words: [UInt64: UInt32] = [:],
        bytes: [UInt64: UInt8] = [:],
        raw: [UInt64: Data] = [:]
    ) -> BinaryImage {
        var data = Data(count: Int(dataFileBase + dataFileSize))

        func store<T: FixedWidthInteger>(_ value: T, at offset: UInt64) {
            withUnsafeBytes(of: value.littleEndian) {
                data.replaceSubrange(Int(offset)..<Int(offset) + MemoryLayout<T>.size, with: $0)
            }
        }
        func storeSegment(
            name: String,
            commandOffset: UInt64,
            vmAddress: UInt64,
            fileOffset: UInt64,
            fileSize: UInt64,
            protection: UInt32
        ) {
            store(UInt32(0x19), at: commandOffset)          // LC_SEGMENT_64
            store(UInt32(72), at: commandOffset + 4)        // cmdsize
            var padded = Data(name.utf8)
            padded.append(Data(count: 16 - padded.count))
            data.replaceSubrange(Int(commandOffset) + 8..<Int(commandOffset) + 24, with: padded)
            store(vmAddress, at: commandOffset + 24)
            store(fileSize, at: commandOffset + 32)         // vmsize
            store(fileOffset, at: commandOffset + 40)
            store(fileSize, at: commandOffset + 48)
            store(protection, at: commandOffset + 56)       // maxprot
            store(protection, at: commandOffset + 60)       // initprot
            store(UInt32(0), at: commandOffset + 64)        // nsects
            store(UInt32(0), at: commandOffset + 68)        // flags
        }

        store(UInt32(0xFEED_FACF), at: 0)
        store(UInt32(0x0100_000C), at: 4)                   // CPU_TYPE_ARM64
        store(UInt32(1), at: 16)                            // ncmds
        store(UInt32(144), at: 20)                          // sizeofcmds
        storeSegment(
            name: "__TEXT_EXEC",
            commandOffset: 32,
            vmAddress: execVMBase,
            fileOffset: execFileBase,
            fileSize: execFileSize,
            protection: 5
        )
        store(UInt32(2), at: 16)
        storeSegment(
            name: "__DATA_CONST",
            commandOffset: 104,
            vmAddress: dataVMBase,
            fileOffset: dataFileBase,
            fileSize: dataFileSize,
            protection: 1
        )

        for (offset, word) in words {
            store(word, at: offset)
        }
        for (offset, byte) in bytes {
            data.replaceSubrange(Int(offset)..<Int(offset) + 1, with: Data([byte]))
        }
        for (offset, payload) in raw {
            data.replaceSubrange(Int(offset)..<Int(offset) + payload.count, with: payload)
        }
        return BinaryImage(data: data)
    }

    private func encode(
        _ value: UInt32?,
        at offset: UInt64,
        into words: inout [UInt64: UInt32],
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        guard let value else {
            XCTFail("instruction encoding failed at \(offset.hex)", file: file, line: line)
            return
        }
        words[offset] = value
    }

    private func branch(from: UInt64, to: UInt64, link: Bool = false) -> UInt32? {
        ARM64.encodeDirectBranch(
            link: link,
            instructionOffset: virtualAddress(from),
            target: virtualAddress(to)
        )
    }

    /// CBZ Wt with a virtual-address relative displacement, encoded by hand:
    /// the repo has no public encoder for the compare-branch form.
    private func compareBranchZero(from: UInt64, to: UInt64, register: UInt32, wide: Bool = false) -> UInt32? {
        return compareBranch(from: from, to: to, register: register, wide: wide, zero: true)
    }

    private func compareBranch(from: UInt64, to: UInt64, register: UInt32, wide: Bool, zero: Bool) -> UInt32? {
        let delta = Int64(bitPattern: virtualAddress(to)) - Int64(bitPattern: virtualAddress(from))
        guard delta.isMultiple(of: 4) else { return nil }
        let words = delta / 4
        guard words >= -(1 << 18), words < (1 << 18) else { return nil }
        // CWZ/CBNZ: bit 31 selects width, bit 24 selects the sense.
        var instruction: UInt32 = 0x3400_0000
        if wide { instruction |= 0x8000_0000 }
        if !zero { instruction |= 0x0100_0000 }
        instruction |= (UInt32(truncatingIfNeeded: words) & 0x7_FFFF) << 5
        return instruction | register
    }

    /// `B.cond` with a virtual-address relative displacement; condition 1 is NE.
    private func conditionalBranch(from: UInt64, to: UInt64, condition: UInt32 = 1) -> UInt32? {
        let delta = Int64(bitPattern: virtualAddress(to)) - Int64(bitPattern: virtualAddress(from))
        guard delta.isMultiple(of: 4) else { return nil }
        let words = delta / 4
        guard words >= -(1 << 18), words < (1 << 18) else { return nil }
        return 0x5400_0000
            | ((UInt32(truncatingIfNeeded: words) & 0x7_FFFF) << 5)
            | condition
    }

    // MARK: - spawn_validate_persona: the release tail owns the accept result

    /// The iOS 18 / A12 layout measured at 0x13110e0 on 22H390: the accepted
    /// path is not the word after the second CBZ, it is the release tail's
    /// `mov w0,#0` followed by a branch to the deny block's own epilogue.
    private func personaImage(
        acceptRegister: UInt32 = 0,
        mutateAccept: ((inout [UInt64: UInt32]) -> Void)? = nil,
        secondCopy: Bool = false
    ) -> BinaryImage {
        var words: [UInt64: UInt32] = [:]

        func guardPair(at base: UInt64, deny: UInt64, accept: UInt64) {
            words[base] = 0xB940_1AA8                      // ldr w8,[x21,#0x18]
            encode(compareBranchZero(from: base + 4, to: base + 0x100, register: 8), at: base + 4, into: &words)
            words[base + 8] = 0xB940_0A88                  // ldr w8,[x20,#0x8]
            encode(compareBranchZero(from: base + 12, to: deny, register: 8), at: base + 12, into: &words)
            words[base + 16] = 0xB940_0E88                 // ldr w8,[x20,#0xc]
            encode(compareBranchZero(from: base + 20, to: deny, register: 8), at: base + 20, into: &words)

            words[deny] = 0x5280_0020                      // mov w0,#1
            words[deny + 4] = 0xA942_7BFD                  // ldp x29,x30,[sp,#0x20]
            words[deny + 8] = 0xD65F_0FFF                  // retab
            words[accept] = 0x5280_0000 | acceptRegister   // mov wN,#0
            encode(branch(from: accept + 4, to: deny + 4), at: accept + 4, into: &words)
        }

        guardPair(at: execFileBase + 0x100, deny: execFileBase + 0x140, accept: execFileBase + 0x130)
        if secondCopy {
            // A second complete copy: same six-instruction pair, its own deny
            // block and its own accepted result.
            guardPair(at: execFileBase + 0x300, deny: execFileBase + 0x340, accept: execFileBase + 0x330)
        }
        mutateAccept?(&words)
        return syntheticKernel(words: words)
    }

    func testPersonaGuardsResolveFromTheReleaseTailShape() throws {
        let image = personaImage()
        let records = try KernelBootPolicyResolver(includeRestoreMode: false).resolve(in: image)

        XCTAssertEqual(records.map(\.id), ["kernel.persona.uid-zero", "kernel.persona.gid-zero"])
        XCTAssertEqual(records.map(\.offset), [execFileBase + 0x10C, execFileBase + 0x114])
        // The patched words are the two CBZ instructions, not the loads.
        let uidBranch = try XCTUnwrap(
            compareBranchZero(from: execFileBase + 0x10C, to: execFileBase + 0x140, register: 8)
        )
        let gidBranch = try XCTUnwrap(
            compareBranchZero(from: execFileBase + 0x114, to: execFileBase + 0x140, register: 8)
        )
        XCTAssertEqual(records.compactMap(\.originalWord), [uidBranch, gidBranch])
        XCTAssertEqual(records.map(\.replacementWord), [ARM64.nop, ARM64.nop])
        XCTAssertTrue(records[0].evidence.contains { $0.contains("branches to the deny block epilogue") })
    }

    /// The accepted result must land in the same register the deny block
    /// writes; `mov w1,#0` is a different decision and must not be patched.
    func testPersonaGuardsRejectAnAcceptResultInAnotherRegister() throws {
        let image = personaImage(acceptRegister: 1)
        XCTAssertThrowsError(
            try KernelBootPolicyResolver(includeRestoreMode: false).resolve(in: image)
        ) { error in
            XCTAssertEqual(
                error as? PatchfinderError,
                .noCandidate("spawn_validate_persona sibling guards")
            )
        }
    }

    /// The accept must reach the deny block's own epilogue. A branch anywhere
    /// else is not a shared exit and must not be treated as the accepted path.
    func testPersonaGuardsRejectAnAcceptBranchToADifferentBlock() throws {
        let image = personaImage { words in
            let accept = self.execFileBase + 0x130
            words[accept + 4] = ARM64.encodeDirectBranch(
                link: false,
                instructionOffset: self.virtualAddress(accept + 4),
                target: self.virtualAddress(self.execFileBase + 0x3F0)
            )
            words[self.execFileBase + 0x3F0] = 0xD65F_0FFF
        }
        XCTAssertThrowsError(
            try KernelBootPolicyResolver(includeRestoreMode: false).resolve(in: image)
        ) { error in
            XCTAssertEqual(
                error as? PatchfinderError,
                .noCandidate("spawn_validate_persona sibling guards")
            )
        }
    }

    /// A call into the epilogue is not a shared exit. Only a plain `B` may be
    /// the accept-tail branch; a `BL` there is some other call and must not be
    /// read as the accepted path.
    func testPersonaGuardsRejectAnAcceptTailThatCallsInsteadOfBranches() throws {
        let image = personaImage { words in
            let accept = self.execFileBase + 0x130
            words[accept + 4] = ARM64.encodeDirectBranch(
                link: true,
                instructionOffset: self.virtualAddress(accept + 4),
                target: self.virtualAddress(self.execFileBase + 0x144)
            )
        }
        XCTAssertThrowsError(
            try KernelBootPolicyResolver(includeRestoreMode: false).resolve(in: image)
        ) { error in
            XCTAssertEqual(
                error as? PatchfinderError,
                .noCandidate("spawn_validate_persona sibling guards")
            )
        }
    }

    func testPersonaGuardsRejectTwoMatchingPairs() throws {
        let image = personaImage(secondCopy: true)
        XCTAssertThrowsError(
            try KernelBootPolicyResolver(includeRestoreMode: false).resolve(in: image)
        ) { error in
            guard case .ambiguousCandidate(let name, let offsets) = (error as? PatchfinderError) ?? .invalidFixture("") else {
                return XCTFail("expected an ambiguous candidate, got \(error)")
            }
            XCTAssertEqual(name, "spawn_validate_persona sibling guards")
            // Two matching pairs contribute their two branch sites each.
            XCTAssertEqual(offsets.count, 4)
        }
    }

    // MARK: - exception-port: the xnu-11417 boot-arg tunable

    /// `TUNABLE(bool, thid_should_crash, "thid_should_crash", true)` plus the
    /// one function that decides with it:
    ///     ldrb w8,[tunable]; cmp w8,#1; b.ne skip ; ... ; eor w0,w8,#1
    private func tunableImage(
        storageValue: UInt8 = 1,
        readerCount: Int = 1,
        invert: Bool = true
    ) -> BinaryImage {
        let nameFileOffset = dataFileBase + 0x100
        let specFileOffset = dataFileBase + 0x200
        let storageFileOffset = dataFileBase + 0x300

        var bytes: [UInt64: UInt8] = [storageFileOffset: storageValue]
        var raw: [UInt64: Data] = [
            nameFileOffset: Data(KernelExceptionPortResolver.tunableName.utf8) + Data([0]),
        ]
        var spec = Data(count: 0x18)
        func store<T: FixedWidthInteger>(_ value: T, at offset: Int) {
            withUnsafeBytes(of: value.littleEndian) {
                spec.replaceSubrange(offset..<offset + MemoryLayout<T>.size, with: $0)
            }
        }
        // Startup data stores these pointers unslid, so the low 32 bits are the
        // referenced object's file offset.
        store(UInt64(nameFileOffset), at: 0)
        store(UInt64(storageFileOffset), at: 8)
        store(UInt32(1), at: 0x10)   // var_len
        store(UInt32(1), at: 0x14)   // var_is_bool
        raw[specFileOffset] = spec

        var words: [UInt64: UInt32] = [:]
        func reader(at base: UInt64) {
            words[base] = 0xD503_237F                                // pacibsp
            encode(
                ARM64.encodeADRP(
                    register: 23,
                    instructionOffset: virtualAddress(base + 4),
                    target: dataVMBase
                ),
                at: base + 4,
                into: &words
            )
            // adrp x23, page(data); ldrb w8,[x23,#0x300]
            words[base + 8] = 0x394C_02E8
            words[base + 12] = 0x7100_051F                           // cmp w8,#1
            encode(conditionalBranch(
                from: base + 16,
                to: execFileBase + 0x3C0
            ), at: base + 16, into: &words)                          // b.ne skip
            words[base + 20] = invert ? 0x5200_0100 : 0x5200_0120    // eor w0,w8,#1
            words[base + 24] = 0xD65F_0FFF                           // retab
        }
        reader(at: execFileBase + 0x100)
        if readerCount > 1 {
            reader(at: execFileBase + 0x200)
        }
        words[execFileBase + 0x3C0] = 0xD65F_0FFF
        bytes[dataFileBase + 0x300] = storageValue
        return syntheticKernel(words: words, bytes: bytes, raw: raw)
    }

    func testExceptionPortResolvesTheTunableThatGatesTheGuard() throws {
        let image = tunableImage()
        let records = try KernelExceptionPortResolver().resolve(in: image)

        XCTAssertEqual(records.map(\.id), ["kernel.exception-port.behavior-enforcement"])
        XCTAssertEqual(records.map(\.offset), [dataFileBase + 0x300])
        XCTAssertEqual(records.map(\.originalBytes), [Data([1])])
        XCTAssertEqual(records.map(\.replacementBytes), [Data([0])])
        // Resolution must not depend on the iOS 27 entitlement anchor.
        XCTAssertTrue(
            records[0].evidence.contains { $0.contains(KernelExceptionPortResolver.tunableName) }
        )
    }

    func testExceptionPortAcceptsAnAlreadyAppliedTunable() throws {
        let records = try KernelExceptionPortResolver().resolve(in: tunableImage(storageValue: 0))
        XCTAssertEqual(records.map(\.offset), [dataFileBase + 0x300])
        XCTAssertEqual(records.map(\.originalBytes), [Data([1])])
    }

    func testExceptionPortRejectsAnUnexpectedTunableValue() throws {
        XCTAssertThrowsError(
            try KernelExceptionPortResolver().resolve(in: tunableImage(storageValue: 2))
        ) { error in
            guard case .invalidPatch = (error as? PatchfinderError) ?? .invalidFixture("") else {
                return XCTFail("expected an invalid patch, got \(error)")
            }
        }
    }

    /// Without the inverted result the byte is not the crash decision but some
    /// unrelated switch, so it must not be cleared.
    func testExceptionPortRejectsAReaderThatDoesNotInvertTheByte() throws {
        XCTAssertThrowsError(
            try KernelExceptionPortResolver().resolve(in: tunableImage(invert: false))
        ) { error in
            guard case .noCandidate = (error as? PatchfinderError) ?? .invalidFixture("") else {
                return XCTFail("expected no candidate, got \(error)")
            }
        }
    }

    func testExceptionPortRejectsTwoReaders() throws {
        XCTAssertThrowsError(
            try KernelExceptionPortResolver().resolve(in: tunableImage(readerCount: 2))
        ) { error in
            guard case .ambiguousCandidate = (error as? PatchfinderError) ?? .invalidFixture("") else {
                return XCTFail("expected an ambiguous candidate, got \(error)")
            }
        }
    }
}
