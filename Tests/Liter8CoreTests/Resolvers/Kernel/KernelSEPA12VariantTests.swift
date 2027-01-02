import Foundation
import XCTest
@testable import Liter8Core

/// Re-encoded xnu-11417 / A12 SEP shapes, one word at a time.
///
/// These are deliberately independent copies of the resolver's patterns: a
/// resolver that changed a word has to match this test's copy too.
private enum SEPSyntheticShape {
    // MARK: - Ordinary anchors

    /// The AKS SEP endpoint-open call: BLRAA X9,X17; LDRH; TBNZ #3; LDR X0;
    /// CBZ X0; BL; LDRH; ORR W9,W8,#8.
    static let aksStartCall: ([UInt32], [UInt32]) = (
        [0xD73F_0931, 0x7941_E268, 0x3718_0008, 0xF940_6E60, 0xB400_0000, 0x9400_0000, 0x7941_E268, 0x321D_0109],
        [0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFF8_001F, 0xFFFF_FFFF, 0xFF00_001F, 0xFC00_0000, 0xFFFF_FFFF, 0xFFFF_FFFF]
    )

    /// The AKS external method's 0x190-frame prologue, fully pinned.
    static let externalMethod: ([UInt32], [UInt32]) = (
        [
            0xD503_237F, 0xD106_43FF, 0xA913_6FFC, 0xA914_67FA, 0xA915_5FF8, 0xA916_57F6,
            0xA917_4FF4, 0xA918_7BFD, 0x9106_03FD, 0xAA02_03F5, 0xAA01_03F4, 0xAA00_03F6,
        ],
        Array(repeating: 0xFFFF_FFFF, count: 12)
    )

    /// The IOLog call sequence inside that same external method.
    static let externalMethodLog: ([UInt32], [UInt32]) = (
        [0x9400_0000, 0xB940_0328, 0x721C_791F, 0x5400_0000, 0x9400_0000, 0x9340_7C03, 0xAA15_03E8, 0x9340_7D04],
        [0xFC00_0000, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFF00_001F, 0xFC00_0000, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF]
    )

    static let sepPanicCheck: ([UInt32], [UInt32]) = (
        [
            0xD503_237F, 0xA9BE_4FF4, 0xA901_7BFD, 0x9100_43FD, 0xAA00_03F3, 0xF940_8400,
            0xB400_0000, 0x9400_0000, 0x3500_0000, 0xA941_7BFD, 0xA8C2_4FF4, 0xD65F_0FFF,
        ],
        [
            0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF,
            0xFF00_001F, 0xFC00_0000, 0xFF00_001F, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF,
        ]
    )

    /// CBZ X0; LDRB W8,[X19,#0xc8]; CMP W8,#1; B.NE; MOV X0,X19; MOV W1,#15000;
    /// BL; BL; LDRB W8,[X19,#0xa52]. Word 0 carries the real `cbz x0,0x23a9050`
    /// displacement so the mask, not the pinned immediate, is what matches.
    static let setPowerA: ([UInt32], [UInt32]) = (
        [0xB400_19C0, 0x3943_2268, 0x7100_051F, 0x5400_0001, 0xAA13_03E0, 0x5287_5301, 0x9400_0000, 0x9400_0000, 0x3969_4A68],
        [0xFF00_001F, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFF00_001F, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFC00_0000, 0xFC00_0000, 0xFFFF_FFFF]
    )

    /// CBZ X0; MOV X0,X20; MOV W1,#15000; BL; BL; LDRB W8,[X20,#0x210];
    /// TBNZ W8,#0. Word 0 is the real `cbz x0,0x23a8334` encoding.
    static let notifyActive: ([UInt32], [UInt32]) = (
        [0xB400_1320, 0xAA14_03E0, 0x5287_5301, 0x9400_0000, 0x9400_0000, 0x3948_4288, 0x3700_0008],
        [0xFF00_001F, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFC00_0000, 0xFC00_0000, 0xFFFF_FFFF, 0xFFF8_001F]
    )

    /// CBZ X0; MOV X0,X19; MOV W1,#15000; BL; CBZ X0; MOV X0,X19;
    /// MOV W1,#1; BL.
    static let setPowerB: ([UInt32], [UInt32]) = (
        [0xB400_0000, 0xAA13_03E0, 0x5287_5301, 0x9400_0000, 0xB400_0000, 0xAA13_03E0, 0x5280_0021, 0x9400_0000],
        [0xFF00_001F, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFC00_0000, 0xFF00_001F, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFC00_0000]
    )

    // MARK: - The two recorded-absent 27 bodies

    static let didTimeout: ([UInt32], [UInt32]) = (
        [0xD503_237F, 0xD100_C3FF, 0xA901_4FF4, 0xA902_7BFD, 0x9100_83FD, 0xAA00_03E8, 0xB84D_CD09, 0x5100_1D2A],
        Array(repeating: 0xFFFF_FFFF, count: 8)
    )

    static let prngReseed: ([UInt32], [UInt32]) = (
        [0x5400_0000, 0x5280_7D00, 0x9400_0000, 0x1100_06B5, 0xAA13_03E0, 0x9400_0000, 0x3600_0000, 0xA943_7BFD],
        [0xFF00_001F, 0xFFFF_FFFF, 0xFC00_0000, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFC00_0000, 0xFFF8_001F, 0xFFFF_FFFF]
    )

    static let pagingOff = "AppleSEPManager: Received Paging off notification"
    static let reseedFailure = "failed to add entropy to kernel prng"
    static let reseedSuccess = "re-seeded prng with %u bytes"
}

/// Synthetic coverage for the xnu-11417 / A12 SEP shapes and for the two
/// recorded absences the SEP silence plan now carries.
///
/// The shapes are re-encoded here as literals instead of being read from the
/// resolver, so a resolver that changed a word would still have to match this
/// test's copy. Every case drives a resolver's `resolve(in:)` and asserts on the
/// emitted records - the shim offset arithmetic, the record count, the patch ids
/// and the instruction each NOP binds to - because pinning a pattern constant
/// cannot catch a mis-bound patch.
///
/// The executable segment's virtual address deliberately differs from its file
/// offset, and the paging-off message lives in a second, non-executable
/// segment, so a resolver that confused the two cannot pass.
final class KernelSEPA12VariantTests: XCTestCase {
    private let execFileBase: UInt64 = 0x4000
    private let execVMBase: UInt64 = 0xFFFF_FFF0_0814_8000
    private let execFileSize: UInt64 = 0x8000
    private let dataFileBase: UInt64 = 0xC000
    private let dataVMBase: UInt64 = 0xFFFF_FFF0_1000_0000
    private let dataFileSize: UInt64 = 0x2000

    // Shapes, messages and sites live in `SEPsyntheticShape` below.

    // MARK: - Synthetic image

    private func virtualAddress(_ fileOffset: UInt64) -> UInt64 {
        fileOffset >= dataFileBase
            ? dataVMBase + (fileOffset - dataFileBase)
            : execVMBase + (fileOffset - execFileBase)
    }

    /// `__TEXT_EXEC` (r-x) at `execFileBase` and `__DATA_CONST` (r--) at
    /// `dataFileBase`, with no sections: enough for every address conversion the
    /// resolvers and the absence guard use.
    private func syntheticKernel(
        words: [UInt64: UInt32] = [:],
        strings: [UInt64: String] = [:]
    ) -> BinaryImage {
        var data = Data(count: Int(dataFileBase + dataFileSize))

        func store<T: FixedWidthInteger>(_ value: T, at offset: UInt64) {
            withUnsafeBytes(of: value.littleEndian) {
                data.replaceSubrange(Int(offset)..<Int(offset) + MemoryLayout<T>.size, with: $0)
            }
        }
        func storeSegment(
            _ name: String,
            commandOffset: UInt64,
            vmAddress: UInt64,
            fileOffset: UInt64,
            fileSize: UInt64,
            protection: UInt32
        ) {
            store(UInt32(0x19), at: commandOffset)              // LC_SEGMENT_64
            store(UInt32(72), at: commandOffset + 4)            // cmdsize
            var padded = Data(name.utf8)
            padded.append(Data(count: 16 - padded.count))
            data.replaceSubrange(Int(commandOffset) + 8..<Int(commandOffset) + 24, with: padded)
            store(vmAddress, at: commandOffset + 24)
            store(fileSize, at: commandOffset + 32)             // vmsize
            store(fileOffset, at: commandOffset + 40)           // fileoff
            store(fileSize, at: commandOffset + 48)             // filesize
            store(protection, at: commandOffset + 56)           // maxprot
            store(protection, at: commandOffset + 60)           // initprot
            store(UInt32(0), at: commandOffset + 64)            // nsects
            store(UInt32(0), at: commandOffset + 68)            // flags
        }

        store(UInt32(0xFEED_FACF), at: 0)                       // MH_MAGIC_64
        store(UInt32(0x0100_000C), at: 4)                       // CPU_TYPE_ARM64
        store(UInt32(2), at: 16)                                // ncmds
        store(UInt32(144), at: 20)                              // sizeofcmds
        storeSegment(
            "__TEXT_EXEC",
            commandOffset: 32,
            vmAddress: execVMBase,
            fileOffset: execFileBase,
            fileSize: execFileSize,
            protection: 5
        )
        storeSegment(
            "__DATA_CONST",
            commandOffset: 104,
            vmAddress: dataVMBase,
            fileOffset: dataFileBase,
            fileSize: dataFileSize,
            protection: 3
        )

        for (offset, word) in words {
            store(word, at: offset)
        }
        for (offset, text) in strings {
            let bytes = Data(text.utf8)
            data.replaceSubrange(Int(offset)..<Int(offset) + bytes.count, with: bytes)
        }
        return BinaryImage(data: data)
    }

    private func place(
        _ shape: ([UInt32], [UInt32]),
        at offset: UInt64
    ) -> [UInt64: UInt32] {
        var words: [UInt64: UInt32] = [:]
        for (index, value) in shape.0.enumerated() {
            words[offset + UInt64(index * 4)] = value
        }
        return words
    }

    /// Every anchor both SEP plans need on xnu-11417, at fixed sites.
    private struct Sites {
        let startCall: UInt64 = 0x4880
        let externalMethod: UInt64 = 0x4800
        let externalMethodLog: UInt64 = 0x4900
        let panicCheck: UInt64 = 0x4980
        let setPowerA: UInt64 = 0x4A00
        let notifyActive: UInt64 = 0x4A40
        let setPowerB: UInt64 = 0x4A80
        let pagingOffFunction: UInt64 = 0x4B00
        let reseedMessageAddress: UInt64 = 0xC100
    }

    private func fullImage(
        sites: Sites = Sites(),
        strings: [UInt64: String] = [:],
        extraWords: [UInt64: UInt32] = [:]
    ) -> BinaryImage {
        var words = place(SEPSyntheticShape.aksStartCall, at: sites.startCall)
        words.merge(place(SEPSyntheticShape.externalMethod, at: sites.externalMethod)) { current, _ in current }
        words.merge(place(SEPSyntheticShape.externalMethodLog, at: sites.externalMethodLog)) { current, _ in current }
        words.merge(place(SEPSyntheticShape.sepPanicCheck, at: sites.panicCheck)) { current, _ in current }
        words.merge(place(SEPSyntheticShape.setPowerA, at: sites.setPowerA)) { current, _ in current }
        words.merge(place(SEPSyntheticShape.notifyActive, at: sites.notifyActive)) { current, _ in current }
        words.merge(place(SEPSyntheticShape.setPowerB, at: sites.setPowerB)) { current, _ in current }

        // The paging-off handler: PACIBSP, then ADRP+ADD to its diagnostic
        // literal, which is the only anchor that is not a bare word pattern.
        words[sites.pagingOffFunction] = 0xD503_237F
        if let adrp = ARM64.encodeADRP(
            register: 23,
            instructionOffset: virtualAddress(sites.pagingOffFunction + 4),
            target: virtualAddress(sites.reseedMessageAddress - 0x100)
        ) {
            words[sites.pagingOffFunction + 4] = adrp
            words[sites.pagingOffFunction + 8] = ARM64.encodeAddImmediate(
                destination: 23,
                source: 23,
                immediate: UInt32((sites.reseedMessageAddress - 0x100) & 0xFFF)
            )!
        }

        var allStrings = [sites.reseedMessageAddress - 0x100: SEPSyntheticShape.pagingOff]
        allStrings.merge(strings) { current, _ in current }
        words.merge(extraWords) { current, _ in current }
        return syntheticKernel(words: words, strings: allStrings)
    }

    private func resolveSEPRecords() throws -> [PatchRecord] {
        try KernelSEPResolver().resolve(in: fullImage())
    }

    // MARK: - AKS plan, driven end to end

    func testAKSPlanEmitsTwentyTwoRecordsOnEveryAnchorItNeeds() throws {
        let sites = Sites()
        let records = try KernelAKSResolver().resolve(in: fullImage(sites: sites))

        let shim = (0..<20).map { "kernel.aks.external-method.selector7.\($0)" }
        XCTAssertEqual(records.count, 22)
        XCTAssertEqual(
            records.map(\.id),
            ["kernel.aks.start.sep-call"] + shim + ["kernel.aks.external-method.log-call"]
        )
        // The shim starts at +4 so the authenticated entry at +0 stays intact,
        // and its 20 words end at +80.
        XCTAssertEqual(
            records.dropFirst().dropLast().map(\.offset),
            (0..<20).map { sites.externalMethod + 4 + UInt64($0 * 4) }
        )
        XCTAssertFalse(records.contains { $0.offset == sites.externalMethod })

        // The shim bodies are the plan's, in the plan's order.
        XCTAssertEqual(records[1].replacementWord, 0x7100_1C3F) // CMP W1,#7
        XCTAssertEqual(records[2].replacementWord, 0x5400_01C1) // B.NE success
        XCTAssertEqual(records[20].replacementWord, 0xD65F_0FFF) // RETAB

        // The SEP call is NOPped, and its pre-image is the A12 BLRAA.
        XCTAssertEqual(records[0].offset, sites.startCall)
        XCTAssertEqual(records[0].originalWord, 0xD73F_0931)
        XCTAssertEqual(records[0].replacementWord, ARM64.nop)

        // The log call is NOPped at its own resolved site.
        XCTAssertEqual(records[21].offset, sites.externalMethodLog)
        XCTAssertEqual(records[21].replacementWord, ARM64.nop)
    }

    /// A drifted A12 prologue resolves nothing: the 27 shape does not match and
    /// the variant is not a near-miss substitution. The error names both shapes.
    func testAKSPlanRefusesADriftedPrologueAndNamesBothShapes() throws {
        var words = place(SEPSyntheticShape.externalMethod, at: 0x4800)
        words[0x4804] = 0xD106_83FF // SUB SP,SP,#0x1a0, the 27 frame
        words.merge(place(SEPSyntheticShape.aksStartCall, at: 0x4880)) { current, _ in current }
        words.merge(place(SEPSyntheticShape.externalMethodLog, at: 0x4900)) { current, _ in current }
        let image = syntheticKernel(words: words)

        XCTAssertThrowsError(try KernelAKSResolver().resolve(in: image)) { error in
            guard case let .noCandidate(name) = error as? PatchfinderError else {
                return XCTFail("expected noCandidate, got \(error)")
            }
            XCTAssertTrue(name.contains("AKSUserClient::externalMethod"), name)
            XCTAssertTrue(name.contains("xnu-11417 / A12"), name)
        }
    }

    // MARK: - SEP silence plan, driven end to end

    func testSEPSilencePlanEmitsSevenRecordsAndNopsTheMaskedCBZ() throws {
        let records = try KernelSEPSilenceResolver().resolve(in: fullImage())

        XCTAssertEqual(records.map(\.id), [
            "kernel.sep.panic-check.result",
            "kernel.sep.panic-check.return",
            "kernel.sep.power-notification.result",
            "kernel.sep.power-notification.return",
            "kernel.sep.set-power-a",
            "kernel.sep.notify-active",
            "kernel.sep.set-power-b",
        ])

        // Both NOPs bind to the resolved gate word, and that word really is the
        // CBZ the plan means to neutralize - checked against the mask, not
        // against the constant this test just wrote.
        for (id, site) in [("kernel.sep.set-power-a", Sites().setPowerA), ("kernel.sep.notify-active", Sites().notifyActive)] {
            let record = try XCTUnwrap(records.first { $0.id == id })
            XCTAssertEqual(record.offset, site, id)
            XCTAssertEqual(record.originalWord! & 0xFF00_001F, 0xB400_0000, id)
            XCTAssertEqual(record.replacementWord, ARM64.nop, id)
        }
        XCTAssertEqual(records[4].originalWord, 0xB400_19C0)
        XCTAssertEqual(records[5].originalWord, 0xB400_1320)

        // An absent method contributes no record and is named in the stream.
        XCTAssertFalse(records.contains { $0.id.contains("did-timeout") || $0.id.contains("prng-reseed") })
        XCTAssertTrue(records.allSatisfy { $0.evidence.contains { $0.contains("absent on this build") } })
    }

    func testSEPPlanEmitsTwentyNineRecords() throws {
        let records = try resolveSEPRecords()
        XCTAssertEqual(records.count, 29)
        XCTAssertEqual(records.filter { $0.id.contains("external-method.selector7") }.count, 20)
    }

    // MARK: - Recorded absences

    private func assertInvalidPatch(_ image: BinaryImage, contains fragment: String) {
        XCTAssertThrowsError(try KernelSEPSilenceResolver().resolve(in: image)) { error in
            guard case let .invalidPatch(id, reason) = error as? PatchfinderError else {
                return XCTFail("expected invalidPatch, got \(error)")
            }
            XCTAssertEqual(id, KernelSEPSilenceResolver.name)
            XCTAssertTrue(reason.contains(fragment), reason)
            XCTAssertTrue(reason.contains("AppleSEPManager"), reason)
        }
    }

    func lookup(_ records: [PatchRecord], _ id: String) throws -> PatchRecord {
        try XCTUnwrap(records.first { $0.id == id }, id)
    }

    /// Axis (a): a build that still has the 27 `_didTimeout` body implements the
    /// method, so the member resolves and patches - the two-record stub the 27
    /// plan has always emitted - instead of being skipped as absent. This is the
    /// case that would have caught the absence list aborting every iOS 27
    /// kernelcache.
    func testThe27DidTimeoutBodyIsPatchedNotSkipped() throws {
        let site: UInt64 = 0x4C00
        let records = try KernelSEPSilenceResolver().resolve(
            in: fullImage(extraWords: place(SEPSyntheticShape.didTimeout, at: site))
        )

        XCTAssertEqual(records.count, 9)
        XCTAssertEqual(records[2].id, "kernel.sep.did-timeout.result")
        XCTAssertEqual(records[2].offset, site)
        XCTAssertEqual(records[2].originalWord, 0xD503_237F) // PACIBSP at the entry
        XCTAssertEqual(records[2].replacementWord, ARM64.movX0Zero)
        XCTAssertEqual(records[3].id, "kernel.sep.did-timeout.return")
        XCTAssertEqual(records[3].offset, site + 4)
        XCTAssertEqual(records[3].originalWord, 0xD100_C3FF) // SUB SP,SP,#0x30
        XCTAssertEqual(records[3].replacementWord, ARM64.ret)
        // The plan still patches the other entry in order, and only the reseed
        // gate - whose shape and messages are absent here - is recorded absent.
        XCTAssertEqual(records[4].id, "kernel.sep.power-notification.result")
        // Only the reseed gate is absent here, and the stream says so.
        XCTAssertFalse(records.contains { $0.id == "kernel.sep.prng-reseed" })
        XCTAssertTrue(records.allSatisfy { record in
            record.evidence.contains { $0 == "absent on this build, so not patched: AppleSEPManager PRNG reseed failure gate" }
        })
    }

    /// Axis (a) alone: the recorded reseed body is back in its recorded shape
    /// and none of its messages are present, so only the reference-shape check
    /// can see it. A present shape is patched, so the NOP lands at its offset.
    func testThe27ReseedShapeIsPatchedNotSkipped() throws {
        let site: UInt64 = 0x4C00
        let records = try KernelSEPSilenceResolver().resolve(
            in: fullImage(extraWords: place(SEPSyntheticShape.prngReseed, at: site))
        )

        XCTAssertEqual(records.count, 8)
        let reseed = try lookup(records, "kernel.sep.prng-reseed")
        XCTAssertEqual(reseed.offset, site)
        XCTAssertEqual(reseed.originalWord, 0x5400_0000) // B.EQ <target>
        XCTAssertEqual(reseed.replacementWord, ARM64.nop)
        XCTAssertFalse(records.contains { $0.id == "kernel.sep.did-timeout.result" })
    }

    /// A duplicated recorded body is not a licence to patch the first one: the
    /// shape is resolved uniquely even here, so the ambiguity surfaces instead of
    /// a patch landing on whichever copy the scan reached first.
    func testTwoRecorded27BodiesAreAmbiguousNotACandidate() {
        var words = place(SEPSyntheticShape.didTimeout, at: 0x4C00)
        words.merge(place(SEPSyntheticShape.didTimeout, at: 0x4C40)) { current, _ in current }
        XCTAssertThrowsError(try KernelSEPSilenceResolver().resolve(in: fullImage(extraWords: words))) { error in
            guard case let .ambiguousCandidate(name, offsets) = error as? PatchfinderError else {
                return XCTFail("expected ambiguousCandidate, got \(error)")
            }
            XCTAssertEqual(name, "AppleSEPManager::_didTimeout")
            XCTAssertEqual(offsets, [0x4C00, 0x4C40])
        }
    }

    /// Axis (b): the shape is gone but `_didTimeout`'s own handhold - the
    /// pre-index load form it opens with - is not.
    func testRecordedAbsenceIsRefusedWhenTheHandholdWordIsPresent() {
        assertInvalidPatch(
            fullImage(extraWords: [0x4C00: 0xB84D_CD09]),
            contains: "LDR W9,[X8,#0xdc]!"
        )
    }

    /// Axis (b): the reseed reference body is gone but a reseed message is
    /// reachable from code, so the operation is still live in some spelling.
    func testRecordedAbsenceIsRefusedWhenAReseedMessageIsReferenced() {
        let sites = Sites()
        var words: [UInt64: UInt32] = [0x4C00: 0xD503_237F]
        words[0x4C04] = ARM64.encodeADRP(
            register: 23,
            instructionOffset: virtualAddress(0x4C04),
            target: virtualAddress(0xC100)
        )!
        words[0x4C08] = ARM64.encodeAddImmediate(destination: 23, source: 23, immediate: 0x100)!
        assertInvalidPatch(
            fullImage(sites: sites, strings: [0xC100: SEPSyntheticShape.reseedFailure], extraWords: words),
            contains: "failed to add entropy to kernel prng"
        )
    }

    /// The same messages with nothing pointing at them are not a handhold: the
    /// real xnu-11417 image carries both strings and must still resolve.
    func testUnreferencedReseedMessagesAreNotAHandhold() throws {
        let records = try KernelSEPSilenceResolver().resolve(
            in: fullImage(strings: [0xC100: SEPSyntheticShape.reseedFailure, 0xC140: SEPSyntheticShape.reseedSuccess])
        )
        XCTAssertEqual(records.count, 7)
    }

    /// An absent list that names a method this resolver still patches must never
    /// silently drop that patch: it has no recorded absence body, so it is a
    /// fixture error, not an absence.
    func testAbsentListNamingAPresentMethodIsAFixtureError() throws {
        let image = fullImage()
        let layout = try MachOLayout(image: image)
        XCTAssertThrowsError(
            try KernelSEPSilenceResolver().deriveAbsences(
                ["sepPanicCheck", "AppleSEPManager::_didTimeout"],
                in: image,
                layout: layout
            )
        ) { error in
            guard case let .invalidFixture(message) = error as? PatchfinderError else {
                return XCTFail("expected invalidFixture, got \(error)")
            }
            XCTAssertTrue(message.contains("sepPanicCheck"), message)
        }
    }

    // MARK: - The primary/variant gate

    private func pinned(_ name: String, _ values: [UInt32]) -> MaskedInstructionPattern {
        MaskedInstructionPattern(
            name: name,
            values: values,
            masks: Array(repeating: 0xFFFF_FFFF, count: values.count)
        )
    }

    private func gateImage(primary: [UInt64], variant: [UInt64]) -> BinaryImage {
        var words: [UInt64: UInt32] = [:]
        for site in primary {
            words.merge(place(([0x1111_1111, 0x2222_2222, 0x3333_3333], []), at: site)) { current, _ in current }
        }
        for site in variant {
            words.merge(place(([0x4444_4444, 0x5555_5555, 0x6666_6666], []), at: site)) { current, _ in current }
        }
        return syntheticKernel(words: words)
    }

    private var primaryGate: MaskedInstructionPattern { pinned("primary 27 shape", [0x1111_1111, 0x2222_2222, 0x3333_3333]) }
    private var variantGate: MaskedInstructionPattern { pinned("measured A12 shape", [0x4444_4444, 0x5555_5555, 0x6666_6666]) }

    func testGatePrefersThePrimaryWhenBothShapesArePresent() throws {
        let image = gateImage(primary: [0x4880], variant: [0x4900])
        let offset = try uniqueMatch(
            primaryGate,
            then: [variantGate],
            in: image,
            layout: try MachOLayout(image: image)
        )
        XCTAssertEqual(offset, 0x4880)
    }

    /// An ambiguous primary stays ambiguous even though the variant would match
    /// exactly once: a second hit is never a licence to fall through.
    func testGateKeepsADuplicatedPrimaryAmbiguous() throws {
        let image = gateImage(primary: [0x4880, 0x4900], variant: [0x4980])
        XCTAssertThrowsError(
            try uniqueMatch(
                primaryGate,
                then: [variantGate],
                in: image,
                layout: try MachOLayout(image: image)
            )
        ) { error in
            guard case let .ambiguousCandidate(_, offsets) = error as? PatchfinderError else {
                return XCTFail("expected ambiguousCandidate, got \(error)")
            }
            XCTAssertEqual(offsets, [0x4880, 0x4900])
        }
    }

    func testGateNamesEveryShapeWhenAllOfThemMiss() throws {
        let image = gateImage(primary: [], variant: [])
        XCTAssertThrowsError(
            try uniqueMatch(
                primaryGate,
                then: [variantGate],
                in: image,
                layout: try MachOLayout(image: image)
            )
        ) { error in
            guard case let .noCandidate(name) = error as? PatchfinderError else {
                return XCTFail("expected noCandidate, got \(error)")
            }
            XCTAssertTrue(name.contains("primary 27 shape"), name)
            XCTAssertTrue(name.contains("measured A12 shape"), name)
        }
    }
}
