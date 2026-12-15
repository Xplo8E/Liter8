import Foundation
import XCTest
@testable import Liter8Core

/// Coverage for the two userland shapes iOS 18.7.12 (22H390) broke, and for the
/// iOS 27 shapes the same rules must keep resolving.
///
/// - `ctkd`: the word before the method entry is the PREVIOUS function's
///   terminator, which is `RET` on 22H390 and `RETAB` on iOS 27. The `ctkd`
///   images here are synthetic, so these run everywhere.
/// - `CommCenter`: the context gate's constants moved relative to the reason
///   string, the baseband-state message became a printf template, and the
///   shared vtable slot changed. The literal rule is asserted on a synthetic
///   blob; the whole-binary cases need the 31 MB Apple binary and skip unless it
///   is present. Run those with `swift test -c release`, as each gate costs a
///   full-image ADRP+ADD or branch sweep.
final class UserlandDriftRegressionTests: XCTestCase {
    private let pacibsp: UInt32 = 0xD503_237F
    private let ret: UInt32 = 0xD65F_03C0
    private let retab: UInt32 = 0xD65F_0FFF
    private let nop: UInt32 = 0xD503_201F
    private let subSp0xC0: UInt32 = 0xD103_03FF

    // MARK: - ctkd

    func testCTKDResolvesWhenPredecessorEndsInRET() throws {
        // 22H390 shape: `ret ; pacibsp ; sub sp, sp, #0xc0`.
        let records = try CTKDResolver().resolve(in: ctkdImage(predecessor: ret))

        XCTAssertEqual(records.map(\.offset), [0x204, 0x208])
        XCTAssertEqual(records.map(\.originalWord), [pacibsp, subSp0xC0])
        XCTAssertEqual(records.map(\.replacementWord), [ARM64.movX0Zero, ARM64.ret])
    }

    func testCTKDResolvesTheSameSiteWhenPredecessorEndsInRETAB() throws {
        // iOS 27 shape. The record set must be identical: the predecessor's
        // terminator is corroboration about a different function, not identity.
        let authenticated = try CTKDResolver().resolve(in: ctkdImage(predecessor: retab))
        let plain = try CTKDResolver().resolve(in: ctkdImage(predecessor: ret))

        // Asserted literally, not only against each other: two empty record sets
        // would otherwise satisfy a pure comparison.
        XCTAssertEqual(authenticated.map(\.offset), [0x204, 0x208])
        XCTAssertEqual(authenticated.map(\.offset), plain.map(\.offset))
        XCTAssertEqual(authenticated.map(\.originalWord), plain.map(\.originalWord))
        XCTAssertEqual(authenticated.map(\.replacementWord), plain.map(\.replacementWord))
    }

    func testCTKDRejectsWhenPredecessorIsNotAReturn() throws {
        // Unchanged strictness: a word that is not a decoded return terminator
        // means the relative-method decode did not land on a function entry.
        XCTAssertThrowsError(try CTKDResolver().resolve(in: ctkdImage(predecessor: nop))) { error in
            guard case .invalidPatch(let id, _) = error as? PatchfinderError else {
                return XCTFail("expected invalidPatch, got \(error)")
            }
            XCTAssertEqual(id, "ctkd")
        }
    }

    // MARK: - CommCenter baseband-state literal

    func testBasebandStateLiteralAcceptsTheTemplatedPrefix() throws {
        // 22H390: `#I %s: can not activate ... 0`
        let image = BinaryImage(data: Data("\u{0}junk\u{0}#I %s: ".utf8)
            + Data(CommCenterDataActivationResolver.basebandStateMessage.utf8)
            + Data([0]))
        XCTAssertEqual(try CommCenterDataActivationResolver.basebandStateLiteral(in: image), 6)
    }

    func testBasebandStateLiteralAcceptsTheIOS27Prefix() throws {
        // iOS 27: `activateDataSettings: can not activate ... 0`
        let prefix = "activateDataSettings: "
        let image = BinaryImage(data: Data("\u{0}".utf8)
            + Data(prefix.utf8)
            + Data(CommCenterDataActivationResolver.basebandStateMessage.utf8)
            + Data([0]))
        XCTAssertEqual(
            try CommCenterDataActivationResolver.basebandStateLiteral(in: image), 1
        )
    }

    func testBasebandStateLiteralAcceptsAnUnprefixedLiteral() throws {
        // The body may be a whole literal on its own, with no log prefix. That
        // is the `prefixLength == 0` path, which must not be read as a fragment.
        let image = BinaryImage(data: Data("\u{0}".utf8)
            + Data(CommCenterDataActivationResolver.basebandStateMessage.utf8)
            + Data([0]))
        XCTAssertEqual(
            try CommCenterDataActivationResolver.basebandStateLiteral(in: image), 1
        )
    }

    func testBasebandStateLiteralRejectsASecondReaderOfThePhrase() throws {
        let body = CommCenterDataActivationResolver.basebandStateMessage
        let image = BinaryImage(data: Data("\u{0}#I %s: ".utf8) + Data(body.utf8) + Data([0, 0])
            + Data(body.utf8) + Data([0]))
        XCTAssertThrowsError(try CommCenterDataActivationResolver.basebandStateLiteral(in: image)) { error in
            guard case .ambiguousAnchor = error as? PatchfinderError else {
                return XCTFail("expected ambiguousAnchor, got \(error)")
            }
        }
    }

    func testBasebandStateLiteralRequiresAFullStringMatch() throws {
        // A prefix that is not a log prefix makes the match a fragment rather
        // than a literal, and the trailing-text case is not NUL-terminated at
        // the message, so neither may resolve.
        let body = CommCenterDataActivationResolver.basebandStateMessage
        let fragment = BinaryImage(data: Data("\u{0}warning ".utf8) + Data(body.utf8) + Data([0]))
        XCTAssertThrowsError(try CommCenterDataActivationResolver.basebandStateLiteral(in: fragment)) {
            guard case .missingAnchor = $0 as? PatchfinderError else {
                return XCTFail("expected missingAnchor, got \($0)")
            }
        }

        let unterminated = BinaryImage(data: Data("\u{0}#I %s: ".utf8) + Data(body.utf8) + Data(", retry".utf8))
        XCTAssertThrowsError(try CommCenterDataActivationResolver.basebandStateLiteral(in: unterminated)) {
            guard case .missingAnchor = $0 as? PatchfinderError else {
                return XCTFail("expected missingAnchor, got \($0)")
            }
        }
    }

    // MARK: - CommCenter vtable-slot prologue

    func testActivationSlotIdentifiesTheTripletByOrderNotSpacing() throws {
        // The rule fixes the ORDER of movz -> add -> ldr inside the window and
        // nothing else. One unrelated instruction in each gap is still the same
        // prologue and must yield the same slot.
        let slot: UInt32 = 0x488
        let movz = 0xD280_0000 | (slot << 5) | 17 // movz x17, #0x488
        let image = prologueImage([
            (0xE8, movz),
            (0xEC, nop), // gap between the movz and the add
            (0xF0, 0x8B11_0210), // add x16, x16, x17
            (0xF4, nop), // gap between the add and the ldr
            (0xF8, 0xF940_0208), // ldr x8, [x16]
        ])
        XCTAssertEqual(
            try CommCenterDataActivationResolver.activationSlot(before: 0xFC, in: image),
            slot
        )
    }

    func testActivationSlotRejectsATripletOutOfOrder() throws {
        // The same three instructions in the wrong order are a different
        // prologue, not this call's slot setup, and must yield nothing rather
        // than a slot of the right shape.
        let image = prologueImage([
            (0xE0, 0xF940_0208), // ldr x8, [x16]
            (0xE4, 0xD280_9811), // movz x17, #0x4c0
            (0xE8, 0x8B11_0210), // add x16, x16, x17
        ])
        XCTAssertNil(
            try CommCenterDataActivationResolver.activationSlot(before: 0xEC, in: image)
        )
    }

    // MARK: - CommCenter, whole binary (22H390)

    func testCommCenterResolvesTheIOS18Shape() throws {
        let records = try CommCenterDataActivationResolver().resolve(in: try commCenterImage())
        XCTAssertEqual(records.count, 3)

        // Outer gate: the compiler hoisted the `-3` store above the reason
        // string, so the branch sits two words earlier than on iOS 27. The
        // replacement is still an unconditional branch to the branch's own
        // target, which is the evaluation path, not the refusal block.
        let context = try XCTUnwrap(records.first { $0.id == "commcenter.data-connection.context-index" })
        XCTAssertEqual(context.offset, 0x804268)
        XCTAssertEqual(context.originalWord, 0x5400_01E1)
        XCTAssertEqual(context.replacementWord, 0x1400_000F)

        // Inner gate: unchanged shape, unchanged site relationship to its own
        // reason string.
        let activation = try XCTUnwrap(records.first { $0.id == "commcenter.data-settings.activation-status" })
        XCTAssertEqual(activation.offset, 0x631370)
        XCTAssertEqual(activation.originalWord, 0x3600_0460)
        XCTAssertEqual(activation.replacementWord, ARM64.nop)

        // Third gate: same virtual as the inner gate, whose slot is 0x488 here
        // instead of iOS 27's 0x4C0. The resolver derives it, so this assertion
        // is about the derived value reaching the record.
        let basebandState = try XCTUnwrap(
            records.first { $0.id == "commcenter.data-settings.activate-baseband-state" }
        )
        XCTAssertEqual(basebandState.offset, 0x6348B8)
        XCTAssertEqual(basebandState.originalWord, 0x3600_03A0)
        XCTAssertEqual(basebandState.replacementWord, ARM64.nop)
        XCTAssertNotEqual(basebandState.offset, activation.offset)
        XCTAssertTrue(basebandState.evidence.contains { $0.contains("0x00000488") })
    }

    func testCommCenterRejectsContextGateWithoutTheSentinelCompare() throws {
        // The `CMN W8,#2` is what proves the branch compares the unassigned
        // context sentinel. Removing it must not fall back to a looser match.
        let image = try commCenterImage(mutating: 0x804264, to: nop)
        XCTAssertThrowsError(try CommCenterDataActivationResolver().resolve(in: image)) { error in
            guard case .noCandidate(let name) = error as? PatchfinderError else {
                return XCTFail("expected noCandidate, got \(error)")
            }
            XCTAssertTrue(name.contains("context gate"), name)
        }
    }

    func testCommCenterRejectsCMNThatIsNotImmediatelyBeforeTheBranch() throws {
        // `CMN` feeds the flags and the branch consumes them, so the compare is
        // the word before the branch and no other. A `CMN W8,#2` one
        // instruction earlier is a different comparison and must not stand in.
        var data = try commCenterImage().data
        let words: [(UInt64, UInt32)] = [
            (0x804260, 0x3100_091F), // cmn w8, #2, one word too early
            (0x804264, nop), // where the real compare was
        ]
        for (offset, word) in words {
            data.replaceSubrange(
                Int(offset)..<(Int(offset) + 4),
                with: withUnsafeBytes(of: word.littleEndian, Array.init)
            )
        }

        XCTAssertThrowsError(
            try CommCenterDataActivationResolver().resolve(in: BinaryImage(data: data))
        ) { error in
            guard case .noCandidate(let name) = error as? PatchfinderError else {
                return XCTFail("expected noCandidate, got \(error)")
            }
            XCTAssertTrue(name.contains("context gate"), name)
        }
    }

    func testCommCenterRejectsGatesUsingDifferentVtableSlots() throws {
        // Gate three must dispatch the same virtual as gate two. Moving only
        // gate three's slot constant from 0x488 to iOS 27's 0x4C0 changes which
        // virtual it asks, so the record must be refused rather than emitted.
        let image = try commCenterImage(mutating: 0x634898, to: 0xD280_9811)
        XCTAssertThrowsError(try CommCenterDataActivationResolver().resolve(in: image)) { error in
            guard case .noCandidate(let name) = error as? PatchfinderError else {
                return XCTFail("expected noCandidate, got \(error)")
            }
            XCTAssertTrue(name.contains("baseband-state gate"), name)
        }
    }

    func testCommCenterDerivesTheIOS27VtableSlotFromGateTwo() throws {
        // Both gates on one slot, as iOS 27 had it, but at 22H390's offsets: the
        // expected value has to come from gate two's prologue, not from a set
        // that happens to contain 0x488.
        var data = try commCenterImage().data
        for offset in [0x63134C, 0x634898] as [UInt64] {
            data.replaceSubrange(
                Int(offset)..<(Int(offset) + 4),
                with: withUnsafeBytes(of: UInt32(0xD280_9811).littleEndian, Array.init)
            )
        }

        let records = try CommCenterDataActivationResolver().resolve(in: BinaryImage(data: data))
        let basebandState = try XCTUnwrap(
            records.first { $0.id == "commcenter.data-settings.activate-baseband-state" }
        )
        XCTAssertEqual(basebandState.offset, 0x6348B8)
        XCTAssertTrue(basebandState.evidence.contains { $0.contains("0x000004c0") })
    }

    func testCommCenterResolvesTheIOS27GateOrdering() throws {
        // Rebuild 24B5099f's ordering on measured bytes: `cmn; b.ne; movn; adrp`
        // with nothing between the store and the string, so the branch sits at
        // adrp-8 as it did on iOS 27 rather than adrp-12 as on 22H390.
        var data = try commCenterImage().data
        let words: [(UInt64, UInt32)] = [
            (0x804264, 0xD503_201F), // nop over the 22H390 compare
            (0x804268, 0x3100_091F), // cmn w8, #2
            (0x80426C, 0x5400_01C1), // b.ne #0x1008042a4, imm19 = 14 from here
            (0x804270, 0x1280_0048), // movn w8, #2
        ]
        for (offset, word) in words {
            data.replaceSubrange(
                Int(offset)..<(Int(offset) + 4),
                with: withUnsafeBytes(of: word.littleEndian, Array.init)
            )
        }

        let records = try CommCenterDataActivationResolver().resolve(in: BinaryImage(data: data))
        let context = try XCTUnwrap(
            records.first { $0.id == "commcenter.data-connection.context-index" }
        )
        XCTAssertEqual(context.offset, 0x80426C)
        XCTAssertEqual(context.originalWord, 0x5400_01C1)
        XCTAssertEqual(context.replacementWord, 0x1400_000E)
    }

    // MARK: - Fixtures

    /// Read the binary unmapped: the mutation cases rewrite words in a copy, and
    /// mutating a memory-mapped `Data` crashes rather than copying here.
    private func commCenterImage() throws -> BinaryImage {
        let url = liter8PrivateFixtureRoot(from: #filePath)
            .appendingPathComponent("offsets/userland/CommCenter-22H390")
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw XCTSkip("local 22H390 CommCenter fixture is absent")
        }
        return BinaryImage(data: try Data(contentsOf: url, options: []))
    }

    private func commCenterImage(mutating offset: UInt64, to word: UInt32) throws -> BinaryImage {
        var data = try commCenterImage().data
        data.replaceSubrange(
            Int(offset)..<(Int(offset) + 4),
            with: withUnsafeBytes(of: word.littleEndian, Array.init)
        )
        return BinaryImage(data: data)
    }

    /// A flat blob of the given words, for asserting prologue rules on bytes the
    /// operator does not need to supply.
    private func prologueImage(_ words: [(UInt64, UInt32)]) -> BinaryImage {
        var data = Data(count: 0x100)
        for (offset, word) in words {
            setWord(word, at: offset, in: &data)
        }
        return BinaryImage(data: data)
    }

    /// A thin arm64e Mach-O with the minimum `CTKDResolver` needs: one selector
    /// in `__TEXT,__objc_methname`, one chained rebase slot in
    /// `__DATA,__objc_selrefs`, one relative method entry in
    /// `__TEXT,__objc_methlist`, and an implementation that starts at `0x204`
    /// as `pacibsp; sub sp, sp, #0xc0` behind `predecessor`.
    private func ctkdImage(predecessor: UInt32) -> BinaryImage {
        let textVM: UInt64 = 0x1_0000_0000
        let textSize: UInt64 = 0x400
        let dataVM: UInt64 = 0x1_0080_0000
        let codeOffset: UInt64 = 0x200
        let nameOffset: UInt64 = 0x220
        let methodListOffset: UInt64 = 0x280
        let methodListSize: UInt64 = 0x40
        let selector = "serverAttributesOfKey:error:"

        var data = Data(count: Int(textSize) + 8)
        data.replaceSubrange(0..<4, with: withUnsafeBytes(of: UInt32(0xFEED_FACF).littleEndian, Array.init))
        data.replaceSubrange(16..<20, with: withUnsafeBytes(of: UInt32(2).littleEndian, Array.init))

        var commands = segmentCommand(
            name: "__TEXT",
            vmaddr: textVM,
            vmsize: textSize,
            fileoff: 0,
            filesize: textSize,
            protection: 5,
            sections: [
                Section(name: "__objc_methname", address: textVM + nameOffset,
                        size: UInt64(selector.utf8.count + 1), offset: nameOffset),
                Section(name: "__objc_methlist", address: textVM + methodListOffset,
                        size: methodListSize, offset: methodListOffset),
            ]
        )
        commands.append(segmentCommand(
            name: "__DATA",
            vmaddr: dataVM,
            vmsize: 8,
            fileoff: textSize,
            filesize: 8,
            protection: 3,
            sections: [Section(name: "__objc_selrefs", address: dataVM, size: 8, offset: textSize)]
        ))
        data.replaceSubrange(32..<(32 + commands.count), with: commands)

        setWord(predecessor, at: codeOffset, in: &data)
        setWord(pacibsp, at: codeOffset + 4, in: &data)
        setWord(subSp0xC0, at: codeOffset + 8, in: &data)

        let nameBytes = Data(selector.utf8)
        data.replaceSubrange(Int(nameOffset)..<(Int(nameOffset) + nameBytes.count), with: nameBytes)

        // Relative method entry: selector delta from the name field, then the
        // implementation delta from the implementation field at entry+8.
        let nameFieldAddress = textVM + methodListOffset
        let implementationFieldAddress = textVM + methodListOffset + 8
        let implementationAddress = textVM + codeOffset + 4
        setWord(
            UInt32(bitPattern: Int32(truncatingIfNeeded: Int64(dataVM) - Int64(nameFieldAddress))),
            at: methodListOffset,
            in: &data
        )
        setWord(
            UInt32(bitPattern: Int32(
                truncatingIfNeeded: Int64(implementationAddress) - Int64(implementationFieldAddress)
            )),
            at: methodListOffset + 8,
            in: &data
        )

        // Selector reference: an unauthenticated chained rebase whose target is
        // the selector string, encoded relative to the image base.
        setWord(UInt32(nameOffset), at: textSize, in: &data)
        setWord(0, at: textSize + 4, in: &data)

        return BinaryImage(data: data)
    }

    private struct Section {
        let name: String
        let address: UInt64
        let size: UInt64
        let offset: UInt64
    }

    private func segmentCommand(
        name: String,
        vmaddr: UInt64,
        vmsize: UInt64,
        fileoff: UInt64,
        filesize: UInt64,
        protection: UInt32,
        sections: [Section]
    ) -> Data {
        var command = Data()
        func u32(_ value: UInt32) {
            command.append(contentsOf: withUnsafeBytes(of: value.littleEndian, Array.init))
        }
        func u64(_ value: UInt64) {
            command.append(contentsOf: withUnsafeBytes(of: value.littleEndian, Array.init))
        }
        func fixed(_ value: String) -> Data {
            var bytes = Data(value.utf8)
            bytes.append(Data(count: max(0, 16 - bytes.count)))
            return bytes
        }

        u32(0x19)
        u32(UInt32(72 + sections.count * 80))
        command.append(fixed(name))
        u64(vmaddr)
        u64(vmsize)
        u64(fileoff)
        u64(filesize)
        u32(protection) // maxprot
        u32(protection) // initprot
        u32(UInt32(sections.count))
        u32(0) // flags
        for section in sections {
            command.append(fixed(section.name))
            command.append(fixed(name))
            u64(section.address)
            u64(section.size)
            u32(UInt32(section.offset))
            u32(0) // align
            u32(0) // reloff
            u32(0) // nreloc
            u32(0) // flags
            u32(0)
            u32(0)
            u32(0)
        }
        return command
    }

    private func setWord(_ value: UInt32, at offset: UInt64, in data: inout Data) {
        data.replaceSubrange(
            Int(offset)..<(Int(offset) + 4),
            with: withUnsafeBytes(of: value.littleEndian, Array.init)
        )
    }
}
