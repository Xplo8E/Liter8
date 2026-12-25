import Foundation
import XCTest
@testable import Liter8Core

/// Synthetic coverage for the xnu-11417 / 22H390 AppleCredentialManager family.
///
/// The family records twenty-five methods and records `updateAnalytics` absent,
/// so these pin two things a private kernelcache normally answers: the record
/// count the family produces (50, not 52) and the rule that an absence is
/// proved against the image instead of being taken from a shorter table.
///
/// No firmware is read. An exact-build fixture still has to confirm the real
/// kernelcache, and no part of this build has been restored or booted.
final class KernelCredentialManagerVariantTests: XCTestCase {
    private let family = KernelCredentialManagerSignatures.release22H390V1
    private let textFileOffset: UInt64 = 0x4000
    private let textByteCount: UInt64 = 0x4000
    /// Distance between planted entries. Wider than the longest recorded shape
    /// (32 words) so no shape is truncated by the next one.
    private let stride: UInt64 = 0x100

    /// One executable `__TEXT_EXEC` segment at `textFileOffset`, plus the
    /// fingerprint after it so `detect` sees the xnu-11417 kernel and resolvers
    /// see only the planted shapes inside the executable range.
    private func kernel(
        words: [UInt64: UInt32] = [:],
        strings: [String] = [],
        fingerprint: String? = nil
    ) -> BinaryImage {
        var data = Data(count: Int(textFileOffset + textByteCount))

        func store<T: FixedWidthInteger>(_ value: T, at offset: UInt64) {
            withUnsafeBytes(of: value.littleEndian) {
                data.replaceSubrange(Int(offset)..<Int(offset) + MemoryLayout<T>.size, with: $0)
            }
        }

        store(UInt32(0xFEED_FACF), at: 0)
        store(UInt32(0x0100_000C), at: 4)          // CPU_TYPE_ARM64
        store(UInt32(1), at: 16)                    // ncmds
        store(UInt32(72), at: 20)                   // sizeofcmds
        store(UInt32(0x19), at: 32)                 // LC_SEGMENT_64
        store(UInt32(72), at: 36)
        var name = Data("__TEXT_EXEC".utf8)
        name.append(Data(count: 16 - name.count))
        data.replaceSubrange(40..<56, with: name)
        store(UInt64(0xFFFF_FFF0_0814_8000), at: 56) // vmaddr
        store(textByteCount, at: 64)                 // vmsize
        store(textFileOffset, at: 72)                // fileoff
        store(textByteCount, at: 80)                 // filesize
        store(UInt32(5), at: 88)                     // maxprot  r-x
        store(UInt32(5), at: 92)                     // initprot r-x
        store(UInt32(0), at: 96)                     // nsects
        store(UInt32(0), at: 100)                    // flags

        for (offset, word) in words {
            store(word, at: offset)
        }
        // Planted outside the executable range, so a name can be present without
        // any instruction shape changing.
        for string in strings {
            data.append(Data(string.utf8))
            data.append(0)
        }
        // Detection scans the whole image; resolvers scan only __TEXT_EXEC.
        if let fingerprint {
            data.append(Data(fingerprint.utf8))
            data.append(0)
        }
        return BinaryImage(data: data)
    }

    /// Plant the family's recorded shapes in recorded order, `stride` apart.
    ///
    /// `omitting` drops a method so a partial image can be offered, and `extra`
    /// plants the recorded iOS 27 body of a method the family calls absent.
    private func plantedImage(
        omitting: Set<String> = [],
        extra: [String] = [],
        strings: [String] = [],
        fingerprint: String? = KernelResolverProfileRegistry.profiles
            .first { $0.covers(build: "22H390") }?.embeddedFingerprint
    ) -> (image: BinaryImage, entries: [String: UInt64]) {
        var words: [UInt64: UInt32] = [:]
        var entries: [String: UInt64] = [:]
        var cursor = textFileOffset + 0x100

        func plant(_ recorded: [UInt32]) {
            for (index, word) in recorded.enumerated() {
                words[cursor + UInt64(index * 4)] = word
            }
            cursor += stride
        }

        for descriptor in family.functions where !omitting.contains(descriptor.name) {
            entries[descriptor.name] = cursor
            plant(descriptor.pattern.values)
        }
        for name in extra {
            if let reference = KernelCredentialManagerSignatures.referenceShape(of: name) {
                plant(reference.pattern.values)
            }
        }
        return (kernel(words: words, strings: strings, fingerprint: fingerprint), entries)
    }

    func testTheFamilyIsSelectedByTheXnu11417FingerprintOnly() throws {
        let image = plantedImage().image
        let profile = try XCTUnwrap(KernelResolverProfileRegistry.detect(in: image))
        XCTAssertEqual(profile.id, "ios18_7_12-22H390-d331")

        let selected = try XCTUnwrap(profile.variants(for: KernelCredentialManagerResolver.name))
        XCTAssertEqual(selected.signature, family.id)
        XCTAssertEqual(selected.payload, "acm-return-success-v1")
        XCTAssertEqual(selected.support, .supported)

        // A near miss is a different kernel and must inherit nothing.
        for nearMiss in [
            "xnu-11417.140.69.706.66~2/RELEASE_ARM64_T8020",
            "xnu-11417.140.69.706.67~1/RELEASE_ARM64_T8020",
            "xnu-11418.140.69.706.66~1/RELEASE_ARM64_T8020",
            "xnu-11417.140.69.706.66~1/RELEASE_ARM64_T8103",
        ] {
            XCTAssertNil(
                KernelResolverProfileRegistry.detect(in: BinaryImage(data: Data(nearMiss.utf8))),
                "\(nearMiss) must not select a kernel profile"
            )
        }
    }

    func testFamilyResolvesFiftyRecordsInReferenceOrder() throws {
        let planted = plantedImage()
        let records = try KernelCredentialManagerResolver().resolve(in: planted.image)

        // Twenty-five methods, two records each. Not 52: `updateAnalytics` is
        // recorded absent, and the record count follows the family.
        XCTAssertEqual(records.count, 50)
        XCTAssertEqual(
            records.map(\.id),
            family.functions.flatMap {
                [
                    "kernel.credential-manager.\($0.id).result",
                    "kernel.credential-manager.\($0.id).return",
                ]
            }
        )

        for (index, descriptor) in family.functions.enumerated() {
            let entry = try XCTUnwrap(planted.entries[descriptor.name])
            // This build has no BTI C pad, so the stub starts on the entry word
            // itself and the pair is the entry plus the word after it.
            XCTAssertEqual(records[index * 2].offset, entry, descriptor.name)
            XCTAssertEqual(records[index * 2 + 1].offset, entry + 4, descriptor.name)
            XCTAssertEqual(records[index * 2].originalWord, descriptor.pattern.values[0])
        }
    }

    /// The recorded absence must be re-proved. An image that does contain the
    /// method is a wrong family, not a slightly different one.
    func testRecordedAbsenceIsRefusedWhenTheReferenceShapeMatches() throws {
        let planted = plantedImage(extra: ["updateAnalytics"])
        XCTAssertThrowsError(
            try KernelCredentialManagerResolver().resolve(in: planted.image)
        ) { error in
            guard case .invalidPatch(_, let reason) =
                (error as? PatchfinderError) ?? .invalidFixture("")
            else {
                return XCTFail("expected an invalid patch, got \(error)")
            }
            XCTAssertTrue(
                reason.contains("updateAnalytics is recorded absent for \(family.id)"),
                reason
            )
            XCTAssertTrue(reason.contains("matches at"), reason)
        }
    }

    /// The recorded absence must be re-proved against the name as well. Every
    /// recorded family has `updateAnalytics` on the scored path, so a body that
    /// drifted by one fixed word would still match well enough to be live while
    /// the strict reference shape matches nowhere. A name hit is the remaining
    /// evidence that the method is there, so it refuses the plan.
    func testRecordedAbsenceIsRefusedWhenOnlyTheNameStillOccurs() throws {
        let image = plantedImage(strings: ["updateAnalytics"]).image

        // The reference shape really is absent here: the refusal must come from
        // the name axis, not from the shape axis it is meant to complement.
        let reference = try XCTUnwrap(
            KernelCredentialManagerSignatures.referenceShape(of: "updateAnalytics")
        )
        XCTAssertNil(
            try reference.pattern.firstMatch(in: image, layout: try MachOLayout(image: image))
        )

        XCTAssertThrowsError(try KernelCredentialManagerResolver().resolve(in: image)) { error in
            guard case .invalidPatch(_, let reason) =
                (error as? PatchfinderError) ?? .invalidFixture("")
            else {
                return XCTFail("expected an invalid patch, got \(error)")
            }
            XCTAssertTrue(
                reason.contains("updateAnalytics is recorded absent for \(family.id)"),
                reason
            )
            XCTAssertTrue(reason.contains("name occurs at"), reason)
        }
    }

    /// Both axes clean is the only state that resolves the family. An unrelated
    /// `Analytic` string elsewhere in the image must not be read as the name.
    func testRecordedAbsenceResolvesWhenNeitherShapeNorNameOccurs() throws {
        let image = plantedImage(strings: ["Analytic"]).image
        XCTAssertEqual(try KernelCredentialManagerResolver().resolve(in: image).count, 50)
    }

    /// Twenty-four of twenty-five is a half family: refuse it rather than patch
    /// most of the class and leave one method live.
    func testFamilyRefusesAnImageMissingOneRecordedMethod() throws {
        let planted = plantedImage(omitting: ["readFromSEPBuffer"])
        XCTAssertThrowsError(
            try KernelCredentialManagerResolver().resolve(in: planted.image)
        ) { error in
            XCTAssertEqual(
                error as? PatchfinderError,
                .noCandidate("AppleCredentialManager::readFromSEPBuffer")
            )
        }
    }

    /// Only the recovered 18.7.12 family omits a method; every other family a
    /// profile selects still describes all twenty-six, in the shared order.
    func testOnlyTheRecoveredFamilyRecordsAnAbsence() throws {
        let reference = KernelCredentialManagerSignatures.release24A435V1.functions.map(\.name)
        XCTAssertEqual(reference.count, 26)

        let ids = Set(
            KernelResolverProfileRegistry.profiles.compactMap {
                $0.variants(for: KernelCredentialManagerResolver.name)?.signature
            }
        )
        XCTAssertTrue(ids.contains(family.id))
        for id in ids {
            let variant = try XCTUnwrap(KernelCredentialManagerSignatures.variant(named: id))
            XCTAssertEqual(variant.functions.count + variant.absent.count, 26, id)
            if id == family.id {
                XCTAssertEqual(variant.absent, ["updateAnalytics"])
            } else {
                XCTAssertTrue(variant.absent.isEmpty, "\(id) must keep all 26 methods")
            }
            XCTAssertEqual(
                variant.functions.map(\.name),
                reference.filter { !variant.absent.contains($0) },
                "\(id) must keep the shared method order"
            )
        }
    }
}
