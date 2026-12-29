import Foundation
import XCTest
@testable import Liter8Core

final class KernelHybridFairPlayAOCPQueryResolverTests: XCTestCase {
    private static let real22H390KernelPath = liter8PrivateFixtureRoot(from: #filePath)
        .appendingPathComponent("offsets/22H390/kernelcache.release.iphone11.bin").path
    private static let real24B156KernelPath =
        "/Users/tretrauit/Documents/code/firmware-research/24B156/cryptex-sys/extracted/kc24.bin"

    func testResolvesGuardedAOCPQueryAndReapplies() throws {
        guard FileManager.default.fileExists(atPath: Self.real22H390KernelPath) else {
            throw XCTSkip("Private 22H390 kernelcache not available")
        }
        let image = try BinaryImage(contentsOf: URL(fileURLWithPath: Self.real22H390KernelPath))
        let resolver = KernelHybridFairPlayAOCPQueryResolver()
        let records = try resolver.resolve(in: image)

        XCTAssertEqual(KernelHybridFairPlayAOCPQueryResolver.name, "kernel-hybrid-fairplay-aocp")
        XCTAssertEqual(records.count, 97)
        XCTAssertEqual(Set(records.map(\.offset)).count, 97)

        let shim = records.dropLast(2)
        let siteA = records[records.count - 2]
        let siteB = records[records.count - 1]
        XCTAssertEqual(siteA.id, "kernel.hybrid-fairplay-aocp.site-a")
        XCTAssertEqual(siteB.id, "kernel.hybrid-fairplay-aocp.site-b")
        XCTAssertEqual(try XCTUnwrap(siteA.replacementWord) & 0xFC00_0000, 0x1400_0000)
        XCTAssertEqual(try XCTUnwrap(siteB.replacementWord) & 0xFC00_0000, 0x1400_0000)
        XCTAssertTrue(shim.allSatisfy { $0.originalWord == 0 })

        // Confirm embedded TLV is BE16(0xe257) || BE16(0x0008) || LE64(nonAOCPStatus).
        let tlv = Array(shim.suffix(3).compactMap(\.replacementWord))
        XCTAssertEqual(tlv, [0x0800_57E2, 0x4A36_D434, 0x8B7C_14B1])

        let full = try KernelBootHybridSEPResolver().resolve(in: image)
        XCTAssertEqual(full.count, 2320)
        XCTAssertEqual(Set(full.map(\.offset)).count, 2320)
        for record in records {
            XCTAssertTrue(full.contains(record), record.id)
        }

        let applied = try GuardedPatchApplier.apply(full, to: image)
        XCTAssertEqual(applied.dispositions.count, 2320)
        XCTAssertTrue(applied.dispositions.values.allSatisfy { $0 == .applied })
        let patched = BinaryImage(data: applied.data)

        // Re-resolution and re-application are both idempotent.
        let reresolved = try resolver.resolve(in: patched)
        XCTAssertEqual(reresolved, records)
        let reapplied = try GuardedPatchApplier.apply(full, to: patched)
        XCTAssertEqual(reapplied.data, applied.data)
        for record in records {
            XCTAssertEqual(reapplied.dispositions[record.id], .alreadyApplied, record.id)
        }

        // Corrupted pre-image at site B must fail closed.
        var tampered = image.data
        let siteBOff = Int(siteB.offset)
        tampered[siteBOff] ^= 0xFF
        XCTAssertThrowsError(try GuardedPatchApplier.apply(records, to: BinaryImage(data: tampered)))
    }

    func testFailsClosedOnReal24B156Kernelcache() throws {
        guard FileManager.default.fileExists(atPath: Self.real24B156KernelPath) else {
            throw XCTSkip("Private 24B156 kernelcache not available")
        }
        let image = try BinaryImage(contentsOf: URL(fileURLWithPath: Self.real24B156KernelPath))
        XCTAssertThrowsError(try KernelHybridFairPlayAOCPQueryResolver().resolve(in: image))
    }
}
