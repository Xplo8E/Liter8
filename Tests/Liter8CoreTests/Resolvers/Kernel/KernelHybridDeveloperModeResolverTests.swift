import Foundation
import XCTest
@testable import Liter8Core

final class KernelHybridDeveloperModeResolverTests: XCTestCase {
    private static let real22H390KernelPath = liter8PrivateFixtureRoot(from: #filePath)
        .appendingPathComponent("offsets/22H390/kernelcache.release.iphone11.bin").path

    func testResolvesAppliesAndReappliesInlineDeveloperModeSitesOn22H390() throws {
        guard FileManager.default.fileExists(atPath: Self.real22H390KernelPath) else {
            throw XCTSkip("Private 22H390 kernelcache not available")
        }
        let image = try BinaryImage(contentsOf: URL(fileURLWithPath: Self.real22H390KernelPath))
        let resolver = KernelHybridDeveloperModeResolver()
        let records = try resolver.resolve(in: image)

        XCTAssertEqual(KernelHybridDeveloperModeResolver.name, "kernel-hybrid-developer-mode")
        XCTAssertEqual(records.count, 15)
        XCTAssertEqual(Set(records.map(\.offset)).count, 15)

        for (index, record) in records.enumerated() {
            XCTAssertEqual(record.id, "kernel.hybrid-developer-mode.inline.\(index)")
            let original = try XCTUnwrap(record.originalWord)
            let replacement = try XCTUnwrap(record.replacementWord)
            // LDRB Wt,[Xp,#0] becomes MOV Wt,#1; wzr probes are skipped.
            XCTAssertEqual(original & 0xFFC0_0000, 0x3940_0000, record.id)
            let destination = original & 0x1F
            XCTAssertNotEqual(destination, 31, record.id)
            XCTAssertEqual(replacement, 0x5280_0020 | destination, record.id)
        }

        // Must be wired into boot-hybrid-sep and disjoint from that plan.
        let full = try KernelBootHybridSEPResolver().resolve(in: image)
        XCTAssertEqual(full.count, 2223)
        let fullOffsets = Set(full.map(\.offset))
        XCTAssertEqual(fullOffsets.count, 2223)
        for record in records {
            XCTAssertTrue(full.contains(record), record.id)
        }

        // Apply the whole plan and confirm each inline load is now `mov #1`.
        let applied = try GuardedPatchApplier.apply(full, to: image)
        XCTAssertEqual(applied.dispositions.count, 2223)
        XCTAssertTrue(applied.dispositions.values.allSatisfy { $0 == .applied })
        let patched = BinaryImage(data: applied.data)
        for record in records {
            XCTAssertEqual(try patched.readUInt32(at: record.offset), try XCTUnwrap(record.replacementWord))
        }

        // Re-applying the same records is idempotent.
        let reapplied = try GuardedPatchApplier.apply(full, to: patched)
        XCTAssertEqual(reapplied.data, applied.data)
        for record in records {
            XCTAssertEqual(reapplied.dispositions[record.id], .alreadyApplied, record.id)
        }
    }
}
