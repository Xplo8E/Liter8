import Foundation
import XCTest
@testable import Liter8Core

final class KernelHybridPPMResolverTests: XCTestCase {
    private static let real22H390KernelPath = liter8PrivateFixtureRoot(from: #filePath)
        .appendingPathComponent("offsets/22H390/kernelcache.release.iphone11.bin").path
    private static let real24B156KernelPath =
        "/Users/tretrauit/Documents/code/firmware-research/24B156/cryptex-sys/extracted/kc24.bin"

    func testResolvesGuardedPPMBridgeAndReapplies() throws {
        guard FileManager.default.fileExists(atPath: Self.real22H390KernelPath) else {
            throw XCTSkip("Private 22H390 kernelcache not available")
        }
        let image = try BinaryImage(contentsOf: URL(fileURLWithPath: Self.real22H390KernelPath))
        let resolver = KernelHybridPPMResolver()
        let records = try resolver.resolve(in: image)

        XCTAssertEqual(KernelHybridPPMResolver.name, "kernel-hybrid-ppm")
        XCTAssertEqual(records.count, 76)
        XCTAssertEqual(Set(records.map(\.offset)).count, 76)

        let shim = records.dropLast(1)
        let hook = try XCTUnwrap(records.last)
        XCTAssertEqual(hook.id, "kernel.hybrid-ppm.external-method-hook")
        XCTAssertEqual(try XCTUnwrap(hook.originalWord), 0x5280_0308)
        XCTAssertEqual(try XCTUnwrap(hook.replacementWord) & 0xFC00_0000, 0x1400_0000)
        XCTAssertTrue(shim.allSatisfy { $0.originalWord == 0 })

        // Verify passthrough tail replays mov w8, #0x18 followed by branch back to externalMethod.
        XCTAssertEqual(shim[shim.count - 2].replacementWord, 0x5280_0308)
        XCTAssertEqual(try XCTUnwrap(shim.last?.replacementWord) & 0xFC00_0000, 0x1400_0000)

        let full = try KernelBootHybridSEPResolver().resolve(in: image)
        XCTAssertEqual(full.count, 2400)
        XCTAssertEqual(Set(full.map(\.offset)).count, 2400)
        for record in records {
            XCTAssertTrue(full.contains(record), record.id)
        }

        let applied = try GuardedPatchApplier.apply(full, to: image)
        XCTAssertEqual(applied.dispositions.count, 2400)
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

        // Corrupted pre-image at hook site must fail closed on apply and resolve.
        var tampered = image.data
        tampered[Int(hook.offset)] ^= 0xFF
        XCTAssertThrowsError(try GuardedPatchApplier.apply(records, to: BinaryImage(data: tampered)))
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: tampered)))

        // Non-zero cave word must fail closed on resolve.
        var dirtyCave = image.data
        dirtyCave[Int(shim[0].offset)] = 0x01
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: dirtyCave)))
    }

    func testFailsClosedOnReal24B156Kernelcache() throws {
        guard FileManager.default.fileExists(atPath: Self.real24B156KernelPath) else {
            throw XCTSkip("Private 24B156 kernelcache not available")
        }
        let image = try BinaryImage(contentsOf: URL(fileURLWithPath: Self.real24B156KernelPath))
        XCTAssertThrowsError(try KernelHybridPPMResolver().resolve(in: image))
    }
}
