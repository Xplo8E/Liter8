import Foundation
import XCTest
@testable import Liter8Core

final class KernelHybridFairPlayCreateResolverTests: XCTestCase {
    private static let real22H390KernelPath = liter8PrivateFixtureRoot(from: #filePath)
        .appendingPathComponent("offsets/22H390/kernelcache.release.iphone11.bin").path

    func testResolvesGuardedCreateDispatchAndReapplies() throws {
        guard FileManager.default.fileExists(atPath: Self.real22H390KernelPath) else {
            throw XCTSkip("Private 22H390 kernelcache not available")
        }
        let image = try BinaryImage(contentsOf: URL(fileURLWithPath: Self.real22H390KernelPath))
        let resolver = KernelHybridFairPlayCreateResolver()
        let records = try resolver.resolve(in: image)

        XCTAssertEqual(KernelHybridFairPlayCreateResolver.name, "kernel-hybrid-fairplay-create")
        XCTAssertEqual(records.count, 22)
        XCTAssertEqual(records.dropLast().count, 21)
        XCTAssertEqual(Set(records.map(\.offset)).count, 22)

        let shim = records.dropLast()
        let site = try XCTUnwrap(records.last)
        XCTAssertEqual(site.id, "kernel.hybrid-fairplay-create.site")
        let siteReplacement = try XCTUnwrap(site.replacementWord)
        XCTAssertEqual(siteReplacement & 0xFC00_0000, 0x1400_0000)

        let siteVA = try XCTUnwrap(
            MachOLayout(image: image).virtualAddress(forFileOffset: site.offset)
        )
        guard let caveVA = ARM64.directBranchTarget(
            instruction: try XCTUnwrap(site.replacementWord),
            at: siteVA
        ) else {
            XCTFail("site replacement is not a direct branch")
            return
        }
        let caveOffset = try XCTUnwrap(
            MachOLayout(image: image).fileOffset(forVirtualAddress: caveVA)
        )
        XCTAssertEqual(shim.first?.offset, caveOffset)

        // The cave sits in the main-kernel zero padding, not the shared
        // FairPlay state-machine block; its first word is the stack-save
        // prologue, and every patched word preflights zero.
        XCTAssertEqual(shim.first?.replacementWord, 0xD100_83FF)
        let lastShim = try XCTUnwrap(shim.last?.replacementWord)
        XCTAssertEqual(lastShim & 0xFC00_0000, 0x1400_0000)
        XCTAssertTrue(shim.allSatisfy { $0.originalWord == 0 })

        // Full hybrid plan contains the guarded records and stays disjoint.
        let full = try KernelBootHybridSEPResolver().resolve(in: image)
        XCTAssertEqual(full.count, 2223)
        XCTAssertEqual(Set(full.map(\.offset)).count, 2223)
        for record in records {
            XCTAssertTrue(full.contains(record), record.id)
        }

        let applied = try GuardedPatchApplier.apply(full, to: image)
        XCTAssertEqual(applied.dispositions.count, 2223)
        XCTAssertTrue(applied.dispositions.values.allSatisfy { $0 == .applied })
        let patched = BinaryImage(data: applied.data)
        XCTAssertEqual(try patched.readUInt32(at: site.offset), try XCTUnwrap(site.replacementWord))

        let reapplied = try GuardedPatchApplier.apply(full, to: patched)
        XCTAssertEqual(reapplied.data, applied.data)
        for record in records {
            XCTAssertEqual(reapplied.dispositions[record.id], .alreadyApplied, record.id)
        }
    }
}
