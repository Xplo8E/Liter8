import Foundation
import XCTest
@testable import Liter8Core

final class KernelBootWithSEPResolverTests: XCTestCase {
    private var privateFixtureRoot: URL {
        liter8PrivateFixtureRoot(from: #filePath)
    }

    func testPlanNameAndOptInMetadata() {
        XCTAssertEqual(KernelBootWithSEPResolver.name, "kernel-boot-sep")
        XCTAssertNil(KernelOptInResolvers.optInKey(forResolver: KernelBootWithSEPResolver.name))
    }

    func testFailsClosedOnMinimalMachOWithoutHardcodedFallback() throws {
        var data = Data(count: 0x4000)
        data.replaceSubrange(
            0..<4,
            with: withUnsafeBytes(of: UInt32(0xFEED_FACF).littleEndian, Array.init)
        )
        let image = BinaryImage(data: data)
        XCTAssertThrowsError(try KernelBootWithSEPResolver().resolve(in: image))
    }

    func testOmitsAKSPatchesComparedToBootJITOnRealKernel() throws {
        let beta4Kernel = privateFixtureRoot.appendingPathComponent("offsets/kc/kc_b4_n104.raw")
        guard FileManager.default.fileExists(atPath: beta4Kernel.path) else {
            throw XCTSkip("local beta-4 kernelcache fixture is absent")
        }

        let image = try BinaryImage(contentsOf: beta4Kernel)
        let sepPlan = try KernelBootWithSEPResolver().resolve(in: image)
        let jitPlan = try KernelBootJITResolver().resolve(in: image)
        let omittedIDs = Set(
            (try KernelAKSResolver().resolve(in: image)).map(\.id)
        )
        let passthroughIDs = Set(
            (try KernelAKSSelector7PassthroughResolver().resolve(in: image)).map(\.id)
        )

        XCTAssertFalse(omittedIDs.isEmpty)
        XCTAssertFalse(passthroughIDs.isEmpty)
        XCTAssertTrue(sepPlan.allSatisfy { !omittedIDs.contains($0.id) })
        XCTAssertTrue(passthroughIDs.isSubset(of: Set(sepPlan.map(\.id))))
        XCTAssertEqual(
            sepPlan.filter { !passthroughIDs.contains($0.id) },
            jitPlan.filter { !omittedIDs.contains($0.id) }
        )
        _ = try GuardedPatchApplier.apply(sepPlan, to: image)
    }

    func testSEPWithTFP0PlanMetadataAndFailClosed() throws {
        XCTAssertEqual(KernelBootWithSEPTFP0Resolver.name, "kernel-boot-sep-tfp0")
        XCTAssertEqual(
            KernelOptInResolvers.optInKey(forResolver: KernelBootWithSEPTFP0Resolver.name),
            "kernel-tfp0"
        )
        var data = Data(count: 0x4000)
        data.replaceSubrange(
            0..<4,
            with: withUnsafeBytes(of: UInt32(0xFEED_FACF).littleEndian, Array.init)
        )
        let image = BinaryImage(data: data)
        XCTAssertThrowsError(try KernelBootWithSEPTFP0Resolver().resolve(in: image))
    }

    func testSEPWithTFP0ComposesDisjointlyOnRealKernelWhenSupported() throws {
        let kernel24B119 = privateFixtureRoot.appendingPathComponent("offsets/24B119/kernelcache.release.iphone12.bin")
        guard FileManager.default.fileExists(atPath: kernel24B119.path) else {
            throw XCTSkip("local 24B119 kernelcache fixture is absent")
        }

        let image = try BinaryImage(contentsOf: kernel24B119)
        let sepPlan = try KernelBootWithSEPResolver().resolve(in: image)
        let combined = try KernelBootWithSEPTFP0Resolver().resolve(in: image)
        XCTAssertGreaterThan(combined.count, sepPlan.count)
        XCTAssertEqual(Array(combined.prefix(sepPlan.count)), sepPlan)
        _ = try GuardedPatchApplier.apply(combined, to: image)
    }
}
