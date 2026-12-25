import Foundation
import XCTest
@testable import Liter8Core

/// Synthetic coverage for the exact-signature `KernelTFP0Resolver` variants.
///
/// `KernelTFP0SyntheticKernel` builds a two-segment Mach-O whose executable
/// segment is mapped away from its file offset; the bytes at each site are the
/// measured 22H390 or iOS 27 instruction shapes.
final class KernelTFP0ResolverTests: XCTestCase {
    private typealias Fixture = KernelTFP0SyntheticKernel
    private typealias Signature = KernelTFP0SyntheticKernel.Signature

    private let fingerprint22H390 = "xnu-11417.140.69.706.66~1/RELEASE_ARM64_T8020"
    private let fingerprint24A435 = "xnu-13432.2.10~2/RELEASE_ARM64_T8030"

    private func fixture(
        _ signature: Signature,
        _ fingerprint: String,
        configure: (inout Fixture) -> Void = { _ in }
    ) -> Fixture {
        var value = Fixture(signature: signature, fingerprint: fingerprint)
        configure(&value)
        return value
    }

    private func assertThrows<T>(
        _ expression: @autoclosure () throws -> T,
        matching predicate: (PatchfinderError) -> Bool,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        do {
            _ = try expression()
            XCTFail("expected PatchfinderError to be thrown", file: file, line: line)
        } catch let error as PatchfinderError {
            XCTAssertTrue(predicate(error), "unexpected PatchfinderError: \(error)", file: file, line: line)
        } catch {
            XCTFail("unexpected error type: \(error)", file: file, line: line)
        }
    }

    // MARK: - Positive resolution

    func testResolves22H390SyntheticSitesAndShim() throws {
        let fixture = fixture(.xnu11417, fingerprint22H390)
        let image = fixture.makeImage()
        let resolver = KernelTFP0Resolver()
        let records = try resolver.resolve(in: image)
        let required = try KernelTFP0Resolver.requiredRecords(in: image)

        XCTAssertEqual(records, required)
        XCTAssertEqual(records.map(\.id), [
            "kernel.tfp0.task-conversion",
            "kernel.tfp0.pid-zero",
            "kernel.tfp0.kernel-map",
            "kernel.tfp0.dyld-info-cave",
            "kernel.tfp0.dyld-info-slide-scoped",
        ])
        XCTAssertEqual(records.map(\.offset), [
            Fixture.taskConversion + 8 * 4,
            Fixture.pidGate + 8 * 4,
            Fixture.kernelMap + 10 * 4,
            fixture.caveOffset,
            fixture.dyldSite,
        ])
        XCTAssertEqual(records.prefix(3).map(\.originalWord), [
            0xEB00_013F, 0x3400_0C37, 0x5400_0141,
        ])
        XCTAssertEqual(records.prefix(3).map(\.replacementWord), [
            0xEB1F_03FF, ARM64.nop, 0x1400_000A,
        ])

        let cave = try XCTUnwrap(records.first { $0.id == "kernel.tfp0.dyld-info-cave" })
        XCTAssertEqual(cave.originalBytes.count, 14 * 4)
        XCTAssertTrue(cave.originalBytes.allSatisfy { $0 == 0 })
        XCTAssertEqual(cave.replacementBytes, fixture.expectedShim())
        XCTAssertEqual(records.last?.originalWord, 0xF941_FE88)
        XCTAssertEqual(
            records.last?.replacementWord,
            ARM64.encodeDirectBranch(
                link: false,
                instructionOffset: Fixture.virtualAddress(fixture.dyldSite),
                target: Fixture.virtualAddress(fixture.caveOffset)
            )
        )
    }

    func testResolvesIOS27SyntheticSitesAndDispatchesOnSignature() throws {
        let fixture = fixture(.ios27, fingerprint24A435)
        let records = try KernelTFP0Resolver().resolve(in: fixture.makeImage())

        XCTAssertEqual(records.map(\.id), [
            "kernel.tfp0.task-conversion",
            "kernel.tfp0.pid-zero",
            "kernel.tfp0.kernel-map",
            "kernel.tfp0.dyld-info-cave",
            "kernel.tfp0.dyld-info-slide-scoped",
        ])
        XCTAssertEqual(records.map(\.offset), [
            Fixture.taskConversion + 8 * 4,
            Fixture.pidGate + 8 * 4,
            Fixture.kernelMap + 10 * 4,
            fixture.caveOffset,
            fixture.dyldSite,
        ])
        XCTAssertEqual(records.prefix(3).map(\.replacementWord), [
            0xEB1F_03FF, ARM64.nop, 0x1400_000A,
        ])
        let cave = try XCTUnwrap(records.first { $0.id == "kernel.tfp0.dyld-info-cave" })
        XCTAssertEqual(cave.replacementBytes, fixture.expectedShim())
        XCTAssertEqual(records.last?.originalWord, 0xF941_F288)
    }

    // MARK: - Missing / ambiguous / damaged anchors

    func testRejectsMissingSiteAnchorOrSlideString() throws {
        let missingGate = fixture(.xnu11417, fingerprint22H390) { $0.omitPidGate = true }
        assertThrows(try KernelTFP0Resolver().resolve(in: missingGate.makeImage())) {
            if case .noCandidate = $0 { return true } else { return false }
        }

        let missingSlide = fixture(.xnu11417, fingerprint22H390) {
            $0.includeFormatString = false
        }
        assertThrows(try KernelTFP0Resolver().resolve(in: missingSlide.makeImage())) {
            if case .missingAnchor = $0 { return true } else { return false }
        }
    }

    func testRejectsAmbiguousSiteOrSlideString() throws {
        let twoGates = fixture(.xnu11417, fingerprint22H390) { $0.duplicatePidGate = true }
        assertThrows(try KernelTFP0Resolver().resolve(in: twoGates.makeImage())) {
            if case .ambiguousCandidate = $0 { return true } else { return false }
        }

        let twoStrings = fixture(.xnu11417, fingerprint22H390) {
            $0.duplicateFormatString = true
        }
        assertThrows(try KernelTFP0Resolver().resolve(in: twoStrings.makeImage())) {
            if case .ambiguousAnchor = $0 { return true } else { return false }
        }
    }

    func testRejectsAlteredPreimageAndCorruptedCave() throws {
        let altered = fixture(.xnu11417, fingerprint22H390) {
            $0.alteredTaskConversionPreimage = true
        }
        assertThrows(try KernelTFP0Resolver().resolve(in: altered.makeImage())) {
            guard case let .invalidPatch(id, _) = $0 else { return false }
            return id == "kernel.tfp0.task-conversion"
        }

        let corrupt = fixture(.xnu11417, fingerprint22H390) { $0.corruptCave = true }
        assertThrows(try KernelTFP0Resolver().resolve(in: corrupt.makeImage())) {
            guard case let .invalidPatch(id, _) = $0 else { return false }
            return id == "kernel.tfp0.dyld-info-cave"
        }
    }

    func testRejectsConditionalBranchIntoOrNonZeroCaveReservation() throws {
        let branched = fixture(.xnu11417, fingerprint22H390) { $0.branchIntoCave = true }
        assertThrows(try KernelTFP0Resolver().resolve(in: branched.makeImage())) {
            guard case let .invalidFixture(message) = $0 else { return false }
            return message.contains("targets the proposed tfp0 cave")
        }

        let reservation = fixture(.xnu11417, fingerprint22H390) {
            $0.nonZeroReservation = true
        }
        assertThrows(try KernelTFP0Resolver().resolve(in: reservation.makeImage())) {
            if case .noCandidate = $0 { return true } else { return false }
        }
    }

    // MARK: - Already-applied & fail-closed gating

    func testOptInMetadataSkipsProfilesWithoutTFP0Variant() throws {
        XCTAssertEqual(
            KernelOptInResolvers.optInKey(forResolver: KernelTFP0Resolver.variantKey),
            KernelTFP0Resolver.variantKey
        )
        let withoutVariant = try XCTUnwrap(
            KernelResolverProfileRegistry.profiles.first { $0.id == "ios27-beta2-24A5370h-d421ap" }
        )
        XCTAssertTrue(
            KernelOptInResolvers.isUnused(
                resolver: KernelTFP0Resolver.variantKey, by: withoutVariant
            )
        )
        let withVariant = try XCTUnwrap(
            KernelResolverProfileRegistry.profiles.first { $0.id == "ios18_7_12-22H390-d331" }
        )
        XCTAssertFalse(
            KernelOptInResolvers.isUnused(
                resolver: KernelTFP0Resolver.variantKey, by: withVariant
            )
        )
    }

    func testAcceptsAlreadyAppliedStateAndReappliesAsNoOp() throws {
        let image = fixture(.xnu11417, fingerprint22H390).makeImage()
        let records = try KernelTFP0Resolver().resolve(in: image)
        let first = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertTrue(first.dispositions.values.allSatisfy { $0 == .applied })

        let patched = BinaryImage(data: first.data)
        let reResolved = try KernelTFP0Resolver().resolve(in: patched)
        XCTAssertEqual(reResolved, records)
        let second = try GuardedPatchApplier.apply(reResolved, to: patched)
        XCTAssertTrue(second.dispositions.values.allSatisfy { $0 == .alreadyApplied })
        XCTAssertEqual(second.data, first.data)
    }

    func testUnknownSignaturePayloadAndPendingVariantFailClosed() throws {
        let image = fixture(.xnu11417, fingerprint22H390).makeImage()
        let resolver = KernelTFP0Resolver()
        let variants = [
            ResolverVariantProfile(
                signature: "unknown-tfp0-v1", payload: KernelTFP0Resolver.payloadID
            ),
            ResolverVariantProfile(
                signature: KernelTFP0Resolver.xnu11417SignatureID, payload: "wrong-payload"
            ),
            ResolverVariantProfile(
                signature: KernelTFP0Resolver.xnu11417SignatureID,
                payload: KernelTFP0Resolver.payloadID,
                support: .pendingResearch
            ),
        ]
        for variant in variants {
            assertThrows(try resolver.resolve(in: image, variant: variant)) {
                guard case let .unsupportedFirmwareProfile(_, profile, _) = $0 else { return false }
                return profile == "synthetic"
            }
        }

        let unregistered = Fixture(signature: .xnu11417, fingerprint: nil).makeImage()
        assertThrows(try resolver.resolve(in: unregistered)) {
            guard case let .unsupportedFirmwareProfile(_, profile, variant) = $0 else { return false }
            return profile == "unidentified" && variant == "unregistered"
        }
        assertThrows(try KernelTFP0Resolver.requiredRecords(in: unregistered)) {
            guard case let .unsupportedFirmwareProfile(_, profile, variant) = $0 else { return false }
            return profile == "unidentified" && variant == "unregistered"
        }
    }

    func testProfileGatingFor22H390RequiresTheRegisteredVariant() throws {
        let image = fixture(.xnu11417, fingerprint22H390).makeImage()
        let profile = try XCTUnwrap(KernelResolverProfileRegistry.detect(in: image))
        XCTAssertEqual(profile.id, "ios18_7_12-22H390-d331")
        let variant = try XCTUnwrap(profile.variants(for: KernelTFP0Resolver.variantKey))
        XCTAssertEqual(variant.signature, "ios18_7_12-22H390-tfp0-v1")
        XCTAssertEqual(variant.payload, "task-for-pid-zero-slide-v3")
        XCTAssertEqual(variant.support, .supported)
        XCTAssertEqual(try KernelTFP0Resolver.requiredRecords(in: image).count, 5)
    }
}
