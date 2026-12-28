import CryptoKit
import Foundation
import XCTest
@testable import Liter8Core

/// Private 24C101 input is supplied explicitly; no Apple binary is checked in.
final class KernelLiveSEPResolverTests: XCTestCase {
    private func cleanImage() throws -> BinaryImage {
        guard let path = ProcessInfo.processInfo.environment["LITER8_SEP_24C101_RAW"] else {
            throw XCTSkip("set LITER8_SEP_24C101_RAW to the clean n104ap raw kernel")
        }
        let image = try BinaryImage(contentsOf: URL(fileURLWithPath: path))
        let digest = SHA256.hash(data: image.data)
            .map { String(format: "%02x", $0) }.joined()
        XCTAssertEqual(digest, "4de366457c5757ce7e930137def009b6cc33b821672081187e0d721e90c446d1")
        return image
    }

    func test24C101SelectorShimUsesUnclaimedKLDGapAndGuardsPreimage() throws {
        let image = try cleanImage()
        let records = try KernelAKSSelector7PassthroughResolver().resolve(in: image)
        XCTAssertEqual(records.count, 84)
        let branch = try XCTUnwrap(records.first {
            $0.id == "kernel.aks.sep.selector7-passthrough.branch"
        })
        XCTAssertEqual(branch.offset, 0x2158bc8)
        XCTAssertEqual(branch.originalWord, 0xD106_83FF) // displaced SUB SP,SP,#0x1a0
        XCTAssertEqual(branch.replacementWord, 0x1464_A26B) // B to this image's KLD gap

        let cave = records.filter { $0.id.contains("selector7-passthrough.shim.") }
        XCTAssertEqual(cave.count, 83)
        XCTAssertEqual(cave.map(\.offset).min(), 0x3a81574)
        XCTAssertEqual(cave.map(\.offset).max(), 0x3a816bc)
        XCTAssertTrue(cave.allSatisfy { $0.originalWord == 0 })
        XCTAssertEqual(cave.first { $0.id.hasSuffix(".15") }?.replacementWord, 0xB940_5048)
        XCTAssertEqual(cave.first { $0.id.hasSuffix(".16") }?.replacementWord, 0x3500_0468)
        let returnBranch = try XCTUnwrap(cave.first { $0.id.hasSuffix(".52") })
        XCTAssertEqual(returnBranch.replacementWord, 0x179B_5D62) // B externalMethod+8

        let result = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertEqual(result.data.count, image.count)
        XCTAssertEqual(result.dispositions.count, 84)

        var corrupted = image.data
        corrupted[0x3a81574] = 0xFF
        let altered = BinaryImage(data: corrupted)
        XCTAssertThrowsError(try KernelAKSSelector7PassthroughResolver.resolveSharedKernelCave(
            branchSite: 0x2158bc8,
            resumeSite: 0x2158bcc,
            in: altered,
            layout: MachOLayout(image: altered)
        ))
    }

    func test24C101AKSEntryMustRemainUnique() throws {
        let image = try cleanImage()
        let entry = try image.bytes(at: 0x2158bc4, count: 12 * 4)

        var missingData = image.data
        missingData[0x2158bc4] = 0
        assertThrows(try KernelAKSSelector7PassthroughResolver().resolve(
            in: BinaryImage(data: missingData)
        ), matching: { if case .noCandidate = $0 { true } else { false } })

        var ambiguousData = image.data
        ambiguousData.replaceSubrange(0x3a81574..<(0x3a81574 + entry.count), with: entry)
        assertThrows(try KernelAKSSelector7PassthroughResolver().resolve(
            in: BinaryImage(data: ambiguousData)
        ), matching: { if case .ambiguousCandidate = $0 { true } else { false } })
    }

    func test24C101FullBootSEPPlanChangesOnlyAKSFamily() throws {
        let image = try cleanImage()
        let normal = try KernelBootJITResolver().resolve(in: image)
        let withSEP = try KernelBootWithSEPResolver().resolve(in: image)
        XCTAssertEqual(normal.count, 135)
        XCTAssertEqual(withSEP.count, 197)

        let oldByID = Dictionary(uniqueKeysWithValues: normal.map { ($0.id, $0) })
        let newByID = Dictionary(uniqueKeysWithValues: withSEP.map { ($0.id, $0) })
        let oldIDs = Set(oldByID.keys)
        let newIDs = Set(newByID.keys)
        XCTAssertEqual(oldIDs.subtracting(newIDs).count, 22)
        XCTAssertTrue(oldIDs.subtracting(newIDs).allSatisfy { $0.hasPrefix("kernel.aks.") })
        XCTAssertEqual(newIDs.subtracting(oldIDs).count, 84)
        XCTAssertTrue(newIDs.subtracting(oldIDs).allSatisfy {
            $0.hasPrefix("kernel.aks.sep.selector7-passthrough.")
        })
        XCTAssertTrue(oldIDs.intersection(newIDs).allSatisfy {
            oldByID[$0] == newByID[$0]
        })

        let patched = try GuardedPatchApplier.apply(withSEP, to: image)
        let digest = SHA256.hash(data: patched.data)
            .map { String(format: "%02x", $0) }.joined()
        XCTAssertEqual(digest, "1348dd73cc39c362a077291b46e87df4704bf4b7c58566a56faf7c6a8ac6743e")
    }

    func test24C101StartSkipDiagnosticAddsOnlyTheAKSStartCallNOP() throws {
        let image = try cleanImage()
        let withSEP = try KernelBootWithSEPResolver().resolve(in: image)
        let diagnostic = try KernelBootWithSEPStartSkipResolver().resolve(in: image)
        XCTAssertEqual(diagnostic.count, withSEP.count + 1)

        let sepByID = Dictionary(uniqueKeysWithValues: withSEP.map { ($0.id, $0) })
        let diagnosticByID = Dictionary(uniqueKeysWithValues: diagnostic.map { ($0.id, $0) })
        XCTAssertEqual(
            Set(diagnosticByID.keys).subtracting(sepByID.keys),
            Set(["kernel.aks.start.sep-call"])
        )
        XCTAssertTrue(sepByID.allSatisfy { diagnosticByID[$0.key] == $0.value })

        let startSkip = try XCTUnwrap(diagnosticByID["kernel.aks.start.sep-call"])
        XCTAssertEqual(startSkip.offset, 0x214d960)
        XCTAssertEqual(startSkip.originalWord, 0xD73F_0910) // BLRAA X8,X16
        XCTAssertEqual(startSkip.replacementWord, ARM64.nop)
        let result = try GuardedPatchApplier.apply(diagnostic, to: image)
        XCTAssertEqual(result.dispositions.count, diagnostic.count)

        var corrupted = image.data
        corrupted[Int(startSkip.offset)] = 0
        let altered = BinaryImage(data: corrupted)
        XCTAssertThrowsError(try KernelAKSResolver.startSkipRecord(
            in: altered, layout: MachOLayout(image: altered)
        ))
    }

    func test24C101JITWithAKSStartDiagnosticRemovesOnlyTheStartCallNOP() throws {
        let image = try cleanImage()
        let reviewed = try KernelBootJITResolver().resolve(in: image)
        let diagnostic = try KernelBootJITWithAKSStartResolver().resolve(in: image)
        XCTAssertEqual(reviewed.count, 135)
        XCTAssertEqual(diagnostic.count, 134)

        let reviewedByID = Dictionary(uniqueKeysWithValues: reviewed.map { ($0.id, $0) })
        let diagnosticByID = Dictionary(uniqueKeysWithValues: diagnostic.map { ($0.id, $0) })
        XCTAssertEqual(
            Set(reviewedByID.keys).subtracting(diagnosticByID.keys),
            Set(["kernel.aks.start.sep-call"])
        )
        XCTAssertTrue(diagnosticByID.allSatisfy { reviewedByID[$0.key] == $0.value })

        let startSkip = try XCTUnwrap(reviewedByID["kernel.aks.start.sep-call"])
        XCTAssertEqual(startSkip.offset, 0x214d960)
        XCTAssertEqual(startSkip.originalWord, 0xD73F_0910) // BLRAA X8,X16
        XCTAssertEqual(startSkip.replacementWord, ARM64.nop)
        let patched = try GuardedPatchApplier.apply(diagnostic, to: image)
        XCTAssertEqual(patched.dispositions.count, diagnostic.count)
        XCTAssertEqual(
            try BinaryImage(data: patched.data).readUInt32(at: startSkip.offset),
            startSkip.originalWord
        )
    }

    func test24C101JITWithAKSStartSkipHelperAddsOnlyThePostRegistrationBranch() throws {
        let image = try cleanImage()
        let stockStart = try KernelBootJITWithAKSStartResolver().resolve(in: image)
        let diagnostic = try KernelBootJITWithAKSStartSkipHelperResolver().resolve(in: image)
        XCTAssertEqual(diagnostic.count, stockStart.count + 1)

        let baseByID = Dictionary(uniqueKeysWithValues: stockStart.map { ($0.id, $0) })
        let diagnosticByID = Dictionary(uniqueKeysWithValues: diagnostic.map { ($0.id, $0) })
        XCTAssertEqual(
            Set(diagnosticByID.keys).subtracting(baseByID.keys),
            Set(["kernel.aks.start.skip-conditional-provider-helper"])
        )
        XCTAssertTrue(baseByID.allSatisfy { diagnosticByID[$0.key] == $0.value })

        let branch = try XCTUnwrap(diagnosticByID["kernel.aks.start.skip-conditional-provider-helper"])
        XCTAssertEqual(branch.offset, 0x214d968)
        XCTAssertEqual(branch.originalWord, 0x3720_0108) // TBNZ W8,#4,+0x20
        XCTAssertEqual(branch.replacementWord, 0x1400_0008) // B to common cleanup
        let patched = try GuardedPatchApplier.apply(diagnostic, to: image)
        XCTAssertEqual(patched.dispositions.count, diagnostic.count)
        XCTAssertEqual(
            try BinaryImage(data: patched.data).readUInt32(at: branch.offset),
            branch.replacementWord
        )

        var alteredBytes = image.data
        alteredBytes[Int(branch.offset)] = 0
        let altered = BinaryImage(data: alteredBytes)
        XCTAssertThrowsError(try KernelAKSResolver.startSkipConditionalHelperRecord(
            in: altered, layout: MachOLayout(image: altered)
        ))
    }

    func test24C101AKSStartReturnTrapIsOneGuardedPostCallInstruction() throws {
        let image = try cleanImage()
        let stockStart = try KernelBootJITWithAKSStartReturnTrapResolver().resolve(in: image)
        let calibration = try KernelBootJITAKSReturnTrapControlResolver().resolve(in: image)
        XCTAssertEqual(stockStart.count, 135)
        XCTAssertEqual(calibration.count, 136)

        let stockByID = Dictionary(uniqueKeysWithValues: stockStart.map { ($0.id, $0) })
        let controlByID = Dictionary(uniqueKeysWithValues: calibration.map { ($0.id, $0) })
        let markerID = "kernel.aks.start.post-add-event-source.brk-a13"
        let startSkipID = "kernel.aks.start.sep-call"
        XCTAssertEqual(Set(stockByID.keys).subtracting(controlByID.keys), Set<String>())
        XCTAssertEqual(
            Set(controlByID.keys).subtracting(stockByID.keys),
            Set([startSkipID])
        )
        XCTAssertTrue(stockByID.allSatisfy { controlByID[$0.key] == $0.value })

        let marker = try XCTUnwrap(stockByID[markerID])
        XCTAssertEqual(marker.offset, 0x214d964)
        XCTAssertEqual(marker.originalWord, 0x7941_E268) // LDRH W8,[X19,#0xf0]
        XCTAssertEqual(marker.replacementWord, 0xD421_4260) // BRK #0xa13
        XCTAssertEqual(controlByID[markerID], marker)
        XCTAssertNil(stockByID[startSkipID])
        XCTAssertEqual(controlByID[startSkipID]?.offset, 0x214d960)
        XCTAssertEqual(controlByID[startSkipID]?.replacementWord, ARM64.nop)

        let patched = try GuardedPatchApplier.apply(stockStart, to: image)
        XCTAssertEqual(patched.dispositions.count, stockStart.count)
        let result = BinaryImage(data: patched.data)
        XCTAssertEqual(try result.readUInt32(at: 0x214d960), 0xD73F_0910)
        XCTAssertEqual(try result.readUInt32(at: marker.offset), 0xD421_4260)

        // A shared XNU fingerprint alone would admit 24C69 and Pro kernels.
        // Reject any byte drift, including both an unrelated byte and the
        // post-call preimage itself, before resolving this terminal trap.
        for offset in [0x1000, Int(marker.offset)] {
            var alteredBytes = image.data
            alteredBytes[offset] ^= 1
            let altered = BinaryImage(data: alteredBytes)
            assertThrows(try KernelAKSResolver.startReturnTrapRecord(
                in: altered, layout: MachOLayout(image: altered)
            ), matching: { if case .invalidFixture = $0 { true } else { false } })
        }
    }

    func test24C101AKSStartEntryTrapChangesOnlyTheCallInstruction() throws {
        let image = try cleanImage()
        let stockReturnTrap = try KernelBootJITWithAKSStartReturnTrapResolver().resolve(in: image)
        let entryTrap = try KernelBootJITWithAKSStartEntryTrapResolver().resolve(in: image)
        XCTAssertEqual(stockReturnTrap.count, 135)
        XCTAssertEqual(entryTrap.count, 136)

        let stockByID = Dictionary(uniqueKeysWithValues: stockReturnTrap.map { ($0.id, $0) })
        let entryByID = Dictionary(uniqueKeysWithValues: entryTrap.map { ($0.id, $0) })
        let entryID = "kernel.aks.start.at-add-event-source.brk-a14"
        let returnID = "kernel.aks.start.post-add-event-source.brk-a13"
        XCTAssertEqual(Set(entryByID.keys).subtracting(stockByID.keys), Set([entryID]))
        XCTAssertEqual(Set(stockByID.keys).subtracting(entryByID.keys), Set<String>())
        XCTAssertTrue(stockByID.allSatisfy { entryByID[$0.key] == $0.value })

        let entry = try XCTUnwrap(entryByID[entryID])
        XCTAssertEqual(entry.offset, 0x214d960)
        XCTAssertEqual(entry.originalWord, 0xD73F_0910) // BLRAA X8,X16
        XCTAssertEqual(entry.replacementWord, 0xD421_4280) // BRK #0xa14
        XCTAssertEqual(entryByID[returnID]?.offset, 0x214d964)
        XCTAssertEqual(entryByID[returnID]?.replacementWord, 0xD421_4260) // BRK #0xa13

        let patched = try GuardedPatchApplier.apply(entryTrap, to: image)
        XCTAssertEqual(patched.dispositions.count, entryTrap.count)
        let output = BinaryImage(data: patched.data)
        XCTAssertEqual(try output.readUInt32(at: entry.offset), entry.replacementWord)
        XCTAssertEqual(try output.readUInt32(at: 0x214d964), 0xD421_4260)

        // This terminal marker must not resolve on merely fingerprint-matched
        // 24C69/Pro or any other changed clean-kernel bytes.
        for offset in [0x1000, Int(entry.offset)] {
            var alteredBytes = image.data
            alteredBytes[offset] ^= 1
            let altered = BinaryImage(data: alteredBytes)
            assertThrows(try KernelAKSResolver.startEntryTrapRecord(
                in: altered, layout: MachOLayout(image: altered)
            ), matching: { if case .invalidFixture = $0 { true } else { false } })
        }
    }

    func test24C101AKSStartLockProbeChangesOnlyTheCallInstruction() throws {
        let image = try cleanImage()
        let base = try KernelBootJITWithAKSStartReturnTrapResolver().resolve(in: image)
        let probe = try KernelBootJITWithAKSStartLockProbeResolver().resolve(in: image)
        XCTAssertEqual(base.count, 135)
        XCTAssertEqual(probe.count, 136)

        let baseByID = Dictionary(uniqueKeysWithValues: base.map { ($0.id, $0) })
        let probeByID = Dictionary(uniqueKeysWithValues: probe.map { ($0.id, $0) })
        let probeID = "kernel.aks.start.try-close-gate-before-add"
        let returnID = "kernel.aks.start.post-add-event-source.brk-a13"
        XCTAssertEqual(Set(probeByID.keys).subtracting(baseByID.keys), Set([probeID]))
        XCTAssertEqual(Set(baseByID.keys).subtracting(probeByID.keys), Set<String>())
        XCTAssertTrue(baseByID.allSatisfy { probeByID[$0.key] == $0.value })

        let record = try XCTUnwrap(probeByID[probeID])
        XCTAssertEqual(record.offset, 0x214d960)
        XCTAssertEqual(record.originalWord, 0xD73F_0910) // BLRAA X8,X16
        let layout = try MachOLayout(image: image)
        let callVA = try XCTUnwrap(layout.virtualAddress(forFileOffset: record.offset))
        let callWord = try XCTUnwrap(record.replacementWord)
        let targetVA = try XCTUnwrap(ARM64.branchLinkTarget(
            instruction: callWord, at: callVA
        ))
        XCTAssertEqual(layout.fileOffset(forVirtualAddress: targetVA), 0x3971e80)
        XCTAssertEqual(probeByID[returnID]?.offset, 0x214d964)
        XCTAssertEqual(probeByID[returnID]?.replacementWord, 0xD421_4260)

        let patched = try GuardedPatchApplier.apply(probe, to: image)
        let output = BinaryImage(data: patched.data)
        XCTAssertEqual(try output.readUInt32(at: record.offset), record.replacementWord)
        XCTAssertEqual(try output.readUInt32(at: 0x214d964), 0xD421_4260)

        var alteredBytes = image.data
        alteredBytes[0x1000] ^= 1
        let altered = BinaryImage(data: alteredBytes)
        assertThrows(try KernelAKSResolver.startLockProbeRecord(
            in: altered, layout: MachOLayout(image: altered)
        ), matching: { if case .invalidFixture = $0 { true } else { false } })
    }

    func test24C101AKSStartLockOwnerProbeIsFourGuardedClientInstructions() throws {
        let image = try cleanImage()
        let base = try KernelBootJITWithAKSStartResolver().resolve(in: image)
        let probe = try KernelBootJITWithAKSStartLockOwnerProbeResolver().resolve(in: image)
        XCTAssertEqual(base.count, 134)
        XCTAssertEqual(probe.count, 138)

        let baseByID = Dictionary(uniqueKeysWithValues: base.map { ($0.id, $0) })
        let probeByID = Dictionary(uniqueKeysWithValues: probe.map { ($0.id, $0) })
        XCTAssertEqual(Set(baseByID.keys).subtracting(probeByID.keys), Set<String>())
        XCTAssertTrue(baseByID.allSatisfy { probeByID[$0.key] == $0.value })

        let prefix = "kernel.aks.start.lock-owner-probe."
        let expected: [(String, UInt64, UInt32, UInt32)] = [
            ("load-lock", 0x214d960, 0xD73F_0910, 0xF940_0808),
            ("load-owner", 0x214d964, 0x7941_E268, 0xF940_0D00),
            ("read-thread", 0x214d968, 0x3720_0108, 0xD538_D081),
            ("brk-a19", 0x214d96c, 0xF940_6E60, 0xD421_4320),
        ]
        XCTAssertEqual(
            Set(probeByID.keys).subtracting(baseByID.keys),
            Set(expected.map { prefix + $0.0 })
        )
        for (suffix, offset, original, replacement) in expected {
            let record = try XCTUnwrap(probeByID[prefix + suffix])
            XCTAssertEqual(record.offset, offset)
            XCTAssertEqual(record.originalWord, original)
            XCTAssertEqual(record.replacementWord, replacement)
        }

        let patched = try GuardedPatchApplier.apply(probe, to: image)
        XCTAssertEqual(patched.dispositions.count, probe.count)
        let output = BinaryImage(data: patched.data)
        for (_, offset, _, replacement) in expected {
            XCTAssertEqual(try output.readUInt32(at: offset), replacement)
        }

        var alteredBytes = image.data
        alteredBytes[0x1000] ^= 1
        let altered = BinaryImage(data: alteredBytes)
        assertThrows(try KernelAKSResolver.startLockOwnerProbeRecords(
            in: altered, layout: MachOLayout(image: altered)
        ), matching: { if case .invalidFixture = $0 { true } else { false } })
    }

    func test24C101AKSOwnerVsWorkerProbeIsFourGuardedClientInstructions() throws {
        let image = try cleanImage()
        let base = try KernelBootJITWithAKSStartResolver().resolve(in: image)
        let probe = try KernelBootJITWithAKSStartOwnerVsWorkerProbeResolver().resolve(in: image)
        XCTAssertEqual(probe.count, base.count + 4)

        let baseByID = Dictionary(uniqueKeysWithValues: base.map { ($0.id, $0) })
        let probeByID = Dictionary(uniqueKeysWithValues: probe.map { ($0.id, $0) })
        XCTAssertTrue(baseByID.allSatisfy { probeByID[$0.key] == $0.value })
        let prefix = "kernel.aks.start.owner-vs-worker-probe."
        let expected: [(String, UInt64, UInt32, UInt32)] = [
            ("load-lock", 0x214d960, 0xD73F_0910, 0xF940_0808),
            ("load-owner", 0x214d964, 0x7941_E268, 0xF940_0D08),
            ("load-worker", 0x214d968, 0x3720_0108, 0xF940_1801),
            ("brk-a1c", 0x214d96c, 0xF940_6E60, 0xD421_4380),
        ]
        XCTAssertEqual(
            Set(probeByID.keys).subtracting(baseByID.keys),
            Set(expected.map { prefix + $0.0 })
        )
        for (suffix, offset, original, replacement) in expected {
            let record = try XCTUnwrap(probeByID[prefix + suffix])
            XCTAssertEqual(record.offset, offset)
            XCTAssertEqual(record.originalWord, original)
            XCTAssertEqual(record.replacementWord, replacement)
        }

        let patched = try GuardedPatchApplier.apply(probe, to: image)
        XCTAssertEqual(patched.dispositions.count, probe.count)
        let output = BinaryImage(data: patched.data)
        for (_, offset, _, replacement) in expected {
            XCTAssertEqual(try output.readUInt32(at: offset), replacement)
        }

        var alteredBytes = image.data
        alteredBytes[0x1000] ^= 1
        let altered = BinaryImage(data: alteredBytes)
        assertThrows(try KernelAKSResolver.startOwnerVsWorkerProbeRecords(
            in: altered, layout: MachOLayout(image: altered)
        ), matching: { if case .invalidFixture = $0 { true } else { false } })
    }

    func test24C101AKSOwnerVsProviderWorkerProbeIsFiveGuardedClientInstructions() throws {
        let image = try cleanImage()
        let base = try KernelBootJITWithAKSStartResolver().resolve(in: image)
        let probe = try KernelBootJITWithAKSStartOwnerVsProviderWorkerProbeResolver().resolve(in: image)
        XCTAssertEqual(probe.count, base.count + 5)

        let baseByID = Dictionary(uniqueKeysWithValues: base.map { ($0.id, $0) })
        let probeByID = Dictionary(uniqueKeysWithValues: probe.map { ($0.id, $0) })
        XCTAssertTrue(baseByID.allSatisfy { probeByID[$0.key] == $0.value })
        let prefix = "kernel.aks.start.owner-vs-provider-worker-probe."
        let expected: [(String, UInt64, UInt32, UInt32)] = [
            ("load-lock", 0x214d960, 0xD73F_0910, 0xF940_0808),
            ("load-owner", 0x214d964, 0x7941_E268, 0xF940_0D08),
            ("load-provider", 0x214d968, 0x3720_0108, 0xF940_6E61),
            ("load-worker", 0x214d96c, 0xF940_6E60, 0xF940_D421),
            ("brk-a1d", 0x214d970, 0xB400_00C0, 0xD421_43A0),
        ]
        XCTAssertEqual(
            Set(probeByID.keys).subtracting(baseByID.keys),
            Set(expected.map { prefix + $0.0 })
        )
        for (suffix, offset, original, replacement) in expected {
            let record = try XCTUnwrap(probeByID[prefix + suffix])
            XCTAssertEqual(record.offset, offset)
            XCTAssertEqual(record.originalWord, original)
            XCTAssertEqual(record.replacementWord, replacement)
        }

        let patched = try GuardedPatchApplier.apply(probe, to: image)
        XCTAssertEqual(patched.dispositions.count, probe.count)
        let output = BinaryImage(data: patched.data)
        for (_, offset, _, replacement) in expected {
            XCTAssertEqual(try output.readUInt32(at: offset), replacement)
        }

        var alteredBytes = image.data
        alteredBytes[0x214d970] ^= 1
        let altered = BinaryImage(data: alteredBytes)
        assertThrows(try KernelAKSResolver.startOwnerVsProviderWorkerProbeRecords(
            in: altered, layout: MachOLayout(image: altered)
        ), matching: { if case .invalidFixture = $0 { true } else { false } })
    }

    func test24C101AKSOwnerPIDProbeIsTenGuardedClientInstructions() throws {
        let image = try cleanImage()
        let base = try KernelBootJITWithAKSStartResolver().resolve(in: image)
        let probe = try KernelBootJITWithAKSStartOwnerPIDProbeResolver().resolve(in: image)
        XCTAssertEqual(base.count, 134)
        XCTAssertEqual(probe.count, base.count + 10)

        let baseByID = Dictionary(uniqueKeysWithValues: base.map { ($0.id, $0) })
        let probeByID = Dictionary(uniqueKeysWithValues: probe.map { ($0.id, $0) })
        XCTAssertTrue(baseByID.allSatisfy { probeByID[$0.key] == $0.value })

        let prefix = "kernel.aks.start.owner-pid-probe."
        let expected: [(String, UInt64, UInt32, UInt32)] = [
            ("load-lock", 0x214d960, 0xD73F_0910, 0xF940_0808),
            ("load-owner", 0x214d964, 0x7941_E268, 0xF940_0D08),
            ("owner-thread-ro", 0x214d968, 0x3720_0108, 0xF942_0509),
            ("owner-proc", 0x214d96c, 0xF940_6E60, 0xF940_0D29),
            ("owner-raw-pid", 0x214d970, 0xB400_00C0, 0xB940_6121),
            ("current-thread", 0x214d974, 0x97FF_D405, 0xD538_D08A),
            ("current-thread-ro", 0x214d978, 0x7941_E268, 0xF942_054B),
            ("current-proc", 0x214d97c, 0x321C_0109, 0xF940_0D6B),
            ("current-pid", 0x214d980, 0x7100_001F, 0xB940_6160),
            ("brk-a1e", 0x214d984, 0x1A88_1128, 0xD421_43C0),
        ]
        XCTAssertEqual(
            Set(probeByID.keys).subtracting(baseByID.keys),
            Set(expected.map { prefix + $0.0 })
        )
        for (suffix, offset, original, replacement) in expected {
            let record = try XCTUnwrap(probeByID[prefix + suffix])
            XCTAssertEqual(record.offset, offset)
            XCTAssertEqual(record.originalWord, original)
            XCTAssertEqual(record.replacementWord, replacement)
        }

        let patched = try GuardedPatchApplier.apply(probe, to: image)
        XCTAssertEqual(patched.dispositions.count, probe.count)
        let output = BinaryImage(data: patched.data)
        for (_, offset, _, replacement) in expected {
            XCTAssertEqual(try output.readUInt32(at: offset), replacement)
        }
        XCTAssertEqual(try output.readUInt32(at: 0x214d988), 0x121A_7908)

        var wrongBuildBytes = image.data
        wrongBuildBytes[0x1000] ^= 1
        let wrongBuild = BinaryImage(data: wrongBuildBytes)
        assertThrows(try KernelAKSResolver.startOwnerPIDProbeRecords(
            in: wrongBuild, layout: MachOLayout(image: wrongBuild)
        ), matching: { if case .invalidFixture = $0 { true } else { false } })

        var alteredPreimageBytes = image.data
        alteredPreimageBytes[0x214d984] ^= 1
        let alteredPreimage = BinaryImage(data: alteredPreimageBytes)
        assertThrows(try KernelAKSResolver.startOwnerPIDProbeRecords(
            in: alteredPreimage, layout: MachOLayout(image: alteredPreimage)
        ), matching: { if case .invalidFixture = $0 { true } else { false } })
        XCTAssertThrowsError(try GuardedPatchApplier.apply(probe, to: alteredPreimage))
    }

    func test24C101SKSEndpointPollCandidateChangesOnlyTheWaitArgument() throws {
        let image = try cleanImage()
        let jitBase = try KernelBootJITWithAKSStartReturnTrapResolver().resolve(in: image)
        let jitCandidate = try KernelBootJITWithAKSStartEndpointWaitPollReturnTrapResolver()
            .resolve(in: image)
        let sepBase = try KernelBootWithSEPResolver().resolve(in: image)
        let sepCandidate = try KernelBootWithSEPEndpointWaitPollResolver().resolve(in: image)
        let id = "kernel.aks.sks-endpoint.wait-poll"

        for (base, candidate) in [(jitBase, jitCandidate), (sepBase, sepCandidate)] {
            XCTAssertEqual(candidate.count, base.count + 1)
            let byID = Dictionary(uniqueKeysWithValues: candidate.map { ($0.id, $0) })
            XCTAssertEqual(Set(byID.keys).subtracting(base.map(\.id)), Set([id]))
            XCTAssertTrue(base.allSatisfy { byID[$0.id] == $0 })
        }

        let record = try XCTUnwrap(jitCandidate.first { $0.id == id })
        XCTAssertEqual(record, try XCTUnwrap(sepCandidate.first { $0.id == id }))
        XCTAssertEqual(record.offset, 0x2176d30)
        XCTAssertEqual(record.originalWord, 0x9280_0001) // MOV X1,#-1
        XCTAssertEqual(record.replacementWord, 0xD280_0001) // MOV X1,#0

        let patched = try GuardedPatchApplier.apply(jitCandidate, to: image)
        XCTAssertEqual(patched.dispositions.count, jitCandidate.count)
        let output = BinaryImage(data: patched.data)
        XCTAssertEqual(try output.readUInt32(at: 0x2176d30), 0xD280_0001)
        XCTAssertEqual(try output.readUInt32(at: 0x214d960), 0xD73F_0910) // stock BLRAA
        XCTAssertEqual(try output.readUInt32(at: 0x214d964), 0xD421_4260) // A13

        var alteredBytes = image.data
        alteredBytes[0x2176d30] ^= 1
        let altered = BinaryImage(data: alteredBytes)
        assertThrows(try KernelAKSResolver.endpointWaitPollRecord(
            in: altered, layout: MachOLayout(image: altered)
        ), matching: { if case .invalidFixture = $0 { true } else { false } })
        XCTAssertThrowsError(try GuardedPatchApplier.apply([record], to: altered))
    }

    func test24C101SKSEndpointWaitEntryTrapKeepsStockClientStart() throws {
        let image = try cleanImage()
        let base = try KernelBootJITWithAKSStartReturnTrapResolver().resolve(in: image)
        let candidate = try KernelBootJITWithAKSStartEndpointWaitEntryTrapResolver()
            .resolve(in: image)
        let id = "kernel.aks.sks-endpoint.wait-entry.brk-a20"
        XCTAssertEqual(candidate.count, base.count + 1)
        let byID = Dictionary(uniqueKeysWithValues: candidate.map { ($0.id, $0) })
        XCTAssertEqual(Set(byID.keys).subtracting(base.map(\.id)), Set([id]))
        XCTAssertTrue(base.allSatisfy { byID[$0.id] == $0 })

        let record = try XCTUnwrap(byID[id])
        XCTAssertEqual(record.offset, 0x2176d30)
        XCTAssertEqual(record.originalWord, 0x9280_0001) // MOV X1,#-1
        XCTAssertEqual(record.replacementWord, 0xD421_4400) // BRK #0xA20

        let output = BinaryImage(data: try GuardedPatchApplier.apply(candidate, to: image).data)
        XCTAssertEqual(try output.readUInt32(at: 0x214d960), 0xD73F_0910) // stock BLRAA
        XCTAssertEqual(try output.readUInt32(at: 0x214d964), 0xD421_4260) // post-call A13
        XCTAssertEqual(try output.readUInt32(at: 0x2176d30), 0xD421_4400)

        var alteredBytes = image.data
        alteredBytes[0x2176d30] ^= 1
        let altered = BinaryImage(data: alteredBytes)
        assertThrows(try KernelAKSResolver.endpointWaitEntryTrapRecord(
            in: altered, layout: MachOLayout(image: altered)
        ), matching: { if case .invalidFixture = $0 { true } else { false } })
    }

    func test24C101DiscoveryNameTrapCapturesOpcodeZeroWithoutChangingSEPPlan() throws {
        let image = try cleanImage()
        let base = try KernelBootWithSEPEndpointWaitPollResolver().resolve(in: image)
        let candidate = try KernelBootWithSEPEndpointWaitPollDiscoveryNameTrapResolver()
            .resolve(in: image)
        let id = "kernel.sep.discovery.name-advertisement.brk-a21"
        XCTAssertEqual(candidate.count, base.count + 1)
        let byID = Dictionary(uniqueKeysWithValues: candidate.map { ($0.id, $0) })
        XCTAssertEqual(Set(byID.keys).subtracting(base.map(\.id)), Set([id]))
        XCTAssertTrue(base.allSatisfy { byID[$0.id] == $0 })

        let record = try XCTUnwrap(byID[id])
        XCTAssertEqual(record.offset, 0x21824e0)
        XCTAssertEqual(record.originalWord, 0x9102_A66B) // ADD X11,X19,#0xa9
        XCTAssertEqual(record.replacementWord, 0xD421_4420) // BRK #0xA21

        let output = BinaryImage(data: try GuardedPatchApplier.apply(candidate, to: image).data)
        XCTAssertEqual(try output.readUInt32(at: 0x21824e0), 0xD421_4420)
        XCTAssertEqual(try output.readUInt32(at: 0x2176d30), 0xD280_0001) // diagnostic poll
        XCTAssertEqual(try output.readUInt32(at: 0x214d960), 0xD73F_0910) // stock start

        var alteredBytes = image.data
        alteredBytes[0x21824e0] ^= 1
        let altered = BinaryImage(data: alteredBytes)
        assertThrows(try KernelAKSResolver.discoveryNameAdvertisementTrapRecord(
            in: altered, layout: MachOLayout(image: altered)
        ), matching: { if case .invalidFixture = $0 { true } else { false } })
        XCTAssertThrowsError(try GuardedPatchApplier.apply([record], to: altered))
    }

    func test24C101MailboxRoutingTrapsCaptureRawWordBeforeDiscovery() throws {
        let image = try cleanImage()
        let base = try KernelBootWithSEPEndpointWaitPollResolver().resolve(in: image)
        let candidate = try KernelBootWithSEPEndpointWaitPollMailboxRoutingTrapsResolver()
            .resolve(in: image)
        let byID = Dictionary(uniqueKeysWithValues: candidate.map { ($0.id, $0) })
        XCTAssertEqual(candidate.count, base.count + 4)
        XCTAssertTrue(base.allSatisfy { byID[$0.id] == $0 })

        let expected: [(String, UInt64, UInt32, UInt32)] = [
            ("kernel.sep.mailbox.mode-four.capture-word", 0x21a1cf0, 0x5280_0088, 0xF940_17E0),
            ("kernel.sep.mailbox.mode-four.brk-a22", 0x21a1cf4, 0xB900_DE68, 0xD421_4440),
            ("kernel.sep.mailbox.discovery-route.capture-word", 0x21a1d28, 0xF940_7A60, 0xF940_17E0),
            ("kernel.sep.mailbox.discovery-route.brk-a23", 0x21a1d2c, 0xB5FF_FE80, 0xD421_4460),
        ]
        XCTAssertEqual(Set(byID.keys).subtracting(base.map(\.id)), Set(expected.map(\.0)))
        for (id, offset, original, replacement) in expected {
            let record = try XCTUnwrap(byID[id])
            XCTAssertEqual(record.offset, offset)
            XCTAssertEqual(record.originalWord, original)
            XCTAssertEqual(record.replacementWord, replacement)
        }

        let output = BinaryImage(data: try GuardedPatchApplier.apply(candidate, to: image).data)
        for (_, offset, _, replacement) in expected {
            XCTAssertEqual(try output.readUInt32(at: offset), replacement)
        }
        XCTAssertEqual(try output.readUInt32(at: 0x2176d30), 0xD280_0001) // diagnostic poll
        XCTAssertEqual(try output.readUInt32(at: 0x214d960), 0xD73F_0910) // stock AKS start

        var alteredBytes = image.data
        alteredBytes[0x21a1cf4] ^= 1
        let altered = BinaryImage(data: alteredBytes)
        assertThrows(try KernelAKSResolver.mailboxRoutingTrapRecords(
            in: altered, layout: MachOLayout(image: altered)
        ), matching: { if case .invalidFixture = $0 { true } else { false } })
        XCTAssertThrowsError(try GuardedPatchApplier.apply(candidate, to: altered))
    }
}
