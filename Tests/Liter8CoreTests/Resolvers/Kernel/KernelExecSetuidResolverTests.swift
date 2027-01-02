import Foundation
import XCTest
@testable import Liter8Core

/// Synthetic and real-fixture coverage for `KernelExecSetuidResolver`.
final class KernelExecSetuidResolverTests: XCTestCase {
    private let execFileBase: UInt64 = 0x4000
    private let execVMBase: UInt64 = 0xFFFF_FFF0_0814_8000
    private let execFileSize: UInt64 = 0x4000
    private let constFileBase: UInt64 = 0x8000
    private let constVMBase: UInt64 = 0xFFFF_FFF0_0700_0000
    private let constFileSize: UInt64 = 0x4000

    private let fingerprint22H390 = "xnu-11417.140.69.706.66~1/RELEASE_ARM64_T8020"
    private let fingerprint24A435 = "xnu-13432.2.10~2/RELEASE_ARM64_T8030"

    private func kernel22H390URL() throws -> URL {
        let url = liter8PrivateFixtureRoot(from: #filePath)
            .appendingPathComponent("offsets/22H390/kernelcache.release.iphone11.bin")
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw XCTSkip("local 22H390 kernelcache fixture is absent")
        }
        return url
    }

    // MARK: - Real 22H390 fixture

    func testResolvesAndAppliesIdempotentlyOnReal22H390Kernel() throws {
        let image = try BinaryImage(contentsOf: kernel22H390URL())
        let direct = try KernelExecSetuidResolver().resolve(in: image)
        let required = try KernelExecSetuidResolver.requiredRecords(in: image)

        XCTAssertEqual(direct, required)
        XCTAssertEqual(direct.count, 77)
        XCTAssertEqual(direct.last?.id, "kernel.exec-handle-sugid.member-vsgid-entry")
        XCTAssertEqual(direct[75].id, "kernel.exec-handle-sugid.sugid-entry")

        let firstApply = try GuardedPatchApplier.apply(direct, to: image)
        for record in direct {
            XCTAssertEqual(firstApply.dispositions[record.id], .applied)
        }

        let patchedImage = BinaryImage(data: firstApply.data)
        let reResolved = try KernelExecSetuidResolver().resolve(in: patchedImage)
        XCTAssertEqual(reResolved, direct)

        let secondApply = try GuardedPatchApplier.apply(reResolved, to: patchedImage)
        for record in direct {
            XCTAssertEqual(secondApply.dispositions[record.id], .alreadyApplied)
        }
        XCTAssertEqual(secondApply.data, firstApply.data)
    }

    func testRejectsPartialAndCorruptStateOnReal22H390Kernel() throws {
        let image = try BinaryImage(contentsOf: kernel22H390URL())
        let records = try KernelExecSetuidResolver().resolve(in: image)
        let sugidEntry = try XCTUnwrap(records.first { $0.id == "kernel.exec-handle-sugid.sugid-entry" })

        // Mixed state: only primary branch patched while member branch remains stock.
        var partialData = image.data
        partialData.replaceSubrange(
            Int(sugidEntry.offset)..<Int(sugidEntry.offset) + 4,
            with: sugidEntry.replacementBytes
        )
        assertThrows(try KernelExecSetuidResolver().resolve(in: BinaryImage(data: partialData))) {
            if case .noCandidate = $0 { return true } else { return false }
        }

        // Already-applied branches pointing to a corrupted cave word must fail closed.
        let applied = try GuardedPatchApplier.apply(records, to: image)
        var corruptCave = applied.data
        corruptCave[Int(records[0].offset)] ^= 0x01
        assertThrows(try KernelExecSetuidResolver().resolve(in: BinaryImage(data: corruptCave))) {
            if case .noCandidate = $0 { return true } else { return false }
        }
    }

    func testBootJITBootSEPAndBootSEPTFP0IncludeExecSetuidOnReal22H390Kernel() throws {
        let image = try BinaryImage(contentsOf: kernel22H390URL())
        let expectedIDs = Set([
            "kernel.exec-handle-sugid.sugid-entry",
            "kernel.exec-handle-sugid.member-vsgid-entry",
            "kernel.exec-handle-sugid.setuid-shim.0",
            "kernel.exec-handle-sugid.setuid-shim.74",
        ])

        for plan in [
            try KernelBootJITResolver().resolve(in: image),
            try KernelBootWithSEPResolver().resolve(in: image),
            try KernelBootWithSEPTFP0Resolver().resolve(in: image),
        ] {
            let matching = Set(plan.map(\.id)).intersection(expectedIDs)
            XCTAssertEqual(matching, expectedIDs)
            let result = try GuardedPatchApplier.apply(plan, to: image)
            for id in expectedIDs {
                XCTAssertEqual(result.dispositions[id], .applied)
            }
        }
    }

    // MARK: - Synthetic tests

    func testSyntheticResolveApplyAndReResolveIdempotently() throws {
        let image = try makeSyntheticKernel(fingerprint: fingerprint22H390)
        let records = try KernelExecSetuidResolver().resolve(in: image)
        XCTAssertEqual(records.count, 77)
        XCTAssertEqual(try KernelExecSetuidResolver.requiredRecords(in: image), records)

        let applied = try GuardedPatchApplier.apply(records, to: image)
        let patched = BinaryImage(data: applied.data)
        let reResolved = try KernelExecSetuidResolver().resolve(in: patched)
        XCTAssertEqual(reResolved, records)
    }

    func testProfileOptInGatesRequiredRecords() throws {
        let unregistered = try makeSyntheticKernel(fingerprint: nil)
        XCTAssertEqual(try KernelExecSetuidResolver.requiredRecords(in: unregistered), [])
        XCTAssertEqual(try KernelExecSetuidResolver().resolve(in: unregistered).count, 77)

        let ios27 = try makeSyntheticKernel(fingerprint: fingerprint24A435)
        XCTAssertEqual(try KernelExecSetuidResolver.requiredRecords(in: ios27), [])
        XCTAssertEqual(try KernelExecSetuidResolver().resolve(in: ios27).count, 77)

        let ios18 = try makeSyntheticKernel(fingerprint: fingerprint22H390)
        XCTAssertEqual(try KernelExecSetuidResolver.requiredRecords(in: ios18).count, 77)
    }

    func testMissingDevNullAnchorThrows() throws {
        let image = try makeSyntheticKernel(includeDevNull: false)
        assertThrows(try KernelExecSetuidResolver().resolve(in: image)) {
            if case .missingAnchor = $0 { return true } else { return false }
        }
    }

    func testAmbiguousDevNullXrefThrows() throws {
        let image = try makeSyntheticKernel(duplicateDevNullXref: true)
        assertThrows(try KernelExecSetuidResolver().resolve(in: image)) {
            if case .ambiguousCandidate = $0 { return true } else { return false }
        }
    }

    func testMissingProcUpdateCallThrows() throws {
        let image = try makeSyntheticKernel(includeProcUpdateCall: false)
        assertThrows(try KernelExecSetuidResolver().resolve(in: image)) {
            if case .noCandidate = $0 { return true } else { return false }
        }
    }

    func testNoAvailableCaveThrows() throws {
        let image = try makeSyntheticKernel(fillCaveWithNops: true)
        assertThrows(try KernelExecSetuidResolver().resolve(in: image)) {
            if case .noCandidate = $0 { return true } else { return false }
        }
    }

    // MARK: - Synthetic Mach-O Builder

    private func makeSyntheticKernel(
        fingerprint: String? = nil,
        includeDevNull: Bool = true,
        duplicateDevNullXref: Bool = false,
        includeProcUpdateCall: Bool = true,
        fillCaveWithNops: Bool = false
    ) throws -> BinaryImage {
        var data = Data(count: Int(constFileBase + constFileSize))

        // Fill __TEXT_EXEC with NOPs except an explicit zero padding cave at the tail.
        let caveStart = execFileBase + 0x2000
        let caveEnd = execFileBase + 0x2800
        var off = execFileBase
        while off < execFileBase + execFileSize {
            let word: UInt32 = (!fillCaveWithNops && off >= caveStart && off < caveEnd) ? 0 : ARM64.nop
            writeUInt32(word, at: off, in: &data)
            off += 4
        }

        // Write Mach-O 64-bit header with 2 LC_SEGMENT_64 commands (__TEXT_EXEC, __TEXT_CONST).
        writeUInt32(0xFEED_FACF, at: 0, in: &data)
        writeUInt32(0x0100_000C, at: 4, in: &data) // CPU_TYPE_ARM64
        writeUInt32(2, at: 8, in: &data)
        writeUInt32(2, at: 12, in: &data)
        writeUInt32(2, at: 16, in: &data) // ncmds
        writeUInt32(144, at: 20, in: &data) // sizeofcmds
        writeSegment(
            name: "__TEXT_EXEC",
            vmaddr: execVMBase,
            vmsize: execFileSize,
            fileoff: execFileBase,
            filesize: execFileSize,
            prot: 5,
            at: 32,
            in: &data
        )
        writeSegment(
            name: "__TEXT_CONST",
            vmaddr: constVMBase,
            vmsize: constFileSize,
            fileoff: constFileBase,
            filesize: constFileSize,
            prot: 1,
            at: 104,
            in: &data
        )

        // Place "/dev/null\0" in __TEXT_CONST preceded by NUL.
        let devNullFileOff = constFileBase + 0x100
        let devNullVA = constVMBase + 0x100
        if includeDevNull {
            let bytes = Array("/dev/null".utf8) + [0]
            data.replaceSubrange(Int(devNullFileOff)..<Int(devNullFileOff) + bytes.count, with: bytes)
        }
        if let fp = fingerprint {
            let fpOff = Int(constFileBase + 0x200)
            let bytes = Array(fp.utf8) + [0]
            data.replaceSubrange(fpOff..<fpOff + bytes.count, with: bytes)
        }

        // Helper target `kauth_cred_proc_update` at execFileBase + 0x100.
        let procUpdateOff = execFileBase + 0x100
        writeUInt32(0xD503_237F, at: procUpdateOff, in: &data) // pacibsp
        writeUInt32(0xD65F_0FFF, at: procUpdateOff + 4, in: &data) // retab

        // Synthetic `exec_handle_sugid` at execFileBase + 0x200.
        let fnStart = execFileBase + 0x200
        let fnVA = execVMBase + 0x200
        func va(_ fileOff: UInt64) -> UInt64 { execVMBase + (fileOff - execFileBase) }

        let checkVsgidOff = fnStart + 0x38
        let gidMemberOff = fnStart + 0x48
        let sugidEntryOff = fnStart + 0x70
        let macTransOff = fnStart + 0x78
        let postMacOff = fnStart + 0x98
        let memberPrimaryOff = fnStart + 0xB8
        let devNullRefOff = fnStart + 0xD8
        let nextFnOff = fnStart + 0xF0

        writeUInt32(0xD503_237F, at: fnStart, in: &data) // pacibsp
        writeUInt32(0x5280_2008, at: fnStart + 0x10, in: &data) // mov w8, #0x100
        writeUInt32(0xB828_12E8, at: fnStart + 0x14, in: &data) // ldclr w8, w8, [x23]
        writeUInt32(0xF940_1A89, at: fnStart + 0x18, in: &data) // ldr x9, [x20, #0x30]
        writeUInt32(0x7940_9928, at: fnStart + 0x1C, in: &data) // ldrh w8, [x9, #0x4c]
        writeUInt32(encodeTbz(rt: 8, bit: 11, nonZero: false, from: fnStart + 0x20, to: checkVsgidOff), at: fnStart + 0x20, in: &data)
        writeUInt32(0xB940_1ACA, at: fnStart + 0x24, in: &data) // ldr w10, [x22, #0x18]
        writeUInt32(0xB940_452B, at: fnStart + 0x28, in: &data) // ldr w11, [x9, #0x44]
        writeUInt32(0x6B0B_015F, at: fnStart + 0x2C, in: &data) // cmp w10, w11
        writeUInt32(encodeBCond(cond: 1, from: fnStart + 0x30, to: sugidEntryOff), at: fnStart + 0x30, in: &data) // b.ne sugidEntry

        // checkVsgid
        writeUInt32(encodeTbz(rt: 8, bit: 10, nonZero: true, from: checkVsgidOff, to: gidMemberOff), at: checkVsgidOff, in: &data)

        // gidMember
        writeUInt32(0x7940_4AC8, at: gidMemberOff, in: &data) // ldrh w8, [x22, #0x24]
        writeUInt32(0xB400_0128, at: gidMemberOff + 4, in: &data) // cbz x8, ...
        writeUInt32(0xB940_4929, at: gidMemberOff + 8, in: &data) // ldr w9, [x9, #0x48]
        writeUInt32(0x9100_A2CA, at: gidMemberOff + 12, in: &data) // add x10, x22, #0x28
        writeUInt32(encodeBCond(cond: 0, from: gidMemberOff + 16, to: memberPrimaryOff), at: gidMemberOff + 16, in: &data) // b.eq memberPrimary

        // sugidEntry
        writeUInt32(0x5280_0016, at: sugidEntryOff, in: &data) // mov w22, #0
        writeUInt32(encodeCbz(reg: 0, nonZero: false, from: sugidEntryOff + 4, to: postMacOff), at: sugidEntryOff + 4, in: &data)

        // macTransitionBlock
        if includeProcUpdateCall {
            writeUInt32(0xAA13_03E0, at: macTransOff + 8, in: &data) // mov x0, x19
            writeUInt32(0x5280_0001, at: macTransOff + 12, in: &data) // mov w1, #0
            writeUInt32(encodeB(from: macTransOff + 16, to: procUpdateOff, link: true), at: macTransOff + 16, in: &data)
        }

        // memberPrimary
        writeUInt32(0x5280_0036, at: memberPrimaryOff + 12, in: &data) // mov w22, #1
        writeUInt32(encodeCbz(reg: 0, nonZero: true, from: memberPrimaryOff + 16, to: macTransOff), at: memberPrimaryOff + 16, in: &data)
        writeUInt32(encodeB(from: memberPrimaryOff + 20, to: postMacOff, link: false), at: memberPrimaryOff + 20, in: &data)

        // ADRP + ADD referencing "/dev/null" inside exec_handle_sugid
        let adrp = try XCTUnwrap(ARM64.encodeADRP(register: 0, instructionOffset: va(devNullRefOff), target: devNullVA))
        let add = try XCTUnwrap(ARM64.encodeAddImmediate(destination: 0, source: 0, immediate: UInt32(devNullVA & 0xFFF)))
        writeUInt32(adrp, at: devNullRefOff, in: &data)
        writeUInt32(add, at: devNullRefOff + 4, in: &data)
        writeUInt32(0xD65F_0FFF, at: devNullRefOff + 8, in: &data) // retab

        // Next function boundary
        writeUInt32(0xD503_237F, at: nextFnOff, in: &data) // pacibsp
        if duplicateDevNullXref {
            let adrp2 = try XCTUnwrap(ARM64.encodeADRP(register: 1, instructionOffset: va(nextFnOff + 4), target: devNullVA))
            let add2 = try XCTUnwrap(ARM64.encodeAddImmediate(destination: 1, source: 1, immediate: UInt32(devNullVA & 0xFFF)))
            writeUInt32(adrp2, at: nextFnOff + 4, in: &data)
            writeUInt32(add2, at: nextFnOff + 8, in: &data)
        }
        _ = fnVA
        return BinaryImage(data: data)
    }

    private func writeSegment(
        name: String,
        vmaddr: UInt64,
        vmsize: UInt64,
        fileoff: UInt64,
        filesize: UInt64,
        prot: UInt32,
        at offset: UInt64,
        in data: inout Data
    ) {
        writeUInt32(0x19, at: offset, in: &data)
        writeUInt32(72, at: offset + 4, in: &data)
        let nameBytes = Array(name.utf8.prefix(16))
        data.replaceSubrange(Int(offset + 8)..<Int(offset + 8) + nameBytes.count, with: nameBytes)
        writeUInt64(vmaddr, at: offset + 24, in: &data)
        writeUInt64(vmsize, at: offset + 32, in: &data)
        writeUInt64(fileoff, at: offset + 40, in: &data)
        writeUInt64(filesize, at: offset + 48, in: &data)
        writeUInt32(prot, at: offset + 56, in: &data)
        writeUInt32(prot, at: offset + 60, in: &data)
    }

    private func encodeB(from: UInt64, to: UInt64, link: Bool) -> UInt32 {
        let delta = (Int64(to) - Int64(from)) >> 2
        return (link ? 0x9400_0000 : 0x1400_0000) | (UInt32(bitPattern: Int32(delta)) & 0x03FF_FFFF)
    }

    private func encodeCbz(reg: UInt32, nonZero: Bool, from: UInt64, to: UInt64) -> UInt32 {
        let delta = (Int64(to) - Int64(from)) >> 2
        return (nonZero ? 0x3500_0000 : 0x3400_0000) | ((UInt32(bitPattern: Int32(delta)) & 0x7FFFF) << 5) | reg
    }

    private func encodeBCond(cond: UInt32, from: UInt64, to: UInt64) -> UInt32 {
        let delta = (Int64(to) - Int64(from)) >> 2
        return 0x5400_0000 | ((UInt32(bitPattern: Int32(delta)) & 0x7FFFF) << 5) | (cond & 0xF)
    }

    private func encodeTbz(rt: UInt32, bit: UInt32, nonZero: Bool, from: UInt64, to: UInt64) -> UInt32 {
        let delta = (Int64(to) - Int64(from)) >> 2
        return (nonZero ? 0x3700_0000 : 0x3600_0000)
            | ((bit & 0x1F) << 19)
            | ((UInt32(bitPattern: Int32(delta)) & 0x3FFF) << 5)
            | (rt & 0x1F)
    }

    private func writeUInt32(_ value: UInt32, at offset: UInt64, in data: inout Data) {
        data.replaceSubrange(
            Int(offset)..<Int(offset) + 4,
            with: withUnsafeBytes(of: value.littleEndian, Array.init)
        )
    }

    private func writeUInt64(_ value: UInt64, at offset: UInt64, in data: inout Data) {
        data.replaceSubrange(
            Int(offset)..<Int(offset) + 8,
            with: withUnsafeBytes(of: value.littleEndian, Array.init)
        )
    }

    private func assertThrows<T>(
        _ expression: @autoclosure () throws -> T,
        matching predicate: (PatchfinderError) -> Bool,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        do {
            _ = try expression()
            XCTFail("Expected PatchfinderError", file: file, line: line)
        } catch let error as PatchfinderError {
            XCTAssertTrue(predicate(error), "Unexpected error: \(error)", file: file, line: line)
        } catch {
            XCTFail("Unexpected non-PatchfinderError: \(error)", file: file, line: line)
        }
    }
}
