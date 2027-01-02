import XCTest
@testable import Liter8Core

final class KernelHybridPrivGrantResolverTests: XCTestCase {
    func testResolvesAppliesAndReResolvesIdempotentlyOnSyntheticKernel() throws {
        let builder = SyntheticPrivGrantKernel()
        let image = try builder.buildImage()
        let resolver = KernelHybridPrivGrantResolver()

        let records = try resolver.resolve(in: image)
        // 36 code words + (7 priv entries) * 2 + 1 hook = 51 (trailing {0,0} sentinel verified implicitly)
        XCTAssertEqual(records.count, 51)
        XCTAssertEqual(Set(records.map(\.offset)).count, records.count)

        let expectedCave = builder.zeroRunStart + 1536 * 4
        XCTAssertEqual(records.first?.offset, expectedCave)
        XCTAssertEqual(records.last?.id, "kernel.hybrid-priv-grant.hook")
        XCTAssertEqual(records.last?.offset, builder.privGrantCallOffset)

        let applied = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertTrue(applied.dispositions.values.allSatisfy { $0 == .applied })

        let patched = BinaryImage(data: applied.data)
        XCTAssertEqual(
            ARM64.branchLinkTarget(
                instruction: try patched.readUInt32(at: builder.privGrantCallOffset),
                at: builder.privGrantCallOffset
            ),
            expectedCave
        )
        // Verify sorted-table early-out: b.lo L_deny (w7), adr L_table (w10), b.hi L_deny (w15), b L_loop (w17)
        XCTAssertEqual(try patched.readUInt32(at: expectedCave + UInt64(7 * 4)), 0x5400_0303)
        XCTAssertEqual(try patched.readUInt32(at: expectedCave + UInt64(10 * 4)), 0x1000_0355)
        XCTAssertEqual(try patched.readUInt32(at: expectedCave + UInt64(12 * 4)), 0x3400_0268)
        XCTAssertEqual(try patched.readUInt32(at: expectedCave + UInt64(14 * 4)), 0x5400_0080)
        XCTAssertEqual(try patched.readUInt32(at: expectedCave + UInt64(15 * 4)), 0x5400_0208)
        XCTAssertEqual(try patched.readUInt32(at: expectedCave + UInt64(17 * 4)), 0x17FF_FFFA)
        // Verify sentinel {0, 0} sits at word 36 + 7*2 = 50
        XCTAssertEqual(try patched.readUInt32(at: expectedCave + UInt64(50 * 4)), 0)
        XCTAssertEqual(try patched.readUInt32(at: expectedCave + UInt64(51 * 4)), 0)
        // Verify table starts with sorted privID 1000 and points to "com.apple.adjtime\0"
        let firstPriv = try patched.readUInt32(at: expectedCave + UInt64(36 * 4))
        let firstRel = Int32(bitPattern: try patched.readUInt32(at: expectedCave + UInt64(37 * 4)))
        let entryAddr = Int64(expectedCave + UInt64(36 * 4))
        let strAddr = UInt64(entryAddr + Int64(firstRel))
        XCTAssertEqual(firstPriv, 1000)
        XCTAssertEqual(
            String(bytes: try patched.bytes(at: strAddr, count: 17), encoding: .ascii),
            "com.apple.adjtime"
        )
        // Verify branch to SB_GRANT = movz x0, #0x2, lsl #32
        XCTAssertEqual(try patched.readUInt32(at: expectedCave + UInt64(29 * 4)), 0xD2C0_0040)

        // Idempotent re-resolve and re-apply
        let reresolved = try resolver.resolve(in: patched)
        XCTAssertEqual(reresolved, records)
        let reapplied = try GuardedPatchApplier.apply(reresolved, to: patched)
        XCTAssertEqual(reapplied.data, applied.data)
        XCTAssertTrue(reapplied.dispositions.values.allSatisfy { $0 == .alreadyApplied })
    }

    func testFailsClosedOnMissingAmbiguousAndCorruptInputs() throws {
        let resolver = KernelHybridPrivGrantResolver()

        var missingPrivGrant = SyntheticPrivGrantKernel()
        missingPrivGrant.includePrivGrantCheck = false
        XCTAssertThrowsError(try resolver.resolve(in: try missingPrivGrant.buildImage())) { err in
            guard case PatchfinderError.missingAnchor = err else {
                return XCTFail("expected missingAnchor, got \(err)")
            }
        }

        var missingTable = SyntheticPrivGrantKernel()
        missingTable.includePrivTable = false
        XCTAssertThrowsError(try resolver.resolve(in: try missingTable.buildImage())) { err in
            guard case PatchfinderError.missingAnchor = err else {
                return XCTFail("expected missingAnchor, got \(err)")
            }
        }

        var badGrant = SyntheticPrivGrantKernel()
        badGrant.corruptGrantTerminal = true
        XCTAssertThrowsError(try resolver.resolve(in: try badGrant.buildImage())) { err in
            guard case PatchfinderError.invalidFixture = err else {
                return XCTFail("expected invalidFixture, got \(err)")
            }
        }

        var noCave = SyntheticPrivGrantKernel()
        noCave.includeZeroRun = false
        XCTAssertThrowsError(try resolver.resolve(in: try noCave.buildImage())) { err in
            guard case PatchfinderError.noCandidate = err else {
                return XCTFail("expected noCandidate, got \(err)")
            }
        }

        // Corrupt an already-applied shim word -> fail closed
        let clean = try SyntheticPrivGrantKernel().buildImage()
        let applied = try GuardedPatchApplier.apply(try resolver.resolve(in: clean), to: clean)
        var damaged = applied.data
        let builder = SyntheticPrivGrantKernel()
        let corruptOff = Int(builder.zeroRunStart + 1536 * 4 + 29 * 4)
        damaged[corruptOff] ^= 0x01
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: damaged))) { err in
            guard case PatchfinderError.noCandidate = err else {
                return XCTFail("expected noCandidate on corrupted shim, got \(err)")
            }
        }
    }

    func testResolvesAndStaysDisjointOnReal22H390Kernelcache() throws {
        let kcPath = "/Users/tretrauit/Documents/code/firmware-research/22H390/22H390__iPhone11,6/kernelcache.release.iPhone11,2_4_6"
        guard FileManager.default.fileExists(atPath: kcPath) else {
            throw XCTSkip("22H390 kernelcache not present at \(kcPath)")
        }
        let image = try BinaryImage(contentsOf: URL(fileURLWithPath: kcPath))
        let privRecords = try KernelHybridPrivGrantResolver().resolve(in: image)

        // 36 code words + (43 entries) * 2 + 1 hook = 123 (trailing {0,0} sentinel verified implicitly)
        XCTAssertEqual(privRecords.count, 123)
        XCTAssertEqual(Set(privRecords.map(\.offset)).count, privRecords.count)

        let hybridPlan = try KernelBootHybridSEPResolver().resolve(in: image)
        XCTAssertEqual(Set(hybridPlan.map(\.offset)).count, hybridPlan.count)
        let hybridByOffset = Dictionary(uniqueKeysWithValues: hybridPlan.map { ($0.offset, $0) })
        for rec in privRecords {
            XCTAssertEqual(hybridByOffset[rec.offset], rec, "missing or mismatched \(rec.id) at \(rec.offset.hex)")
        }

        // Verify applying full combined plan and re-resolving KernelHybridPrivGrantResolver is idempotent.
        let applied = try GuardedPatchApplier.apply(hybridPlan, to: image)
        XCTAssertTrue(applied.dispositions.values.allSatisfy { $0 == .applied })
        let patched = BinaryImage(data: applied.data)
        let reresolved = try KernelHybridPrivGrantResolver().resolve(in: patched)
        XCTAssertEqual(reresolved, privRecords)
    }
}

private struct SyntheticPrivGrantKernel {
    var includePrivGrantCheck = true
    var includePrivTable = true
    var corruptGrantTerminal = false
    var includeZeroRun = true

    // Layout: single Mach-O header + __TEXT_EXEC (0x1000..<0x5000) + __DATA (0x5000..<0x8000)
    let textStart: UInt64 = 0x1000
    let textSize: UInt64 = 0x4000
    let dataStart: UInt64 = 0x5000
    let dataSize: UInt64 = 0x3000

    let privGrantEntry: UInt64 = 0x1000
    let privGrantCallOffset: UInt64 = 0x1010
    let evalWrapperOffset: UInt64 = 0x1040
    let privCheckEntry: UInt64 = 0x1060
    let amfiInitOffset: UInt64 = 0x10A0
    let copyEntOffset: UInt64 = 0x10D0
    let releaseOffset: UInt64 = 0x1100
    let isBoolTrueOffset: UInt64 = 0x1140
    let safeMetaCastOffset: UInt64 = 0x11A0
    let osBoolInitOffset: UInt64 = 0x11D0
    let callerOffset: UInt64 = 0x1200
    let zeroRunStart: UInt64 = 0x1210 // contiguous zeros right after callerOffset (0x1210..<0x5000)

    let sandboxStrOff: UInt64 = 0x5000
    let descStrOff: UInt64 = 0x5010
    let amfiStrOff: UInt64 = 0x5030
    let osBoolStrOff: UInt64 = 0x5050
    let policyOff: UInt64 = 0x5100
    let mpcOpsOff: UInt64 = 0x5140
    let osBoolMetaOff: UInt64 = 0x5200
    let osBoolMetaPtrOff: UInt64 = 0x5210
    let osBoolGotOff: UInt64 = 0x5220
    let nodeBaseOff: UInt64 = 0x5400
    let strBaseOff: UInt64 = 0x6000

    func buildImage() throws -> BinaryImage {
        var data = Data(repeating: 0, count: 0x8000)

        func writeU32(_ val: UInt32, at off: UInt64) {
            var le = val.littleEndian
            withUnsafeBytes(of: &le) { data.replaceSubrange(Int(off)..<Int(off) + 4, with: $0) }
        }
        func writeU64(_ val: UInt64, at off: UInt64) {
            var le = val.littleEndian
            withUnsafeBytes(of: &le) { data.replaceSubrange(Int(off)..<Int(off) + 8, with: $0) }
        }
        func writeU16(_ val: UInt16, at off: UInt64) {
            var le = val.littleEndian
            withUnsafeBytes(of: &le) { data.replaceSubrange(Int(off)..<Int(off) + 2, with: $0) }
        }
        func writeCString(_ s: String, at off: UInt64) {
            let bytes = Data((s + "\0").utf8)
            data.replaceSubrange(Int(off)..<Int(off) + bytes.count, with: bytes)
        }
        func writeADRPAdd(reg: UInt32, from off: UInt64, target: UInt64) {
            writeU32(ARM64.encodeADRP(register: reg, instructionOffset: off, target: target)!, at: off)
            writeU32(ARM64.encodeAddImmediate(destination: reg, source: reg, immediate: UInt32(target & 0xFFF))!, at: off + 4)
        }

        // Minimal Mach-O 64-bit header with 2 LC_SEGMENT_64 commands (__TEXT_EXEC, __DATA)
        writeU32(0xFEED_FACF, at: 0) // MH_MAGIC_64
        writeU32(0x0100_000C, at: 4) // CPU_TYPE_ARM64
        writeU32(0, at: 8)
        writeU32(2, at: 12)          // MH_EXECUTE
        writeU32(2, at: 16)          // ncmds
        writeU32(144, at: 20)        // sizeofcmds (72 * 2)
        // __TEXT_EXEC segment
        var off: UInt64 = 32
        writeU32(0x19, at: off)
        writeU32(72, at: off + 4)
        data.replaceSubrange(Int(off + 8)..<Int(off + 19), with: Data("__TEXT_EXEC".utf8))
        writeU64(textStart, at: off + 24) // vmaddr == fileOffset
        writeU64(textSize, at: off + 32)
        writeU64(textStart, at: off + 40)
        writeU64(textSize, at: off + 48)
        writeU32(5, at: off + 56) // maxprot R-X
        writeU32(5, at: off + 60) // initprot R-X
        // __DATA segment
        off += 72
        writeU32(0x19, at: off)
        writeU32(72, at: off + 4)
        data.replaceSubrange(Int(off + 8)..<Int(off + 14), with: Data("__DATA".utf8))
        writeU64(dataStart, at: off + 24)
        writeU64(dataSize, at: off + 32)
        writeU64(dataStart, at: off + 40)
        writeU64(dataSize, at: off + 48)
        writeU32(3, at: off + 56)
        writeU32(3, at: off + 60)

        // Strings & mac_policy_conf
        writeCString("Sandbox", at: sandboxStrOff)
        writeCString("Seatbelt sandbox policy", at: descStrOff)
        writeCString("AppleMobileFileIntegrity", at: amfiStrOff)
        writeCString("OSBoolean", at: osBoolStrOff)
        writeU64(sandboxStrOff, at: policyOff)
        writeU64(descStrOff, at: policyOff + 8)
        writeU64(mpcOpsOff, at: policyOff + 0x20)
        writeU64(privGrantEntry, at: mpcOpsOff)
        writeU64(privCheckEntry, at: mpcOpsOff + 8)

        // mpo_priv_grant
        writeU32(ARM64.pacibsp, at: privGrantEntry)
        writeU32(0xB900_F3E1, at: privGrantEntry + 4)  // str w1, [sp, #0xf0]
        writeU32(0x9100_03E2, at: privGrantEntry + 8)  // mov x2, sp
        writeU32(0x5280_1661, at: privGrantEntry + 12) // mov w1, #0xb3
        writeU32(ARM64.encodeDirectBranch(link: true, instructionOffset: privGrantCallOffset, target: evalWrapperOffset)!, at: privGrantCallOffset)
        writeU32(includePrivGrantCheck ? 0xF25F_001F : ARM64.nop, at: privGrantEntry + 20)
        writeU32(0x1A9F_17E0, at: privGrantEntry + 24)
        writeU32(0xD65F_0FFF, at: privGrantEntry + 28)

        // eval_wrapper
        writeU32(ARM64.pacibsp, at: evalWrapperOffset)
        writeU32(ARM64.ret, at: evalWrapperOffset + 4)

        // mpo_priv_check (calls eval_wrapper for recovery test)
        writeU32(ARM64.pacibsp, at: privCheckEntry)
        writeU32(0x5280_1661, at: privCheckEntry + 4)
        writeU32(ARM64.encodeDirectBranch(link: true, instructionOffset: privCheckEntry + 8, target: evalWrapperOffset)!, at: privCheckEntry + 8)
        writeU32(0xD65F_0FFF, at: privCheckEntry + 12)

        // AMFI init -> copyEntitlement
        writeU32(ARM64.pacibsp, at: amfiInitOffset)
        writeADRPAdd(reg: 0, from: amfiInitOffset + 4, target: amfiStrOff)
        writeU32(0xD65F_0FFF, at: amfiInitOffset + 12)

        writeU32(ARM64.pacibsp, at: copyEntOffset)
        writeU32(ARM64.encodeDirectBranch(link: true, instructionOffset: copyEntOffset + 4, target: amfiInitOffset)!, at: copyEntOffset + 4)
        writeU32(0xD65F_0FFF, at: copyEntOffset + 8)

        // OSObject::release stub
        writeU32(ARM64.btiC, at: releaseOffset)
        writeU32(0xB400_0160, at: releaseOffset + 4)
        writeU32(0xF940_0010, at: releaseOffset + 8)
        writeU32(0xAA00_03F1, at: releaseOffset + 12)
        writeU32(0xF2F9_B431, at: releaseOffset + 16)
        writeU32(0xDAC1_1A30, at: releaseOffset + 20)
        writeU32(0xF842_8E08, at: releaseOffset + 24)
        writeU32(ARM64.ret, at: releaseOffset + 28)

        // OSBoolean::gMetaClass pointer & GOT slot
        writeU64(osBoolMetaOff, at: osBoolMetaPtrOff)
        writeU64(osBoolMetaPtrOff, at: osBoolGotOff)

        // OSBoolean init
        writeU32(ARM64.pacibsp, at: osBoolInitOffset)
        writeADRPAdd(reg: 0, from: osBoolInitOffset + 4, target: osBoolMetaOff)
        writeADRPAdd(reg: 1, from: osBoolInitOffset + 12, target: osBoolStrOff)
        writeU32(0xD65F_0FFF, at: osBoolInitOffset + 20)

        // isOSBooleanTrue helper
        writeU32(ARM64.pacibsp, at: isBoolTrueOffset)
        writeU32(ARM64.encodeADRP(register: 8, instructionOffset: isBoolTrueOffset + 4, target: osBoolGotOff)!, at: isBoolTrueOffset + 4)
        writeU32(0xF940_0108 | (UInt32((osBoolGotOff & 0xFFF) / 8) << 10), at: isBoolTrueOffset + 8)
        writeU32(0xF940_0101, at: isBoolTrueOffset + 12)
        writeU32(ARM64.encodeDirectBranch(link: true, instructionOffset: isBoolTrueOffset + 16, target: safeMetaCastOffset)!, at: isBoolTrueOffset + 16)
        writeU32(0xB400_0093, at: isBoolTrueOffset + 20)
        writeU32(0xF100_001F, at: isBoolTrueOffset + 24)
        writeU32(0x1A9F_07E8, at: isBoolTrueOffset + 28)
        writeU32(0x3900_0268, at: isBoolTrueOffset + 32)
        writeU32(0xB400_0060, at: isBoolTrueOffset + 36)
        writeU32(0xF940_0010, at: isBoolTrueOffset + 40)
        writeU32(0xAA00_03F1, at: isBoolTrueOffset + 44)
        writeU32(0xF2F9_B431, at: isBoolTrueOffset + 48)
        writeU32(0xDAC1_1A30, at: isBoolTrueOffset + 52)
        writeU32(0xF848_8E08, at: isBoolTrueOffset + 56)
        writeU32(ARM64.ret, at: isBoolTrueOffset + 60)

        // safeMetaCast
        writeU32(ARM64.pacibsp, at: safeMetaCastOffset)
        writeU32(ARM64.ret, at: safeMetaCastOffset + 4)

        // Caller exercising copyEntitlement -> releaseOSObject
        writeU32(ARM64.pacibsp, at: callerOffset)
        writeU32(ARM64.encodeDirectBranch(link: true, instructionOffset: callerOffset + 4, target: copyEntOffset)!, at: callerOffset + 4)
        writeU32(ARM64.encodeDirectBranch(link: true, instructionOffset: callerOffset + 8, target: releaseOffset)!, at: callerOffset + 8)
        writeU32(0xD65F_0FFF, at: callerOffset + 12)

        if !includeZeroRun {
            // Fill zeroRun with NOPs so cave finder fails closed.
            var c = zeroRunStart
            while c < textStart + textSize {
                writeU32(ARM64.nop, at: c)
                c += 4
            }
        }

        // Sandbox privilege-id tree: 7 entries (6 anchors + 1015 via flt=0x2b)
        if includePrivTable {
            let entries: [(UInt16, String, UInt16)] = [
                (14006, "com.apple.private.vfs.setsize", 0),
                (10004, "com.apple.private.necp.policies", 6),
                (10001, "com.apple.private.network.socket-delegate", 12),
                (1015,  "com.apple.private.kernel.override-cpumon", 18),
                (6001,  "com.apple.private.kernel.jetsam", 24),
                (6000,  "vm-pressure-level", 30),
                (1000,  "com.apple.adjtime", 34),
            ]
            // Write length-prefixed entitlement strings at strBaseOff + arg*8
            for (_, s, arg) in entries {
                let recOff = strBaseOff + UInt64(arg) * 8
                let utf8 = Data((s + "\0").utf8)
                writeU16(UInt16(utf8.count), at: recOff)
                data.replaceSubrange(Int(recOff + 2)..<Int(recOff + 2 + UInt64(utf8.count)), with: utf8)
            }
            // Nodes 0..6 are 0x2a chain; nodes 7..13 are match nodes; node 14 is 0x2b wrapper for 1015;
            // node 15 is GRANT (01 02); node 16 is DENY (01 00).
            let grantIdx: UInt16 = 15
            let denyIdx: UInt16 = 16
            writeU64(corruptGrantTerminal ? 0x0000_0000_0000_0301 : 0x0000_0000_0000_0201, at: nodeBaseOff + UInt64(grantIdx) * 8)
            writeU64(0x0000_0000_0000_0001, at: nodeBaseOff + UInt64(denyIdx) * 8)

            // Match target order reversed so last 0x2a node (idx 6, priv=1000) has matchIdx=7 immediately after it!
            for (i, (pid, _, arg)) in entries.enumerated() {
                let chainOff = nodeBaseOff + UInt64(i) * 8
                let matchNodeIdx = UInt16(13 - i) // i=6 -> 7, i=0 -> 13
                let unmatchIdx = (i + 1 < entries.count) ? UInt16(i + 1) : denyIdx
                data[Int(chainOff)] = 0x00
                data[Int(chainOff) + 1] = 0x2A
                writeU16(pid, at: chainOff + 2)
                writeU16(pid == 1015 ? 14 : matchNodeIdx, at: chainOff + 4)
                writeU16(unmatchIdx, at: chainOff + 6)

                let mOff = nodeBaseOff + UInt64(matchNodeIdx) * 8
                data[Int(mOff)] = 0x00
                data[Int(mOff) + 1] = 0x57
                writeU16(arg, at: mOff + 2)
                writeU16(grantIdx, at: mOff + 4)
                writeU16(denyIdx, at: mOff + 6)
            }
            // Node 14: flt=0x2b wrapper -> u=10 (matchNodeIdx for i=3, 1015)
            let wrapOff = nodeBaseOff + 14 * 8
            data[Int(wrapOff)] = 0x00
            data[Int(wrapOff) + 1] = 0x2B
            writeU16(5, at: wrapOff + 2)
            writeU16(10, at: wrapOff + 4)
            writeU16(grantIdx, at: wrapOff + 6)
        }

        return BinaryImage(data: data)
    }
}
