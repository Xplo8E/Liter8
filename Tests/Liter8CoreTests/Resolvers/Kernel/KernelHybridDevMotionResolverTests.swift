import Foundation
import XCTest
@testable import Liter8Core

final class KernelHybridDevMotionResolverTests: XCTestCase {
    private static let textVA: UInt64 = 0xFFFF_FFF0_0700_4000
    private static let textExecVA: UInt64 = 0xFFFF_FFF0_0700_C000
    private static let textExecFileOff: UInt64 = 0x4000
    private static let textExecSize: UInt64 = 0x4000 // 4096 words (> 2816 + 40 + 448 = 3304)

    func testResolvesAppliesAndReResolvesIdempotentlyOnSyntheticKernel() throws {
        let raw = buildSyntheticKernel()
        let image = BinaryImage(data: raw)
        let resolver = KernelHybridDevMotionResolver()

        let cleanRecords = try resolver.resolve(in: image)
        XCTAssertEqual(cleanRecords.count, 43)
        XCTAssertEqual(Set(cleanRecords.map(\.offset)).count, 43)

        let allocRec = try XCTUnwrap(cleanRecords.first { $0.id == "kernel.hybrid-devmotion.alloc-size" })
        XCTAssertEqual(allocRec.originalBytes, Data(UInt32(0x9100_7361).littleEndianBytes))
        XCTAssertEqual(allocRec.replacementBytes, Data(UInt32(0x9100_72A1).littleEndianBytes))

        let prepareRec = try XCTUnwrap(cleanRecords.first { $0.id == "kernel.hybrid-devmotion.prepare-hook" })
        XCTAssertEqual(prepareRec.originalBytes, Data(UInt32(0x2A15_03FB).littleEndianBytes))

        let sentinelRec = try XCTUnwrap(cleanRecords.first { $0.id == "kernel.hybrid-devmotion.shim.36" })
        XCTAssertEqual(sentinelRec.replacementBytes, Data(UInt32(0x52B7_F009).littleEndianBytes)) // movz w9, #0xbf80, lsl #16

        let patchedData = try GuardedPatchApplier.apply(cleanRecords, to: image).data
        let patchedImage = BinaryImage(data: patchedData)

        let reResolved = try resolver.resolve(in: patchedImage)
        XCTAssertEqual(reResolved, cleanRecords)

        let reApplied = try GuardedPatchApplier.apply(reResolved, to: patchedImage).data
        XCTAssertEqual(reApplied, patchedData)
    }

    func testFailsClosedOnMissingAmbiguousCorruptMixedAndSmallCave() throws {
        let resolver = KernelHybridDevMotionResolver()
        let base = buildSyntheticKernel()

        // 1. Missing vendorDefinedEvent anchor.
        var missingAnchor = base
        writeUInt32(0xD503_201F, at: Int(Self.textExecFileOff + 0x230), in: &missingAnchor)
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: missingAnchor)))

        // 2. Duplicate/ambiguous anchor.
        var dupAnchor = base
        let src = Int(Self.textExecFileOff + 0x230)
        let dst = Int(Self.textExecFileOff + 0x330)
        dupAnchor.replaceSubrange(dst..<(dst + 12), with: dupAnchor[src..<(src + 12)])
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: dupAnchor)))

        // 3. Corrupted surrounding context instruction (`mov w10, #2`).
        var badContext = base
        writeUInt32(0x5280_006A, at: Int(Self.textExecFileOff + 0x230 - 0x14), in: &badContext)
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: badContext)))

        // 4. Clean prepare-hook paired with patched alloc-size (mixed state).
        var mixedClean = base
        writeUInt32(0x9100_72A1, at: Int(Self.textExecFileOff + 0x230 - 0x2C), in: &mixedClean)
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: mixedClean)))

        // 5. Patched image with reverted alloc-size (mixed state).
        let cleanRecords = try resolver.resolve(in: BinaryImage(data: base))
        let patched = try GuardedPatchApplier.apply(cleanRecords, to: BinaryImage(data: base)).data
        var mixedPatched = patched
        let allocRec = try XCTUnwrap(cleanRecords.first { $0.id == "kernel.hybrid-devmotion.alloc-size" })
        mixedPatched.replaceSubrange(Int(allocRec.offset)..<Int(allocRec.offset + 4), with: allocRec.originalBytes)
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: mixedPatched)))

        // 6. Corrupted copyCave tail-branch target mismatch.
        var corruptCave = patched
        let tailRec = try XCTUnwrap(cleanRecords.first { $0.id == "kernel.hybrid-devmotion.shim.31" })
        writeUInt32(0x1400_0001, at: Int(tailRec.offset), in: &corruptCave)
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: corruptCave)))

        // 7. Corrupted shim word (single non-branch word changed).
        var corruptShim = patched
        let shim0 = try XCTUnwrap(cleanRecords.first { $0.id == "kernel.hybrid-devmotion.shim.19" })
        writeUInt32(0x5280_0000, at: Int(shim0.offset), in: &corruptShim)
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: corruptShim)))

        // 8. Insufficient padding cave (break zero run below 3304 words).
        var smallCave = base
        writeUInt32(0xD503_201F, at: Int(Self.textExecFileOff + 0x2000), in: &smallCave)
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: smallCave)))
    }

    func testResolvesDisjointFromBootKernelOnReal22H390Kernelcache() throws {
        let kcPath = "/Users/tretrauit/Documents/code/firmware-research/22H390/22H390__iPhone11,6/kernelcache.release.iPhone11,2_4_6"
        guard FileManager.default.fileExists(atPath: kcPath) else {
            throw XCTSkip("Private 22H390 kernelcache not available at \(kcPath)")
        }

        let kcData = try Data(contentsOf: URL(fileURLWithPath: kcPath))
        let image = BinaryImage(data: kcData)
        let resolver = KernelHybridDevMotionResolver()

        let dmRecords = try resolver.resolve(in: image)
        XCTAssertEqual(dmRecords.count, 43)
        XCTAssertEqual(Set(dmRecords.map(\.offset)).count, 43)

        // All 40 shim words must reside strictly inside com.apple.kernel.__TEXT_EXEC,__text.
        let kernelTextRange = try XCTUnwrap(findFilesetKernelTextRange(in: image))
        let shimRecords = dmRecords.filter { $0.id.hasPrefix("kernel.hybrid-devmotion.shim.") }
        XCTAssertEqual(shimRecords.count, 40)
        for rec in shimRecords {
            XCTAssertTrue(
                kernelTextRange.contains(rec.offset) && kernelTextRange.contains(rec.offset + 3),
                "Shim record \(rec.id) at \(String(format: "0x%llx", rec.offset)) outside com.apple.kernel.__TEXT_EXEC,__text"
            )
        }

        // Verify zero byte overlap against the live 964-record boot-kernel.json if present.
        let bootJsonPath = "/Users/tretrauit/Documents/code/firmware-research/work-d331pap-hybrid27/patch-records/boot-kernel.json"
        if FileManager.default.fileExists(atPath: bootJsonPath) {
            let bootData = try Data(contentsOf: URL(fileURLWithPath: bootJsonPath))
            let obj = try JSONSerialization.jsonObject(with: bootData)
            let rawList: [[String: Any]]
            if let dict = obj as? [String: Any], let recs = dict["records"] as? [[String: Any]] {
                rawList = recs
            } else if let arr = obj as? [[String: Any]] {
                rawList = arr
            } else {
                XCTFail("Unexpected boot-kernel.json shape")
                return
            }
            var occupied = Set<UInt64>()
            for entry in rawList {
                if let id = entry["id"] as? String, id.hasPrefix("kernel.hybrid-devmotion.") {
                    continue
                }
                let offVal: UInt64
                if let n = entry["offset"] as? UInt64 {
                    offVal = n
                } else if let i = entry["offset"] as? Int {
                    offVal = UInt64(i)
                } else if let s = entry["offset"] as? String {
                    let clean = s.hasPrefix("0x") ? String(s.dropFirst(2)) : s
                    offVal = try XCTUnwrap(UInt64(clean, radix: 16))
                } else {
                    XCTFail("Missing offset in boot-kernel.json entry")
                    return
                }
                let byteLen: UInt64
                if let hex = entry["replacementHex"] as? String {
                    byteLen = UInt64(hex.count / 2)
                } else {
                    byteLen = 4
                }
                for b in offVal..<(offVal + byteLen) {
                    occupied.insert(b)
                }
            }
            for rec in dmRecords {
                for b in rec.offset..<(rec.offset + UInt64(rec.replacementBytes.count)) {
                    XCTAssertFalse(
                        occupied.contains(b),
                        "Byte overlap with 964-record boot-kernel.json at \(String(format: "0x%llx", b)) (\(rec.id))"
                    )
                }
            }
        }

        // Verify included in KernelBootHybridSEPResolver with zero overlap against siblings, and non-hybrid boot-sep == 274.
        let hybridRecords = try KernelBootHybridSEPResolver().resolve(in: image)
        let ownIDs = Set(dmRecords.map(\.id))
        let hybridByID = Dictionary(uniqueKeysWithValues: hybridRecords.map { ($0.id, $0) })
        for rec in dmRecords {
            XCTAssertEqual(hybridByID[rec.id], rec, "Expected \(rec.id) to be wired into KernelBootHybridSEPResolver")
        }
        var siblingBytes = Set<UInt64>()
        for rec in hybridRecords where !ownIDs.contains(rec.id) {
            for b in rec.offset..<(rec.offset + UInt64(rec.replacementBytes.count)) {
                siblingBytes.insert(b)
            }
        }
        for rec in dmRecords {
            for b in rec.offset..<(rec.offset + UInt64(rec.replacementBytes.count)) {
                XCTAssertFalse(siblingBytes.contains(b), "Byte overlap with sibling record in KernelBootHybridSEPResolver at \(b)")
            }
        }

        let bootSEPRecords = try KernelBootWithSEPResolver().resolve(in: image)
        XCTAssertEqual(bootSEPRecords.count, 274)

        // Guarded apply + idempotent re-resolve & re-apply on real 22H390.
        let patchedData = try GuardedPatchApplier.apply(hybridRecords, to: image).data
        let patchedImage = BinaryImage(data: patchedData)
        let reResolved = try resolver.resolve(in: patchedImage)
        XCTAssertEqual(reResolved, dmRecords)
        let reApplied = try GuardedPatchApplier.apply(reResolved, to: patchedImage).data
        XCTAssertEqual(reApplied, patchedData)
    }

    func testFailsClosedOnReal24B156Kernelcache() throws {
        let kc24Path = "/Users/tretrauit/Documents/code/firmware-research/24B156/cryptex-sys/extracted/kc24.bin"
        guard FileManager.default.fileExists(atPath: kc24Path) else {
            throw XCTSkip("Private 24B156 kernelcache not available at \(kc24Path)")
        }

        let kc24Data = try Data(contentsOf: URL(fileURLWithPath: kc24Path))
        XCTAssertThrowsError(try KernelHybridDevMotionResolver().resolve(in: BinaryImage(data: kc24Data)))
    }

    // MARK: - Helpers

    private func findFilesetKernelTextRange(in image: BinaryImage) throws -> Range<UInt64>? {
        let ncmds = try image.readUInt32(at: 16)
        var cmdOff: UInt64 = 32
        var kernelEntryOff: UInt64?
        for _ in 0..<ncmds {
            let cmd = try image.readUInt32(at: cmdOff)
            let cmdSize = UInt64(try image.readUInt32(at: cmdOff + 4))
            if cmd == 0x8000_0035, cmdSize >= 32 {
                let fileOff = try image.readUInt64(at: cmdOff + 16)
                let strOff = UInt64(try image.readUInt32(at: cmdOff + 24))
                let nameBytes = try image.bytes(at: cmdOff + strOff, count: Int(cmdSize - strOff))
                let nul = nameBytes.firstIndex(of: 0) ?? nameBytes.endIndex
                if String(decoding: nameBytes[..<nul], as: UTF8.self) == "com.apple.kernel" {
                    kernelEntryOff = fileOff
                    break
                }
            }
            cmdOff += cmdSize
        }
        guard let entryOff = kernelEntryOff else { return nil }
        let kCmdCount = try image.readUInt32(at: entryOff + 16)
        var kCmdOff = entryOff + 32
        for _ in 0..<kCmdCount {
            let cmd = try image.readUInt32(at: kCmdOff)
            let cmdSize = UInt64(try image.readUInt32(at: kCmdOff + 4))
            if cmd == 0x19, cmdSize >= 72 {
                let segBytes = try image.bytes(at: kCmdOff + 8, count: 16)
                let segNul = segBytes.firstIndex(of: 0) ?? segBytes.endIndex
                if String(decoding: segBytes[..<segNul], as: UTF8.self) == "__TEXT_EXEC" {
                    let sectCount = try image.readUInt32(at: kCmdOff + 64)
                    var sectOff = kCmdOff + 72
                    for _ in 0..<sectCount {
                        let sectBytes = try image.bytes(at: sectOff, count: 16)
                        let sectNul = sectBytes.firstIndex(of: 0) ?? sectBytes.endIndex
                        if String(decoding: sectBytes[..<sectNul], as: UTF8.self) == "__text" {
                            let size = try image.readUInt64(at: sectOff + 40)
                            let fileOff = UInt64(try image.readUInt32(at: sectOff + 48))
                            return fileOff..<(fileOff + size)
                        }
                        sectOff += 80
                    }
                }
            }
            kCmdOff += cmdSize
        }
        return nil
    }

    private func buildSyntheticKernel() -> Data {
        let totalSize = Int(Self.textExecFileOff + Self.textExecSize)
        var data = Data(count: totalSize)

        let segSize = 72
        let sectSize = 80
        let sizeofcmds = UInt32(segSize * 2 + sectSize)
        writeUInt32(0xFEED_FACF, at: 0, in: &data) // MH_MAGIC_64
        writeUInt32(0x0100_000C, at: 4, in: &data) // CPU_TYPE_ARM64
        writeUInt32(0, at: 8, in: &data)
        writeUInt32(2, at: 12, in: &data)          // MH_EXECUTE
        writeUInt32(2, at: 16, in: &data)          // ncmds
        writeUInt32(sizeofcmds, at: 20, in: &data)
        writeUInt32(0, at: 24, in: &data)

        var pos = 32
        writeSegment(name: "__TEXT", vmaddr: Self.textVA, vmsize: 0x4000, fileoff: 0, filesize: 0x4000, maxprot: 5, initprot: 5, nsects: 0, at: pos, in: &data)
        pos += segSize
        writeSegment(name: "__TEXT_EXEC", vmaddr: Self.textExecVA, vmsize: Self.textExecSize, fileoff: Self.textExecFileOff, filesize: Self.textExecSize, maxprot: 5, initprot: 5, nsects: 1, at: pos, in: &data)
        pos += segSize
        writeSection(sectname: "__text", segname: "__TEXT_EXEC", addr: Self.textExecVA, size: Self.textExecSize, offset: UInt32(Self.textExecFileOff), at: pos, in: &data)

        // +0x100: dummy initWithCapacity
        // +0x110: dummy _memcpy
        let initCapOff = Self.textExecFileOff + 0x100
        let memcpyOff = Self.textExecFileOff + 0x110
        writeUInt32(0xD65F_03C0, at: Int(initCapOff), in: &data)
        writeUInt32(0xD65F_03C0, at: Int(memcpyOff), in: &data)

        // +0x200..+0x24C: IOHIDEvent::vendorDefinedEvent body (anchor at +0x230).
        let anchor = Self.textExecFileOff + 0x230
        writeUInt32(0x2A15_03FB, at: Int(anchor - 0x30), in: &data) // mov w27, w21
        writeUInt32(0x9100_7361, at: Int(anchor - 0x2C), in: &data) // add x1, x27, #0x1c
        writeUInt32(0xAA13_03E0, at: Int(anchor - 0x28), in: &data) // mov x0, x19
        writeUInt32(encodeBL(from: anchor - 0x24, to: initCapOff), at: Int(anchor - 0x24), in: &data)
        writeUInt32(0x3600_0200, at: Int(anchor - 0x20), in: &data) // tbz w0, #0, +0x40
        writeUInt32(0xF940_0A68, at: Int(anchor - 0x1C), in: &data) // ldr x8, [x19, #0x10]
        writeUInt32(0x5280_0029, at: Int(anchor - 0x18), in: &data) // mov w9, #1
        writeUInt32(0x5280_004A, at: Int(anchor - 0x14), in: &data) // mov w10, #2
        writeUInt32(0xF900_226A, at: Int(anchor - 0x10), in: &data) // str x10, [x19, #0x40]
        writeUInt32(0xF900_1A7A, at: Int(anchor - 0x0C), in: &data) // str x26, [x19, #0x30]
        writeUInt32(0xB900_4A77, at: Int(anchor - 0x08), in: &data) // str w23, [x19, #0x48]
        writeUInt32(0x2900_DD09, at: Int(anchor - 0x04), in: &data) // stp w9, w23, [x8, #0x4]
        writeUInt32(0x7900_2119, at: Int(anchor + 0x00), in: &data) // strh w25, [x8, #0x10]
        writeUInt32(0x7900_2518, at: Int(anchor + 0x04), in: &data) // strh w24, [x8, #0x12]
        writeUInt32(0x2902_D516, at: Int(anchor + 0x08), in: &data) // stp w22, w21, [x8, #0x14]
        writeUInt32(0x9100_7100, at: Int(anchor + 0x0C), in: &data) // add x0, x8, #0x1c
        writeUInt32(0xAA14_03E1, at: Int(anchor + 0x10), in: &data) // mov x1, x20
        writeUInt32(0xAA1B_03E2, at: Int(anchor + 0x14), in: &data) // mov x2, x27
        writeUInt32(encodeBL(from: anchor + 0x18, to: memcpyOff), at: Int(anchor + 0x18), in: &data)

        // End-of-code marker so zero run starts cleanly at +0x400 (3840 words > 3304).
        writeUInt32(0xD503_201F, at: Int(Self.textExecFileOff + 0x3FC), in: &data)
        return data
    }

    private func writeSegment(
        name: String,
        vmaddr: UInt64,
        vmsize: UInt64,
        fileoff: UInt64,
        filesize: UInt64,
        maxprot: UInt32,
        initprot: UInt32,
        nsects: UInt32,
        at offset: Int,
        in data: inout Data
    ) {
        writeUInt32(0x19, at: offset, in: &data)
        writeUInt32(UInt32(72 + Int(nsects) * 80), at: offset + 4, in: &data)
        writeFixedString(name, length: 16, at: offset + 8, in: &data)
        writeUInt64(vmaddr, at: offset + 24, in: &data)
        writeUInt64(vmsize, at: offset + 32, in: &data)
        writeUInt64(fileoff, at: offset + 40, in: &data)
        writeUInt64(filesize, at: offset + 48, in: &data)
        writeUInt32(maxprot, at: offset + 56, in: &data)
        writeUInt32(initprot, at: offset + 60, in: &data)
        writeUInt32(nsects, at: offset + 64, in: &data)
    }

    private func writeSection(
        sectname: String,
        segname: String,
        addr: UInt64,
        size: UInt64,
        offset fileOff: UInt32,
        at pos: Int,
        in data: inout Data
    ) {
        writeFixedString(sectname, length: 16, at: pos, in: &data)
        writeFixedString(segname, length: 16, at: pos + 16, in: &data)
        writeUInt64(addr, at: pos + 32, in: &data)
        writeUInt64(size, at: pos + 40, in: &data)
        writeUInt32(fileOff, at: pos + 48, in: &data)
    }

    private func writeFixedString(_ s: String, length: Int, at off: Int, in data: inout Data) {
        let bytes = Array(s.utf8.prefix(length))
        data.replaceSubrange(off..<(off + bytes.count), with: bytes)
    }

    private func writeUInt32(_ v: UInt32, at off: Int, in data: inout Data) {
        var le = v.littleEndian
        withUnsafeBytes(of: &le) { data.replaceSubrange(off..<(off + 4), with: $0) }
    }

    private func writeUInt64(_ v: UInt64, at off: Int, in data: inout Data) {
        var le = v.littleEndian
        withUnsafeBytes(of: &le) { data.replaceSubrange(off..<(off + 8), with: $0) }
    }

    private func encodeBL(from: UInt64, to: UInt64) -> UInt32 {
        let words = (Int64(bitPattern: to) - Int64(bitPattern: from)) / 4
        return 0x9400_0000 | (UInt32(truncatingIfNeeded: words) & 0x03FF_FFFF)
    }
}

private extension UInt32 {
    var littleEndianBytes: [UInt8] {
        let v = self.littleEndian
        return [
            UInt8(truncatingIfNeeded: v),
            UInt8(truncatingIfNeeded: v >> 8),
            UInt8(truncatingIfNeeded: v >> 16),
            UInt8(truncatingIfNeeded: v >> 24),
        ]
    }
}
