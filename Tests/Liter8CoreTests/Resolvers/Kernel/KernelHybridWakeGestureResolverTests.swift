import Capstone
import Foundation
import XCTest
@testable import Liter8Core

final class KernelHybridWakeGestureResolverTests: XCTestCase {
    private static let textVA: UInt64 = 0xFFFF_FFF0_0700_4000
    private static let textExecVA: UInt64 = 0xFFFF_FFF0_0700_C000
    private static let textExecFileOff: UInt64 = 0x4000
    private static let textExecSize: UInt64 = 0x4000 // 4096 words (> 320 + 63 + 2900 = 3283)

    func testResolvesAppliesAndReResolvesIdempotentlyOnSyntheticKernel() throws {
        let raw = buildSyntheticKernel()
        let image = BinaryImage(data: raw)
        let resolver = KernelHybridWakeGestureResolver()

        XCTAssertEqual(KernelHybridWakeGestureResolver.name, "kernel-hybrid-wake-gesture")
        XCTAssertNil(KernelOptInResolvers.optInKey(forResolver: KernelHybridWakeGestureResolver.name))

        let cleanRecords = try resolver.resolve(in: image)
        XCTAssertEqual(cleanRecords.count, 64)
        XCTAssertEqual(Set(cleanRecords.map(\.offset)).count, 64)

        let shimRecords = cleanRecords.filter { $0.id.hasPrefix("kernel.hybrid-wake-gesture.shim.") }
        XCTAssertEqual(shimRecords.count, Int(KernelHybridWakeGestureResolver.shimWordCount))
        let expectedCave = Self.textExecFileOff + 0x0B98 + KernelHybridWakeGestureResolver.headSlackWords * 4
        XCTAssertEqual(shimRecords.first?.offset, expectedCave)

        let hookRec = try XCTUnwrap(cleanRecords.first { $0.id == "kernel.hybrid-wake-gesture.dispatch-hook" })
        let hookOff = Self.textExecFileOff + 0x228
        XCTAssertEqual(hookRec.offset, hookOff)
        let vdeOff = Self.textExecFileOff + 0x100
        XCTAssertEqual(hookRec.originalBytes, Data(encodeBL(from: hookOff, to: vdeOff).littleEndianBytes))
        XCTAssertEqual(hookRec.replacementBytes, Data(encodeBL(from: hookOff, to: expectedCave).littleEndianBytes))

        // Verify every single emitted shim word decodes cleanly with Capstone ARM64.
        let cs = try Disassembler(arch: CS_ARCH_AARCH64, mode: CS_MODE_LITTLE_ENDIAN)
        var shimBytes = Data()
        for r in shimRecords { shimBytes.append(r.replacementBytes) }
        let caveVA = Self.textExecVA + (expectedCave - Self.textExecFileOff)
        let vdeVA = Self.textExecVA + (vdeOff - Self.textExecFileOff)
        let insns = cs.disassemble(code: shimBytes, address: caveVA)
        XCTAssertEqual(insns.count, Int(KernelHybridWakeGestureResolver.shimWordCount))

        // Key semantic instructions and branch targets in the 63-word shim:
        XCTAssertEqual(insns[0].mnemonic, "cbz")
        XCTAssertEqual(insns[2].mnemonic, "mov")
        XCTAssertEqual(insns[2].operandString, "w9, #0xff0c")
        XCTAssertEqual(insns[6].mnemonic, "cmp")
        XCTAssertEqual(insns[6].operandString, "w8, #3")
        XCTAssertEqual(insns[8].mnemonic, "cmp")
        XCTAssertEqual(insns[8].operandString, "x5, #0x18")
        XCTAssertEqual(insns[10].mnemonic, "cmp")
        XCTAssertEqual(insns[10].operandString, "x5, #0x1a")
        XCTAssertEqual(insns[12].mnemonic, "b")
        XCTAssertEqual(insns[12].operandString, String(format: "0x%llx", vdeVA))
        XCTAssertEqual(insns[23].mnemonic, "strb")
        XCTAssertEqual(insns[23].operandString, "wzr, [sp, #0x17]")
        XCTAssertEqual(insns[24].mnemonic, "strb")
        XCTAssertEqual(insns[24].operandString, "wzr, [sp, #0x18]")
        XCTAssertEqual(insns[32].mnemonic, "mov")
        XCTAssertEqual(insns[32].operandString, "x5, #0x1a")
        XCTAssertEqual(insns[33].mnemonic, "bl")
        XCTAssertEqual(insns[33].operandString, String(format: "0x%llx", vdeVA))
        XCTAssertEqual(insns[35].mnemonic, "ret")
        XCTAssertEqual(insns[55].mnemonic, "csel")
        XCTAssertEqual(insns[55].operandString, "w9, wzr, w9, eq")
        XCTAssertEqual(insns[57].mnemonic, "cmp")
        XCTAssertEqual(insns[57].operandString, "w10, #0xc")
        XCTAssertEqual(insns[60].mnemonic, "csel")
        XCTAssertEqual(insns[60].operandString, "w10, w8, wzr, eq")

        let patchedData = try GuardedPatchApplier.apply(cleanRecords, to: image).data
        let patchedImage = BinaryImage(data: patchedData)

        let reResolved = try resolver.resolve(in: patchedImage)
        XCTAssertEqual(reResolved, cleanRecords)

        let reApplied = try GuardedPatchApplier.apply(reResolved, to: patchedImage).data
        XCTAssertEqual(reApplied, patchedData)
    }

    func testFailsClosedOnMissingAmbiguousCorruptMixedAndSmallCave() throws {
        let resolver = KernelHybridWakeGestureResolver()
        let base = buildSyntheticKernel()

        // 1. Missing AppleSPUHIDDriver::dispatchVendorDefinedEvent anchor.
        var missingAnchor = base
        writeUInt32(0xD503_201F, at: Int(Self.textExecFileOff + 0x200), in: &missingAnchor)
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: missingAnchor)))

        // 2. Duplicate/ambiguous anchor.
        var dupAnchor = base
        let src = Int(Self.textExecFileOff + 0x200)
        let dst = Int(Self.textExecFileOff + 0x300)
        dupAnchor.replaceSubrange(dst..<(dst + 0x34), with: dupAnchor[src..<(src + 0x34)])
        // Adjust b.ne (+0x08) and cbz (+0x2C) in the duplicate so both still target the same valid epilogue.
        let dupAnchorOff = Self.textExecFileOff + 0x300
        let epilogueOff = Self.textExecFileOff + 0x290
        writeUInt32(encodeCondB(cond: 0x1, from: dupAnchorOff + 0x08, to: epilogueOff), at: Int(dupAnchorOff + 0x08), in: &dupAnchor)
        writeUInt32(encodeCBZ64(reg: 0, from: dupAnchorOff + 0x2C, to: epilogueOff), at: Int(dupAnchorOff + 0x2C), in: &dupAnchor)
        writeUInt32(encodeBL(from: dupAnchorOff + 0x28, to: Self.textExecFileOff + 0x100), at: Int(dupAnchorOff + 0x28), in: &dupAnchor)
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: dupAnchor)))

        // 3. Corrupted surrounding context (`mov w6, #0` -> `mov w6, #1`).
        var badContext = base
        writeUInt32(0x5280_0026, at: Int(Self.textExecFileOff + 0x224), in: &badContext)
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: badContext)))

        // 4. Epilogue target mismatch between `b.ne` (+0x08) and `cbz x0` (+0x2C).
        var badEpilogue = base
        writeUInt32(encodeCBZ64(reg: 0, from: Self.textExecFileOff + 0x22C, to: Self.textExecFileOff + 0x294), at: Int(Self.textExecFileOff + 0x22C), in: &badEpilogue)
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: badEpilogue)))

        // 5. Post-call context mismatch (`mov x20, x0` corrupted).
        var badPostCall = base
        writeUInt32(0xD503_201F, at: Int(Self.textExecFileOff + 0x230), in: &badPostCall)
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: badPostCall)))

        // 6. `bl` target does not match `IOHIDEvent::vendorDefinedEvent` signature.
        var badTarget = base
        writeUInt32(0xD503_201F, at: Int(Self.textExecFileOff + 0x1B4), in: &badTarget)
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: badTarget)))

        // 7. Corrupted single shim word in patched image.
        let cleanRecords = try resolver.resolve(in: BinaryImage(data: base))
        let patched = try GuardedPatchApplier.apply(cleanRecords, to: BinaryImage(data: base)).data
        var corruptShim = patched
        let shim23 = try XCTUnwrap(cleanRecords.first { $0.id == "kernel.hybrid-wake-gesture.shim.23" })
        writeUInt32(0xD503_201F, at: Int(shim23.offset), in: &corruptShim)
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: corruptShim)))

        // 8. Corrupted fast-path `b` target mismatch in patched cave (`shim.12` != `shim.33`).
        var corruptBranch = patched
        let shim12 = try XCTUnwrap(cleanRecords.first { $0.id == "kernel.hybrid-wake-gesture.shim.12" })
        writeUInt32(0x1400_0001, at: Int(shim12.offset), in: &corruptBranch)
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: corruptBranch)))

        // 9. Mixed state: cave written, hook reverted to stock `bl vendorDefinedEvent`.
        var mixedReverted = patched
        let hookRec = try XCTUnwrap(cleanRecords.first { $0.id == "kernel.hybrid-wake-gesture.dispatch-hook" })
        mixedReverted.replaceSubrange(Int(hookRec.offset)..<Int(hookRec.offset + 4), with: hookRec.originalBytes)
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: mixedReverted)))

        // 10. Insufficient padding cave (break zero run below 3283 words).
        var smallCave = base
        writeUInt32(0xD503_201F, at: Int(Self.textExecFileOff + 0x2000), in: &smallCave)
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: smallCave)))
    }

    func testResolvesDisjointFromBootKernelOnReal22H390Kernelcache() throws {
        guard let kcPath = Self.locateReal22H390Kernelcache() else {
            throw XCTSkip("Private 22H390 kernelcache not available (set LITER8_FIXTURE_ROOT)")
        }

        let kcData = try Data(contentsOf: URL(fileURLWithPath: kcPath))
        let image = BinaryImage(data: kcData)
        let resolver = KernelHybridWakeGestureResolver()

        let wgRecords = try resolver.resolve(in: image)
        XCTAssertEqual(wgRecords.count, 64)
        XCTAssertEqual(Set(wgRecords.map(\.offset)).count, 64)

        // All 63 shim words must reside strictly inside com.apple.kernel.__TEXT_EXEC,__text.
        let kernelTextRange = try XCTUnwrap(findFilesetKernelTextRange(in: image))
        let shimRecords = wgRecords.filter { $0.id.hasPrefix("kernel.hybrid-wake-gesture.shim.") }
        XCTAssertEqual(shimRecords.count, Int(KernelHybridWakeGestureResolver.shimWordCount))
        XCTAssertEqual(shimRecords.first?.offset, 0x00E4_8B98 + KernelHybridWakeGestureResolver.headSlackWords * 4)
        for rec in shimRecords {
            XCTAssertTrue(
                kernelTextRange.contains(rec.offset) && kernelTextRange.contains(rec.offset + 3),
                "Shim record \(rec.id) at \(String(format: "0x%llx", rec.offset)) outside com.apple.kernel.__TEXT_EXEC,__text"
            )
        }

        // Verify every emitted word decodes cleanly on the real 22H390 image.
        let cs = try Disassembler(arch: CS_ARCH_AARCH64, mode: CS_MODE_LITTLE_ENDIAN)
        var shimBytes = Data()
        for r in shimRecords { shimBytes.append(r.replacementBytes) }
        let dis = cs.disassemble(code: shimBytes, address: 0xFFFF_FFF0_0700_4000 + shimRecords[0].offset)
        XCTAssertEqual(dis.count, shimRecords.count)
        XCTAssertEqual(dis[12].mnemonic, "b")
        XCTAssertEqual(dis[12].operandString, "0xfffffff009b22d14")
        XCTAssertEqual(dis[33].mnemonic, "bl")
        XCTAssertEqual(dis[33].operandString, "0xfffffff009b22d14")

        // Verify wired into KernelBootHybridSEPResolver with zero byte overlap against ALL siblings.
        let hybridRecords = try KernelBootHybridSEPResolver().resolve(in: image)
        // 2115 before Round 12 + 64 wake-gesture + 7 IOSurface signaled-only eviction
        // + 15 developer_mode_state + 22 FairPlay create + 97 FairPlay AOCP query
        // + 76 AppleT8020PPM selector-12 bridge + 4 kernel-codesign-invalid.
        XCTAssertEqual(hybridRecords.count, 2400)
        let ownIDs = Set(wgRecords.map(\.id))
        let hybridByID = Dictionary(uniqueKeysWithValues: hybridRecords.map { ($0.id, $0) })
        for rec in wgRecords {
            XCTAssertEqual(hybridByID[rec.id], rec, "Expected \(rec.id) in KernelBootHybridSEPResolver")
        }
        var siblingBytes = Set<UInt64>()
        for rec in hybridRecords where !ownIDs.contains(rec.id) {
            for b in rec.offset..<(rec.offset + UInt64(rec.replacementBytes.count)) {
                siblingBytes.insert(b)
            }
        }
        for rec in wgRecords {
            for b in rec.offset..<(rec.offset + UInt64(rec.replacementBytes.count)) {
                XCTAssertFalse(
                    siblingBytes.contains(b),
                    "Byte overlap with sibling record in KernelBootHybridSEPResolver at \(String(format: "0x%llx", b))"
                )
            }
        }

        // Non-hybrid boot-sep plan includes kernel-codesign-invalid (274 + 4 = 278 records).
        let bootSEPRecords = try KernelBootWithSEPResolver().resolve(in: image)
        XCTAssertEqual(bootSEPRecords.count, 278)

        // Guarded apply of full hybrid plan + idempotent re-resolve & re-apply on real 22H390.
        let patchedData = try GuardedPatchApplier.apply(hybridRecords, to: image).data
        let patchedImage = BinaryImage(data: patchedData)
        let reResolved = try resolver.resolve(in: patchedImage)
        XCTAssertEqual(reResolved, wgRecords)
        let reApplied = try GuardedPatchApplier.apply(reResolved, to: patchedImage).data
        XCTAssertEqual(reApplied, patchedData)
    }

    func testFailsClosedOnReal24B156Kernelcache() throws {
        let kc24Path = "/Users/tretrauit/Documents/code/firmware-research/24B156/cryptex-sys/extracted/kc24.bin"
        guard FileManager.default.fileExists(atPath: kc24Path) else {
            throw XCTSkip("Private 24B156 kernelcache not available at \(kc24Path)")
        }

        let kc24Data = try Data(contentsOf: URL(fileURLWithPath: kc24Path))
        XCTAssertThrowsError(try KernelHybridWakeGestureResolver().resolve(in: BinaryImage(data: kc24Data)))
    }

    // MARK: - Helpers

    private static func locateReal22H390Kernelcache() -> String? {
        var candidates: [String] = []
        if let root = ProcessInfo.processInfo.environment["LITER8_FIXTURE_ROOT"], !root.isEmpty {
            candidates.append(
                URL(fileURLWithPath: root)
                    .appendingPathComponent("offsets/22H390/kernelcache.release.iphone11.bin")
                    .path
            )
        }
        candidates.append(
            "/Users/tretrauit/Documents/code/firmware-research/22H390/fixture-root/offsets/22H390/kernelcache.release.iphone11.bin"
        )
        candidates.append(
            "/Users/tretrauit/Documents/code/firmware-research/22H390/22H390__iPhone11,6/kernelcache.release.iPhone11,2_4_6"
        )
        return candidates.first { FileManager.default.fileExists(atPath: $0) }
    }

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
        writeUInt32(0xFEED_FACF, at: 0, in: &data)
        writeUInt32(0x0100_000C, at: 4, in: &data)
        writeUInt32(0, at: 8, in: &data)
        writeUInt32(2, at: 12, in: &data)
        writeUInt32(2, at: 16, in: &data)
        writeUInt32(sizeofcmds, at: 20, in: &data)
        writeUInt32(0, at: 24, in: &data)

        var pos = 32
        writeSegment(name: "__TEXT", vmaddr: Self.textVA, vmsize: 0x4000, fileoff: 0, filesize: 0x4000, maxprot: 5, initprot: 5, nsects: 0, at: pos, in: &data)
        pos += segSize
        writeSegment(name: "__TEXT_EXEC", vmaddr: Self.textExecVA, vmsize: Self.textExecSize, fileoff: Self.textExecFileOff, filesize: Self.textExecSize, maxprot: 5, initprot: 5, nsects: 1, at: pos, in: &data)
        pos += segSize
        writeSection(sectname: "__text", segname: "__TEXT_EXEC", addr: Self.textExecVA, size: Self.textExecSize, offset: UInt32(Self.textExecFileOff), at: pos, in: &data)

        // +0x100: synthetic IOHIDEvent::vendorDefinedEvent (`pacibsp` + header store signature at +0xb4).
        let vdeOff = Self.textExecFileOff + 0x100
        writeUInt32(ARM64.pacibsp, at: Int(vdeOff), in: &data)
        writeUInt32(0x7900_2119, at: Int(vdeOff + 0xB4), in: &data) // strh w25, [x8, #0x10]
        writeUInt32(0x7900_2518, at: Int(vdeOff + 0xB8), in: &data) // strh w24, [x8, #0x12]
        writeUInt32(0x2902_D516, at: Int(vdeOff + 0xBC), in: &data) // stp  w22, w21, [x8, #0x14]
        writeUInt32(0xD65F_0FFF, at: Int(vdeOff + 0xC0), in: &data) // retab

        // +0x200..+0x234: synthetic AppleSPUHIDDriver::dispatchVendorDefinedEvent call site.
        let anchor = Self.textExecFileOff + 0x200
        let epilogue = Self.textExecFileOff + 0x290
        writeUInt32(0x3944_4E68, at: Int(anchor + 0x00), in: &data) // ldrb w8, [x19, #0x113]
        writeUInt32(0x7100_051F, at: Int(anchor + 0x04), in: &data) // cmp  w8, #1
        writeUInt32(encodeCondB(cond: 0x1, from: anchor + 0x08, to: epilogue), at: Int(anchor + 0x08), in: &data)
        writeUInt32(0xAA00_03E5, at: Int(anchor + 0x0C), in: &data) // mov  x5, x0
        writeUInt32(0xB941_0261, at: Int(anchor + 0x10), in: &data) // ldr  w1, [x19, #0x100]
        writeUInt32(0xB941_0662, at: Int(anchor + 0x14), in: &data) // ldr  w2, [x19, #0x104]
        writeUInt32(0xAA14_03E0, at: Int(anchor + 0x18), in: &data) // mov  x0, x20
        writeUInt32(0x5280_0003, at: Int(anchor + 0x1C), in: &data) // mov  w3, #0
        writeUInt32(0xAA15_03E4, at: Int(anchor + 0x20), in: &data) // mov  x4, x21
        writeUInt32(0x5280_0006, at: Int(anchor + 0x24), in: &data) // mov  w6, #0
        writeUInt32(encodeBL(from: anchor + 0x28, to: vdeOff), at: Int(anchor + 0x28), in: &data)
        writeUInt32(encodeCBZ64(reg: 0, from: anchor + 0x2C, to: epilogue), at: Int(anchor + 0x2C), in: &data)
        writeUInt32(0xAA00_03F4, at: Int(anchor + 0x30), in: &data) // mov  x20, x0
        writeUInt32(0xD65F_0FFF, at: Int(epilogue), in: &data) // retab

        // End-of-code marker so zero run starts cleanly at +0x0B98 (3354 words,
        // matching real 22H390 com.apple.kernel.__TEXT_EXEC,__text padding).
        writeUInt32(0xD503_201F, at: Int(Self.textExecFileOff + 0x0B94), in: &data)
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

    private func encodeCondB(cond: UInt32, from: UInt64, to: UInt64) -> UInt32 {
        let words = (Int64(bitPattern: to) - Int64(bitPattern: from)) / 4
        return 0x5400_0000 | ((UInt32(truncatingIfNeeded: words) & 0x7_FFFF) << 5) | (cond & 0xF)
    }

    private func encodeCBZ64(reg: UInt32, from: UInt64, to: UInt64) -> UInt32 {
        let words = (Int64(bitPattern: to) - Int64(bitPattern: from)) / 4
        return 0xB400_0000 | ((UInt32(truncatingIfNeeded: words) & 0x7_FFFF) << 5) | (reg & 0x1F)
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
