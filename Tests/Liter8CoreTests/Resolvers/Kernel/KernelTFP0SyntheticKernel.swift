import Foundation
@testable import Liter8Core

/// Builder for the two-segment synthetic Mach-O used by
/// `KernelTFP0ResolverTests`. `__TEXT_EXEC` and `__DATA_CONST` are mapped at
/// virtual addresses unrelated to their file offsets so address/offset
/// confusion fails; every site word is the measured build shape.
struct KernelTFP0SyntheticKernel {
    enum Signature {
        case ios27
        case xnu11417
    }

    static let execFileBase: UInt64 = 0x4000
    static let execVMBase: UInt64 = 0xFFFF_FFF0_0814_8000
    static let execFileSize: UInt64 = 0x4000
    static let dataFileBase: UInt64 = 0x8000
    static let dataVMBase: UInt64 = 0xFFFF_FFF0_1000_0000
    static let dataFileSize: UInt64 = 0x4000

    static let taskConversion: UInt64 = execFileBase + 0x100
    static let pidGate: UInt64 = execFileBase + 0x300
    static let kernelMap: UInt64 = execFileBase + 0x500
    static let formatter: UInt64 = execFileBase + 0x700
    static let dyldSequence: UInt64 = execFileBase + 0xA00
    static let predecessorTail: UInt64 = execFileBase + 0xB00
    static let duplicateBlock: UInt64 = execFileBase + 0x1200
    static let kernelTaskFile: UInt64 = dataFileBase + 0x100
    static let slideFile: UInt64 = dataFileBase + 0x108
    static let formatStringFile: UInt64 = dataFileBase + 0x200
    static let dummyGlobalFile: UInt64 = dataFileBase + 0x110
    static let fingerprintFile: UInt64 = dataFileBase + 0x400
    static let slideText = "KernelCache slide: 0x%016lx\n"

    let signature: Signature
    let fingerprint: String?
    var omitPidGate = false
    var includeFormatString = true
    var duplicatePidGate = false
    var duplicateFormatString = false
    var alteredTaskConversionPreimage = false
    var corruptCave = false
    var branchIntoCave = false
    var nonZeroReservation = false

    var dyldSite: UInt64 { Self.dyldSequence + 12 }

    var caveOffset: UInt64 {
        // ios27: tail(20) + Sandbox reservation(33 words) + Valeria(14).
        // xnu11417: tail(20) + Valeria padding fallback reservation(14).
        switch signature {
        case .ios27:
            return Self.predecessorTail + 20 + UInt64((33 + 14) * 4)
        case .xnu11417:
            return Self.predecessorTail + 20 + UInt64(14 * 4)
        }
    }

    static func virtualAddress(_ fileOffset: UInt64) -> UInt64 {
        if fileOffset >= dataFileBase {
            return dataVMBase + (fileOffset - dataFileBase)
        }
        return execVMBase + (fileOffset - execFileBase)
    }

    func expectedShim() -> Data {
        let caveVA = Self.virtualAddress(caveOffset)
        let siteVA = Self.virtualAddress(dyldSite)
        let kernelTaskVA = Self.virtualAddress(Self.kernelTaskFile)
        let slideVA = Self.virtualAddress(Self.slideFile)
        let stock: [UInt32] = signature == .ios27
            ? [0xF941_F288, 0xF900_02C8, 0xF941_F688, 0xF900_06C8]
            : [0xF941_FE88, 0xF900_02C8, 0xF942_0288, 0xF900_06C8]
        let words: [UInt32] = [
            ARM64.encodeADRP(register: 8, instructionOffset: caveVA, target: kernelTaskVA)!,
            0xF940_0108 | ((UInt32(kernelTaskVA & 0xFFF) / 8) << 10),
            0xEB08_029F,
            0x5400_00C1,
            ARM64.encodeADRP(register: 8, instructionOffset: caveVA + 16, target: slideVA)!,
            0xF940_0108 | ((UInt32(slideVA & 0xFFF) / 8) << 10),
            0xF900_001F | (22 << 5),
            stock[3],
            ARM64.encodeDirectBranch(
                link: false, instructionOffset: caveVA + 32, target: siteVA + 16
            )!,
            stock[0], stock[1], stock[2], stock[3],
            ARM64.encodeDirectBranch(
                link: false, instructionOffset: caveVA + 52, target: siteVA + 16
            )!,
        ]
        return Self.instructionData(words)
    }

    static func instructionData(_ words: [UInt32]) -> Data {
        Data(words.flatMap { word in
            withUnsafeBytes(of: word.littleEndian, Array.init)
        })
    }

    private static func load64(_ rt: UInt32, base: UInt32, byteOffset: UInt32) -> UInt32 {
        precondition(byteOffset % 8 == 0 && byteOffset / 8 < 0x1000)
        return 0xF940_0000 | ((byteOffset / 8) << 10) | (base << 5) | rt
    }

    func makeImage() -> BinaryImage {
        var data = Data(count: Int(Self.dataFileBase + Self.dataFileSize))
        writeHeaderAndSegments(into: &data)
        var fill = Self.execFileBase
        while fill + 4 <= Self.execFileBase + Self.execFileSize {
            store(ARM64.nop, into: &data, at: fill)
            fill += 4
        }
        writeSites(into: &data)
        writeFormatter(into: &data)
        writeTailAndPadding(into: &data)
        writeStrings(into: &data)
        if corruptCave {
            store(UInt32(0x1111_1111), into: &data, at: caveOffset)
        }
        return BinaryImage(data: data)
    }

    private func writeHeaderAndSegments(into data: inout Data) {
        store(UInt32(0xFEED_FACF), into: &data, at: 0)
        store(UInt32(0x0100_000C), into: &data, at: 4)
        store(UInt32(2), into: &data, at: 16)
        store(UInt32(144), into: &data, at: 20)
        storeSegment(
            name: "__TEXT_EXEC", commandOffset: 32, vmAddress: Self.execVMBase,
            fileOffset: Self.execFileBase, fileSize: Self.execFileSize,
            protection: 5, into: &data
        )
        storeSegment(
            name: "__DATA_CONST", commandOffset: 104, vmAddress: Self.dataVMBase,
            fileOffset: Self.dataFileBase, fileSize: Self.dataFileSize,
            protection: 1, into: &data
        )
    }

    private func storeSegment(
        name: String,
        commandOffset: UInt64,
        vmAddress: UInt64,
        fileOffset: UInt64,
        fileSize: UInt64,
        protection: UInt32,
        into data: inout Data
    ) {
        store(UInt32(0x19), into: &data, at: commandOffset)
        store(UInt32(72), into: &data, at: commandOffset + 4)
        var padded = Data(name.utf8)
        padded.append(Data(count: 16 - padded.count))
        data.replaceSubrange(Int(commandOffset) + 8..<Int(commandOffset) + 24, with: padded)
        store(vmAddress, into: &data, at: commandOffset + 24)
        store(fileSize, into: &data, at: commandOffset + 32)
        store(fileOffset, into: &data, at: commandOffset + 40)
        store(fileSize, into: &data, at: commandOffset + 48)
        store(protection, into: &data, at: commandOffset + 56)
        store(protection, into: &data, at: commandOffset + 60)
        store(UInt32(0), into: &data, at: commandOffset + 64)
        store(UInt32(0), into: &data, at: commandOffset + 68)
    }

    private func writeSites(into data: inout Data) {
        writeTaskConversion(into: &data)
        writePidGate(into: &data)
        writeKernelMapAndDyld(into: &data)
    }

    private func writeTaskConversion(into data: inout Data) {
        var words: [UInt32] = signature == .ios27
            ? [
                0xAA00_03E8, 0xAA13_03E0, 0x3400_0268, 0x5280_0008,
                0xEB01_001F, 0x5400_0240, 0, 0,
                0xEB09_001F, 0x5400_01C0, 0xEB09_003F, 0x5400_0160,
            ]
            : [
                0xAA00_03E8, 0xAA13_03E0, 0x3400_0268, 0x5280_0008,
                0xEB01_001F, 0x5400_0240, 0, 0,
                0xEB00_013F, 0x5400_01C0, 0xEB01_013F, 0x5400_0160,
            ]
        let kernelTaskVA = Self.virtualAddress(Self.kernelTaskFile)
        words[6] = ARM64.encodeADRP(
            register: 9,
            instructionOffset: Self.virtualAddress(Self.taskConversion + 24),
            target: kernelTaskVA
        )!
        words[7] = Self.load64(9, base: 9, byteOffset: UInt32(kernelTaskVA & 0xFFF))
        storeWords(words, into: &data, at: Self.taskConversion)
        if alteredTaskConversionPreimage {
            store(UInt32(0xEB01_013F), into: &data, at: Self.taskConversion + 8 * 4)
        }
    }

    private func writePidGate(into data: inout Data) {
        var words: [UInt32] = signature == .ios27
            ? [
                0x9101_C3FD, 0xAA00_03E8, 0xB940_0000, 0xB940_0917,
                0xF940_0913, 0xB900_1FFF, 0xA900_FFFF, 0xF900_03FF,
                0x3400_07F7, 0x5280_0001, 0x5280_0002, 0x5280_0003,
                0xD280_0004, 0x9400_0000, 0xB400_0720, 0xAA00_03F4,
            ]
            : [
                0x9101_C3FD, 0xAA00_03E8, 0xB940_0000, 0xB940_0917,
                0xF940_0913, 0xB900_1FFF, 0xA900_FFFF, 0xF900_03FF,
                0x3400_0C37, 0x5280_0001, 0x5280_0002, 0x5280_0003,
                0xD280_0004, 0x9400_0000, 0xB400_0B60, 0xAA00_03F4,
            ]
        let loneBl: UInt32 = 0x9400_0000
        words[13] = loneBl
        if !omitPidGate {
            storeWords(words, into: &data, at: Self.pidGate)
        }
        if duplicatePidGate {
            storeWords(words, into: &data, at: Self.duplicateBlock)
        }
    }

    private func writeKernelMapAndDyld(into data: inout Data) {
        var mapWords: [UInt32] = signature == .ios27
            ? [
                0xF2E4_A191, 0xDAC1_1A30, 0xAA10_03F1, 0xDAC1_47F1,
                0xEB11_021F, 0x5400_0040, 0xD438_8E40, 0,
                0, 0xEB08_021F, 0x5400_0141, 0x5281_6C08,
                0xB0FE_7269, 0x9137_5D29,
            ]
            : [
                0xF2E4_A191, 0xDAC1_1A30, 0xAA10_03F1, 0xDAC1_47F1,
                0xEB11_021F, 0x5400_0040, 0xD438_8E40, 0,
                0, 0xEB08_021F, 0x5400_0141, 0x5281_81C8,
            ]
        let dummyVA = Self.virtualAddress(Self.dummyGlobalFile)
        mapWords[7] = ARM64.encodeADRP(
            register: 8,
            instructionOffset: Self.virtualAddress(Self.kernelMap + 7 * 4),
            target: dummyVA
        )!
        mapWords[8] = ARM64.encodeAddImmediate(
            destination: 8, source: 8, immediate: UInt32(dummyVA & 0xFFF)
        )!
        storeWords(mapWords, into: &data, at: Self.kernelMap)

        let stock: [UInt32] = signature == .ios27
            ? [0xF941_F288, 0xF900_02C8, 0xF941_F688, 0xF900_06C8]
            : [0xF941_FE88, 0xF900_02C8, 0xF942_0288, 0xF900_06C8]
        let branches: [UInt32] = signature == .ios27
            ? [0x5400_1A83, 0x5400_24C3]
            : [0x5400_5683, 0x5400_38A3]
        storeWords([
            0xB940_02A8, 0x7100_111F, branches[0],
            stock[0], stock[1], stock[2], stock[3],
            0xB940_02A8, 0x7100_151F, branches[1],
        ], into: &data, at: Self.dyldSequence)
    }

    private func writeFormatter(into data: inout Data) {
        let slideVA = Self.virtualAddress(Self.slideFile)
        let formatVA = Self.virtualAddress(Self.formatStringFile)
        let slideAdrp = ARM64.encodeADRP(
            register: 20,
            instructionOffset: Self.virtualAddress(Self.formatter),
            target: slideVA
        )!
        let slideLdr = 0xF940_0000
            | (((UInt32(slideVA & 0xFFF)) / 8) << 10) | (20 << 5) | 8
        let formatAdrp = ARM64.encodeADRP(
            register: 0,
            instructionOffset: Self.virtualAddress(Self.formatter + 12),
            target: formatVA
        )!
        let formatAdd = ARM64.encodeAddImmediate(
            destination: 0, source: 0, immediate: UInt32(formatVA & 0xFFF)
        )!
        storeWords([
            slideAdrp, slideLdr, 0xF900_03E8, formatAdrp, formatAdd, 0x9400_0000,
        ], into: &data, at: Self.formatter)
    }

    private func writeTailAndPadding(into data: inout Data) {
        let dummyVA = Self.virtualAddress(Self.dummyGlobalFile)
        let tailWords: [UInt32]
        let zeroWords: Int
        switch signature {
        case .ios27:
            tailWords = [0xF940_07EF, 0xF82D_798F, 0x1400_0000, 0x9100_43FF, 0xD65F_03C0]
            zeroWords = 33 + 14 + 14
        case .xnu11417:
            let tailAdrp = ARM64.encodeADRP(
                register: 2,
                instructionOffset: Self.virtualAddress(Self.predecessorTail),
                target: dummyVA
            )!
            let tailAdd = ARM64.encodeAddImmediate(
                destination: 2, source: 2, immediate: UInt32(dummyVA & 0xFFF)
            )!
            tailWords = [tailAdrp, tailAdd, 0xF940_0042, 0x8B02_0000, 0x1400_0000]
            zeroWords = 14 + 14
        }
        storeWords(tailWords, into: &data, at: Self.predecessorTail)
        let paddingStart = Self.predecessorTail + 20
        for index in 0..<zeroWords {
            store(UInt32(0), into: &data, at: paddingStart + UInt64(index * 4))
        }
        if nonZeroReservation {
            store(UInt32(0x1111_1111), into: &data, at: paddingStart)
        }
        if branchIntoCave {
            let branchOffset = Self.execFileBase + 0x3F00
            let target = Self.virtualAddress(caveOffset)
            let source = Self.virtualAddress(branchOffset)
            let branch = ARM64.encodeCompareBranch(
                like: 0xB400_0000, at: source, target: target
            )!
            store(branch, into: &data, at: branchOffset)
        }
    }

    private func writeStrings(into data: inout Data) {
        if includeFormatString {
            let bytes = Data((Self.slideText + "\0").utf8)
            let offset = Int(Self.formatStringFile)
            data.replaceSubrange(offset..<offset + bytes.count, with: bytes)
        }
        if duplicateFormatString {
            let bytes = Data((Self.slideText + "\0").utf8)
            let offset = Int(Self.dataFileBase + 0x280)
            data.replaceSubrange(offset..<offset + bytes.count, with: bytes)
        }
        if let fingerprint {
            let bytes = Data((fingerprint + "\0").utf8)
            let offset = Int(Self.fingerprintFile)
            data.replaceSubrange(offset..<offset + bytes.count, with: bytes)
        }
    }
}

private func store<T: FixedWidthInteger>(
    _ value: T,
    into data: inout Data,
    at offset: UInt64
) {
    withUnsafeBytes(of: value.littleEndian) {
        data.replaceSubrange(Int(offset)..<Int(offset) + MemoryLayout<T>.size, with: $0)
    }
}

private func storeWords(_ words: [UInt32], into data: inout Data, at offset: UInt64) {
    for (index, word) in words.enumerated() {
        store(word, into: &data, at: offset + UInt64(index * 4))
    }
}
