import CryptoKit
import Foundation

/// Restores `capabilities::ct::getBasebandBootStrategyForProduct(TelephonyProduct)`
/// to `kAlwaysOn (1)` for A12 iPhones (`d321`, `d331`, `d331p`, `n841`) inside
/// `dyld_shared_cache_arm64e.19` (`/usr/lib/libTelephonyCapabilities.dylib`)
/// and updates the affected 16 KiB `CS_CodeDirectory` SHA-256 page slot(s) in
/// the same atomic `PatchRecord` plan.
///
/// Root cause (measured on `24B156` + `22H390` `iPhone11,6` / `d331pap`):
/// - `24B156` `libTelephonyUtilDynamic.dylib` still maps `d321`, `d331`, `d331p`,
///   and `n841` to `radio = 7 (ICE18)` and `vendor = 2 (libBasebandManagerICE)`.
///   `libBasebandManagerICE.dylib` and `libBBUpdaterDynamic.dylib` still ship
///   `ICE18` (`SI18` / `BBUICE18Programmer`) support, and the four `ICE18` iPad
///   models (`0x52`, `0x53`, `0x59`, `0x5a`) remain `kAlwaysOn (1)`.
/// - However, `24B156` `libTelephonyCapabilities.dylib` zeroed the four dropped
///   A12 iPhone slots (`0x4f` `d321`, `0x50` `d331`, `0x51` `d331p`, `0x54` `n841`)
///   in `getBasebandBootStrategyForProduct`'s lookup table to `kNone (0)`.
/// - Consequently, `CommCenter`'s `BasebandModeEvaluator` factory selects
///   `BasebandModeEvaluatorNoBB`, logs `kNoBaseband (was kTransitioning)`, and
///   never calls `abm::InitServer` / `abm::StartServer` (`com.apple.basebandd.xpc`).
/// - Because `com.apple.CommCenter.plist` lists `com.apple.basebandd.xpc` under
///   `MachServices`, `launchd` retains the port instead of failing fast. When
///   `CommCenter`'s `TraceService` later issues `kCommandGetTraceProperty`,
///   `AppleBasebandManager::perform` calls `dispatch_group_wait(..., DISPATCH_TIME_FOREVER)`,
///   permanently wedging `com.apple.commcenter.xpc`, `Settings -> General -> About`,
///   `TrollStoreLite`, and 8+ other system daemons.
///
/// Only the four `UInt32` lookup-table entries and their `CS_CodeDirectory`
/// SHA-256 page slot(s) are modified. Executable instructions are untouched.
/// `txpower::supportedControlInputForProduct` and `getCarrierBundleBaseDirForProduct`
/// are deliberately left untouched here (the former requires measuring `22H390`).
public struct DyldSharedCacheA12BasebandBootStrategyResolver: Sendable {
    public static let name = "dsc-a12-baseband-boot-strategy"

    private static let component = "dyld_shared_cache"
    private static let installName = "/usr/lib/libTelephonyCapabilities.dylib"

    private static let kNoneValue: UInt32 = 0
    private static let kAlwaysOnValue: UInt32 = 1
    private static let kFlexibleValue: UInt32 = 2

    private static let expectedBaseProduct: UInt32 = 0x21

    /// A12 iPhone `TelephonyProduct` enum values (all `radio = 7 / ICE18`, `vendor = 2`),
    /// measured from `24B156` `libTelephonyUtilDynamic.dylib`.
    static let targetProducts: [(value: UInt32, label: String)] = [
        (0x4F, "d321"),
        (0x50, "d331"),
        (0x51, "d331p"),
        (0x54, "n841"),
    ]

    /// Peer products whose table slots must already read `kAlwaysOn (1)` to
    /// corroborate the `TelephonyProduct` enum layout before any edit is emitted:
    /// `0x52`/`0x53`/`0x59`/`0x5a` (`ICE18` iPads) and `0x5b`/`0x5c`/`0x5d` (`ICE19` iPhones).
    static let corroboratingAlwaysOnProducts: [(value: UInt32, label: String)] = [
        (0x52, "j317/j318"),
        (0x53, "j320/j321"),
        (0x59, "j210/j211"),
        (0x5A, "j217/j218"),
        (0x5B, "n104"),
        (0x5C, "d421"),
        (0x5D, "d431"),
    ]

    // Exact ARM64 instruction encodings for `getBasebandBootStrategyForProduct`:
    //   sub  w8, w0, #<baseProduct>     ; 0x51000008 | (imm12 << 10)
    //   cmp  w8, #<maxDelta>            ; 0x7100011f | (imm12 << 10)
    //   b.hi +0x14                      ; 0x540000a8
    //   adrp x9, <tablePage>            ; (w & 0x9f00001f) == 0x90000009
    //   add  x9, x9, #<tablePageOff>    ; (w & 0xffc003ff) == 0x91000129
    //   ldr  w0, [x9, w8, uxtw #2]      ; 0xb8685920
    //   ret                             ; 0xd65f03c0
    //   mov  w0, #0                     ; 0x52800000
    //   ret                             ; 0xd65f03c0
    private static let subW8W0ImmMask: UInt32 = 0xFFC0_03FF
    private static let subW8W0ImmValue: UInt32 = 0x5100_0008
    private static let cmpW8ImmMask: UInt32 = 0xFFC0_03FF
    private static let cmpW8ImmValue: UInt32 = 0x7100_011F
    private static let bHiPlus0x14: UInt32 = 0x5400_00A8
    private static let adrpX9Mask: UInt32 = 0x9F00_001F
    private static let adrpX9Value: UInt32 = 0x9000_0009
    private static let addX9X9ImmMask: UInt32 = 0xFFC0_03FF
    private static let addX9X9ImmValue: UInt32 = 0x9100_0129
    private static let ldrW0X9W8UXTW2: UInt32 = 0xB868_5920
    private static let movW0Zero: UInt32 = 0x5280_0000

    // `asString(BasebandBootStrategy)` enum-value proof encodings:
    //   cmp  w0, #2                     ; 0x7100081f
    //   b.eq <flexibleBlock>            ; (w & 0xff00001f) == 0x54000000
    //   cmp  w0, #1                     ; 0x7100041f
    //   b.eq <alwaysOnBlock>            ; (w & 0xff00001f) == 0x54000000
    //   cbnz w0, <unknownBlock>         ; (w & 0xff00001f) == 0x35000000
    private static let cmpW0Two: UInt32 = 0x7100_081F
    private static let cmpW0One: UInt32 = 0x7100_041F
    private static let bEqMask: UInt32 = 0xFF00_001F
    private static let bEqValue: UInt32 = 0x5400_0000
    private static let cbnzW0Mask: UInt32 = 0xFF00_001F
    private static let cbnzW0Value: UInt32 = 0x3500_0000
    private static let adrpMask: UInt32 = 0x9F00_0000
    private static let adrpValue: UInt32 = 0x9000_0000
    private static let addImm64Mask: UInt32 = 0xFFC0_0000
    private static let addImm64Value: UInt32 = 0x9100_0000

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try DyldSharedCacheLayout(image: image)
        let dylib = try layout.dylib(named: Self.installName)
        let codeLimit = layout.codeDirectory.codeLimit

        let textSection = try requireSection(dylib, segment: "__TEXT", name: "__text", codeLimit: codeLimit)
        let constSection = try requireSection(dylib, segment: "__TEXT", name: "__const", codeLimit: codeLimit)
        let cstringSection = try requireSection(dylib, segment: "__TEXT", name: "__cstring", codeLimit: codeLimit)

        try verifyBootStrategyEnumValues(
            in: image,
            layout: layout,
            text: textSection,
            cstrings: cstringSection
        )

        let table = try locateBootStrategyTable(
            in: image,
            layout: layout,
            text: textSection,
            constSection: constSection,
            codeLimit: codeLimit
        )

        try verifyTableLayout(in: image, table: table)

        var cleanRecords: [PatchRecord] = []
        var patchedRecords: [PatchRecord] = []

        for product in Self.targetProducts {
            let entryOffset = table.fileOffset + UInt64(product.value - table.baseProduct) * 4
            let value = try image.readUInt32(at: entryOffset)
            let recordID = "dsc.telephonycapabilities.boot-strategy.\(product.label)"
            let record = PatchRecord(
                id: recordID,
                component: Self.component,
                offset: entryOffset,
                original: Self.kNoneValue,
                replacement: Self.kAlwaysOnValue,
                summary: "Restore BasebandBootStrategy.kAlwaysOn (1) for \(product.label) (product \(product.value.hex))",
                evidence: [
                    "\(Self.installName) getBasebandBootStrategyForProduct table at \(table.fileOffset.hex) (fn \(table.functionOffset.hex))",
                    "product \(product.label) (\(product.value.hex)) slot at \(entryOffset.hex)",
                    "BasebandBootStrategy enum proven from asString(kAlwaysOn=1, kFlexible=2, kNone=0)",
                    "ICE18/ICE19 peers (0x52,0x53,0x59,0x5a,0x5b,0x5c,0x5d) verified kAlwaysOn (1)",
                ]
            )
            if value == Self.kNoneValue {
                cleanRecords.append(record)
            } else if value == Self.kAlwaysOnValue {
                patchedRecords.append(record)
            } else {
                throw PatchfinderError.preimageMismatch(
                    id: recordID,
                    offset: entryOffset,
                    expected: littleEndianData(Self.kNoneValue),
                    found: littleEndianData(value)
                )
            }
        }

        guard cleanRecords.isEmpty || patchedRecords.isEmpty else {
            throw PatchfinderError.invalidFixture(
                "mixed patched and unpatched A12 entries in \(Self.installName) BasebandBootStrategy table"
            )
        }

        let isAlreadyApplied = cleanRecords.isEmpty
        let dataRecords = (isAlreadyApplied ? patchedRecords : cleanRecords)
            .sorted { $0.offset < $1.offset }
        try validateNonOverlapping(dataRecords, codeLimit: codeLimit)

        let csRecords = try buildCodeSignatureRecords(
            for: dataRecords,
            in: image,
            codeDirectory: layout.codeDirectory,
            isAlreadyApplied: isAlreadyApplied
        )
        return dataRecords + csRecords
    }

    // MARK: - Section Resolution

    private struct MappedSection {
        let virtualAddress: UInt64
        let fileRange: Range<UInt64>
    }

    private struct BootStrategyTable {
        let functionOffset: UInt64
        let fileOffset: UInt64
        let baseProduct: UInt32
        let entryCount: UInt32
    }

    private func requireSection(
        _ dylib: DyldCacheDylib,
        segment: String,
        name: String,
        codeLimit: UInt64
    ) throws -> MappedSection {
        guard let sec = dylib.section(segment: segment, named: name),
              let range = sec.fileRange
        else {
            throw PatchfinderError.missingAnchor("\(dylib.installName) \(segment),\(name)")
        }
        guard range.upperBound <= codeLimit, range.upperBound > range.lowerBound else {
            throw PatchfinderError.invalidFixture(
                "\(dylib.installName) \(segment),\(name) range \(range.lowerBound.hex)..\(range.upperBound.hex) is invalid"
            )
        }
        return MappedSection(virtualAddress: sec.virtualAddress, fileRange: range)
    }

    // MARK: - Enum Value Proof via asString(BasebandBootStrategy)

    private func verifyBootStrategyEnumValues(
        in image: BinaryImage,
        layout: DyldSharedCacheLayout,
        text: MappedSection,
        cstrings: MappedSection
    ) throws {
        let alwaysOnFO = try uniqueNulTerminatedLiteral("kAlwaysOn", in: image, range: cstrings.fileRange)
        let flexibleFO = try uniqueNulTerminatedLiteral("kFlexible", in: image, range: cstrings.fileRange)

        let alwaysOnVA = cstrings.virtualAddress + (alwaysOnFO - cstrings.fileRange.lowerBound)
        let flexibleVA = cstrings.virtualAddress + (flexibleFO - cstrings.fileRange.lowerBound)

        let alwaysOnRef = try uniqueADRPAddReference(
            toVirtualAddress: alwaysOnVA,
            in: image,
            text: text,
            label: "kAlwaysOn"
        )
        let flexibleRef = try uniqueADRPAddReference(
            toVirtualAddress: flexibleVA,
            in: image,
            text: text,
            label: "kFlexible"
        )

        // Confirm `cmp w0, #2; b.eq flexible; cmp w0, #1; b.eq alwaysOn; cbnz w0, unknown`
        // precedes the string loads in the same `asString` function, tying enum
        // discriminants 0/1/2 directly to kNone / kAlwaysOn / kFlexible.
        let searchStart = max(text.fileRange.lowerBound, min(alwaysOnRef, flexibleRef) &- 0x80)
        let searchEnd = min(alwaysOnRef, flexibleRef)
        var verified = false

        var cursor = (searchStart + 3) & ~UInt64(3)
        while cursor + 20 <= searchEnd {
            let w0 = try image.readUInt32(at: cursor)
            let w1 = try image.readUInt32(at: cursor + 4)
            let w2 = try image.readUInt32(at: cursor + 8)
            let w3 = try image.readUInt32(at: cursor + 12)
            let w4 = try image.readUInt32(at: cursor + 16)
            if w0 == Self.cmpW0Two,
               (w1 & Self.bEqMask) == Self.bEqValue,
               w2 == Self.cmpW0One,
               (w3 & Self.bEqMask) == Self.bEqValue,
               (w4 & Self.cbnzW0Mask) == Self.cbnzW0Value
            {
                let pcBase = text.virtualAddress + (cursor - text.fileRange.lowerBound)
                let flexTargetVA = decodeBCondTarget(instruction: w1, pc: pcBase + 4)
                let alwaysTargetVA = decodeBCondTarget(instruction: w3, pc: pcBase + 12)
                let flexTargetFO = layout.fileOffset(forVirtualAddress: flexTargetVA, byteLength: 4)
                let alwaysTargetFO = layout.fileOffset(forVirtualAddress: alwaysTargetVA, byteLength: 4)

                // The `kAlwaysOn` and `kFlexible` arms each load their 9-byte literal
                // shortly after the branch landing pad (length byte 9, trailing char, ADRP+ADD).
                if let fFO = flexTargetFO,
                   let aFO = alwaysTargetFO,
                   flexibleRef >= fFO, flexibleRef - fFO <= 0x24,
                   alwaysOnRef >= aFO, alwaysOnRef - aFO <= 0x24
                {
                    verified = true
                    break
                }
            }
            cursor += 4
        }

        guard verified else {
            throw PatchfinderError.missingAnchor("asString(BasebandBootStrategy) kNone=0/kAlwaysOn=1/kFlexible=2 proof")
        }
    }

    // MARK: - Table Discovery & Validation

    private func locateBootStrategyTable(
        in image: BinaryImage,
        layout: DyldSharedCacheLayout,
        text: MappedSection,
        constSection: MappedSection,
        codeLimit: UInt64
    ) throws -> BootStrategyTable {
        guard text.fileRange.lowerBound.isMultiple(of: 4) else {
            throw PatchfinderError.invalidFixture("\(Self.installName) __TEXT,__text is not 4-byte aligned")
        }

        let maxRequiredProduct = max(
            Self.targetProducts.map(\.value).max() ?? 0,
            Self.corroboratingAlwaysOnProducts.map(\.value).max() ?? 0
        )

        var matches: [BootStrategyTable] = []
        var offset = text.fileRange.lowerBound
        while offset + 36 <= text.fileRange.upperBound {
            defer { offset += 4 }
            let w0 = try image.readUInt32(at: offset)
            guard (w0 & Self.subW8W0ImmMask) == Self.subW8W0ImmValue else { continue }
            let w1 = try image.readUInt32(at: offset + 4)
            guard (w1 & Self.cmpW8ImmMask) == Self.cmpW8ImmValue else { continue }
            let w2 = try image.readUInt32(at: offset + 8)
            guard w2 == Self.bHiPlus0x14 else { continue }
            let w3 = try image.readUInt32(at: offset + 12)
            guard (w3 & Self.adrpX9Mask) == Self.adrpX9Value else { continue }
            let w4 = try image.readUInt32(at: offset + 16)
            guard (w4 & Self.addX9X9ImmMask) == Self.addX9X9ImmValue else { continue }
            let w5 = try image.readUInt32(at: offset + 20)
            guard w5 == Self.ldrW0X9W8UXTW2 else { continue }
            let w6 = try image.readUInt32(at: offset + 24)
            guard w6 == ARM64.ret else { continue }
            let w7 = try image.readUInt32(at: offset + 28)
            guard w7 == Self.movW0Zero else { continue }
            let w8 = try image.readUInt32(at: offset + 32)
            guard w8 == ARM64.ret else { continue }

            let baseProduct = (w0 >> 10) & 0xFFF
            let maxDelta = (w1 >> 10) & 0xFFF
            let entryCount = maxDelta + 1
            guard baseProduct == Self.expectedBaseProduct,
                  baseProduct + maxDelta >= maxRequiredProduct
            else {
                continue
            }

            let adrpPC = text.virtualAddress + ((offset + 12) - text.fileRange.lowerBound)
            let tableVA = decodeADRPPage(instruction: w3, pc: adrpPC) + UInt64((w4 >> 10) & 0xFFF)
            let byteLength = UInt64(entryCount) * 4
            guard let tableFO = layout.fileOffset(forVirtualAddress: tableVA, byteLength: byteLength),
                  tableFO >= constSection.fileRange.lowerBound,
                  tableFO + byteLength <= constSection.fileRange.upperBound,
                  tableFO + byteLength <= codeLimit
            else {
                continue
            }

            var seen = Set<UInt32>()
            var allInEnum = true
            for idx in 0..<entryCount {
                let entry = try image.readUInt32(at: tableFO + UInt64(idx) * 4)
                if entry > Self.kFlexibleValue {
                    allInEnum = false
                    break
                }
                seen.insert(entry)
            }
            guard allInEnum, seen == [Self.kNoneValue, Self.kAlwaysOnValue, Self.kFlexibleValue] else {
                continue
            }

            matches.append(
                BootStrategyTable(
                    functionOffset: offset,
                    fileOffset: tableFO,
                    baseProduct: baseProduct,
                    entryCount: entryCount
                )
            )
        }

        guard let unique = matches.first, matches.count == 1 else {
            if matches.isEmpty {
                throw PatchfinderError.noCandidate("\(Self.name) getBasebandBootStrategyForProduct table")
            }
            throw PatchfinderError.ambiguousCandidate(
                "\(Self.name) getBasebandBootStrategyForProduct table",
                offsets: matches.map(\.functionOffset)
            )
        }
        return unique
    }

    private func verifyTableLayout(in image: BinaryImage, table: BootStrategyTable) throws {
        for peer in Self.corroboratingAlwaysOnProducts {
            guard peer.value >= table.baseProduct,
                  peer.value - table.baseProduct < table.entryCount
            else {
                throw PatchfinderError.invalidFixture(
                    "\(Self.installName) BasebandBootStrategy table does not cover peer \(peer.label) (\(peer.value.hex))"
                )
            }
            let entryOffset = table.fileOffset + UInt64(peer.value - table.baseProduct) * 4
            let value = try image.readUInt32(at: entryOffset)
            guard value == Self.kAlwaysOnValue else {
                throw PatchfinderError.preimageMismatch(
                    id: "dsc.telephonycapabilities.peer.\(peer.label)",
                    offset: entryOffset,
                    expected: littleEndianData(Self.kAlwaysOnValue),
                    found: littleEndianData(value)
                )
            }
        }
    }

    // MARK: - String & Reference Helpers

    private func uniqueNulTerminatedLiteral(
        _ text: String,
        in image: BinaryImage,
        range: Range<UInt64>
    ) throws -> UInt64 {
        let needle = Data(text.utf8) + Data([0])
        let sectionBytes = try image.bytes(at: range.lowerBound, count: Int(range.upperBound - range.lowerBound))
        var hits: [UInt64] = []
        var searchStart = sectionBytes.startIndex
        while let found = sectionBytes.range(of: needle, in: searchStart..<sectionBytes.endIndex) {
            let rel = found.lowerBound - sectionBytes.startIndex
            if rel == 0 || sectionBytes[found.lowerBound - 1] == 0 {
                hits.append(range.lowerBound + UInt64(rel))
            }
            searchStart = found.lowerBound + 1
        }
        guard let unique = hits.first, hits.count == 1 else {
            if hits.isEmpty {
                throw PatchfinderError.missingAnchor("\(Self.installName) __cstring \(text)")
            }
            throw PatchfinderError.ambiguousAnchor("\(Self.installName) __cstring \(text)", count: hits.count)
        }
        return unique
    }

    private func uniqueADRPAddReference(
        toVirtualAddress targetVA: UInt64,
        in image: BinaryImage,
        text: MappedSection,
        label: String
    ) throws -> UInt64 {
        let targetPage = targetVA & ~UInt64(0xFFF)
        let targetPageOffset = targetVA & 0xFFF
        var hits: [UInt64] = []

        var offset = (text.fileRange.lowerBound + 3) & ~UInt64(3)
        while offset + 8 <= text.fileRange.upperBound {
            defer { offset += 4 }
            let w0 = try image.readUInt32(at: offset)
            guard (w0 & Self.adrpMask) == Self.adrpValue else { continue }
            let pc = text.virtualAddress + (offset - text.fileRange.lowerBound)
            guard decodeADRPPage(instruction: w0, pc: pc) == targetPage else { continue }
            let rd = w0 & 0x1F
            let w1 = try image.readUInt32(at: offset + 4)
            guard (w1 & Self.addImm64Mask) == Self.addImm64Value,
                  ((w1 >> 5) & 0x1F) == rd,
                  ((w1 >> 22) & 0x1) == 0,
                  UInt64((w1 >> 10) & 0xFFF) == targetPageOffset
            else { continue }
            hits.append(offset)
        }

        guard let unique = hits.first, hits.count == 1 else {
            if hits.isEmpty {
                throw PatchfinderError.noCandidate("\(Self.installName) ADRP+ADD xref to \(label)")
            }
            throw PatchfinderError.ambiguousCandidate(
                "\(Self.installName) ADRP+ADD xref to \(label)",
                offsets: hits
            )
        }
        return unique
    }

    private func decodeADRPPage(instruction word: UInt32, pc: UInt64) -> UInt64 {
        let immhi = Int64((word >> 5) & 0x7FFFF)
        let immlo = Int64((word >> 29) & 0x3)
        var imm = (immhi << 2) | immlo
        if (imm & (1 << 20)) != 0 {
            imm -= 1 << 21
        }
        let pageBase = Int64(bitPattern: pc & ~UInt64(0xFFF))
        return UInt64(bitPattern: pageBase &+ (imm << 12))
    }

    private func decodeBCondTarget(instruction word: UInt32, pc: UInt64) -> UInt64 {
        var imm19 = Int64((word >> 5) & 0x7FFFF)
        if (imm19 & (1 << 18)) != 0 {
            imm19 -= 1 << 19
        }
        return UInt64(bitPattern: Int64(bitPattern: pc) &+ (imm19 << 2))
    }

    // MARK: - CodeDirectory Page Hash Records

    private func validateNonOverlapping(_ sorted: [PatchRecord], codeLimit: UInt64) throws {
        for record in sorted {
            guard !record.originalBytes.isEmpty,
                  record.originalBytes.count == record.replacementBytes.count
            else {
                throw PatchfinderError.invalidPatch(id: record.id, reason: "invalid record byte lengths")
            }
            guard record.offset <= codeLimit,
                  UInt64(record.originalBytes.count) <= codeLimit - record.offset
            else {
                throw PatchfinderError.invalidFixture(
                    "patch \(record.id) at \(record.offset.hex) exceeds CS_CodeDirectory codeLimit \(codeLimit.hex)"
                )
            }
        }
        for pair in zip(sorted, sorted.dropFirst()) {
            guard pair.0.offset + UInt64(pair.0.originalBytes.count) <= pair.1.offset else {
                throw PatchfinderError.overlappingPatches(offset: pair.1.offset)
            }
        }
    }

    private func buildCodeSignatureRecords(
        for sortedDataRecords: [PatchRecord],
        in image: BinaryImage,
        codeDirectory: DyldCacheCodeDirectory,
        isAlreadyApplied: Bool
    ) throws -> [PatchRecord] {
        let pageSize = codeDirectory.pageSize
        var recordsByPage: [Int: [PatchRecord]] = [:]

        for record in sortedDataRecords {
            let start = record.offset
            let end = start + UInt64(record.originalBytes.count)
            let firstPage = Int(start / pageSize)
            let lastPage = Int((end - 1) / pageSize)
            for pageIndex in firstPage...lastPage {
                recordsByPage[pageIndex, default: []].append(record)
            }
        }

        var csRecords: [PatchRecord] = []
        csRecords.reserveCapacity(recordsByPage.count)

        for pageIndex in recordsByPage.keys.sorted() {
            let pageStart = UInt64(pageIndex) * pageSize
            let pageEnd = min(pageStart + pageSize, codeDirectory.codeLimit)
            let currentSlice = try image.bytes(at: pageStart, count: Int(pageEnd - pageStart))

            var prePage = currentSlice
            var postPage = currentSlice

            for record in recordsByPage[pageIndex] ?? [] {
                let recStart = record.offset
                let recEnd = recStart + UInt64(record.originalBytes.count)
                let overlapStart = max(pageStart, recStart)
                let overlapEnd = min(pageEnd, recEnd)

                let pageSubStart = Int(overlapStart - pageStart)
                let pageSubEnd = Int(overlapEnd - pageStart)
                let recSubStart = Int(overlapStart - recStart)
                let recSubEnd = Int(overlapEnd - recStart)

                prePage.replaceSubrange(
                    pageSubStart..<pageSubEnd,
                    with: record.originalBytes[recSubStart..<recSubEnd]
                )
                postPage.replaceSubrange(
                    pageSubStart..<pageSubEnd,
                    with: record.replacementBytes[recSubStart..<recSubEnd]
                )
            }

            let preHash = Data(SHA256.hash(data: prePage))
            let postHash = Data(SHA256.hash(data: postPage))
            guard preHash != postHash else {
                throw PatchfinderError.invalidFixture(
                    "SHA-256 pre and post digests collided for page \(pageIndex)"
                )
            }

            let slotID = "dsc.codesignature.page-\(pageIndex)"
            let slotOffset = try codeDirectory.codeSlotOffset(forPage: pageIndex)
            let currentSlot = try image.bytes(at: slotOffset, count: Int(codeDirectory.hashSize))
            let expectedSlot = isAlreadyApplied ? postHash : preHash
            guard currentSlot == expectedSlot else {
                throw PatchfinderError.preimageMismatch(
                    id: slotID,
                    offset: slotOffset,
                    expected: expectedSlot,
                    found: currentSlot
                )
            }

            csRecords.append(
                PatchRecord(
                    id: slotID,
                    component: Self.component,
                    offset: slotOffset,
                    originalBytes: preHash,
                    replacementBytes: postHash,
                    summary: "Update CS_CodeDirectory SHA-256 slot for modified 16 KiB page \(pageIndex)",
                    evidence: [
                        "CS_CodeDirectory page \(pageIndex) (\(pageStart.hex)..\(pageEnd.hex))",
                        "hash slot at \(slotOffset.hex)",
                    ]
                )
            )
        }

        return csRecords
    }

    private func littleEndianData(_ value: UInt32) -> Data {
        var little = value.littleEndian
        return withUnsafeBytes(of: &little) { Data($0) }
    }
}
