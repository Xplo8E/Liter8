import CryptoKit
import Foundation

/// Patches `SplashBoard.framework`'s snapshot writer inside
/// `dyld_shared_cache_arm64e.69` to request `PROTECTION_CLASS_C` (`3`,
/// `NSFileProtectionCompleteUntilFirstUserAuthentication`) instead of
/// `PROTECTION_CLASS_B` (`2`, `NSFileProtectionCompleteUnlessOpen`) when
/// persisting `sceneID:*` App Switcher `.ktx` snapshots on Liter8's unencrypted
/// `/private/var` Data volume, and updates the affected 16 KiB
/// `CS_CodeDirectory` SHA-256 page slot(s) in the same atomic `PatchRecord` plan.
///
/// Root cause (`docs/research/2026-12-19-hybrid27-round7-recents-black-glitches.md`):
/// - In `24B156` `SplashBoard.framework`,
///   `-[XBApplicationSnapshotManifestImpl _imageAccessQueue_saveData:forSnapshot:]`
///   calls `open(path, O_WRONLY | O_CREAT | O_TRUNC, 0666)` and then sets:
///     `protClass = (XBApplicationSnapshotContentTypeMaskForContentType(contentType) & 6) ? 3 : 2;`
///   before calling `fcntl(fd, F_SETPROTECTIONCLASS, protClass)`.
/// - On the unencrypted `22H390` `/private/var` volume (`pc = 0`), `apfs.kext`
///   rejects classes `0`, `1`, and `2` with `EINVAL (22)` while accepting classes
///   `3..7` as no-ops (`ret = 0, got = 0`).
/// - On `fcntl == -1`, `SplashBoard` logs
///   `"%{public}@ Failed to call fcntl on fd for %@: (%s)"`, closes `fd` without
///   writing or unlinking, and leaves a permanent `0`-byte `.ktx` file on disk
///   (`41/41` `sceneID:*` files `0` B on live device vs `43/43` `{DEFAULT GROUP}`
///   launch images `3,457,048` B). When SpringBoard drops the live scene and
///   reloads from disk, App Switcher (Recents) displays pure black cards and app
///   launches flash black.
///
/// Exact replacement (8 bytes, preserving `x26` / `contentType` / `APFSIOC_MARK_PURGEABLE`):
/// - Original: `mov wR, #2` (`0x5280_0040 | R`) ; `cinc xR, xR, ne` (`0x9A80_0400 | R<<16 | R<<5 | R`)
/// - Patched:  `mov wR, #3` (`0x5280_0060 | R`) ; `nop` (`0xD503_201F`)
/// - Register/ABI safety: `wR` is only written to `[sp]` as the variadic
///   `fcntl(fd, F_SETPROTECTIONCLASS, protClass)` argument; `maskReg` (`x26` on
///   `24B156`) is untouched so downstream `APFSIOC_MARK_PURGEABLE` flags
///   (`0x10804` when `(mask & 6) == 0`, else `0`) remain identical. `nop` leaves
///   NZCV and all GPRs untouched.
/// - Encrypted-volume safety: this resolver is intended strictly for Liter8's
///   hybrid unencrypted-`/private/var` rootfs pipeline, not encrypted stock
///   installs. It makes no kernel `apfs.kext` change and does not weaken
///   `F_SETPROTECTIONCLASS` for any other process.
public struct DyldSharedCacheSplashBoardProtClassResolver: Sendable {
    public static let name = "dsc-unencrypted-splashboard-protclass"

    private static let component = "dyld_shared_cache"
    private static let installName = "/System/Library/PrivateFrameworks/SplashBoard.framework/SplashBoard"
    private static let fcntlFailLogLiteral = "%{public}@ Failed to call fcntl on fd for %@: (%s)"

    // Exact ARM64 encodings for the `open -> contentType -> mask&6 -> protClass -> fcntl` sequence:
    //   +0x00: mov  w1, #0x701             ; O_WRONLY | O_CREAT | O_TRUNC (0x5280_E021)
    //   +0x04: bl   _open
    //   +0x08: cmn  w0, #1                 ; (0x3100_041F)
    //   +0x0C: b.eq <openFail>
    //   +0x10: mov  xFd, x0                ; ORR xFd, xzr, x0 (0xAA00_03E0 | fdReg)
    //   +0x14: mov  x0, xSnap              ; ORR x0, xzr, xSnap (0xAA00_03E0 | snapReg<<16)
    //   +0x18: bl   [snapshot contentType]
    //   +0x1C: bl   _XBApplicationSnapshotContentTypeMaskForContentType
    //   +0x20: ands xMask, x0, #0x6        ; (0xF27F_0400 | maskReg)  (immr=63, imms=1 -> 0x6)
    //   +0x24: mov  wProt, #2   | #3       ; (0x5280_0040 | protReg) | (0x5280_0060 | protReg)
    //   +0x28: cinc xProt, xProt, ne | nop ; csinc xProt, xProt, xProt, eq | 0xD503_201F
    //   +0x2C: str  xProt, [sp]            ; (0xF900_03E0 | protReg)
    //   +0x30: mov  x0, xFd                ; ORR x0, xzr, xFd (0xAA00_03E0 | fdReg<<16)
    //   +0x34: mov  w1, #0x40              ; F_SETPROTECTIONCLASS (0x5280_0801)
    //   +0x38: bl   _fcntl
    //   +0x3C: cmn  w0, #1                 ; (0x3100_041F)
    //   +0x40: b.eq <fcntlFail>
    private static let movW1OpenFlags: UInt32 = 0x5280_E021
    private static let movW1FSetProtClass: UInt32 = 0x5280_0801
    private static let cmnW0One: UInt32 = 0x3100_041F
    private static let nopWord: UInt32 = 0xD503_201F
    private static let pacibspWord: UInt32 = 0xD503_237F
    private static let retabWord: UInt32 = 0xD65F_0FFF

    private static let blMask: UInt32 = 0xFC00_0000
    private static let blValue: UInt32 = 0x9400_0000
    private static let bEqMask: UInt32 = 0xFF00_001F
    private static let bEqValue: UInt32 = 0x5400_0000
    private static let movRegFromX0Mask: UInt32 = 0xFFFF_FFE0
    private static let movRegFromX0Value: UInt32 = 0xAA00_03E0
    private static let movX0FromRegMask: UInt32 = 0xFFE0_FFFF
    private static let movX0FromRegValue: UInt32 = 0xAA00_03E0
    private static let andsX0SixMask: UInt32 = 0xFFFF_FFE0
    private static let andsX0SixValue: UInt32 = 0xF27F_0400
    private static let movWImm2Mask: UInt32 = 0xFFFF_FFE0
    private static let movWImm2Value: UInt32 = 0x5280_0040
    private static let movWImm3Value: UInt32 = 0x5280_0060
    private static let strXSpMask: UInt32 = 0xFFFF_FFE0
    private static let strXSpValue: UInt32 = 0xF900_03E0
    private static let adrpMask: UInt32 = 0x9F00_0000
    private static let adrpValue: UInt32 = 0x9000_0000
    private static let addImm64Mask: UInt32 = 0xFFC0_0000
    private static let addImm64Value: UInt32 = 0x9100_0000

    private static let sequenceBytes: UInt64 = 17 * 4
    private static let coldSearchBackLimit: UInt64 = 0x180
    private static let fcntlFailBranchScanBytes: UInt64 = 0x40

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try DyldSharedCacheLayout(image: image)
        let dylib = try layout.dylib(named: Self.installName)
        let codeLimit = layout.codeDirectory.codeLimit

        let text = try requireSection(dylib, segment: "__TEXT", name: "__text", codeLimit: codeLimit)
        let oslog = try requireSection(dylib, segment: "__TEXT", name: "__oslogstring", codeLimit: codeLimit)

        // Independent anchor: locate the cold helper that logs the exact fcntl failure message.
        let coldLogEntry = try locateFcntlFailColdFunction(
            in: image,
            text: text,
            oslog: oslog
        )

        let site = try locateProtClassSite(
            in: image,
            layout: layout,
            text: text,
            coldLogEntry: coldLogEntry,
            codeLimit: codeLimit
        )

        let origWords: [UInt32] = [
            Self.movWImm2Value | site.protReg,
            Self.cincXNeWord(reg: site.protReg),
        ]
        let replWords: [UInt32] = [
            Self.movWImm3Value | site.protReg,
            Self.nopWord,
        ]
        let originalBytes = Self.littleEndianData(origWords)
        let replacementBytes = Self.littleEndianData(replWords)

        let patchRecord = PatchRecord(
            id: "dsc.splashboard.save-data-protclass",
            component: Self.component,
            offset: site.patchOffset,
            originalBytes: originalBytes,
            replacementBytes: replacementBytes,
            summary: "Request PROTECTION_CLASS_C (3) instead of B (2) in SplashBoard saveData:forSnapshot: for unencrypted /private/var",
            evidence: [
                "\(Self.installName) saveData:forSnapshot: open/fcntl sequence at \(site.sequenceOffset.hex)",
                "protClass site at \(site.patchOffset.hex) (protReg=x\(site.protReg), fdReg=x\(site.fdReg), maskReg=x\(site.maskReg))",
                "fcntl failure branch \(site.fcntlFailOffset.hex) calls cold logger \(coldLogEntry.hex) referencing '\(Self.fcntlFailLogLiteral)'",
                "maskReg (x\(site.maskReg)) preserved for downstream APFSIOC_MARK_PURGEABLE",
            ]
        )

        try validateNonOverlapping([patchRecord], codeLimit: codeLimit)

        let csRecords = try buildCodeSignatureRecords(
            for: [patchRecord],
            in: image,
            codeDirectory: layout.codeDirectory,
            isAlreadyApplied: site.isAlreadyApplied
        )
        return [patchRecord] + csRecords
    }

    // MARK: - Section & Site Discovery

    private struct MappedSection {
        let virtualAddress: UInt64
        let fileRange: Range<UInt64>
    }

    private struct ProtClassSite {
        let sequenceOffset: UInt64
        let patchOffset: UInt64
        let fcntlFailOffset: UInt64
        let protReg: UInt32
        let fdReg: UInt32
        let maskReg: UInt32
        let isAlreadyApplied: Bool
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

    private func locateFcntlFailColdFunction(
        in image: BinaryImage,
        text: MappedSection,
        oslog: MappedSection
    ) throws -> UInt64 {
        let literalFO = try uniqueNulTerminatedLiteral(
            Self.fcntlFailLogLiteral,
            in: image,
            range: oslog.fileRange
        )
        let literalVA = oslog.virtualAddress + (literalFO - oslog.fileRange.lowerBound)
        let xrefFO = try uniqueADRPAddReference(
            toVirtualAddress: literalVA,
            in: image,
            text: text,
            label: Self.fcntlFailLogLiteral
        )

        // Walk back to the enclosing cold helper's `pacibsp` entry (stopping at `retab`).
        let lowerBound = max(text.fileRange.lowerBound, xrefFO &- Self.coldSearchBackLimit)
        var cursor = xrefFO
        while cursor >= lowerBound + 4 {
            cursor -= 4
            let word = try image.readUInt32(at: cursor)
            if word == Self.pacibspWord {
                return cursor
            }
            if word == Self.retabWord || word == ARM64.ret {
                break
            }
        }
        throw PatchfinderError.missingAnchor("\(Self.installName) cold helper entry for fcntl failure log")
    }

    private func locateProtClassSite(
        in image: BinaryImage,
        layout: DyldSharedCacheLayout,
        text: MappedSection,
        coldLogEntry: UInt64,
        codeLimit: UInt64
    ) throws -> ProtClassSite {
        guard text.fileRange.lowerBound.isMultiple(of: 4) else {
            throw PatchfinderError.invalidFixture("\(Self.installName) __TEXT,__text is not 4-byte aligned")
        }

        var matches: [ProtClassSite] = []
        var offset = text.fileRange.lowerBound
        while offset + Self.sequenceBytes <= text.fileRange.upperBound {
            defer { offset += 4 }

            guard try image.readUInt32(at: offset) == Self.movW1OpenFlags else { continue }
            guard (try image.readUInt32(at: offset + 0x04) & Self.blMask) == Self.blValue else { continue }
            guard try image.readUInt32(at: offset + 0x08) == Self.cmnW0One else { continue }
            guard (try image.readUInt32(at: offset + 0x0C) & Self.bEqMask) == Self.bEqValue else { continue }

            let movFd = try image.readUInt32(at: offset + 0x10)
            guard (movFd & Self.movRegFromX0Mask) == Self.movRegFromX0Value else { continue }
            let fdReg = movFd & 0x1F

            let movSnap = try image.readUInt32(at: offset + 0x14)
            guard (movSnap & Self.movX0FromRegMask) == Self.movX0FromRegValue else { continue }
            let snapReg = (movSnap >> 16) & 0x1F

            guard fdReg >= 19, fdReg <= 28,
                  snapReg >= 19, snapReg <= 28,
                  snapReg != fdReg
            else { continue }

            guard (try image.readUInt32(at: offset + 0x18) & Self.blMask) == Self.blValue else { continue }
            guard (try image.readUInt32(at: offset + 0x1C) & Self.blMask) == Self.blValue else { continue }

            let andsMask = try image.readUInt32(at: offset + 0x20)
            guard (andsMask & Self.andsX0SixMask) == Self.andsX0SixValue else { continue }
            let maskReg = andsMask & 0x1F
            guard maskReg >= 19, maskReg <= 28, maskReg != fdReg else { continue }

            let wProt0 = try image.readUInt32(at: offset + 0x24)
            let wProt1 = try image.readUInt32(at: offset + 0x28)
            let strSp = try image.readUInt32(at: offset + 0x2C)
            let movX0Fd = try image.readUInt32(at: offset + 0x30)
            let movW1Fcntl = try image.readUInt32(at: offset + 0x34)
            let blFcntl = try image.readUInt32(at: offset + 0x38)
            let cmnFcntl = try image.readUInt32(at: offset + 0x3C)
            let bEqFcntl = try image.readUInt32(at: offset + 0x40)

            guard (strSp & Self.strXSpMask) == Self.strXSpValue else { continue }
            let protReg = strSp & 0x1F
            guard protReg >= 2, protReg <= 15,
                  movX0Fd == (Self.movX0FromRegValue | (fdReg << 16)),
                  movW1Fcntl == Self.movW1FSetProtClass,
                  (blFcntl & Self.blMask) == Self.blValue,
                  cmnFcntl == Self.cmnW0One,
                  (bEqFcntl & Self.bEqMask) == Self.bEqValue
            else { continue }

            let patchOffset = offset + 0x24
            let bEqPC = text.virtualAddress + ((offset + 0x40) - text.fileRange.lowerBound)
            let failTargetVA = decodeBCondTarget(instruction: bEqFcntl, pc: bEqPC)
            guard let failTargetFO = layout.fileOffset(forVirtualAddress: failTargetVA, byteLength: 4),
                  failTargetFO >= text.fileRange.lowerBound,
                  failTargetFO < text.fileRange.upperBound,
                  callsColdFunction(coldLogEntry, from: failTargetFO, in: image, layout: layout, text: text)
            else {
                continue
            }

            guard patchOffset + 8 <= codeLimit else {
                throw PatchfinderError.invalidFixture(
                    "SplashBoard protClass site at \(patchOffset.hex) exceeds codeLimit \(codeLimit.hex)"
                )
            }

            let isClean = (wProt0 == (Self.movWImm2Value | protReg))
                && (wProt1 == Self.cincXNeWord(reg: protReg))
            let isPatched = (wProt0 == (Self.movWImm3Value | protReg))
                && (wProt1 == Self.nopWord)

            if !isClean && !isPatched {
                let expected = Self.littleEndianData([
                    Self.movWImm2Value | protReg,
                    Self.cincXNeWord(reg: protReg),
                ])
                let found = Self.littleEndianData([wProt0, wProt1])
                throw PatchfinderError.preimageMismatch(
                    id: "dsc.splashboard.save-data-protclass",
                    offset: patchOffset,
                    expected: expected,
                    found: found
                )
            }

            matches.append(
                ProtClassSite(
                    sequenceOffset: offset,
                    patchOffset: patchOffset,
                    fcntlFailOffset: failTargetFO,
                    protReg: protReg,
                    fdReg: fdReg,
                    maskReg: maskReg,
                    isAlreadyApplied: isPatched
                )
            )
        }

        guard let unique = matches.first, matches.count == 1 else {
            if matches.isEmpty {
                throw PatchfinderError.noCandidate("\(Self.name) saveData:forSnapshot: fcntl(F_SETPROTECTIONCLASS) site")
            }
            throw PatchfinderError.ambiguousCandidate(
                "\(Self.name) saveData:forSnapshot: fcntl(F_SETPROTECTIONCLASS) site",
                offsets: matches.map(\.patchOffset)
            )
        }
        return unique
    }

    private func callsColdFunction(
        _ targetFO: UInt64,
        from blockFO: UInt64,
        in image: BinaryImage,
        layout: DyldSharedCacheLayout,
        text: MappedSection
    ) -> Bool {
        let scanEnd = min(text.fileRange.upperBound, blockFO + Self.fcntlFailBranchScanBytes)
        var cursor = blockFO
        while cursor + 4 <= scanEnd {
            guard let word = try? image.readUInt32(at: cursor) else { return false }
            if (word & Self.blMask) == Self.blValue {
                let pc = text.virtualAddress + (cursor - text.fileRange.lowerBound)
                let dstVA = decodeBLTarget(instruction: word, pc: pc)
                if let dstFO = layout.fileOffset(forVirtualAddress: dstVA, byteLength: 4),
                   dstFO == targetFO
                {
                    return true
                }
            }
            cursor += 4
        }
        return false
    }

    // MARK: - String & Branch Helpers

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
                throw PatchfinderError.missingAnchor("\(Self.installName) __oslogstring \(text)")
            }
            throw PatchfinderError.ambiguousAnchor("\(Self.installName) __oslogstring \(text)", count: hits.count)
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

    private func decodeBLTarget(instruction word: UInt32, pc: UInt64) -> UInt64 {
        var imm26 = Int64(word & 0x03FF_FFFF)
        if (imm26 & (1 << 25)) != 0 {
            imm26 -= 1 << 26
        }
        return UInt64(bitPattern: Int64(bitPattern: pc) &+ (imm26 << 2))
    }

    private static func cincXNeWord(reg: UInt32) -> UInt32 {
        // `cinc xR, xR, ne` is the alias for `csinc xR, xR, xR, eq`.
        0x9A80_0400 | (reg << 16) | (reg << 5) | reg
    }

    private static func littleEndianData(_ words: [UInt32]) -> Data {
        var data = Data()
        data.reserveCapacity(words.count * 4)
        for word in words {
            var little = word.littleEndian
            withUnsafeBytes(of: &little) { data.append(contentsOf: $0) }
        }
        return data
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
}
