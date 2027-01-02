import CryptoKit
import Foundation

/// Enables A12 product IDs `{0x4f (d321), 0x50 (d331), 0x51 (d331p), 0x54 (n841)}` in
/// `sSupportsCarrierSpace` and `sSupportsWirelessModem` inside iOS 27 (`24B156`)
/// `/usr/lib/libTelephonyCapabilities.dylib` (`dyld_shared_cache_arm64e.19`), and updates
/// the affected `CS_CodeDirectory` 16 KiB SHA-256 page-hash slots.
///
/// ## Root Cause (`docs/research/2026-12-19-hybrid27-round7-powerd-cellular-daemons.md`)
/// On `24B156`, both `sSupportsCarrierSpace` and `sSupportsWirelessModem` (plus 3 sibling
/// dispatchers with identical 15-word code and identical 137-entry jump tables) index from
/// `baseProduct = 0x52` (`sub w16, w0, #0x52; cmp w16, #0x88; b.hi ret0`). That returns
/// `false` for `0x4f..0x51` (`d321`, `d331`, `d331p`) by underflow, and their jump tables
/// also return `false` for `0x54` (`n841`) while returning `true` for `0x52, 0x53, 0x59..0x5d`.
///
/// Because `CommCenter` gates registration of `com.apple.commcenter.carrierspace.xpc` on
/// `capabilities::ct::supportsCarrierSpace()`, the XPC service stays inactive (`active = 0`)
/// and `Settings -> Cellular` (`-[PSUICarrierSpaceManager capabilities]`) hangs forever in
/// `dispatch_semaphore_wait(..., DISPATCH_TIME_FOREVER)` until `0x8BADF00D`.
///
/// ## Semantic Identity (no hardcoded offsets, no order guessing)
/// Because all 5 dispatchers in `libTelephonyCapabilities.dylib` share identical instructions
/// and identical jump tables, this resolver requires the image's `LC_DYLD_EXPORTS_TRIE`
/// (resident in the sibling `*.dyldlinkedit` subcache for split `24B156` caches, or in the
/// same image for monolithic/synthetic caches). It resolves:
/// - `__ZN12capabilities2ct30supportsCarrierSpaceForProductE16TelephonyProduct`
/// - `__ZN12capabilities2ct20supportsCarrierSpaceEv`
/// - `__ZN12capabilities2ct31supportsWirelessModemForProductE16TelephonyProduct`
/// - `__ZN12capabilities2ct21supportsWirelessModemEv`
/// verifies each `*ForProduct` tail-branches directly to a dispatcher and its no-arg wrapper
/// calls that exact same dispatcher, confirms the two dispatchers are distinct, validates the
/// 15-word shape and all 137 jump-table entries, and leaves the 3 unrelated sibling
/// dispatchers and product IDs `0x55..0x58` untouched.
///
/// ## Trampoline (9 words per dispatcher, 18 words / 72 B total)
/// Placed in a verified zero-filled inter-dylib gap in the same RX mapping strictly outside
/// every embedded dylib's header-to-last-section span and below `CS_CodeDirectory.codeLimit`.
/// Uses only `w16` (the scratch register immediately overwritten by displaced word 0):
/// ```
/// +0x00: sub  w16, w0, #0x4f       ; 0x5101_3C10  (0x4f..0x51 => w16 <= 2 unsigned)
/// +0x04: cmp  w16, #2              ; 0x7100_0A1F
/// +0x08: b.ls +0x14 (ret_true)     ; 0x5400_00A9  (-> +0x1c)
/// +0x0c: cmp  w0, #0x54            ; 0x7101_501F  (n841)
/// +0x10: b.eq +0x0c (ret_true)     ; 0x5400_0060  (-> +0x1c)
/// +0x14: sub  w16, w0, #0x52       ; 0x5101_4810  (displaced original word 0)
/// +0x18: b    <dispatcher + 4>     ; resume at cmp w16, #0x88
/// +0x1c: mov  w0, #1               ; 0x5280_0020  (return true)
/// +0x20: ret                       ; 0xD65F_03C0
/// ```
/// Note: `sub w16, w0, #0x4f` wraps cleanly for `w0 < 0x4f` (unsigned `w16 > 2`), so every
/// `UInt32` input outside `{0x4f, 0x50, 0x51, 0x54}` reaches `<dispatcher + 4>` with the
/// exact stock `w0` and `w16` values.
public struct DyldSharedCacheA12TelephonyCapabilitiesResolver: Sendable {
    public static let name = "dsc-a12-telephony-capabilities"
    public static let component = "dyld_shared_cache"
    public static let installName = "/usr/lib/libTelephonyCapabilities.dylib"

    private static let carrierSpaceWrapperSymbol =
        "__ZN12capabilities2ct20supportsCarrierSpaceEv"
    private static let carrierSpaceForProductSymbol =
        "__ZN12capabilities2ct30supportsCarrierSpaceForProductE16TelephonyProduct"
    private static let wirelessModemWrapperSymbol =
        "__ZN12capabilities2ct21supportsWirelessModemEv"
    private static let wirelessModemForProductSymbol =
        "__ZN12capabilities2ct31supportsWirelessModemForProductE16TelephonyProduct"

    // ARM64 constants for the 15-word dispatcher (`sSupports*`).
    // Word 0: `sub w16, w0, #0x52` (0x5101_4810). Replaced with `b trampoline`.
    private static let subW16W0Base0x52: UInt32 = 0x5101_4810
    private static let expectedBaseProduct: UInt32 = 0x52
    private static let expectedMaxDelta: UInt32 = 0x88
    private static let expectedTableCount: UInt64 = 0x89 // 0x52..0xda inclusive

    // Words 1..14 of the exact 15-word jump-table dispatcher.
    // Words 6 and 7 are `adrp x17, tblPage` / `add x17, x17, tblOff` and vary by layout.
    private static let dispatcherMasks: [UInt32] = [
        0xFFFF_FFFF, // [1]  cmp w16, #0x88
        0xFFFF_FFFF, // [2]  b.hi +0x2c (-> mov w0, #0)
        0xFFFF_FFFF, // [3]  mov w0, #1
        0xFFFF_FFFF, // [4]  cmp x16, #0x88
        0xFFFF_FFFF, // [5]  csel x16, x16, xzr, ls
        0x9F00_001F, // [6]  adrp x17, tblPage
        0xFFC0_03FF, // [7]  add  x17, x17, tblOff
        0xFFFF_FFFF, // [8]  ldrsw x16, [x17, x16, lsl #2]
        0xFFFF_FFFF, // [9]  adr x17, #0
        0xFFFF_FFFF, // [10] add x16, x17, x16
        0xFFFF_FFFF, // [11] br x16
        0xFFFF_FFFF, // [12] ret (returns w0 = 1)
        0xFFFF_FFFF, // [13] mov w0, #0
        0xFFFF_FFFF, // [14] ret (returns w0 = 0)
    ]
    private static let dispatcherValues: [UInt32] = [
        0x7102_221F,
        0x5400_0168,
        0x5280_0020,
        0xF102_221F,
        0x9A9F_9210,
        0x9000_0011,
        0x9100_0231,
        0xB8B0_7A30,
        0x1000_0011,
        0x8B10_0230,
        0xD61F_0200,
        0xD65F_03C0,
        0x5280_0000,
        0xD65F_03C0,
    ]

    // 9-word trampoline enabling {0x4f, 0x50, 0x51, 0x54} (word 6 is `b <dispatcher+4>`).
    static let trampolineWordCount: UInt64 = 9
    static let totalTrampolineWords: UInt64 = 18
    private static let trampSubW16W0_0x4F: UInt32 = 0x5101_3C10 // sub w16, w0, #0x4f
    private static let trampCmpW16_2: UInt32 = 0x7100_0A1F      // cmp w16, #2
    private static let trampBLsPlus0x14: UInt32 = 0x5400_00A9   // b.ls +0x14 (-> +0x1c)
    private static let trampCmpW0_0x54: UInt32 = 0x7101_501F    // cmp w0, #0x54
    private static let trampBEqPlus0x0C: UInt32 = 0x5400_0060   // b.eq +0x0c (-> +0x1c)
    private static let trampMovW0_1: UInt32 = 0x5280_0020       // mov w0, #1
    private static let trampRet: UInt32 = 0xD65F_03C0           // ret

    private static let pacibsp: UInt32 = 0xD503_237F
    private static let lcSegment64: UInt32 = 0x19
    private static let lcDyldExportsTrie: UInt32 = 0x8000_0033
    private static let dyldCacheMagic = Data("dyld_v1  arm64e\0".utf8)
    private static let maxTrieDepth = 128
    private static let maxULEBBytes = 10
    private static let preferredSlackBytes: UInt64 = 64

    private static let corroboratingTrueProducts: [(label: String, value: UInt32)] = [
        ("j317/j318", 0x52),
        ("j320/j321", 0x53),
        ("j210", 0x59),
        ("j217", 0x5A),
        ("n104", 0x5B),
        ("d421", 0x5C),
        ("d431", 0x5D),
    ]
    private static let corroboratingFalseProducts: [(label: String, value: UInt32)] = [
        ("n841", 0x54),
        ("0x55", 0x55),
        ("0x56", 0x56),
        ("0x57", 0x57),
        ("0x58", 0x58),
    ]

    private struct DylibMetadata {
        let textSegmentVM: UInt64
        let linkeditVM: UInt64
        let linkeditVMSize: UInt64
        let exportsOffset: UInt64
        let exportsSize: UInt64
        let textSectionRange: Range<UInt64>
        let textSectionVA: UInt64
    }

    private struct DispatcherSite {
        let key: String
        let label: String
        let fileOffset: UInt64
        let virtualAddress: UInt64
        let word0: UInt32
        let existingTrampolineOffset: UInt64?
    }

    private struct SubcacheMapping {
        let address: UInt64
        let size: UInt64
        let fileOffset: UInt64
    }

    public init() {}

    /// Resolve against a monolithic/synthetic DSC image containing its own `LC_DYLD_EXPORTS_TRIE`.
    /// On split `24B156` subcaches (where `.19` references `*.dyldlinkedit`), fails closed
    /// instructing the caller to invoke `resolve(in:subcacheURL:)` or `resolve(in:linkeditImage:)`.
    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        try resolve(in: image, linkeditImage: image)
    }

    /// Resolve against a split DSC subcache file by discovering its unique sibling
    /// `<cachePrefix>.*.dyldlinkedit` regular file in the same directory.
    public func resolve(in image: BinaryImage, subcacheURL: URL) throws -> [PatchRecord] {
        let linkeditURL = try locateUniqueLinkeditSibling(for: subcacheURL)
        let linkeditImage = try BinaryImage(contentsOf: linkeditURL)
        return try resolve(in: image, linkeditImage: linkeditImage)
    }

    /// Resolve against an RX subcache `image` paired with the `linkeditImage` containing
    /// `libTelephonyCapabilities.dylib`'s `LC_DYLD_EXPORTS_TRIE`.
    public func resolve(in image: BinaryImage, linkeditImage: BinaryImage) throws -> [PatchRecord] {
        let layout = try DyldSharedCacheLayout(image: image)
        let dylib = try layout.dylib(named: Self.installName)
        let meta = try parseDylibMetadata(dylib: dylib, in: image, layout: layout)
        let trieBytes = try readExportsTrie(meta: meta, from: linkeditImage)

        let csWrapperVA = try resolveExportedVA(
            symbol: Self.carrierSpaceWrapperSymbol,
            textSegmentVM: meta.textSegmentVM,
            trie: trieBytes
        )
        let csForProductVA = try resolveExportedVA(
            symbol: Self.carrierSpaceForProductSymbol,
            textSegmentVM: meta.textSegmentVM,
            trie: trieBytes
        )
        let wmWrapperVA = try resolveExportedVA(
            symbol: Self.wirelessModemWrapperSymbol,
            textSegmentVM: meta.textSegmentVM,
            trie: trieBytes
        )
        let wmForProductVA = try resolveExportedVA(
            symbol: Self.wirelessModemForProductSymbol,
            textSegmentVM: meta.textSegmentVM,
            trie: trieBytes
        )

        let csSite = try resolveAndValidateDispatcher(
            key: "carrier-space",
            label: "sSupportsCarrierSpace",
            wrapperVA: csWrapperVA,
            forProductVA: csForProductVA,
            meta: meta,
            in: image,
            layout: layout
        )
        let wmSite = try resolveAndValidateDispatcher(
            key: "wireless-modem",
            label: "sSupportsWirelessModem",
            wrapperVA: wmWrapperVA,
            forProductVA: wmForProductVA,
            meta: meta,
            in: image,
            layout: layout
        )

        guard csSite.fileOffset != wmSite.fileOffset else {
            throw PatchfinderError.ambiguousCandidate(
                "\(Self.name) resolved identical dispatcher for CarrierSpace and WirelessModem",
                offsets: [csSite.fileOffset]
            )
        }

        let rxMapping = try containingRXMapping(for: csSite.fileOffset, in: layout)
        guard wmSite.fileOffset >= rxMapping.fileOffset,
              wmSite.fileOffset + 60 <= rxMapping.fileOffset + rxMapping.size
        else {
            throw PatchfinderError.invalidFixture(
                "\(Self.installName) dispatchers span different DSC mappings"
            )
        }

        let occupiedSpans = computeOccupiedSpans(in: layout, image: image, mapping: rxMapping)
        let csTramp = csSite.existingTrampolineOffset
        let wmTramp = wmSite.existingTrampolineOffset
        let isAlreadyApplied: Bool
        let caveOffset: UInt64

        if csTramp == nil && wmTramp == nil {
            isAlreadyApplied = false
            caveOffset = try selectInterDylibZeroCave(
                in: image,
                mapping: rxMapping,
                occupiedSpans: occupiedSpans,
                codeLimit: layout.codeDirectory.codeLimit,
                dispatchers: [csSite, wmSite]
            )
        } else if let cOff = csTramp, let wOff = wmTramp {
            isAlreadyApplied = true
            guard wOff == cOff + Self.trampolineWordCount * 4 else {
                throw PatchfinderError.invalidFixture(
                    "\(Self.name) already-applied trampolines are not contiguous (cs=\(cOff.hex), wm=\(wOff.hex))"
                )
            }
            let caveByteLen = Self.totalTrampolineWords * 4
            guard let firstDylibStart = occupiedSpans.first?.lowerBound,
                  (cOff & 3) == 0,
                  cOff >= firstDylibStart,
                  cOff + caveByteLen <= rxMapping.fileOffset + rxMapping.size,
                  cOff + caveByteLen <= layout.codeDirectory.codeLimit,
                  !occupiedSpans.contains(where: { cOff < $0.upperBound && cOff + caveByteLen > $0.lowerBound })
            else {
                throw PatchfinderError.invalidFixture(
                    "\(Self.name) already-applied cave \(cOff.hex) overlaps a dylib or exceeds mapping/codeLimit"
                )
            }
            caveOffset = cOff
        } else {
            throw PatchfinderError.invalidFixture(
                "\(Self.name) found mixed patch state (carrier-space=\(csTramp?.hex ?? "clean"), wireless-modem=\(wmTramp?.hex ?? "clean"))"
            )
        }

        let csTrampOff = caveOffset
        let wmTrampOff = caveOffset + Self.trampolineWordCount * 4
        let csTrampVA = rxMapping.address + (csTrampOff - rxMapping.fileOffset)
        let wmTrampVA = rxMapping.address + (wmTrampOff - rxMapping.fileOffset)

        let csTrampWords = try buildTrampoline(
            trampolineVA: csTrampVA,
            resumeVA: csSite.virtualAddress + 4,
            label: "sSupportsCarrierSpace"
        )
        let wmTrampWords = try buildTrampoline(
            trampolineVA: wmTrampVA,
            resumeVA: wmSite.virtualAddress + 4,
            label: "sSupportsWirelessModem"
        )
        guard let csHookWord = ARM64.encodeDirectBranch(
            link: false,
            instructionOffset: csSite.virtualAddress,
            target: csTrampVA
        ),
        let wmHookWord = ARM64.encodeDirectBranch(
            link: false,
            instructionOffset: wmSite.virtualAddress,
            target: wmTrampVA
        ) else {
            throw PatchfinderError.noCandidate("\(Self.name) branch to trampoline exceeds ±128 MiB")
        }

        if isAlreadyApplied {
            // Verify every single trampoline word and both hook words match verbatim.
            for (idx, expected) in csTrampWords.enumerated() {
                let off = csTrampOff + UInt64(idx * 4)
                let found = try image.readUInt32(at: off)
                guard found == expected else {
                    throw PatchfinderError.preimageMismatch(
                        id: "dsc.telephonycapabilities.carrier-space.trampoline.\(idx)",
                        offset: off,
                        expected: littleEndianData(expected),
                        found: littleEndianData(found)
                    )
                }
            }
            for (idx, expected) in wmTrampWords.enumerated() {
                let off = wmTrampOff + UInt64(idx * 4)
                let found = try image.readUInt32(at: off)
                guard found == expected else {
                    throw PatchfinderError.preimageMismatch(
                        id: "dsc.telephonycapabilities.wireless-modem.trampoline.\(idx)",
                        offset: off,
                        expected: littleEndianData(expected),
                        found: littleEndianData(found)
                    )
                }
            }
            guard csSite.word0 == csHookWord else {
                throw PatchfinderError.preimageMismatch(
                    id: "dsc.telephonycapabilities.carrier-space.hook",
                    offset: csSite.fileOffset,
                    expected: littleEndianData(csHookWord),
                    found: littleEndianData(csSite.word0)
                )
            }
            guard wmSite.word0 == wmHookWord else {
                throw PatchfinderError.preimageMismatch(
                    id: "dsc.telephonycapabilities.wireless-modem.hook",
                    offset: wmSite.fileOffset,
                    expected: littleEndianData(wmHookWord),
                    found: littleEndianData(wmSite.word0)
                )
            }
        }

        let zeroWord = Data(count: 4)
        var dataRecords: [PatchRecord] = []
        dataRecords.reserveCapacity(Int(Self.totalTrampolineWords) + 2)

        for (idx, word) in csTrampWords.enumerated() {
            dataRecords.append(PatchRecord(
                id: "dsc.telephonycapabilities.carrier-space.trampoline.\(idx)",
                component: Self.component,
                offset: csTrampOff + UInt64(idx * 4),
                originalBytes: zeroWord,
                replacementBytes: littleEndianData(word),
                summary: "Install sSupportsCarrierSpace A12 enable trampoline word \(idx)/\(csTrampWords.count).",
                evidence: [
                    "\(Self.installName) \(Self.carrierSpaceForProductSymbol)",
                    "Enables {0x4f d321, 0x50 d331, 0x51 d331p, 0x54 n841}; leaves 0x55..0x58 false",
                ]
            ))
        }
        for (idx, word) in wmTrampWords.enumerated() {
            dataRecords.append(PatchRecord(
                id: "dsc.telephonycapabilities.wireless-modem.trampoline.\(idx)",
                component: Self.component,
                offset: wmTrampOff + UInt64(idx * 4),
                originalBytes: zeroWord,
                replacementBytes: littleEndianData(word),
                summary: "Install sSupportsWirelessModem A12 enable trampoline word \(idx)/\(wmTrampWords.count).",
                evidence: [
                    "\(Self.installName) \(Self.wirelessModemForProductSymbol)",
                    "Enables {0x4f d321, 0x50 d331, 0x51 d331p, 0x54 n841}; leaves 0x55..0x58 false",
                ]
            ))
        }
        dataRecords.append(PatchRecord(
            id: "dsc.telephonycapabilities.carrier-space.hook",
            component: Self.component,
            offset: csSite.fileOffset,
            original: Self.subW16W0Base0x52,
            replacement: csHookWord,
            summary: "Redirect sSupportsCarrierSpace entry to enable A12 product IDs {0x4f, 0x50, 0x51, 0x54}.",
            evidence: [
                "\(Self.carrierSpaceForProductSymbol) -> \(csSite.virtualAddress.hex) (file \(csSite.fileOffset.hex))",
                "Trampoline at \(csTrampVA.hex) (file \(csTrampOff.hex))",
            ]
        ))
        dataRecords.append(PatchRecord(
            id: "dsc.telephonycapabilities.wireless-modem.hook",
            component: Self.component,
            offset: wmSite.fileOffset,
            original: Self.subW16W0Base0x52,
            replacement: wmHookWord,
            summary: "Redirect sSupportsWirelessModem entry to enable A12 product IDs {0x4f, 0x50, 0x51, 0x54}.",
            evidence: [
                "\(Self.wirelessModemForProductSymbol) -> \(wmSite.virtualAddress.hex) (file \(wmSite.fileOffset.hex))",
                "Trampoline at \(wmTrampVA.hex) (file \(wmTrampOff.hex))",
            ]
        ))

        let sortedData = dataRecords.sorted { $0.offset < $1.offset }
        try validateNonOverlapping(sortedData, codeLimit: layout.codeDirectory.codeLimit)

        let csRecords = try buildCodeSignatureRecords(
            for: sortedData,
            in: image,
            codeDirectory: layout.codeDirectory,
            isAlreadyApplied: isAlreadyApplied
        )
        return sortedData + csRecords
    }

    // MARK: - Linkedit Sibling Discovery

    private func locateUniqueLinkeditSibling(for subcacheURL: URL) throws -> URL {
        let directory = subcacheURL.deletingLastPathComponent()
        let filename = subcacheURL.lastPathComponent
        guard let dotIndex = filename.lastIndex(of: ".") else {
            throw PatchfinderError.missingAnchor(
                "\(Self.name) expected split DSC subcache filename with extension, got \(filename)"
            )
        }
        let prefix = String(filename[...dotIndex]) // e.g. "dyld_shared_cache_arm64e."
        let entries = try FileManager.default.contentsOfDirectory(
            at: directory,
            includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey],
            options: []
        )
        let matches = entries.filter { url in
            let name = url.lastPathComponent
            guard name.hasPrefix(prefix), name.hasSuffix(".dyldlinkedit") else { return false }
            let middle = name.dropFirst(prefix.count).dropLast(".dyldlinkedit".count)
            guard !middle.isEmpty, middle.allSatisfy({ $0.isASCII && $0.isNumber }) else { return false }
            let values = try? url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
            return values?.isRegularFile == true && values?.isSymbolicLink != true
        }.sorted { $0.lastPathComponent < $1.lastPathComponent }

        guard let unique = matches.first, matches.count == 1 else {
            if matches.isEmpty {
                throw PatchfinderError.missingAnchor(
                    "sibling \(prefix)<n>.dyldlinkedit subcache for \(Self.installName) exports trie"
                )
            }
            throw PatchfinderError.ambiguousAnchor(
                "sibling \(prefix)<n>.dyldlinkedit subcache",
                count: matches.count
            )
        }
        return unique
    }

    // MARK: - Embedded Dylib Metadata & Exports Trie

    private func parseDylibMetadata(
        dylib: DyldCacheDylib,
        in image: BinaryImage,
        layout: DyldSharedCacheLayout
    ) throws -> DylibMetadata {
        let headerOff = dylib.headerFileOffset
        let commandCount = try image.readUInt32(at: headerOff + 16)
        let sizeOfCommands = UInt64(try image.readUInt32(at: headerOff + 20))
        let commandsStart = headerOff + 32
        let commandsEnd = commandsStart + sizeOfCommands

        var textSegmentVM: UInt64?
        var linkeditVM: UInt64?
        var linkeditVMSize: UInt64?
        var exportsOffset: UInt64?
        var exportsSize: UInt64?

        var cmdOff = commandsStart
        for _ in 0..<commandCount {
            guard cmdOff + 8 <= commandsEnd else {
                throw PatchfinderError.invalidFixture("\(Self.installName) load commands overflow sizeofcmds")
            }
            let cmd = try image.readUInt32(at: cmdOff)
            let cmdSize = UInt64(try image.readUInt32(at: cmdOff + 4))
            guard cmdSize >= 8, cmdOff + cmdSize <= commandsEnd else {
                throw PatchfinderError.invalidFixture("\(Self.installName) malformed load command at \(cmdOff.hex)")
            }

            if cmd == Self.lcSegment64, cmdSize >= 72 {
                let rawName = try image.bytes(at: cmdOff + 8, count: 16)
                let segName = String(decoding: rawName.prefix { $0 != 0 }, as: UTF8.self)
                let vmAddr = try image.readUInt64(at: cmdOff + 24)
                let vmSize = try image.readUInt64(at: cmdOff + 32)
                if segName == "__TEXT" {
                    guard textSegmentVM == nil else {
                        throw PatchfinderError.invalidFixture("\(Self.installName) duplicate __TEXT segment")
                    }
                    textSegmentVM = vmAddr
                } else if segName == "__LINKEDIT" {
                    guard linkeditVM == nil else {
                        throw PatchfinderError.invalidFixture("\(Self.installName) duplicate __LINKEDIT segment")
                    }
                    linkeditVM = vmAddr
                    linkeditVMSize = vmSize
                }
            } else if cmd == Self.lcDyldExportsTrie {
                guard cmdSize == 16 else {
                    throw PatchfinderError.invalidFixture("\(Self.installName) malformed LC_DYLD_EXPORTS_TRIE size \(cmdSize)")
                }
                guard exportsOffset == nil else {
                    throw PatchfinderError.invalidFixture("\(Self.installName) duplicate LC_DYLD_EXPORTS_TRIE")
                }
                exportsOffset = UInt64(try image.readUInt32(at: cmdOff + 8))
                exportsSize = UInt64(try image.readUInt32(at: cmdOff + 12))
            }
            cmdOff += cmdSize
        }

        guard let resolvedTextVM = textSegmentVM else {
            throw PatchfinderError.missingAnchor("\(Self.installName) __TEXT segment")
        }
        guard let resolvedLinkeditVM = linkeditVM, let resolvedLinkeditVMSize = linkeditVMSize else {
            throw PatchfinderError.missingAnchor("\(Self.installName) __LINKEDIT segment")
        }
        guard let resolvedExportsOff = exportsOffset, let resolvedExportsSize = exportsSize, resolvedExportsSize > 0 else {
            throw PatchfinderError.missingAnchor("\(Self.installName) LC_DYLD_EXPORTS_TRIE")
        }

        let textMatches = dylib.sections.filter { $0.segmentName == "__TEXT" && $0.name == "__text" }
        guard let textSection = textMatches.first, textMatches.count == 1 else {
            if textMatches.isEmpty {
                throw PatchfinderError.missingAnchor("\(Self.installName) __TEXT,__text")
            }
            throw PatchfinderError.ambiguousAnchor("\(Self.installName) __TEXT,__text", count: textMatches.count)
        }
        guard let textFileOff = textSection.fileOffset,
              textSection.size >= 60,
              (textFileOff & 3) == 0,
              textFileOff + textSection.size <= layout.codeDirectory.codeLimit
        else {
            throw PatchfinderError.invalidFixture("\(Self.installName) __TEXT,__text out of bounds or unaligned")
        }

        return DylibMetadata(
            textSegmentVM: resolvedTextVM,
            linkeditVM: resolvedLinkeditVM,
            linkeditVMSize: resolvedLinkeditVMSize,
            exportsOffset: resolvedExportsOff,
            exportsSize: resolvedExportsSize,
            textSectionRange: textFileOff..<(textFileOff + textSection.size),
            textSectionVA: textSection.virtualAddress
        )
    }

    private func readExportsTrie(meta: DylibMetadata, from linkeditImage: BinaryImage) throws -> Data {
        guard UInt64(linkeditImage.count) >= 24 else {
            throw PatchfinderError.invalidFixture("linkedit subcache too small for dyld_cache_header")
        }
        let magic = try linkeditImage.bytes(at: 0, count: 16)
        guard magic == Self.dyldCacheMagic else {
            throw PatchfinderError.invalidFixture("linkedit subcache missing dyld_v1 arm64e header")
        }
        let mappingOffset = UInt64(try linkeditImage.readUInt32(at: 16))
        let mappingCount = UInt64(try linkeditImage.readUInt32(at: 20))
        guard mappingCount > 0,
              mappingCount <= 32,
              mappingOffset <= UInt64(linkeditImage.count),
              mappingCount * 32 <= UInt64(linkeditImage.count) - mappingOffset
        else {
            throw PatchfinderError.invalidFixture("malformed mapping table in linkedit subcache")
        }

        var mappings: [SubcacheMapping] = []
        for idx in 0..<mappingCount {
            let entry = mappingOffset + idx * 32
            let addr = try linkeditImage.readUInt64(at: entry)
            let size = try linkeditImage.readUInt64(at: entry + 8)
            let foff = try linkeditImage.readUInt64(at: entry + 16)
            guard size > 0,
                  foff <= UInt64(linkeditImage.count),
                  size <= UInt64(linkeditImage.count) - foff
            else {
                throw PatchfinderError.invalidFixture("linkedit subcache mapping[\(idx)] out of bounds")
            }
            mappings.append(SubcacheMapping(address: addr, size: size, fileOffset: foff))
        }

        let covering = mappings.filter { m in
            guard meta.exportsOffset >= m.fileOffset else { return false }
            let delta = meta.exportsOffset - m.fileOffset
            return delta < m.size && meta.exportsSize <= m.size - delta
        }
        guard let map = covering.first, covering.count == 1 else {
            throw PatchfinderError.missingAnchor(
                "LC_DYLD_EXPORTS_TRIE (\(meta.exportsOffset.hex)+\(meta.exportsSize.hex)) not found in linkedit subcache; supply sibling *.dyldlinkedit"
            )
        }
        let trieVA = map.address + (meta.exportsOffset - map.fileOffset)
        guard trieVA >= meta.linkeditVM,
              trieVA - meta.linkeditVM < meta.linkeditVMSize,
              meta.exportsSize <= meta.linkeditVMSize - (trieVA - meta.linkeditVM)
        else {
            throw PatchfinderError.invalidFixture(
                "\(Self.installName) LC_DYLD_EXPORTS_TRIE VA \(trieVA.hex) lies outside __LINKEDIT (\(meta.linkeditVM.hex)+\(meta.linkeditVMSize.hex))"
            )
        }
        return try linkeditImage.bytes(at: meta.exportsOffset, count: Int(meta.exportsSize))
    }

    private func resolveExportedVA(symbol: String, textSegmentVM: UInt64, trie: Data) throws -> UInt64 {
        let target = Array(symbol.utf8)
        let bytes = Array(trie)
        guard !bytes.isEmpty else {
            throw PatchfinderError.invalidFixture("\(Self.installName) exports trie is empty")
        }

        var nodeOffset = 0
        var matched = 0
        var visited = Set<Int>()

        for _ in 0..<Self.maxTrieDepth {
            guard visited.insert(nodeOffset).inserted else {
                throw PatchfinderError.invalidFixture("\(Self.installName) cyclic exports trie node at \(nodeOffset)")
            }
            let (terminalSize, afterTermLen) = try readULEB128(bytes, at: nodeOffset)
            guard terminalSize <= UInt64(bytes.count - afterTermLen) else {
                throw PatchfinderError.invalidFixture("\(Self.installName) exports trie terminal exceeds bounds")
            }
            let terminalEnd = afterTermLen + Int(terminalSize)

            if matched == target.count {
                guard terminalSize > 0 else {
                    throw PatchfinderError.missingAnchor("\(Self.installName) export \(symbol)")
                }
                let (flags, afterFlags) = try readULEB128(bytes, at: afterTermLen)
                // Reject re-exports (0x08), stub-and-resolver (0x10), and non-regular kinds.
                guard (flags & 0x1B) == 0, afterFlags < terminalEnd else {
                    throw PatchfinderError.invalidFixture(
                        "\(Self.installName) export \(symbol) has unsupported flags \(flags.hex)"
                    )
                }
                let (symOffset, _) = try readULEB128(bytes, at: afterFlags)
                return textSegmentVM &+ symOffset
            }

            guard terminalEnd < bytes.count else {
                throw PatchfinderError.missingAnchor("\(Self.installName) export \(symbol)")
            }
            let childCount = Int(bytes[terminalEnd])
            var cursor = terminalEnd + 1
            var nextNode: Int?
            var nextMatched = matched

            for _ in 0..<childCount {
                guard cursor < bytes.count,
                      let nulIndex = bytes[cursor...].firstIndex(of: 0)
                else {
                    throw PatchfinderError.invalidFixture("\(Self.installName) unterminated exports trie edge")
                }
                let edgeSlice = bytes[cursor..<nulIndex]
                let (childOff, afterChildOff) = try readULEB128(bytes, at: nulIndex + 1)
                cursor = afterChildOff

                let remaining = target.count - matched
                if !edgeSlice.isEmpty,
                   edgeSlice.count <= remaining,
                   target[matched..<(matched + edgeSlice.count)].elementsEqual(edgeSlice)
                {
                    guard nextNode == nil else {
                        throw PatchfinderError.invalidFixture("\(Self.installName) ambiguous exports trie edge for \(symbol)")
                    }
                    guard childOff < UInt64(bytes.count) else {
                        throw PatchfinderError.invalidFixture("\(Self.installName) exports trie child offset out of bounds")
                    }
                    nextNode = Int(childOff)
                    nextMatched = matched + edgeSlice.count
                }
            }

            guard let resolvedNext = nextNode else {
                throw PatchfinderError.missingAnchor("\(Self.installName) export \(symbol)")
            }
            nodeOffset = resolvedNext
            matched = nextMatched
        }

        throw PatchfinderError.invalidFixture("\(Self.installName) exports trie exceeded max depth looking up \(symbol)")
    }

    private func readULEB128(_ bytes: [UInt8], at start: Int) throws -> (UInt64, Int) {
        var value: UInt64 = 0
        var shift: UInt64 = 0
        var index = start
        for _ in 0..<Self.maxULEBBytes {
            guard index < bytes.count else {
                throw PatchfinderError.invalidFixture("\(Self.installName) truncated ULEB128 in exports trie")
            }
            let byte = bytes[index]
            index += 1
            let payload = UInt64(byte & 0x7F)
            if shift == 63 && payload > 1 {
                throw PatchfinderError.invalidFixture("\(Self.installName) overflowing ULEB128 in exports trie")
            }
            value |= payload << shift
            if (byte & 0x80) == 0 {
                return (value, index)
            }
            shift += 7
        }
        throw PatchfinderError.invalidFixture("\(Self.installName) overlong ULEB128 in exports trie")
    }

    // MARK: - Dispatcher Discovery & Validation

    private func resolveAndValidateDispatcher(
        key: String,
        label: String,
        wrapperVA: UInt64,
        forProductVA: UInt64,
        meta: DylibMetadata,
        in image: BinaryImage,
        layout: DyldSharedCacheLayout
    ) throws -> DispatcherSite {
        guard let forProdFO = fileOffsetInText(forProductVA, byteLength: 4, meta: meta),
              let wrapperFO = fileOffsetInText(wrapperVA, byteLength: 4, meta: meta)
        else {
            throw PatchfinderError.invalidFixture("\(Self.installName) exported wrapper VA outside __TEXT,__text for \(label)")
        }

        let tailWord = try image.readUInt32(at: forProdFO)
        guard let dispVA = ARM64.directBranchTarget(instruction: tailWord, at: forProductVA) else {
            throw PatchfinderError.invalidFixture("\(Self.installName) *ForProduct for \(label) is not a direct B trampoline")
        }
        guard let dispFO = fileOffsetInText(dispVA, byteLength: 60, meta: meta) else {
            throw PatchfinderError.invalidFixture("\(Self.installName) dispatcher \(label) at \(dispVA.hex) outside __TEXT,__text")
        }

        // Cross-check the no-arg wrapper calls the exact same dispatcher target.
        let wrapperPrologue = try image.readUInt32(at: wrapperFO)
        guard wrapperPrologue == Self.pacibsp else {
            throw PatchfinderError.invalidFixture("\(Self.installName) wrapper for \(label) missing PACIBSP")
        }
        let scanEnd = min(wrapperFO + 0x60, meta.textSectionRange.upperBound)
        var wrapperCalls = 0
        var scanOff = wrapperFO + 4
        while scanOff + 4 <= scanEnd {
            let w = try image.readUInt32(at: scanOff)
            let pc = meta.textSectionVA + (scanOff - meta.textSectionRange.lowerBound)
            if ARM64.branchLinkTarget(instruction: w, at: pc) == dispVA {
                wrapperCalls += 1
            }
            scanOff += 4
        }
        guard wrapperCalls == 1 else {
            throw PatchfinderError.missingAnchor(
                "\(Self.installName) wrapper for \(label) expected 1 BL to \(dispVA.hex), found \(wrapperCalls)"
            )
        }

        // Validate words 1..14 of the 15-word dispatcher verbatim.
        for idx in 1..<15 {
            let word = try image.readUInt32(at: dispFO + UInt64(idx * 4))
            let mask = Self.dispatcherMasks[idx - 1]
            let expected = Self.dispatcherValues[idx - 1]
            guard (word & mask) == expected else {
                throw PatchfinderError.invalidFixture(
                    "\(Self.installName) \(label) word[\(idx)] mismatch: \(word.hex) (mask \(mask.hex), want \(expected.hex))"
                )
            }
        }

        // Decode jump table and validate every entry returns strictly 0 or 1.
        let w6 = try image.readUInt32(at: dispFO + 24)
        let w7 = try image.readUInt32(at: dispFO + 28)
        let tableVA = ARM64.adrpTarget(instruction: w6, at: dispVA + 24)
            &+ ARM64.addImmediate(instruction: w7)
        let tableByteLen = Self.expectedTableCount * 4
        guard let tableFO = layout.fileOffset(forVirtualAddress: tableVA, byteLength: tableByteLen),
              tableFO >= meta.textSectionRange.lowerBound,
              tableFO + tableByteLen <= meta.textSectionRange.upperBound,
              tableFO + tableByteLen <= layout.codeDirectory.codeLimit
        else {
            throw PatchfinderError.invalidFixture("\(Self.installName) \(label) jump table \(tableVA.hex) out of bounds")
        }

        let retTrueVA = dispVA + 48
        let retFalseVA = dispVA + 52
        let adrBaseVA = dispVA + 36
        var decoded = [UInt8](repeating: 0, count: Int(Self.expectedTableCount))
        for idx in 0..<Int(Self.expectedTableCount) {
            let raw = try image.readUInt32(at: tableFO + UInt64(idx * 4))
            let delta = Int64(Int32(bitPattern: raw))
            let targetVA = UInt64(bitPattern: Int64(bitPattern: adrBaseVA) &+ delta)
            if targetVA == retTrueVA {
                decoded[idx] = 1
            } else if targetVA == retFalseVA {
                decoded[idx] = 0
            } else {
                throw PatchfinderError.invalidFixture(
                    "\(Self.installName) \(label) jump table[\(idx)] targets unexpected VA \(targetVA.hex)"
                )
            }
        }

        for peer in Self.corroboratingTrueProducts {
            let idx = Int(peer.value - Self.expectedBaseProduct)
            guard decoded[idx] == 1 else {
                throw PatchfinderError.preimageMismatch(
                    id: "dsc.telephonycapabilities.\(key).peer.\(peer.label)",
                    offset: tableFO + UInt64(idx * 4),
                    expected: littleEndianData(1),
                    found: littleEndianData(UInt32(decoded[idx]))
                )
            }
        }
        for peer in Self.corroboratingFalseProducts {
            let idx = Int(peer.value - Self.expectedBaseProduct)
            guard decoded[idx] == 0 else {
                throw PatchfinderError.preimageMismatch(
                    id: "dsc.telephonycapabilities.\(key).peer.\(peer.label)",
                    offset: tableFO + UInt64(idx * 4),
                    expected: littleEndianData(0),
                    found: littleEndianData(UInt32(decoded[idx]))
                )
            }
        }

        let word0 = try image.readUInt32(at: dispFO)
        let existingTrampOffset: UInt64?
        if word0 == Self.subW16W0Base0x52 {
            existingTrampOffset = nil
        } else if let targetVA = ARM64.directBranchTarget(instruction: word0, at: dispVA),
                  let targetFO = layout.fileOffset(
                      forVirtualAddress: targetVA,
                      byteLength: Self.trampolineWordCount * 4
                  )
        {
            existingTrampOffset = targetFO
        } else {
            throw PatchfinderError.preimageMismatch(
                id: "dsc.telephonycapabilities.\(key).hook",
                offset: dispFO,
                expected: littleEndianData(Self.subW16W0Base0x52),
                found: littleEndianData(word0)
            )
        }

        return DispatcherSite(
            key: key,
            label: label,
            fileOffset: dispFO,
            virtualAddress: dispVA,
            word0: word0,
            existingTrampolineOffset: existingTrampOffset
        )
    }

    private func fileOffsetInText(_ va: UInt64, byteLength: UInt64, meta: DylibMetadata) -> UInt64? {
        guard va >= meta.textSectionVA else { return nil }
        let delta = va - meta.textSectionVA
        let textLen = meta.textSectionRange.upperBound - meta.textSectionRange.lowerBound
        guard delta < textLen, byteLength <= textLen - delta else { return nil }
        return meta.textSectionRange.lowerBound + delta
    }

    // MARK: - Inter-Dylib Executable Cave Selection

    private func containingRXMapping(for fileOffset: UInt64, in layout: DyldSharedCacheLayout) throws -> DyldCacheMapping {
        let matches = layout.mappings.filter {
            $0.isReadExecute && fileOffset >= $0.fileOffset && fileOffset < $0.fileOffset + $0.size
        }
        guard let map = matches.first, matches.count == 1 else {
            throw PatchfinderError.invalidFixture("\(Self.name) dispatcher offset \(fileOffset.hex) not in unique RX mapping")
        }
        return map
    }

    private func computeOccupiedSpans(
        in layout: DyldSharedCacheLayout,
        image: BinaryImage,
        mapping: DyldCacheMapping
    ) -> [Range<UInt64>] {
        let mapEnd = mapping.fileOffset + mapping.size
        var raw: [Range<UInt64>] = []
        raw.reserveCapacity(layout.dylibs.count * 2)

        for dylib in layout.dylibs {
            var spanStart = dylib.headerFileOffset
            var spanEnd = min(spanStart + 4096, mapEnd)
            for section in dylib.sections {
                guard let fo = section.fileOffset,
                      fo >= mapping.fileOffset,
                      fo + section.size <= mapEnd
                else { continue }
                if fo < spanStart { spanStart = fo }
                if fo + section.size > spanEnd { spanEnd = fo + section.size }
            }
            // Also include every LC_SEGMENT_64 file range covering this RX mapping so
            // intra-segment trailing padding inside a dylib is never treated as a cave.
            if let cmdCount = try? image.readUInt32(at: dylib.headerFileOffset + 16),
               let sizeOfCmds = try? image.readUInt32(at: dylib.headerFileOffset + 20)
            {
                var cmdOff = dylib.headerFileOffset + 32
                let cmdsEnd = cmdOff + UInt64(sizeOfCmds)
                if cmdsEnd <= mapEnd {
                    for _ in 0..<cmdCount {
                        guard cmdOff + 8 <= cmdsEnd,
                              let cmd = try? image.readUInt32(at: cmdOff),
                              let cmdSize = try? image.readUInt32(at: cmdOff + 4),
                              cmdSize >= 8,
                              cmdOff + UInt64(cmdSize) <= cmdsEnd
                        else { break }
                        if cmd == Self.lcSegment64, cmdSize >= 72,
                           let segFileOff = try? image.readUInt64(at: cmdOff + 40),
                           let segFileSize = try? image.readUInt64(at: cmdOff + 48),
                           segFileSize > 0,
                           segFileOff >= mapping.fileOffset,
                           segFileOff < mapEnd,
                           segFileSize <= mapEnd - segFileOff
                        {
                            raw.append(segFileOff..<(segFileOff + segFileSize))
                        }
                        cmdOff += UInt64(cmdSize)
                    }
                }
            }
            if spanStart >= mapping.fileOffset && spanStart < mapEnd {
                raw.append(spanStart..<min(spanEnd, mapEnd))
            }
        }

        raw.sort { $0.lowerBound < $1.lowerBound }
        var merged: [Range<UInt64>] = []
        for span in raw {
            if let last = merged.last, span.lowerBound <= last.upperBound {
                merged[merged.count - 1] = last.lowerBound..<max(last.upperBound, span.upperBound)
            } else {
                merged.append(span)
            }
        }
        return merged
    }

    private func selectInterDylibZeroCave(
        in image: BinaryImage,
        mapping: DyldCacheMapping,
        occupiedSpans: [Range<UInt64>],
        codeLimit: UInt64,
        dispatchers: [DispatcherSite]
    ) throws -> UInt64 {
        let mappingLimit = min(mapping.fileOffset + mapping.size, codeLimit)
        // Never place trampolines in the leading cache-header region before the first embedded dylib.
        guard let firstDylibStart = occupiedSpans.first?.lowerBound else {
            throw PatchfinderError.noCandidate("no embedded dylibs found in RX mapping for \(Self.name)")
        }
        var gaps: [Range<UInt64>] = []
        var cursor = firstDylibStart
        for span in occupiedSpans {
            let clampedStart = min(span.lowerBound, mappingLimit)
            if clampedStart > cursor {
                gaps.append(cursor..<clampedStart)
            }
            cursor = max(cursor, min(span.upperBound, mappingLimit))
        }
        if mappingLimit > cursor {
            gaps.append(cursor..<mappingLimit)
        }

        let neededBytes = Self.totalTrampolineWords * 4
        var runs: [(start: UInt64, length: UInt64)] = []

        for gap in gaps where gap.upperBound - gap.lowerBound >= neededBytes {
            let scanStart = (gap.lowerBound + 3) & ~UInt64(3)
            let scanEnd = gap.upperBound & ~UInt64(3)
            guard scanEnd > scanStart, scanEnd - scanStart >= neededBytes else { continue }
            let chunk = try image.bytes(at: scanStart, count: Int(scanEnd - scanStart))
            chunk.withUnsafeBytes { raw in
                let wordCount = raw.count / 4
                var idx = 0
                while idx < wordCount {
                    if raw.loadUnaligned(fromByteOffset: idx * 4, as: UInt32.self) == 0 {
                        let runIdx = idx
                        while idx < wordCount,
                              raw.loadUnaligned(fromByteOffset: idx * 4, as: UInt32.self) == 0 {
                            idx += 1
                        }
                        let byteLen = UInt64((idx - runIdx) * 4)
                        if byteLen >= neededBytes {
                            runs.append((start: scanStart + UInt64(runIdx * 4), length: byteLen))
                        }
                    } else {
                        idx += 1
                    }
                }
            }
        }

        runs.sort { $0.length == $1.length ? $0.start < $1.start : $0.length > $1.length }

        for run in runs {
            let slack = run.length >= neededBytes + Self.preferredSlackBytes * 2 ? Self.preferredSlackBytes : 0
            let alignedStart = (run.start + slack + 15) & ~UInt64(15)
            guard alignedStart + neededBytes <= run.start + run.length else { continue }

            let caveVA = mapping.address + (alignedStart - mapping.fileOffset)
            let reachable = dispatchers.enumerated().allSatisfy { idx, site in
                let trampVA = caveVA + UInt64(idx) * Self.trampolineWordCount * 4
                return ARM64.encodeDirectBranch(link: false, instructionOffset: site.virtualAddress, target: trampVA) != nil
                    && ARM64.encodeDirectBranch(link: false, instructionOffset: trampVA + 24, target: site.virtualAddress + 4) != nil
            }
            if reachable {
                return alignedStart
            }
        }

        throw PatchfinderError.noCandidate("reachable inter-dylib zero cave in RX mapping for \(Self.name)")
    }

    // MARK: - Trampoline & CodeDirectory Helpers

    private func buildTrampoline(trampolineVA: UInt64, resumeVA: UInt64, label: String) throws -> [UInt32] {
        guard let resumeBranch = ARM64.encodeDirectBranch(
            link: false,
            instructionOffset: trampolineVA + 24,
            target: resumeVA
        ) else {
            throw PatchfinderError.noCandidate("\(Self.name) trampoline resume branch out of range for \(label)")
        }
        return [
            Self.trampSubW16W0_0x4F, // +0x00: sub  w16, w0, #0x4f
            Self.trampCmpW16_2,      // +0x04: cmp  w16, #2
            Self.trampBLsPlus0x14,   // +0x08: b.ls +0x14 (-> +0x1c)
            Self.trampCmpW0_0x54,    // +0x0c: cmp  w0, #0x54
            Self.trampBEqPlus0x0C,   // +0x10: b.eq +0x0c (-> +0x1c)
            Self.subW16W0Base0x52,   // +0x14: sub  w16, w0, #0x52 (displaced original word 0)
            resumeBranch,            // +0x18: b    <dispatcher + 4>
            Self.trampMovW0_1,       // +0x1c: mov  w0, #1
            Self.trampRet,           // +0x20: ret
        ]
    }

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
