import Foundation

/// Semantically adds the iOS 27 (`24B156`) `IOSurface` GPU transaction fence API
/// (`sel[57..59]` and `trap[10..12]`) to the `22H390` `com.apple.iokit.IOSurface`
/// kext so `24B156` `QuartzCore` / `backboardd` / `SpringBoard` cross-process
/// `MTLSharedEvent` synchronization works without compositor flicker or glitches.
///
/// ## Root Cause (`docs/research/2026-12-19-hybrid27-round6-ui-compositor.md`)
/// `22H390` `IOSurfaceRootUserClient` exposes only `sel[0..56]` (`0x39` entries) and
/// `trap[0..9]`. `24B156` `QuartzCore` unconditionally calls four new `IOSurface`
/// fence/transaction entry points (with no fallback when `sel[58]` fails):
/// - `trap[10]` (`0xa`): `_IOSurfaceClientSignalEvent` — `(uc, surfaceID, mode, port, value)`.
///   Validates `surfaceID` and `IOSurfaceSharedEventReference` port, enforces `mode` in `{0, 2}`
///   (`kIOReturnUnsupported` otherwise), and signals `IOSurfaceSharedEvent::signalEvent(ev, value, 1)`.
/// - `trap[11]` (`0xb`) / `sel[57]` (`0x39`): `_IOSurfaceClientAppendTransaction` —
///   `(uc, surfaceID, port, value, isWrite)` (`si=4, bi=0, so=0, bo=0`).
///   Skips already-signaled events (`getSignaledValue() >= value`), retains the
///   `IOSurfaceSharedEventReference`, records/coalesces `(surfaceID, eventRef, waitValue, isWrite)`
///   under a sleeping `IOLock`, and on writes increments `[IOSurfaceShared + 0xc]` (`fSeed`)
///   and sets `[IOSurface + fFlags] |= 0xc` under `[IOSurface + 0x50]`. Eviction only
///   reclaims already-signaled entries; a pending (unsignaled) fence is never evicted and
///   the append fails closed with `kIOReturnNoResources` when nothing signaled can be reclaimed.
/// - `sel[58]` (`0x3a`): `_IOSurfaceClientQueryTransactionList` —
///   `si=5, bi=0, so=3, bo=0`: inputs `{surfaceID, userBuf, maxCount, excludeFlags, prune}`
///   (`excludeFlags` bit 0 = exclude reads, bit 1 = exclude writes), outputs
///   `{numWritten, totalAll, totalMatching}`. Captures retained references under `IOLock`,
///   releases `IOLock` **before** creating Mach send rights (`iokit_make_send_right`) and
///   calling `copyout` of 24-byte `IOSurfaceTransactionSerialized` entries
///   (`{uint32_t eventPort, uint32_t 0, uint64_t waitValue, uint8_t isWrite, uint8_t[7] 0}`).
/// - `trap[12]` (`0xc`) / `sel[59]` (`0x3b`): `_IOSurfaceClientPruneTransactionList` —
///   `(uc, surfaceID)` (`si=1, bi=0, so=0, bo=0`). Removes all entries for `surfaceID`
///   where `getSignaledValue() >= waitValue` and releases retained references outside `IOLock`.
/// - `IOSurface::free()` cleanup hook: drains and releases all entries for `surface->fID`
///   immediately before `IOSurfaceRoot::removeSurface`, preventing stale fences on ID reuse.
///
/// ## Memory & Cave Strategy
/// - **Code caves (two disjoint slots in `com.apple.kernel.__TEXT_EXEC,__text`):**
///   - `caveA` at `headSlackWordsA = 704` (max `320` words, strictly between
///     `KernelHybridHIDEventResolver` `[512..681)` and `KernelHybridIOGPUResolver` `[1024..1065)`):
///     shared helpers, `externalMethod` hook, `getTargetAndTrapForIndex` hook, `trap[10]`,
///     `trap[12]`, and `IOSurface::free()` cleanup hook.
///   - `caveB` at `headSlackWordsB = 2880` (max `384` words, strictly between
///     `KernelHybridDevMotionResolver` `[2816..2856)` and `KernelExecSetuidResolver` `[3279..3354)`):
///     `trap[11]`/`sel[57]` append and `sel[58]` query implementations.
/// - **Runtime RW state (`0x2480` = `9,344` bytes, zero patch records):**
///   Placed inside the verified zero-filled inter-section alignment gap in
///   `com.apple.kernel.__DATA` (`__lock_grp` end .. `__percpu` start, 64-byte aligned,
///   `prot = RW`). Holds `IOLock* gLock` (`+0x00`), lock-free `uint64_t gActiveCount`
///   (`+0x08`, acquire-read on `IOSurface::free()` fast-path and release-written under
///   `gLock`), three runtime-PAC-signed `IOExternalTrap` structs (`pacia #0x705d`), and
///   a bounded `384`-entry transaction pool (`32` max per surface).
///   Stock `IOSurfaceRootUserClient` dispatch (`0..56`) and trap (`0..9`) tables in
///   `__DATA_CONST` remain 100% untouched.
public struct KernelHybridIOSurfaceTransactionResolver: Sendable {
    public static let name = "kernel-hybrid-iosurface-transaction"

    private static let ioSurfaceKextName = "com.apple.iokit.IOSurface"
    private static let kernelKextName = "com.apple.kernel"

    private static let dispatchEntryStride: UInt64 = 40
    private static let primaryEntryCount = 57
    private static let totalEntryCount = primaryEntryCount * 2
    private static let trapEntryStride: UInt64 = 24
    private static let stockTrapCount = 10

    private static let selSetBulk = 27
    private static let selGetBulk = 28
    private static let selCheck31 = 31
    private static let selCreateSharedEvent = 36
    private static let selSignalSharedEvent = 37
    private static let selGetSharedEvent = 38
    private static let trapCopyoutIndex = 8

    // Disjoint cave slots inside com.apple.kernel.__TEXT_EXEC,__text longest zero run (3354 words on 22H390).
    // Slot A [704..1024): 320 words (between HIDEvent [512..681) and IOGPU [1024..1065)).
    // Slot B [2880..3264): 384 words (between DevMotion [2816..2856) and ExecSetuid [3279..3354)).
    static let headSlackWordsA: UInt64 = 704
    static let maxBlockAWords: UInt64 = 320
    static let headSlackWordsB: UInt64 = 2880
    static let maxBlockBWords: UInt64 = 384
    static let tailReserveWords: UInt64 = 90 // preserves [3279..3354) for KernelExecSetuidResolver

    // Runtime RW state layout inside com.apple.kernel.__DATA inter-section gap.
    static let dataGuardHeadBytes: UInt64 = 0x40
    static let dataActiveCountOffset: UInt64 = 0x08
    static let dataTrapsOffset: UInt64 = 0x10
    static let dataNodesOffset: UInt64 = 0x80
    static let poolCapacity: UInt32 = 384
    static let nodeByteSize: UInt32 = 24
    static let maxPerSurface: UInt32 = 32
    static let dataTotalBytes: UInt64 = dataNodesOffset + UInt64(poolCapacity) * UInt64(nodeByteSize) // 0x2480

    // Stock ARM64 instruction constants verified on 22H390.
    private static let btiC: UInt32 = 0xD503_245F
    private static let pacibsp: UInt32 = 0xD503_237F
    private static let retWord: UInt32 = 0xD65F_03C0
    private static let retabWord: UInt32 = 0xD65F_0FFF
    private static let movW4_39: UInt32 = 0x5280_0724         // mov w4, #0x39
    private static let movX5X0: UInt32 = 0xAA00_03E5          // mov x5, x0
    private static let movX6Zero: UInt32 = 0xD280_0006        // mov x6, #0
    private static let cmpW2_9: UInt32 = 0x7100_245F          // cmp w2, #9
    private static let strX0AtX1: UInt32 = 0xF900_0020        // str x0, [x1]
    private static let movX0Zero: UInt32 = 0xD280_0000        // mov x0, #0
    private static let ldrX0X0Off10: UInt32 = 0xF940_0800     // ldr x0, [x0, #0x10]
    private static let movW2Zero: UInt32 = 0x5280_0002        // mov w2, #0
    private static let ldarX0X16: UInt32 = 0xC8DF_FE00        // ldar x0, [x16]
    private static let movW8_22000000: UInt32 = 0x52A4_4008   // mov w8, #0x22000000
    private static let stpW8W9X0: UInt32 = 0x2900_2408        // stp w8, w9, [x0]
    private static let strXzrX0Off8: UInt32 = 0xF900_041F     // str xzr, [x0, #8]
    private static let ldrW2X19Off10: UInt32 = 0xB940_1262    // ldr w2, [x19, #0x10]
    private static let strXzrX19Off178: UInt32 = 0xF900_BE7F  // str xzr, [x19, #0x178]
    private static let strXzrX19Off2F0: UInt32 = 0xF901_7A7F  // str xzr, [x19, #0x2f0]
    private static let movX1X19: UInt32 = 0xAA13_03E1         // mov x1, x19
    private static let strWzrX19Off10: UInt32 = 0xB900_127F   // str wzr, [x19, #0x10]
    private static let ldrX0X19Off50: UInt32 = 0xF940_2A60    // ldr x0, [x19, #0x50]
    private static let ldrW8X16OffC: UInt32 = 0xB940_0E08     // ldr w8, [x16, #0xc]
    private static let addW8W8_1: UInt32 = 0x1100_0508        // add w8, w8, #1
    private static let strW8X16OffC: UInt32 = 0xB900_0E08     // str w8, [x16, #0xc]
    private static let orrW8W8_C: UInt32 = 0x321E_0508        // orr w8, w8, #0xc

    private static let trapActionPACDiv: UInt16 = 0x705D
    private static let sharedEventSignaledPACDisc: UInt16 = 0xCBEB
    private static let sharedSurfacePACDisc: UInt16 = 0xA39B
    private static let vtableAuthPACDisc: UInt16 = 0xCDA1
    private static let migMachPortSubsystemStart: UInt32 = 3200
    private static let migMachPortDeallocateIndex: UInt64 = 6 // 3206
    private static let migMachPortEntryStride: UInt64 = 32
    private static let migMachPortHeaderSize: UInt64 = 32
    private static let migMachPortMaxSize: UInt32 = 0x240

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        let segments = try resolveSegments(in: image, layout: layout)
        let site = try locateSite(in: image, layout: layout, segments: segments)

        let caveA: UInt64
        let caveB: UInt64
        if let existingA = site.existingCaveA, let existingB = site.existingCaveB {
            caveA = existingA
            caveB = existingB
            let expected = try buildShims(site: site, caveA: caveA, caveB: caveB, layout: layout)
            for (index, word) in expected.blockA.enumerated() {
                let actual = try image.readUInt32(at: caveA + UInt64(index * 4))
                guard actual == word else {
                    throw PatchfinderError.noCandidate(
                        "IOSurface transaction already-applied blockA mismatch at word \(index): \(actual.hex) != \(word.hex)"
                    )
                }
            }
            for (index, word) in expected.blockB.enumerated() {
                let actual = try image.readUInt32(at: caveB + UInt64(index * 4))
                guard actual == word else {
                    throw PatchfinderError.noCandidate(
                        "IOSurface transaction already-applied blockB mismatch at word \(index): \(actual.hex) != \(word.hex)"
                    )
                }
            }
        } else {
            (caveA, caveB) = try resolvePaddingCaves(
                site: site,
                in: image,
                layout: layout,
                kernelTextRanges: segments.kernelTextExec
            )
        }

        let shims = try buildShims(site: site, caveA: caveA, caveB: caveB, layout: layout)
        guard UInt64(shims.blockA.count) <= Self.maxBlockAWords,
              UInt64(shims.blockB.count) <= Self.maxBlockBWords
        else {
            throw PatchfinderError.invalidFixture(
                "IOSurface transaction shim exceeded cave budget (blockA=\(shims.blockA.count)/\(Self.maxBlockAWords), blockB=\(shims.blockB.count)/\(Self.maxBlockBWords))"
            )
        }

        let extMethodHook = try Self.encodeBranch(
            from: site.externalMethodBranchOffset,
            to: caveA + UInt64(shims.externalMethodEntryWord * 4),
            link: false,
            layout: layout,
            description: "IOSurfaceRootUserClient::externalMethod hook"
        )
        let extMethodStock = try Self.encodeBranch(
            from: site.externalMethodBranchOffset,
            to: site.superExternalMethodOffset,
            link: false,
            layout: layout,
            description: "IOSurfaceRootUserClient::externalMethod stock branch"
        )
        let getTrapHook = try Self.encodeBranch(
            from: site.getTrapHookOffset,
            to: caveA + UInt64(shims.getTrapEntryWord * 4),
            link: false,
            layout: layout,
            description: "IOSurfaceRootUserClient::getTargetAndTrapForIndex hook"
        )
        let freeHook = try Self.encodeBranch(
            from: site.freeRemoveCallOffset,
            to: caveA + UInt64(shims.freeCleanupEntryWord * 4),
            link: true,
            layout: layout,
            description: "IOSurface::free transaction cleanup hook"
        )
        let freeStock = try Self.encodeBranch(
            from: site.freeRemoveCallOffset,
            to: site.removeSurfaceOffset,
            link: true,
            layout: layout,
            description: "IOSurface::free stock removeSurface call"
        )

        var records: [PatchRecord] = []
        records.reserveCapacity(shims.blockA.count + shims.blockB.count + 3)

        for (index, word) in shims.blockA.enumerated() {
            records.append(PatchRecord(
                id: "kernel.hybrid-iosurface-transaction.shim-a.\(index)",
                component: "kernelcache",
                offset: caveA + UInt64(index * 4),
                original: 0,
                replacement: word,
                summary: "iOS 27 IOSurface transaction shim block A (helpers/dispatch/trap10/trap12/free)",
                evidence: [
                    "com.apple.kernel __TEXT_EXEC,__text caveA @ \(caveA.hex)",
                    "RW state in com.apple.kernel __DATA gap @ \(site.dataGapFileOffset.hex) (vm \(site.dataGapVA.hex), \(Self.dataTotalBytes.hex) B)",
                    "blockA word \(index)/\(shims.blockA.count)",
                ]
            ))
        }

        for (index, word) in shims.blockB.enumerated() {
            records.append(PatchRecord(
                id: "kernel.hybrid-iosurface-transaction.shim-b.\(index)",
                component: "kernelcache",
                offset: caveB + UInt64(index * 4),
                original: 0,
                replacement: word,
                summary: "iOS 27 IOSurface transaction shim block B (append/query)",
                evidence: [
                    "com.apple.kernel __TEXT_EXEC,__text caveB @ \(caveB.hex)",
                    "blockB word \(index)/\(shims.blockB.count)",
                ]
            ))
        }

        records.append(PatchRecord(
            id: "kernel.hybrid-iosurface-transaction.external-method-hook",
            component: "kernelcache",
            offset: site.externalMethodBranchOffset,
            original: extMethodStock,
            replacement: extMethodHook,
            summary: "Intercept IOSurfaceRootUserClient::externalMethod for iOS 27 selectors 57..59",
            evidence: [
                "externalMethod @ \(site.externalMethodOffset.hex), branch @ \(site.externalMethodBranchOffset.hex)",
                "stock target IOUserClient::externalMethod @ \(site.superExternalMethodOffset.hex)",
                "shim entry @ \((caveA + UInt64(shims.externalMethodEntryWord * 4)).hex)",
            ]
        ))

        records.append(PatchRecord(
            id: "kernel.hybrid-iosurface-transaction.get-trap-hook",
            component: "kernelcache",
            offset: site.getTrapHookOffset,
            original: Self.cmpW2_9,
            replacement: getTrapHook,
            summary: "Intercept IOSurfaceRootUserClient::getTargetAndTrapForIndex for iOS 27 traps 10..12",
            evidence: [
                "getTargetAndTrapForIndex @ \(site.getTrapOffset.hex), hook @ \(site.getTrapHookOffset.hex) (BTI C preserved)",
                "stock trap table @ \(site.trapTableOffset.hex) (10 entries, PAC 0x705d)",
                "shim entry @ \((caveA + UInt64(shims.getTrapEntryWord * 4)).hex)",
            ]
        ))

        records.append(PatchRecord(
            id: "kernel.hybrid-iosurface-transaction.surface-free-hook",
            component: "kernelcache",
            offset: site.freeRemoveCallOffset,
            original: freeStock,
            replacement: freeHook,
            summary: "Drain IOSurface transaction table entries on IOSurface::free before ID reuse",
            evidence: [
                "IOSurface::free @ \(site.surfaceFreeOffset.hex), removeSurface call @ \(site.freeRemoveCallOffset.hex) -> \(site.removeSurfaceOffset.hex)",
                "shim entry @ \((caveA + UInt64(shims.freeCleanupEntryWord * 4)).hex)",
            ]
        ))

        return records
    }

    // MARK: - Segment & RW Gap Discovery

    private struct SectionInfo {
        let segName: String
        let sectName: String
        let vmAddr: UInt64
        let size: UInt64
        let fileOffset: UInt64
        let flags: UInt32
    }

    private struct SegmentInfo {
        let name: String
        let vmAddr: UInt64
        let vmSize: UInt64
        let fileOffset: UInt64
        let fileSize: UInt64
        let initProt: UInt32
        let sections: [SectionInfo]
    }

    private struct ResolvedSegments {
        let ioSurfaceText: [Range<UInt64>]
        let ioSurfaceDataConst: [Range<UInt64>]
        let ioSurfaceTextExec: [Range<UInt64>]
        let kernelTextExec: [Range<UInt64>]
        let kernelDataConst: [Range<UInt64>]
        let dataGapFileOffset: UInt64
        let dataGapVA: UInt64
    }

    private func resolveSegments(in image: BinaryImage, layout: MachOLayout) throws -> ResolvedSegments {
        let commandCount = try image.readUInt32(at: 16)
        var commandOffset: UInt64 = 32
        var ioSurfaceHeader: UInt64?
        var kernelHeader: UInt64?

        for _ in 0..<commandCount {
            guard commandOffset + 8 <= UInt64(image.count) else { break }
            let cmd = try image.readUInt32(at: commandOffset)
            let cmdSize = UInt64(try image.readUInt32(at: commandOffset + 4))
            guard cmdSize >= 8, commandOffset + cmdSize <= UInt64(image.count) else { break }
            if cmd == 0x8000_0035 { // LC_FILESET_ENTRY
                let fileOffset = try image.readUInt64(at: commandOffset + 16)
                let nameOffset = UInt64(try image.readUInt32(at: commandOffset + 24))
                if nameOffset < cmdSize {
                    let raw = try image.bytes(at: commandOffset + nameOffset, count: Int(cmdSize - nameOffset))
                    let entryName = String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
                    if entryName == Self.ioSurfaceKextName {
                        ioSurfaceHeader = fileOffset
                    } else if entryName == Self.kernelKextName {
                        kernelHeader = fileOffset
                    }
                }
            }
            commandOffset += cmdSize
        }

        let ioHeader = ioSurfaceHeader ?? 0
        let kHeader = kernelHeader ?? 0
        let ioSegments = try parseSegments(inMachOAt: ioHeader, image: image)
        let kSegments = (kHeader == ioHeader) ? ioSegments : (try parseSegments(inMachOAt: kHeader, image: image))

        let ioText = ioSegments.filter { $0.name == "__TEXT" && $0.fileSize > 0 }
            .map { $0.fileOffset..<($0.fileOffset + $0.fileSize) }
        let ioDataConst = ioSegments.filter { $0.name == "__DATA_CONST" && $0.fileSize > 0 }
            .map { $0.fileOffset..<($0.fileOffset + $0.fileSize) }
        let ioTextExec = ioSegments.filter { $0.name == "__TEXT_EXEC" && $0.fileSize > 0 }
            .map { $0.fileOffset..<($0.fileOffset + $0.fileSize) }

        guard !ioText.isEmpty, !ioDataConst.isEmpty, !ioTextExec.isEmpty else {
            throw PatchfinderError.missingAnchor("\(Self.ioSurfaceKextName) __TEXT/__DATA_CONST/__TEXT_EXEC")
        }

        // Prefer com.apple.kernel.__TEXT_EXEC,__text strictly (avoiding __hib_text).
        var kernelTextRanges: [Range<UInt64>] = []
        for seg in kSegments where seg.name == "__TEXT_EXEC" {
            let textSects = seg.sections.filter { $0.sectName == "__text" && $0.size > 0 }
            if !textSects.isEmpty {
                for sect in textSects {
                    let end = min(sect.fileOffset + sect.size, UInt64(image.count))
                    if sect.fileOffset < end {
                        kernelTextRanges.append(sect.fileOffset..<end)
                    }
                }
            } else if seg.fileSize > 0 {
                let end = min(seg.fileOffset + seg.fileSize, UInt64(image.count))
                if seg.fileOffset < end {
                    kernelTextRanges.append(seg.fileOffset..<end)
                }
            }
        }
        guard !kernelTextRanges.isEmpty else {
            throw PatchfinderError.missingAnchor("\(Self.kernelKextName) __TEXT_EXEC,__text")
        }

        let kernelDataConst = kSegments.filter { $0.name == "__DATA_CONST" && $0.fileSize > 0 }
            .map { $0.fileOffset..<min($0.fileOffset + $0.fileSize, UInt64(image.count)) }
        guard !kernelDataConst.isEmpty else {
            throw PatchfinderError.missingAnchor("\(Self.kernelKextName) __DATA_CONST")
        }

        let dataGap = try locateWritableDataGap(in: kSegments, image: image)

        return ResolvedSegments(
            ioSurfaceText: ioText,
            ioSurfaceDataConst: ioDataConst,
            ioSurfaceTextExec: ioTextExec,
            kernelTextExec: kernelTextRanges,
            kernelDataConst: kernelDataConst,
            dataGapFileOffset: dataGap.fileOffset,
            dataGapVA: dataGap.vmAddr
        )
    }

    private func parseSegments(inMachOAt headerOffset: UInt64, image: BinaryImage) throws -> [SegmentInfo] {
        let magic = try image.readUInt32(at: headerOffset)
        guard magic == 0xFEED_FACF else {
            throw PatchfinderError.invalidFixture("Mach-O header at \(headerOffset.hex) is not MH_MAGIC_64")
        }
        let ncmds = try image.readUInt32(at: headerOffset + 16)
        var off = headerOffset + 32
        var result: [SegmentInfo] = []

        for _ in 0..<ncmds {
            guard off + 8 <= UInt64(image.count) else { break }
            let cmd = try image.readUInt32(at: off)
            let cmdSize = UInt64(try image.readUInt32(at: off + 4))
            guard cmdSize >= 8, off + cmdSize <= UInt64(image.count) else { break }
            if cmd == 0x19, cmdSize >= 72 { // LC_SEGMENT_64
                let segNameBytes = try image.bytes(at: off + 8, count: 16)
                let segName = String(decoding: segNameBytes.prefix { $0 != 0 }, as: UTF8.self)
                let vmAddr = try image.readUInt64(at: off + 24)
                let vmSize = try image.readUInt64(at: off + 32)
                let fileOffset = try image.readUInt64(at: off + 40)
                let fileSize = try image.readUInt64(at: off + 48)
                let initProt = try image.readUInt32(at: off + 60)
                let nsects = try image.readUInt32(at: off + 64)
                var sections: [SectionInfo] = []
                var sectOff = off + 72
                for _ in 0..<nsects {
                    guard sectOff + 80 <= off + cmdSize else { break }
                    let sNameBytes = try image.bytes(at: sectOff, count: 16)
                    let sSegBytes = try image.bytes(at: sectOff + 16, count: 16)
                    let sName = String(decoding: sNameBytes.prefix { $0 != 0 }, as: UTF8.self)
                    let sSeg = String(decoding: sSegBytes.prefix { $0 != 0 }, as: UTF8.self)
                    let sVM = try image.readUInt64(at: sectOff + 32)
                    let sSize = try image.readUInt64(at: sectOff + 40)
                    let sFO = UInt64(try image.readUInt32(at: sectOff + 48))
                    let sFlags = try image.readUInt32(at: sectOff + 64)
                    sections.append(SectionInfo(
                        segName: sSeg,
                        sectName: sName,
                        vmAddr: sVM,
                        size: sSize,
                        fileOffset: sFO,
                        flags: sFlags
                    ))
                    sectOff += 80
                }
                result.append(SegmentInfo(
                    name: segName,
                    vmAddr: vmAddr,
                    vmSize: vmSize,
                    fileOffset: fileOffset,
                    fileSize: fileSize,
                    initProt: initProt,
                    sections: sections
                ))
            }
            off += cmdSize
        }
        return result
    }

    /// Finds a verified zero-filled inter-section alignment gap inside a writable
    /// `com.apple.kernel.__DATA` segment (on `22H390`: between `__lock_grp` and `__percpu`).
    /// Never uses live section interiors (`__data`, `__common`, `__bss`).
    private func locateWritableDataGap(
        in kernelSegments: [SegmentInfo],
        image: BinaryImage
    ) throws -> (fileOffset: UInt64, vmAddr: UInt64) {
        let requiredTotal = Self.dataTotalBytes
        for seg in kernelSegments where seg.name == "__DATA" && (seg.initProt & 3) == 3 && seg.fileSize > 0 {
            let fileBackedSections = seg.sections
                .filter { ($0.flags & 0xFF) != 0x1 && $0.size > 0 } // exclude S_ZEROFILL
                .sorted { $0.vmAddr < $1.vmAddr }

            // Collect candidate inter-section gaps strictly between adjacent file-backed sections.
            var candidates: [(foStart: UInt64, foEnd: UInt64, vmStart: UInt64, preferred: Bool)] = []
            for i in 0..<fileBackedSections.count {
                let cur = fileBackedSections[i]
                let curEndVM = cur.vmAddr + cur.size
                let curEndFO = cur.fileOffset + cur.size
                let nextStartVM: UInt64
                let nextStartFO: UInt64
                let isLockGrpToPercpu: Bool
                if i + 1 < fileBackedSections.count {
                    let nxt = fileBackedSections[i + 1]
                    nextStartVM = nxt.vmAddr
                    nextStartFO = nxt.fileOffset
                    isLockGrpToPercpu = (cur.sectName == "__lock_grp" && nxt.sectName == "__percpu")
                } else {
                    nextStartVM = seg.vmAddr + seg.fileSize
                    nextStartFO = seg.fileOffset + seg.fileSize
                    isLockGrpToPercpu = false
                }
                guard nextStartVM > curEndVM, nextStartFO > curEndFO,
                      (nextStartVM - curEndVM) == (nextStartFO - curEndFO)
                else {
                    continue
                }
                let alignedStartVM = ((curEndVM + Self.dataGuardHeadBytes + 0x3F) & ~UInt64(0x3F))
                let delta = alignedStartVM - curEndVM
                let alignedStartFO = curEndFO + delta
                guard alignedStartFO + requiredTotal <= nextStartFO,
                      alignedStartFO + requiredTotal <= seg.fileOffset + seg.fileSize,
                      alignedStartFO + requiredTotal <= UInt64(image.count)
                else {
                    continue
                }
                candidates.append((alignedStartFO, alignedStartFO + requiredTotal, alignedStartVM, isLockGrpToPercpu))
            }

            // Prefer the __lock_grp -> __percpu inter-section gap when present.
            candidates.sort { a, b in
                if a.preferred != b.preferred { return a.preferred }
                return a.foStart < b.foStart
            }

            for cand in candidates {
                let slice = try image.bytes(at: cand.foStart, count: Int(requiredTotal))
                if slice.allSatisfy({ $0 == 0 }) {
                    return (cand.foStart, cand.vmStart)
                }
            }
        }
        throw PatchfinderError.missingAnchor("com.apple.kernel __DATA inter-section zero gap (\(requiredTotal.hex) B)")
    }

    // MARK: - Semantic Site & Helper Discovery

    private struct ResolvedSite {
        let dispatchTableOffset: UInt64
        let trapTableOffset: UInt64
        let externalMethodOffset: UInt64
        let externalMethodBranchOffset: UInt64
        let superExternalMethodOffset: UInt64
        let getTrapOffset: UInt64
        let getTrapHookOffset: UInt64
        let getTrapStockBodyOffset: UInt64
        let getTrapStockNullOffset: UInt64

        let lookupSurfaceOffset: UInt64
        let lckMtxLockOffset: UInt64
        let lckMtxUnlockOffset: UInt64
        let lookupPortOffset: UInt64
        let makeSendRightOffset: UInt64
        let taskItkSpaceOffset: UInt32
        let taskItkSpacePACDisc: UInt16
        let machPortDeallocateOffset: UInt64
        let safeMetaCastOffset: UInt64
        let eventRefMetaClassSlotVA: UInt64
        let signalEventImplOffset: UInt64
        let getSignaledValueOffset: UInt64
        let copyoutOffset: UInt64
        let ioLockAllocOffset: UInt64
        let ioLockFreeOffset: UInt64

        let surfaceFreeOffset: UInt64
        let freeRemoveCallOffset: UInt64
        let removeSurfaceOffset: UInt64
        let surfaceFlagsOffset: UInt32

        let dataGapFileOffset: UInt64
        let dataGapVA: UInt64

        let existingCaveA: UInt64?
        let existingCaveB: UInt64?
    }

    private func locateSite(
        in image: BinaryImage,
        layout: MachOLayout,
        segments: ResolvedSegments
    ) throws -> ResolvedSite {
        // 1. Locate the 57*2 IOExternalMethodDispatch2022 table (rejects 24B156's 60*2 table).
        let dispatchTable = try locateDispatchTable(in: image, layout: layout, segments: segments)
        let primaryTableVA = try requireVA(forFileOffset: dispatchTable, layout: layout, label: "primary dispatch table")
        let restrictedTableOffset = dispatchTable + UInt64(Self.primaryEntryCount) * Self.dispatchEntryStride
        let restrictedTableVA = try requireVA(forFileOffset: restrictedTableOffset, layout: layout, label: "restricted dispatch table")

        // 2. Locate IOSurfaceRootUserClient::externalMethod + getTargetAndTrapForIndex.
        let dispatchHooks = try locateExternalMethodAndGetTrap(
            primaryTableVA: primaryTableVA,
            restrictedTableVA: restrictedTableVA,
            in: image,
            layout: layout,
            segments: segments
        )

        // 3. Validate stock 10-entry trap table and extract copyout + lookupSurface + lock/unlock.
        try verifyStockTrapTable(at: dispatchHooks.trapTableOffset, in: image, layout: layout, textExec: segments.ioSurfaceTextExec)
        let trap8Entry = try decodeChainedTargetOffset(
            at: dispatchHooks.trapTableOffset + UInt64(Self.trapCopyoutIndex) * Self.trapEntryStride + 8,
            in: image,
            layout: layout
        )
        let (copyoutOffset, lookupSurfaceOffset) = try locateCopyoutAndLookupSurface(
            fromTrap8: trap8Entry,
            in: image,
            layout: layout,
            ioTextExec: segments.ioSurfaceTextExec
        )
        let (lckMtxLockOffset, lckMtxUnlockOffset) = try locateMutexHelpers(
            fromLookupSurface: lookupSurfaceOffset,
            in: image,
            layout: layout
        )

        // 4. Extract SharedEvent helpers directly from dispatch sel[36], sel[37], sel[38].
        let sel36Stub = try dispatchTarget(table: dispatchTable, index: Self.selCreateSharedEvent, in: image, layout: layout)
        let sel37Stub = try dispatchTarget(table: dispatchTable, index: Self.selSignalSharedEvent, in: image, layout: layout)
        let sel38Stub = try dispatchTarget(table: dispatchTable, index: Self.selGetSharedEvent, in: image, layout: layout)

        let makeSendRightOffset = try locateMakeSendRight(
            fromSel36: sel36Stub,
            in: image,
            layout: layout,
            ioTextExec: segments.ioSurfaceTextExec
        )
        let (taskItkSpaceOffset, taskItkSpacePACDisc) = try locateTaskItkSpace(
            fromMakeSendRight: makeSendRightOffset,
            in: image,
            layout: layout,
            kernelTextExec: segments.kernelTextExec
        )
        let machPortDeallocateOffset = try locateMachPortDeallocate(
            in: image,
            layout: layout,
            kernelTextExec: segments.kernelTextExec,
            kernelDataConst: segments.kernelDataConst
        )
        let signalHelpers = try locateSignalEventHelpers(
            fromSel37: sel37Stub,
            in: image,
            layout: layout,
            ioTextExec: segments.ioSurfaceTextExec
        )
        let getSignaledValueOffset = try locateGetSignaledValue(
            fromSel38: sel38Stub,
            expectedGetSharedEvent: signalHelpers.getSharedEventOffset,
            in: image,
            layout: layout,
            ioTextExec: segments.ioSurfaceTextExec
        )

        // 5. Locate IOLockAlloc & IOLockFree semantically from IOSurface call sites.
        let (ioLockAllocOffset, ioLockFreeOffset) = try locateIOLockAllocAndFree(
            in: image,
            layout: layout,
            ioTextExec: segments.ioSurfaceTextExec
        )

        // 6. Locate IOSurface::free() -> removeSurface call site (and verify fFlags offset).
        let freeSite = try locateSurfaceFreeSite(
            in: image,
            layout: layout,
            segments: segments,
            existingCaveA: dispatchHooks.existingCaveA
        )
        let surfaceFlagsOffset = try locateSurfaceFlagsOffset(
            in: image,
            ioTextExec: segments.ioSurfaceTextExec
        )

        // 7. Enforce all-or-nothing clean vs already-patched state across all 3 hook sites.
        let isExtPatched = dispatchHooks.existingCaveA != nil
        let isTrapPatched = dispatchHooks.getTrapAlreadyPatched
        let isFreePatched = freeSite.alreadyPatched
        guard isExtPatched == isTrapPatched && isTrapPatched == isFreePatched else {
            throw PatchfinderError.noCandidate(
                "Mixed IOSurface transaction patch state (ext=\(isExtPatched), trap=\(isTrapPatched), free=\(isFreePatched))"
            )
        }
        if isExtPatched {
            guard dispatchHooks.existingCaveB != nil else {
                throw PatchfinderError.noCandidate("Already-patched IOSurface transaction shim missing caveB branch target")
            }
        }

        return ResolvedSite(
            dispatchTableOffset: dispatchTable,
            trapTableOffset: dispatchHooks.trapTableOffset,
            externalMethodOffset: dispatchHooks.externalMethodOffset,
            externalMethodBranchOffset: dispatchHooks.externalMethodBranchOffset,
            superExternalMethodOffset: dispatchHooks.superExternalMethodOffset,
            getTrapOffset: dispatchHooks.getTrapOffset,
            getTrapHookOffset: dispatchHooks.getTrapHookOffset,
            getTrapStockBodyOffset: dispatchHooks.getTrapStockBodyOffset,
            getTrapStockNullOffset: dispatchHooks.getTrapStockNullOffset,
            lookupSurfaceOffset: lookupSurfaceOffset,
            lckMtxLockOffset: lckMtxLockOffset,
            lckMtxUnlockOffset: lckMtxUnlockOffset,
            lookupPortOffset: signalHelpers.lookupPortOffset,
            makeSendRightOffset: makeSendRightOffset,
            taskItkSpaceOffset: taskItkSpaceOffset,
            taskItkSpacePACDisc: taskItkSpacePACDisc,
            machPortDeallocateOffset: machPortDeallocateOffset,
            safeMetaCastOffset: signalHelpers.safeMetaCastOffset,
            eventRefMetaClassSlotVA: signalHelpers.eventRefMetaClassSlotVA,
            signalEventImplOffset: signalHelpers.signalEventImplOffset,
            getSignaledValueOffset: getSignaledValueOffset,
            copyoutOffset: copyoutOffset,
            ioLockAllocOffset: ioLockAllocOffset,
            ioLockFreeOffset: ioLockFreeOffset,
            surfaceFreeOffset: freeSite.surfaceFreeOffset,
            freeRemoveCallOffset: freeSite.removeCallOffset,
            removeSurfaceOffset: freeSite.removeSurfaceOffset,
            surfaceFlagsOffset: surfaceFlagsOffset,
            dataGapFileOffset: segments.dataGapFileOffset,
            dataGapVA: segments.dataGapVA,
            existingCaveA: dispatchHooks.existingCaveA,
            existingCaveB: dispatchHooks.existingCaveB
        )
    }

    private func locateDispatchTable(
        in image: BinaryImage,
        layout: MachOLayout,
        segments: ResolvedSegments
    ) throws -> UInt64 {
        let totalBytes = UInt64(Self.totalEntryCount) * Self.dispatchEntryStride
        var candidates: [UInt64] = []

        for range in segments.ioSurfaceDataConst {
            guard range.upperBound >= range.lowerBound + totalBytes else { continue }
            var off = (range.lowerBound + 7) & ~UInt64(7)
            let last = range.upperBound - totalBytes
            while off <= last {
                if try matchesDispatchTable(at: off, in: image, layout: layout, ioTextExec: segments.ioSurfaceTextExec) {
                    candidates.append(off)
                }
                off += 8
            }
        }

        guard candidates.count == 1, let table = candidates.first else {
            throw PatchfinderError.noCandidate(
                "expected unique 57-entry IOSurfaceRootUserClient dispatch table, found \(candidates.count)"
            )
        }
        return table
    }

    private func matchesDispatchTable(
        at base: UInt64,
        in image: BinaryImage,
        layout: MachOLayout,
        ioTextExec: [Range<UInt64>]
    ) throws -> Bool {
        // Quick signature checks on sel[27], sel[28], sel[31], sel[36..38] and restricted sel[27].
        let e27 = base + UInt64(Self.selSetBulk) * Self.dispatchEntryStride
        let si27 = try image.readUInt32(at: e27 + 8)
        let bi27 = try image.readUInt32(at: e27 + 12)
        let so27 = try image.readUInt32(at: e27 + 16)
        let bo27 = try image.readUInt32(at: e27 + 20)
        guard si27 == 0, (bi27 == 0x90 || bi27 == 0xA0), so27 == 0, bo27 == 0 else { return false }

        let e28 = base + UInt64(Self.selGetBulk) * Self.dispatchEntryStride
        let si28 = try image.readUInt32(at: e28 + 8)
        let bi28 = try image.readUInt32(at: e28 + 12)
        let so28 = try image.readUInt32(at: e28 + 16)
        let bo28 = try image.readUInt32(at: e28 + 20)
        guard si28 == 1, bi28 == 0, so28 == 0, (bo28 == 0x90 || bo28 == 0xA0) else { return false }

        let e31 = base + UInt64(Self.selCheck31) * Self.dispatchEntryStride
        guard try image.readUInt32(at: e31 + 8) == 3,
              try image.readUInt32(at: e31 + 12) == 0,
              try image.readUInt32(at: e31 + 16) == 0,
              try image.readUInt32(at: e31 + 20) == 0
        else { return false }

        // Shared event selectors: sel[36] (si=1, so=2), sel[37] (si=2, so=0), sel[38] (si=1, so=4).
        let e36 = base + UInt64(Self.selCreateSharedEvent) * Self.dispatchEntryStride
        guard try image.readUInt32(at: e36 + 8) == 1,
              try image.readUInt32(at: e36 + 12) == 0,
              try image.readUInt32(at: e36 + 16) == 2,
              try image.readUInt32(at: e36 + 20) == 0
        else { return false }

        let e37 = base + UInt64(Self.selSignalSharedEvent) * Self.dispatchEntryStride
        guard try image.readUInt32(at: e37 + 8) == 2,
              try image.readUInt32(at: e37 + 12) == 0,
              try image.readUInt32(at: e37 + 16) == 0,
              try image.readUInt32(at: e37 + 20) == 0
        else { return false }

        let e38 = base + UInt64(Self.selGetSharedEvent) * Self.dispatchEntryStride
        guard try image.readUInt32(at: e38 + 8) == 1,
              try image.readUInt32(at: e38 + 12) == 0,
              try image.readUInt32(at: e38 + 16) == 4,
              try image.readUInt32(at: e38 + 20) == 0
        else { return false }

        // Restricted sel[27] shares handler with primary sel[27].
        let r27 = base + UInt64(Self.primaryEntryCount + Self.selSetBulk) * Self.dispatchEntryStride
        guard try image.readUInt32(at: r27 + 8) == 0,
              try image.readUInt32(at: r27 + 12) == bi27,
              try image.readUInt32(at: r27 + 16) == 0,
              try image.readUInt32(at: r27 + 20) == 0
        else { return false }

        guard let t27 = try? decodeChainedTargetOffset(at: e27, in: image, layout: layout),
              let tr27 = try? decodeChainedTargetOffset(at: r27, in: image, layout: layout),
              t27 == tr27,
              Self.contains(t27, in: ioTextExec)
        else { return false }

        // Confirm every primary entry points into IOSurface __TEXT_EXEC (and does NOT continue as a 60-entry table).
        for idx in 0..<Self.primaryEntryCount {
            let entry = base + UInt64(idx) * Self.dispatchEntryStride
            guard let tgt = try? decodeChainedTargetOffset(at: entry, in: image, layout: layout),
                  Self.contains(tgt, in: ioTextExec)
            else { return false }
        }
        return true
    }

    private struct DispatchHookLocations {
        let externalMethodOffset: UInt64
        let externalMethodBranchOffset: UInt64
        let superExternalMethodOffset: UInt64
        let getTrapOffset: UInt64
        let getTrapHookOffset: UInt64
        let getTrapStockBodyOffset: UInt64
        let getTrapStockNullOffset: UInt64
        let trapTableOffset: UInt64
        let existingCaveA: UInt64?
        let existingCaveB: UInt64?
        let getTrapAlreadyPatched: Bool
    }

    private func locateExternalMethodAndGetTrap(
        primaryTableVA: UInt64,
        restrictedTableVA: UInt64,
        in image: BinaryImage,
        layout: MachOLayout,
        segments: ResolvedSegments
    ) throws -> DispatchHookLocations {
        var matches: [DispatchHookLocations] = []

        for range in segments.ioSurfaceTextExec {
            guard range.upperBound >= range.lowerBound + 0x74 else { continue }
            var off = (range.lowerBound + 3) & ~UInt64(3)
            let last = range.upperBound - 0x74
            while off <= last {
                // externalMethod: bti c; adrp+add primary; ldrb w9, [x0, #0x127]; adrp+add restricted;
                // cmp w9, #0; csel x3, x10, x8, ne; mov w4, #0x39; mov x5, x0; mov x6, #0; b target
                if try image.readUInt32(at: off) == Self.btiC,
                   try image.readUInt32(at: off + 0x20) == Self.movW4_39,
                   try image.readUInt32(at: off + 0x24) == Self.movX5X0,
                   try image.readUInt32(at: off + 0x28) == Self.movX6Zero,
                   let primaryLoaded = try decodeADRPAddVA(at: off + 0x04, in: image, layout: layout),
                   primaryLoaded == primaryTableVA,
                   let restrictedLoaded = try decodeADRPAddVA(at: off + 0x10, in: image, layout: layout),
                   restrictedLoaded == restrictedTableVA
                {
                    let branchOff = off + 0x2C
                    let branchWord = try image.readUInt32(at: branchOff)
                    guard let branchTarget = Self.decodeBranchTarget(word: branchWord, link: false, at: branchOff, layout: layout) else {
                        off += 4
                        continue
                    }

                    // Adjacent getTargetAndTrapForIndex at off + 0x30.
                    let getTrapOff = off + 0x30
                    guard try image.readUInt32(at: getTrapOff) == Self.btiC,
                          try image.readUInt32(at: getTrapOff + 0x0C) == Self.strX0AtX1,
                          try image.readUInt32(at: getTrapOff + 0x40) == Self.movX0Zero,
                          try image.readUInt32(at: getTrapOff + 0x44) == Self.retWord,
                          let trapTableVA = try decodeADRPAddVA(at: getTrapOff + 0x1C, in: image, layout: layout),
                          let trapTableFO = layout.fileOffset(forVirtualAddress: trapTableVA)
                    else {
                        off += 4
                        continue
                    }

                    let getTrapHookOff = getTrapOff + 0x04
                    let getTrapHookWord = try image.readUInt32(at: getTrapHookOff)

                    let superExtOff: UInt64
                    let existingCaveA: UInt64?
                    let existingCaveB: UInt64?
                    let getTrapAlreadyPatched: Bool

                    if Self.contains(branchTarget, in: segments.kernelTextExec),
                       let recovered = try inspectAlreadyAppliedExternalMethodShim(
                           at: branchTarget,
                           in: image,
                           layout: layout,
                           kernelTextExec: segments.kernelTextExec
                       )
                    {
                        existingCaveA = recovered.caveA
                        existingCaveB = recovered.caveB
                        superExtOff = recovered.superExternalMethodOffset
                    } else {
                        existingCaveA = nil
                        existingCaveB = nil
                        superExtOff = branchTarget
                    }

                    if getTrapHookWord == Self.cmpW2_9 {
                        getTrapAlreadyPatched = false
                    } else if let tgt = Self.decodeBranchTarget(word: getTrapHookWord, link: false, at: getTrapHookOff, layout: layout),
                              Self.contains(tgt, in: segments.kernelTextExec)
                    {
                        getTrapAlreadyPatched = true
                    } else {
                        throw PatchfinderError.noCandidate(
                            "Unexpected instruction at getTargetAndTrapForIndex+4 (\(getTrapHookOff.hex)): \(getTrapHookWord.hex)"
                        )
                    }

                    matches.append(DispatchHookLocations(
                        externalMethodOffset: off,
                        externalMethodBranchOffset: branchOff,
                        superExternalMethodOffset: superExtOff,
                        getTrapOffset: getTrapOff,
                        getTrapHookOffset: getTrapHookOff,
                        getTrapStockBodyOffset: getTrapOff + 0x0C,
                        getTrapStockNullOffset: getTrapOff + 0x40,
                        trapTableOffset: trapTableFO,
                        existingCaveA: existingCaveA,
                        existingCaveB: existingCaveB,
                        getTrapAlreadyPatched: getTrapAlreadyPatched
                    ))
                }
                off += 4
            }
        }

        guard matches.count == 1, let found = matches.first else {
            throw PatchfinderError.noCandidate(
                "expected unique IOSurfaceRootUserClient::externalMethod/getTargetAndTrapForIndex (57/10), found \(matches.count)"
            )
        }
        return found
    }

    private func inspectAlreadyAppliedExternalMethodShim(
        at shimEntryOffset: UInt64,
        in image: BinaryImage,
        layout: MachOLayout,
        kernelTextExec: [Range<UInt64>]
    ) throws -> (caveA: UInt64, caveB: UInt64, superExternalMethodOffset: UInt64)? {
        // externalMethodShim starts with:
        //   +0x00: sub w8, w1, #0x39   (0x5100_E428)
        //   +0x04: cmp w8, #2          (0x7100_091F)
        //   +0x08: b.ls .handleNew     (0x5400_0049)
        //   +0x0C: b superExternalMethod
        guard shimEntryOffset + 0x80 <= UInt64(image.count) else { return nil }
        guard try image.readUInt32(at: shimEntryOffset) == 0x5100_E428,
              try image.readUInt32(at: shimEntryOffset + 4) == 0x7100_091F,
              try image.readUInt32(at: shimEntryOffset + 8) == 0x5400_0049
        else {
            return nil
        }
        let superWord = try image.readUInt32(at: shimEntryOffset + 0x0C)
        guard let superTarget = Self.decodeBranchTarget(word: superWord, link: false, at: shimEntryOffset + 0x0C, layout: layout) else {
            return nil
        }
        // Recover caveA base by subtracting the fixed externalMethodShim word offset in Block A.
        let extWordOffset = UInt64(Self.blockAExternalMethodWordOffset * 4)
        guard shimEntryOffset >= extWordOffset else { return nil }
        let caveA = shimEntryOffset - extWordOffset

        // Recover caveB base from sel[57]'s `b trap11_append` instruction inside externalMethodShim.
        let appendBranchOff = shimEntryOffset + UInt64(Self.externalMethodAppendBranchWordDelta * 4)
        let appendBranchWord = try image.readUInt32(at: appendBranchOff)
        guard let caveB = Self.decodeBranchTarget(word: appendBranchWord, link: false, at: appendBranchOff, layout: layout),
              Self.contains(caveB, in: kernelTextExec)
        else {
            return nil
        }
        return (caveA, caveB, superTarget)
    }

    private func verifyStockTrapTable(
        at trapTableOffset: UInt64,
        in image: BinaryImage,
        layout: MachOLayout,
        textExec: [Range<UInt64>]
    ) throws {
        for idx in 0..<Self.stockTrapCount {
            let entry = trapTableOffset + UInt64(idx) * Self.trapEntryStride
            let obj = try image.readUInt64(at: entry)
            let fnRaw = try image.readUInt64(at: entry + 8)
            let pad = try image.readUInt64(at: entry + 16)
            guard obj == 0, pad == 0 else {
                throw PatchfinderError.noCandidate("IOSurface trap[\(idx)] unexpected non-zero obj/pad")
            }
            // If arm64e auth chained pointer, verify IA key=0, addrDiv=0, diversity=0x705d.
            if (fnRaw & (1 << 63)) != 0 {
                let div = UInt16((fnRaw >> 32) & 0xFFFF)
                let addrDiv = (fnRaw >> 48) & 1
                let key = (fnRaw >> 49) & 3
                guard div == Self.trapActionPACDiv, addrDiv == 0, key == 0 else {
                    throw PatchfinderError.noCandidate(
                        "IOSurface trap[\(idx)] unexpected PAC parameters div=\(UInt64(div).hex) addrDiv=\(addrDiv) key=\(key)"
                    )
                }
            }
            let tgt = try decodeChainedTargetOffset(at: entry + 8, in: image, layout: layout)
            guard Self.contains(tgt, in: textExec) else {
                throw PatchfinderError.noCandidate("IOSurface trap[\(idx)] target \(tgt.hex) outside IOSurface __TEXT_EXEC")
            }
        }
    }

    private func locateCopyoutAndLookupSurface(
        fromTrap8 trap8Offset: UInt64,
        in image: BinaryImage,
        layout: MachOLayout,
        ioTextExec: [Range<UInt64>]
    ) throws -> (copyout: UInt64, lookupSurface: UInt64) {
        // trap[8] (0x2cedb5c on 22H390): pacibsp ... bl inner; cbnz w0; add x0, sp, #0xc; mov x1, x19; mov w2, #4; bl copyout
        var innerTarget: UInt64?
        var copyoutTarget: UInt64?
        for step in 0..<24 {
            let off = trap8Offset + UInt64(step * 4)
            let w = try image.readUInt32(at: off)
            if let tgt = Self.decodeBranchTarget(word: w, link: true, at: off, layout: layout) {
                if Self.contains(tgt, in: ioTextExec), innerTarget == nil {
                    innerTarget = tgt
                } else if !Self.contains(tgt, in: ioTextExec), step >= 1,
                          try image.readUInt32(at: off - 4) == 0x5280_0082 // mov w2, #4
                {
                    copyoutTarget = tgt
                }
            }
            if w == Self.retabWord || w == Self.retWord { break }
        }

        guard let inner = innerTarget, let copyout = copyoutTarget else {
            throw PatchfinderError.missingAnchor("IOSurface trap[8] inner / copyout call")
        }

        // First BL inside trap[8] inner is lookupSurface(uc, surfaceID).
        var lookupSurface: UInt64?
        for step in 0..<24 {
            let off = inner + UInt64(step * 4)
            let w = try image.readUInt32(at: off)
            if let tgt = Self.decodeBranchTarget(word: w, link: true, at: off, layout: layout) {
                guard Self.contains(tgt, in: ioTextExec) else {
                    throw PatchfinderError.noCandidate("trap[8] inner first BL \(tgt.hex) outside IOSurface __TEXT_EXEC")
                }
                lookupSurface = tgt
                break
            }
            if w == Self.retabWord || w == Self.retWord { break }
        }
        guard let lookup = lookupSurface else {
            throw PatchfinderError.missingAnchor("IOSurfaceRootUserClient::lookupSurface call in trap[8] inner")
        }
        return (copyout, lookup)
    }

    private func locateMutexHelpers(
        fromLookupSurface lookupSurfaceOffset: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> (lock: UInt64, unlock: UInt64) {
        // lookupSurface: ldr x0, [x0, #0xd8]; bl lck_mtx_lock ... ldr x0, [x19, #0xd8]; bl lck_mtx_unlock; mov x0, x20; ... retab
        var lockTarget: UInt64?
        var unlockTarget: UInt64?
        for step in 0..<60 {
            let off = lookupSurfaceOffset + UInt64(step * 4)
            let w = try image.readUInt32(at: off)
            if let tgt = Self.decodeBranchTarget(word: w, link: true, at: off, layout: layout), step >= 1 {
                let prev = try image.readUInt32(at: off - 4)
                if prev == 0xF940_6C00, lockTarget == nil { // ldr x0, [x0, #0xd8]
                    lockTarget = tgt
                } else if prev == 0xF940_6E60 { // ldr x0, [x19, #0xd8]
                    unlockTarget = tgt
                }
            }
            if w == Self.retabWord { break }
        }
        guard let lock = lockTarget, let unlock = unlockTarget, lock != unlock else {
            throw PatchfinderError.missingAnchor("lck_mtx_lock / lck_mtx_unlock inside lookupSurface")
        }
        return (lock, unlock)
    }

    private func locateMakeSendRight(
        fromSel36 sel36Stub: UInt64,
        in image: BinaryImage,
        layout: MachOLayout,
        ioTextExec: [Range<UInt64>]
    ) throws -> UInt64 {
        // sel[36] calls inner (0x2cf121c), which loads [xN, #0xf8] (fOwningTask) and calls iokit_make_send_right.
        var innerOpt: UInt64?
        for step in 0..<24 {
            let off = sel36Stub + UInt64(step * 4)
            let w = try image.readUInt32(at: off)
            if let tgt = Self.decodeBranchTarget(word: w, link: true, at: off, layout: layout),
               Self.contains(tgt, in: ioTextExec)
            {
                innerOpt = tgt
                break
            }
            if let tgt = Self.decodeBranchTarget(word: w, link: false, at: off, layout: layout),
               Self.contains(tgt, in: ioTextExec)
            {
                innerOpt = tgt
                break
            }
            if w == Self.retabWord || w == Self.retWord { break }
        }
        guard let inner = innerOpt else {
            throw PatchfinderError.missingAnchor("IOSurface sel[36] create_shared_event inner")
        }

        var found: [UInt64] = []
        for step in 0..<80 {
            let off = inner + UInt64(step * 4)
            let w = try image.readUInt32(at: off)
            if let tgt = Self.decodeBranchTarget(word: w, link: true, at: off, layout: layout),
               !Self.contains(tgt, in: ioTextExec),
               step >= 3
            {
                // Expect `ldr x0, [xN, #0xf8]` within the preceding 4 instructions.
                let hasTaskLoad = (1...4).contains { back in
                    guard let pw = try? image.readUInt32(at: off - UInt64(back * 4)) else { return false }
                    return (pw & 0xFFFF_FC1F) == 0xF940_7C00 // ldr x0, [xN, #0xf8]
                }
                if hasTaskLoad {
                    found.append(tgt)
                }
            }
            if w == Self.retabWord { break }
        }
        let unique = Set(found)
        guard unique.count == 1, let target = unique.first else {
            throw PatchfinderError.noCandidate("expected unique iokit_make_send_right call in sel[36], found \(unique.count)")
        }
        return target
    }

    /// Extracts `task->itk_space` offset and PAC discriminator directly from
    /// `iokit_make_send_right`'s kernel helper (`ldr x16, [x20, #off]; cbz x16;
    /// add x8, x20, #off; mov x17, x8; movk x17, #disc, lsl #48; autda x16, x17`).
    private func locateTaskItkSpace(
        fromMakeSendRight makeSendRightOffset: UInt64,
        in image: BinaryImage,
        layout: MachOLayout,
        kernelTextExec: [Range<UInt64>]
    ) throws -> (offset: UInt32, pacDisc: UInt16) {
        var helperTargets: Set<UInt64> = []
        for step in 0..<16 {
            let off = makeSendRightOffset + UInt64(step * 4)
            let w = try image.readUInt32(at: off)
            if let tgt = Self.decodeBranchTarget(word: w, link: true, at: off, layout: layout),
               Self.contains(tgt, in: kernelTextExec)
            {
                helperTargets.insert(tgt)
            }
            if w == Self.retabWord || w == Self.retWord { break }
        }
        guard helperTargets.count == 1, let helper = helperTargets.first else {
            throw PatchfinderError.missingAnchor("iokit_make_send_right internal helper")
        }

        var found: Set<UInt64> = []
        var result: (UInt32, UInt16)?
        for step in 0..<64 {
            let off = helper + UInt64(step * 4)
            guard off + 24 <= UInt64(image.count) else { break }
            let w0 = try image.readUInt32(at: off)
            let w1 = try image.readUInt32(at: off + 4)
            let w2 = try image.readUInt32(at: off + 8)
            let w3 = try image.readUInt32(at: off + 12)
            let w4 = try image.readUInt32(at: off + 16)
            let w5 = try image.readUInt32(at: off + 20)
            if (w0 & 0xFFC0_03FF) == 0xF940_0290, // ldr x16, [x20, #imm12*8]
               (w1 & 0xFF00_001F) == 0xB400_0010, // cbz x16, ...
               (w2 & 0xFFC0_03FF) == 0x9100_0288, // add x8, x20, #imm12
               w3 == 0xAA08_03F1,                 // mov x17, x8
               (w4 & 0xFFE0_001F) == 0xF2E0_0011, // movk x17, #disc, lsl #48
               w5 == 0xDAC1_1A30                  // autda x16, x17
            {
                let ldrByteOff = ((w0 >> 10) & 0xFFF) * 8
                let addByteOff = (w2 >> 10) & 0xFFF
                let disc = UInt16((w4 >> 5) & 0xFFFF)
                if ldrByteOff == addByteOff, ldrByteOff > 0, ldrByteOff < 0x1000, (ldrByteOff & 7) == 0 {
                    let key = (UInt64(disc) << 32) | UInt64(ldrByteOff)
                    if found.insert(key).inserted {
                        result = (ldrByteOff, disc)
                    }
                }
            }
            if w0 == Self.retabWord || w0 == Self.retWord { break }
        }
        guard found.count == 1, let resolved = result else {
            throw PatchfinderError.noCandidate("expected unique task->itk_space PAC auth in iokit_make_send_right helper, found \(found.count)")
        }
        return resolved
    }

    /// Semantically resolves `mach_port_deallocate(ipc_space_t, mach_port_name_t)`
    /// via the `mach_port` MIG subsystem (`start = 3200`, `routine[6]` = `3206`).
    private func locateMachPortDeallocate(
        in image: BinaryImage,
        layout: MachOLayout,
        kernelTextExec: [Range<UInt64>],
        kernelDataConst: [Range<UInt64>]
    ) throws -> UInt64 {
        var migHeaders: [UInt64] = []
        for range in kernelDataConst {
            let minBytes = Self.migMachPortHeaderSize + (Self.migMachPortDeallocateIndex + 1) * Self.migMachPortEntryStride
            guard range.upperBound >= range.lowerBound + minBytes else { continue }
            var off = (range.lowerBound + 3) & ~UInt64(3)
            let last = range.upperBound - minBytes
            while off <= last {
                if try image.readUInt32(at: off) == Self.migMachPortSubsystemStart {
                    let end = try image.readUInt32(at: off + 4)
                    let maxSize = try image.readUInt32(at: off + 8)
                    if (3220...3270).contains(end), maxSize == Self.migMachPortMaxSize {
                        migHeaders.append(off)
                    }
                }
                off += 4
            }
        }
        guard migHeaders.count == 1, let migBase = migHeaders.first else {
            throw PatchfinderError.noCandidate("expected unique mach_port MIG subsystem (3200), found \(migHeaders.count)")
        }
        let routinePtrOff = migBase + Self.migMachPortHeaderSize + Self.migMachPortDeallocateIndex * Self.migMachPortEntryStride
        let stubOff = try decodeChainedTargetOffset(at: routinePtrOff, in: image, layout: layout)
        guard Self.contains(stubOff, in: kernelTextExec) else {
            throw PatchfinderError.noCandidate("_Xmach_port_deallocate stub \(stubOff.hex) outside kernel __text")
        }

        // Verify `_Xmach_port_deallocate`: checks request size 0x2c, calls convert_port_to_space,
        // loads `w1 = req->name` (`[xN, #8]`), and calls `mach_port_deallocate(space, name)`.
        var sawSize2C = false
        var candidates: Set<UInt64> = []
        for step in 0..<24 {
            let off = stubOff + UInt64(step * 4)
            let w = try image.readUInt32(at: off)
            if w == 0x7100_B11F { // cmp w8, #0x2c
                sawSize2C = true
            }
            if step >= 1,
               let tgt = Self.decodeBranchTarget(word: w, link: true, at: off, layout: layout),
               Self.contains(tgt, in: kernelTextExec),
               (try image.readUInt32(at: off - 4) & 0xFFFF_FC1F) == 0xB940_0801 // ldr w1, [xN, #0x8]
            {
                candidates.insert(tgt)
            }
            if w == Self.retabWord || w == Self.retWord { break }
        }
        guard sawSize2C, candidates.count == 1, let deallocOff = candidates.first else {
            throw PatchfinderError.noCandidate("expected unique mach_port_deallocate call inside _Xmach_port_deallocate (size2c=\(sawSize2C), count=\(candidates.count))")
        }

        // Verify MACH_PORT_VALID guard (`sub w8, w1, #1; cmn w8, #3`) inside mach_port_deallocate.
        var sawValidGuard = false
        for step in 0..<16 {
            let off = deallocOff + UInt64(step * 4)
            guard off + 8 <= UInt64(image.count) else { break }
            if try image.readUInt32(at: off) == 0x5100_0428,     // sub w8, w1, #1
               try image.readUInt32(at: off + 4) == 0x3100_0D1F  // cmn w8, #3
            {
                sawValidGuard = true
                break
            }
        }
        guard sawValidGuard else {
            throw PatchfinderError.noCandidate("mach_port_deallocate body missing MACH_PORT_VALID check at \(deallocOff.hex)")
        }
        return deallocOff
    }

    private struct SignalEventHelpers {
        let lookupPortOffset: UInt64
        let safeMetaCastOffset: UInt64
        let eventRefMetaClassSlotVA: UInt64
        let getSharedEventOffset: UInt64
        let signalEventImplOffset: UInt64
    }

    private func locateSignalEventHelpers(
        fromSel37 sel37Stub: UInt64,
        in image: BinaryImage,
        layout: MachOLayout,
        ioTextExec: [Range<UInt64>]
    ) throws -> SignalEventHelpers {
        // sel[37] (0x2ced2b8): bti c; ldr x8, [x2, #0x20]; ldr w1, [x8]; ldr x2, [x8, #8]; b inner
        var innerOpt: UInt64?
        for step in 0..<12 {
            let off = sel37Stub + UInt64(step * 4)
            let w = try image.readUInt32(at: off)
            if let tgt = Self.decodeBranchTarget(word: w, link: false, at: off, layout: layout),
               Self.contains(tgt, in: ioTextExec)
            {
                innerOpt = tgt
                break
            }
        }
        guard let inner = innerOpt else {
            throw PatchfinderError.missingAnchor("IOSurface sel[37] signal_shared_event inner")
        }

        var lookupPort: UInt64?
        var safeMetaCast: UInt64?
        var metaClassSlotVA: UInt64?
        var getSharedEvent: UInt64?
        var signalZeroWrapper: UInt64?

        for step in 0..<48 {
            let off = inner + UInt64(step * 4)
            let w = try image.readUInt32(at: off)
            if let tgt = Self.decodeBranchTarget(word: w, link: true, at: off, layout: layout) {
                if lookupPort == nil, !Self.contains(tgt, in: ioTextExec) {
                    // Preceded by `ldr x0, [xN, #0xf8]`.
                    let hasTask = (1...3).contains { back in
                        guard step >= back,
                              let pw = try? image.readUInt32(at: off - UInt64(back * 4))
                        else { return false }
                        return (pw & 0xFFFF_FC1F) == 0xF940_7C00
                    }
                    if hasTask {
                        lookupPort = tgt
                    }
                } else if lookupPort != nil, safeMetaCast == nil, !Self.contains(tgt, in: ioTextExec), step >= 3 {
                    // Preceded by `adrp x8, page; add x8, x8, #off; ldr x1, [x8]`.
                    if try image.readUInt32(at: off - 4) == 0xF940_0101, // ldr x1, [x8]
                       let slotVA = try decodeADRPAddVA(at: off - 12, in: image, layout: layout)
                    {
                        metaClassSlotVA = slotVA
                        safeMetaCast = tgt
                    }
                } else if safeMetaCast != nil, getSharedEvent == nil, Self.contains(tgt, in: ioTextExec) {
                    // Verify getSharedEvent: `bti c; ldr x0, [x0, #0x10]; ret`.
                    if try image.readUInt32(at: tgt) == Self.btiC,
                       try image.readUInt32(at: tgt + 4) == Self.ldrX0X0Off10,
                       try image.readUInt32(at: tgt + 8) == Self.retWord
                    {
                        getSharedEvent = tgt
                    }
                } else if getSharedEvent != nil, signalZeroWrapper == nil, Self.contains(tgt, in: ioTextExec) {
                    signalZeroWrapper = tgt
                    break
                }
            }
            if w == Self.retabWord { break }
        }

        guard let lp = lookupPort,
              let smc = safeMetaCast,
              let slotVA = metaClassSlotVA,
              let gse = getSharedEvent,
              let sigWrap = signalZeroWrapper
        else {
            throw PatchfinderError.missingAnchor("IOSurface sel[37] shared-event helper chain")
        }

        // Verify signalZeroWrapper: `bti c; mov w2, #0; b signalEventImpl`.
        guard try image.readUInt32(at: sigWrap) == Self.btiC,
              try image.readUInt32(at: sigWrap + 4) == Self.movW2Zero,
              let impl = Self.decodeBranchTarget(
                  word: try image.readUInt32(at: sigWrap + 8),
                  link: false,
                  at: sigWrap + 8,
                  layout: layout
              ),
              Self.contains(impl, in: ioTextExec)
        else {
            throw PatchfinderError.noCandidate("IOSurfaceSharedEvent::signalEvent wrapper unexpected body at \(sigWrap.hex)")
        }

        return SignalEventHelpers(
            lookupPortOffset: lp,
            safeMetaCastOffset: smc,
            eventRefMetaClassSlotVA: slotVA,
            getSharedEventOffset: gse,
            signalEventImplOffset: impl
        )
    }

    private func locateGetSignaledValue(
        fromSel38 sel38Stub: UInt64,
        expectedGetSharedEvent: UInt64,
        in image: BinaryImage,
        layout: MachOLayout,
        ioTextExec: [Range<UInt64>]
    ) throws -> UInt64 {
        var innerOpt: UInt64?
        for step in 0..<16 {
            let off = sel38Stub + UInt64(step * 4)
            let w = try image.readUInt32(at: off)
            if let tgt = Self.decodeBranchTarget(word: w, link: false, at: off, layout: layout),
               Self.contains(tgt, in: ioTextExec)
            {
                innerOpt = tgt
                break
            }
        }
        guard let inner = innerOpt else {
            throw PatchfinderError.missingAnchor("IOSurface sel[38] get_shared_event inner")
        }

        var candidate: UInt64?
        for step in 0..<48 {
            let off = inner + UInt64(step * 4)
            let w = try image.readUInt32(at: off)
            if let tgt = Self.decodeBranchTarget(word: w, link: true, at: off, layout: layout),
               tgt == expectedGetSharedEvent
            {
                let nextW = try image.readUInt32(at: off + 4)
                if let valFn = Self.decodeBranchTarget(word: nextW, link: true, at: off + 4, layout: layout),
                   Self.contains(valFn, in: ioTextExec)
                {
                    candidate = valFn
                    break
                }
            }
            if w == Self.retabWord { break }
        }
        guard let fn = candidate else {
            throw PatchfinderError.missingAnchor("IOSurfaceSharedEvent::getSignaledValue call in sel[38]")
        }

        // Verify body has `movk x17, #0xcbeb, lsl #48` ... `ldar x0, [x16]; ret`.
        var sawPAC = false
        var sawLdarRet = false
        for step in 0..<16 {
            let w = try image.readUInt32(at: fn + UInt64(step * 4))
            if (w & 0xFFE0_0000) == 0xF2E0_0000 && UInt16((w >> 5) & 0xFFFF) == Self.sharedEventSignaledPACDisc {
                sawPAC = true
            }
            if w == Self.ldarX0X16,
               try image.readUInt32(at: fn + UInt64((step + 1) * 4)) == Self.retWord
            {
                sawLdarRet = true
                break
            }
        }
        guard sawPAC && sawLdarRet else {
            throw PatchfinderError.noCandidate("IOSurfaceSharedEvent::getSignaledValue body verification failed at \(fn.hex)")
        }
        return fn
    }

    private func locateIOLockAllocAndFree(
        in image: BinaryImage,
        layout: MachOLayout,
        ioTextExec: [Range<UInt64>]
    ) throws -> (alloc: UInt64, free: UInt64) {
        var allocCandidates: Set<UInt64> = []
        var freeCandidates: Set<UInt64> = []

        for range in ioTextExec {
            guard range.upperBound >= range.lowerBound + 12 else { continue }
            var off = (range.lowerBound + 3) & ~UInt64(3)
            let last = range.upperBound - 12
            while off <= last {
                let w = try image.readUInt32(at: off)
                if let tgt = Self.decodeBranchTarget(word: w, link: true, at: off, layout: layout),
                   !Self.contains(tgt, in: ioTextExec)
                {
                    let next = try image.readUInt32(at: off + 4)
                    // IOLockAlloc: `bl IOLockAlloc; str x0, [xN, #0xd8]` or `str x0, [xN, #0x50]`
                    if (next & 0xFFFF_FC1F) == 0xF900_6C00 || (next & 0xFFFF_FC1F) == 0xF900_2800 {
                        if try verifyIOLockAllocBody(at: tgt, in: image) {
                            allocCandidates.insert(tgt)
                        }
                    }
                    // IOLockFree: `ldr x0, [x19, #0x50]; cbz x0, +8; bl IOLockFree`
                    if off >= range.lowerBound + 8,
                       try image.readUInt32(at: off - 8) == Self.ldrX0X19Off50,
                       try image.readUInt32(at: off - 4) == 0xB400_0040 // cbz x0, +8
                    {
                        freeCandidates.insert(tgt)
                    }
                }
                off += 4
            }
        }

        guard allocCandidates.count == 1, let alloc = allocCandidates.first else {
            throw PatchfinderError.noCandidate("expected unique IOLockAlloc target, found \(allocCandidates.count)")
        }
        // Prefer IOLockFree immediately following IOLockAlloc (within 0x100 bytes), or unique match.
        let nearbyFree = freeCandidates.filter { $0 > alloc && $0 - alloc <= 0x100 }
        let free: UInt64
        if nearbyFree.count == 1, let f = nearbyFree.first {
            free = f
        } else if freeCandidates.count == 1, let f = freeCandidates.first {
            free = f
        } else {
            throw PatchfinderError.noCandidate("expected unique IOLockFree target, found \(freeCandidates.count)")
        }
        return (alloc, free)
    }

    private func verifyIOLockAllocBody(at offset: UInt64, in image: BinaryImage) throws -> Bool {
        guard offset + 0x40 <= UInt64(image.count) else { return false }
        var sawTag = false
        var sawStp = false
        var sawZero = false
        for step in 0..<16 {
            let w = try image.readUInt32(at: offset + UInt64(step * 4))
            if w == Self.movW8_22000000 { sawTag = true }
            if w == Self.stpW8W9X0 { sawStp = true }
            if w == Self.strXzrX0Off8 { sawZero = true }
        }
        return sawTag && sawStp && sawZero
    }

    private struct SurfaceFreeSite {
        let surfaceFreeOffset: UInt64
        let removeCallOffset: UInt64
        let removeSurfaceOffset: UInt64
        let alreadyPatched: Bool
    }

    private func locateSurfaceFreeSite(
        in image: BinaryImage,
        layout: MachOLayout,
        segments: ResolvedSegments,
        existingCaveA: UInt64?
    ) throws -> SurfaceFreeSite {
        // Locate unique `IOSurface::free()` cleanup sequence:
        //   ldr w2, [x19, #0x10]
        //   cbz w2, ...
        //   str xzr, [x19, #0x178]
        //   str xzr, [x19, #0x2f0]
        //   adrp x8, ...
        //   ldr x0, [x8, ...]
        //   mov x1, x19
        //   bl removeSurface (or bl freeCleanupShim)
        //   str wzr, [x19, #0x10]
        var matches: [SurfaceFreeSite] = []

        for range in segments.ioSurfaceTextExec {
            guard range.upperBound >= range.lowerBound + 0x24 else { continue }
            var off = (range.lowerBound + 3) & ~UInt64(3)
            let last = range.upperBound - 0x24
            while off <= last {
                if try image.readUInt32(at: off) == Self.ldrW2X19Off10,
                   (try image.readUInt32(at: off + 4) & 0xFF00_001F) == 0x3400_0002, // cbz w2, ...
                   try image.readUInt32(at: off + 8) == Self.strXzrX19Off178,
                   try image.readUInt32(at: off + 12) == Self.strXzrX19Off2F0,
                   try image.readUInt32(at: off + 24) == Self.movX1X19,
                   try image.readUInt32(at: off + 32) == Self.strWzrX19Off10
                {
                    let blOff = off + 28
                    let blWord = try image.readUInt32(at: blOff)
                    guard let blTarget = Self.decodeBranchTarget(word: blWord, link: true, at: blOff, layout: layout) else {
                        off += 4
                        continue
                    }

                    // Walk back up to 0x100 bytes to find function entry (`pacibsp`).
                    var fnStart = off
                    for back in stride(from: 4, through: 0x100, by: 4) {
                        guard off >= range.lowerBound + UInt64(back) else { break }
                        if try image.readUInt32(at: off - UInt64(back)) == Self.pacibsp {
                            fnStart = off - UInt64(back)
                            break
                        }
                    }

                    if Self.contains(blTarget, in: segments.kernelTextExec) {
                        // Already patched: recover original removeSurface from freeCleanupShim's fast-path `b removeSurface`.
                        guard let caveA = existingCaveA else {
                            throw PatchfinderError.noCandidate("IOSurface::free BL points to kernel text without patched externalMethod")
                        }
                        let expectedEntry = caveA + UInt64(Self.blockAFreeCleanupWordOffset * 4)
                        guard blTarget == expectedEntry else {
                            throw PatchfinderError.noCandidate(
                                "IOSurface::free BL target \(blTarget.hex) != expected freeCleanupShim \(expectedEntry.hex)"
                            )
                        }
                        // freeCleanupShim + 0x10 is `b removeSurface`.
                        let stockBranchOff = blTarget + 0x10
                        let stockBranchWord = try image.readUInt32(at: stockBranchOff)
                        guard let origRemove = Self.decodeBranchTarget(word: stockBranchWord, link: false, at: stockBranchOff, layout: layout),
                              Self.contains(origRemove, in: segments.ioSurfaceTextExec)
                        else {
                            throw PatchfinderError.noCandidate("Cannot recover original removeSurface from freeCleanupShim")
                        }
                        matches.append(SurfaceFreeSite(
                            surfaceFreeOffset: fnStart,
                            removeCallOffset: blOff,
                            removeSurfaceOffset: origRemove,
                            alreadyPatched: true
                        ))
                    } else if Self.contains(blTarget, in: segments.ioSurfaceTextExec) {
                        matches.append(SurfaceFreeSite(
                            surfaceFreeOffset: fnStart,
                            removeCallOffset: blOff,
                            removeSurfaceOffset: blTarget,
                            alreadyPatched: false
                        ))
                    }
                }
                off += 4
            }
        }

        guard matches.count == 1, let found = matches.first else {
            throw PatchfinderError.noCandidate("expected unique IOSurface::free removeSurface site, found \(matches.count)")
        }
        return found
    }

    /// Semantically verifies `IOSurface::fFlags` offset (`0x3b8` on `22H390`) from the
    /// `[shared + 0xc]++ ; [surface + fFlags] |= 0xc` sequence following PAC `0xa39b` auth.
    private func locateSurfaceFlagsOffset(
        in image: BinaryImage,
        ioTextExec: [Range<UInt64>]
    ) throws -> UInt32 {
        var found: Set<UInt32> = []
        for range in ioTextExec {
            guard range.upperBound >= range.lowerBound + 24 else { continue }
            var off = (range.lowerBound + 3) & ~UInt64(3)
            let last = range.upperBound - 24
            while off <= last {
                if try image.readUInt32(at: off) == Self.ldrW8X16OffC,
                   try image.readUInt32(at: off + 4) == Self.addW8W8_1,
                   try image.readUInt32(at: off + 8) == Self.strW8X16OffC,
                   try image.readUInt32(at: off + 16) == Self.orrW8W8_C
                {
                    let ldrFlags = try image.readUInt32(at: off + 12)
                    let strFlags = try image.readUInt32(at: off + 20)
                    // ldr w8, [xN, #imm12*4] & str w8, [xN, #imm12*4]
                    if (ldrFlags & 0xFFC0_001F) == 0xB940_0008,
                       (strFlags & 0xFFC0_001F) == 0xB900_0008,
                       ((ldrFlags >> 5) & 0x1F) == ((strFlags >> 5) & 0x1F),
                       ((ldrFlags >> 10) & 0xFFF) == ((strFlags >> 10) & 0xFFF)
                    {
                        let byteOff = ((ldrFlags >> 10) & 0xFFF) * 4
                        found.insert(byteOff)
                    }
                }
                off += 4
            }
        }
        guard found.count == 1, let flagsOff = found.first else {
            throw PatchfinderError.noCandidate("expected unique IOSurface fFlags offset near shared+0xc bump, found \(found.count)")
        }
        return flagsOff
    }

    private func dispatchTarget(
        table: UInt64,
        index: Int,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        try decodeChainedTargetOffset(
            at: table + UInt64(index) * Self.dispatchEntryStride,
            in: image,
            layout: layout
        )
    }

    // MARK: - Cave Allocation

    private func resolvePaddingCaves(
        site: ResolvedSite,
        in image: BinaryImage,
        layout: MachOLayout,
        kernelTextRanges: [Range<UInt64>]
    ) throws -> (caveA: UInt64, caveB: UInt64) {
        // Need a single zero run inside com.apple.kernel.__TEXT_EXEC,__text long enough
        // to hold both disjoint slots [704..1024) and [2880..3264) + tailReserveWords.
        let minWords = Self.headSlackWordsB + Self.maxBlockBWords + Self.tailReserveWords
        var candidates: [(offset: UInt64, words: UInt64)] = []

        for range in kernelTextRanges {
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            let end = range.upperBound & ~UInt64(3)
            while cursor < end {
                if try image.readUInt32(at: cursor) == 0 {
                    let runStart = cursor
                    var words: UInt64 = 0
                    while cursor < end, try image.readUInt32(at: cursor) == 0 {
                        words += 1
                        cursor += 4
                    }
                    if words >= minWords {
                        candidates.append((runStart, words))
                    }
                } else {
                    cursor += 4
                }
            }
        }

        candidates.sort { $0.words == $1.words ? $0.offset < $1.offset : $0.words > $1.words }

        var lastError: Error?
        for cand in candidates {
            let caveA = cand.offset + Self.headSlackWordsA * 4
            let caveB = cand.offset + Self.headSlackWordsB * 4
            do {
                let shims = try buildShims(site: site, caveA: caveA, caveB: caveB, layout: layout)
                guard UInt64(shims.blockA.count) <= Self.maxBlockAWords,
                      UInt64(shims.blockB.count) <= Self.maxBlockBWords
                else {
                    lastError = PatchfinderError.invalidFixture(
                        "shim size exceeded budget: blockA=\(shims.blockA.count)/\(Self.maxBlockAWords), blockB=\(shims.blockB.count)/\(Self.maxBlockBWords)"
                    )
                    continue
                }
                _ = try Self.encodeBranch(from: site.externalMethodBranchOffset, to: caveA + UInt64(shims.externalMethodEntryWord * 4), link: false, layout: layout, description: "ext")
                _ = try Self.encodeBranch(from: site.getTrapHookOffset, to: caveA + UInt64(shims.getTrapEntryWord * 4), link: false, layout: layout, description: "trap")
                _ = try Self.encodeBranch(from: site.freeRemoveCallOffset, to: caveA + UInt64(shims.freeCleanupEntryWord * 4), link: true, layout: layout, description: "free")
                return (caveA, caveB)
            } catch {
                lastError = error
            }
        }

        if let lastError {
            throw lastError
        }
        throw PatchfinderError.noCandidate("reachable dual-slot padding caves in com.apple.kernel.__TEXT_EXEC,__text")
    }

    // MARK: - Shim Assembly (Block A + Block B)

    private struct BuiltShims {
        let blockA: [UInt32]
        let blockB: [UInt32]
        let externalMethodEntryWord: Int
        let getTrapEntryWord: Int
        let freeCleanupEntryWord: Int
    }

    // Fixed word offsets inside Block A for idempotent recovery (verified by guards in buildShims):
    //   [0..9]     releaseObj (10w)
    //   [10..19]   retainObj  (10w)
    //   [20..42]   ensureLock (23w)
    //   [43..70]   lookupEventRef (28w)
    //   [71..85]   releaseList (15w)
    //   [86..135]  pruneUnderLock (50w; decrements gActiveCount under gLock via stlr)
    //   [136..177] externalMethodShim (42w; `b trap11_append` at +23w)
    //   [178..202] getTrapShim (25w)
    //   [203..]    freeCleanupShim (gActiveCount fast-path) + trap10_signal
    private static let blockAExternalMethodWordOffset = 136
    private static let externalMethodAppendBranchWordDelta = 23
    private static let blockAFreeCleanupWordOffset = 203

    private func buildShims(
        site: ResolvedSite,
        caveA: UInt64,
        caveB: UInt64,
        layout: MachOLayout
    ) throws -> BuiltShims {
        let caveAVA = try requireVA(forFileOffset: caveA, layout: layout, label: "caveA")
        let caveBVA = try requireVA(forFileOffset: caveB, layout: layout, label: "caveB")
        let dataVA = site.dataGapVA
        let activeCountVA = dataVA + Self.dataActiveCountOffset
        let trapsVA = dataVA + Self.dataTrapsOffset
        let nodesVA = dataVA + Self.dataNodesOffset

        // Resolve external function VAs once.
        let superExtVA = try requireVA(forFileOffset: site.superExternalMethodOffset, layout: layout, label: "superExternalMethod")
        let stockTrapBodyVA = try requireVA(forFileOffset: site.getTrapStockBodyOffset, layout: layout, label: "stockTrapBody")
        let stockTrapNullVA = try requireVA(forFileOffset: site.getTrapStockNullOffset, layout: layout, label: "stockTrapNull")
        let lookupSurfaceVA = try requireVA(forFileOffset: site.lookupSurfaceOffset, layout: layout, label: "lookupSurface")
        let lockVA = try requireVA(forFileOffset: site.lckMtxLockOffset, layout: layout, label: "lck_mtx_lock")
        let unlockVA = try requireVA(forFileOffset: site.lckMtxUnlockOffset, layout: layout, label: "lck_mtx_unlock")
        let lookupPortVA = try requireVA(forFileOffset: site.lookupPortOffset, layout: layout, label: "iokit_lookup_object_with_port_name")
        let makeSendRightVA = try requireVA(forFileOffset: site.makeSendRightOffset, layout: layout, label: "iokit_make_send_right")
        let safeMetaCastVA = try requireVA(forFileOffset: site.safeMetaCastOffset, layout: layout, label: "safeMetaCast")
        let signalEventImplVA = try requireVA(forFileOffset: site.signalEventImplOffset, layout: layout, label: "signalEventImpl")
        let getSignaledValueVA = try requireVA(forFileOffset: site.getSignaledValueOffset, layout: layout, label: "getSignaledValue")
        let copyoutVA = try requireVA(forFileOffset: site.copyoutOffset, layout: layout, label: "copyout")
        let machPortDeallocVA = try requireVA(forFileOffset: site.machPortDeallocateOffset, layout: layout, label: "mach_port_deallocate")
        let ioLockAllocVA = try requireVA(forFileOffset: site.ioLockAllocOffset, layout: layout, label: "IOLockAlloc")
        let ioLockFreeVA = try requireVA(forFileOffset: site.ioLockFreeOffset, layout: layout, label: "IOLockFree")
        let removeSurfaceVA = try requireVA(forFileOffset: site.removeSurfaceOffset, layout: layout, label: "removeSurface")

        // ---------- BLOCK A (Part 1): Shared helpers ----------
        var a = MiniAssembler(baseVA: caveAVA)

        // releaseObj(x0 = OSObject*)
        let releaseObjVA = a.currentVA
        a.label("releaseObj")
        a.cbz64(rt: 0, label: "rel_ret")
        a.ldr64(rt: 16, rn: 0, byteOffset: 0)
        a.movReg64(rd: 17, rm: 0)
        a.movk64Shift48(rd: 17, imm: Self.vtableAuthPACDisc)
        a.emit(0xDAC1_1A30) // autda x16, x17
        a.emit(0xF842_8E08) // ldr x8, [x16, #0x28]!
        a.movReg64(rd: 17, rm: 16)
        a.movk64Shift48(rd: 17, imm: 0x3A87)
        a.emit(0xD71F_0911) // braa x8, x17
        a.label("rel_ret")
        a.emit(Self.retWord)

        // retainObj(x0 = OSObject*)
        let retainObjVA = a.currentVA
        a.label("retainObj")
        a.cbz64(rt: 0, label: "ret_ret")
        a.ldr64(rt: 16, rn: 0, byteOffset: 0)
        a.movReg64(rd: 17, rm: 0)
        a.movk64Shift48(rd: 17, imm: Self.vtableAuthPACDisc)
        a.emit(0xDAC1_1A30) // autda x16, x17
        a.emit(0xF842_0E08) // ldr x8, [x16, #0x20]!
        a.movReg64(rd: 17, rm: 16)
        a.movk64Shift48(rd: 17, imm: 0x2E4A)
        a.emit(0xD71F_0911) // braa x8, x17
        a.label("ret_ret")
        a.emit(Self.retWord)

        // ensureLock() -> x0 (IOLock* or NULL)
        let ensureLockVA = a.currentVA
        a.label("ensureLock")
        a.adrpAdd(rd: 9, targetVA: dataVA)
        a.ldar64(rt: 0, rn: 9)
        a.cbnz64(rt: 0, label: "el_fast")
        a.emit(Self.pacibsp)
        a.stpPre(rt1: 20, rt2: 19, rn: 31, byteOffset: -0x20)
        a.stp(rt1: 29, rt2: 30, rn: 31, byteOffset: 0x10)
        a.addImm64(rd: 29, rn: 31, imm: 0x10)
        a.movReg64(rd: 19, rm: 9)
        a.bl(toVA: ioLockAllocVA)
        a.cbz64(rt: 0, label: "el_out")
        a.movReg64(rd: 20, rm: 0)
        a.movImm64(rd: 8, imm: 0)
        a.casal64(rs: 8, rt: 20, rn: 19) // if (*gLock == 0) *gLock = x20; x8 = old
        a.cbz64(rt: 8, label: "el_won")
        a.movReg64(rd: 0, rm: 20)
        a.movReg64(rd: 20, rm: 8)
        a.bl(toVA: ioLockFreeVA)
        a.label("el_won")
        a.movReg64(rd: 0, rm: 20)
        a.label("el_out")
        a.ldp(rt1: 29, rt2: 30, rn: 31, byteOffset: 0x10)
        a.ldpPost(rt1: 20, rt2: 19, rn: 31, byteOffset: 0x20)
        a.emit(Self.retabWord)
        a.label("el_fast")
        a.emit(Self.retWord)

        // lookupEventRef(x0=uc, w1=port, x2=&outErr) -> x0 (retained ref or NULL)
        let lookupEventRefVA = a.currentVA
        a.label("lookupEventRef")
        a.emit(Self.pacibsp)
        a.stpPre(rt1: 20, rt2: 19, rn: 31, byteOffset: -0x30)
        a.stp(rt1: 29, rt2: 30, rn: 31, byteOffset: 0x20)
        a.addImm64(rd: 29, rn: 31, imm: 0x20)
        a.movReg64(rd: 19, rm: 2)               // x19 = &outErr
        a.str64(rt: 31, rn: 31, byteOffset: 0x10) // obj = NULL
        a.ldr64(rt: 0, rn: 0, byteOffset: 0xF8)   // uc->fOwningTask
        a.addImm64(rd: 2, rn: 31, imm: 0x10)      // &obj
        a.bl(toVA: lookupPortVA)
        a.cbnz32(rt: 0, label: "ler_fail")
        a.ldr64(rt: 0, rn: 31, byteOffset: 0x10)
        a.cbz64(rt: 0, label: "ler_badarg")
        a.adrpAdd(rd: 8, targetVA: site.eventRefMetaClassSlotVA)
        a.ldr64(rt: 1, rn: 8, byteOffset: 0)
        a.bl(toVA: safeMetaCastVA)
        a.cbnz64(rt: 0, label: "ler_ok")
        a.label("ler_badarg")
        a.movIOReturn(rd: 0, low16: 0x02C2)
        a.label("ler_fail")
        a.str32(rt: 0, rn: 19, byteOffset: 0)
        a.ldr64(rt: 0, rn: 31, byteOffset: 0x10)
        a.bl(toVA: releaseObjVA)
        a.movImm64(rd: 0, imm: 0)
        a.b(label: "ler_epil")
        a.label("ler_ok")
        a.str32(rt: 31, rn: 19, byteOffset: 0)
        a.label("ler_epil")
        a.ldp(rt1: 29, rt2: 30, rn: 31, byteOffset: 0x20)
        a.ldpPost(rt1: 20, rt2: 19, rn: 31, byteOffset: 0x30)
        a.emit(Self.retabWord)

        // releaseList(x0 = OSObject** arr, w1 = count)
        let releaseListVA = a.currentVA
        a.label("releaseList")
        a.cbz32(rt: 1, label: "rl_done")
        a.emit(Self.pacibsp)
        a.stpPre(rt1: 20, rt2: 19, rn: 31, byteOffset: -0x20)
        a.stp(rt1: 29, rt2: 30, rn: 31, byteOffset: 0x10)
        a.addImm64(rd: 29, rn: 31, imm: 0x10)
        a.movReg64(rd: 19, rm: 0)
        a.movReg32(rd: 20, rm: 1)
        a.label("rl_loop")
        a.ldrPost64(rt: 0, rn: 19, imm9: 8)
        a.bl(toVA: releaseObjVA)
        a.subsImm32(rd: 20, rn: 20, imm: 1)
        a.bCond(.ne, label: "rl_loop")
        a.ldp(rt1: 29, rt2: 30, rn: 31, byteOffset: 0x10)
        a.ldpPost(rt1: 20, rt2: 19, rn: 31, byteOffset: 0x20)
        a.emit(Self.retabWord)
        a.label("rl_done")
        a.emit(Self.retWord)

        // pruneUnderLock(x0=nodes, w1=sid(0=any), x2=outArr, w3=maxOut, w4=pruneAll) -> w0(count)
        let pruneUnderLockVA = a.currentVA
        a.label("pruneUnderLock")
        a.emit(Self.pacibsp)
        a.stpPre(rt1: 26, rt2: 25, rn: 31, byteOffset: -0x50)
        a.stp(rt1: 24, rt2: 23, rn: 31, byteOffset: 0x10)
        a.stp(rt1: 22, rt2: 21, rn: 31, byteOffset: 0x20)
        a.stp(rt1: 20, rt2: 19, rn: 31, byteOffset: 0x30)
        a.stp(rt1: 29, rt2: 30, rn: 31, byteOffset: 0x40)
        a.addImm64(rd: 29, rn: 31, imm: 0x40)
        a.movReg64(rd: 19, rm: 0)              // x19 = node cursor
        a.movReg32(rd: 20, rm: 1)              // w20 = surfaceID (0 = wildcard)
        a.movReg64(rd: 21, rm: 2)              // x21 = outArr cursor
        a.movReg32(rd: 22, rm: 3)              // w22 = maxOut
        a.movReg32(rd: 23, rm: 4)              // w23 = pruneAll
        a.movImm32(rd: 24, imm: 0)             // w24 = numPruned
        a.movImm32(rd: 25, imm: UInt16(Self.poolCapacity))
        a.label("pul_loop")
        a.ldr32(rt: 8, rn: 19, byteOffset: 0)
        a.cbz32(rt: 8, label: "pul_next")
        a.cbz32(rt: 20, label: "pul_chk_mode")
        a.cmpReg32(rn: 8, rm: 20)
        a.bCond(.ne, label: "pul_next")
        a.label("pul_chk_mode")
        a.cbnz32(rt: 23, label: "pul_take")
        a.ldr64(rt: 0, rn: 19, byteOffset: 8)  // eventRef
        a.ldr64(rt: 0, rn: 0, byteOffset: 0x10) // eventRef->fEvent
        a.cbz64(rt: 0, label: "pul_take")
        a.bl(toVA: getSignaledValueVA)
        a.ldr64(rt: 8, rn: 19, byteOffset: 0x10) // waitValue
        a.cmpReg64(rn: 0, rm: 8)
        a.bCond(.lo, label: "pul_next")
        a.label("pul_take")
        a.cmpReg32(rn: 24, rm: 22)
        a.bCond(.hs, label: "pul_done")
        a.ldr64(rt: 8, rn: 19, byteOffset: 8)
        a.strPost64(rt: 8, rn: 21, imm9: 8)
        a.addImm32(rd: 24, rn: 24, imm: 1)
        a.str32(rt: 31, rn: 19, byteOffset: 0)
        a.str64(rt: 31, rn: 19, byteOffset: 8)
        a.label("pul_next")
        a.addImm64(rd: 19, rn: 19, imm: Self.nodeByteSize)
        a.subsImm32(rd: 25, rn: 25, imm: 1)
        a.bCond(.ne, label: "pul_loop")
        a.label("pul_done")
        a.cbz32(rt: 24, label: "pul_ret")
        a.adrpAdd(rd: 8, targetVA: activeCountVA)
        a.ldr64(rt: 9, rn: 8, byteOffset: 0)
        a.subReg64(rd: 9, rn: 9, rm: 24)
        a.stlr64(rt: 9, rn: 8)
        a.label("pul_ret")
        a.movReg32(rd: 0, rm: 24)
        a.ldp(rt1: 29, rt2: 30, rn: 31, byteOffset: 0x40)
        a.ldp(rt1: 20, rt2: 19, rn: 31, byteOffset: 0x30)
        a.ldp(rt1: 22, rt2: 21, rn: 31, byteOffset: 0x20)
        a.ldp(rt1: 24, rt2: 23, rn: 31, byteOffset: 0x10)
        a.ldpPost(rt1: 26, rt2: 25, rn: 31, byteOffset: 0x50)
        a.emit(Self.retabWord)

        // ---------- BLOCK B: trap11_append + sel58_query + trap12_prune ----------
        var b = MiniAssembler(baseVA: caveBVA)

        // [trap11_append] (x0=uc, x1=surfaceID, x2=port, x3=value, x4=isWrite) -> kern_return_t
        let trap11VA = b.currentVA
        b.label("trap11_append")
        b.emit(Self.btiC)
        b.emit(Self.pacibsp)
        b.stpPre(rt1: 28, rt2: 27, rn: 31, byteOffset: -0x60)
        b.stp(rt1: 26, rt2: 25, rn: 31, byteOffset: 0x10)
        b.stp(rt1: 24, rt2: 23, rn: 31, byteOffset: 0x20)
        b.stp(rt1: 22, rt2: 21, rn: 31, byteOffset: 0x30)
        b.stp(rt1: 20, rt2: 19, rn: 31, byteOffset: 0x40)
        b.stp(rt1: 29, rt2: 30, rn: 31, byteOffset: 0x50)
        b.addImm64(rd: 29, rn: 31, imm: 0x50)
        b.subImm64(rd: 31, rn: 31, imm: 0x110) // [sp+0x00..0x100)=pruned[32], [sp+0x100]=err
        b.movReg64(rd: 19, rm: 0)              // x19 = uc
        b.movReg32(rd: 20, rm: 1)              // w20 = surfaceID
        b.movReg32(rd: 21, rm: 2)              // w21 = port
        b.movReg64(rd: 22, rm: 3)              // x22 = waitValue
        b.cmpImm64(rn: 4, imm: 0)
        b.cset32(rd: 23, cond: .ne)            // w23 = (isWrite != 0) ? 1 : 0
        b.movIOReturn(rd: 24, low16: 0x02C2)   // w24 = kIOReturnBadArgument
        b.cbz32(rt: 20, label: "a_ret")        // reject surfaceID == 0
        b.movReg64(rd: 0, rm: 19)
        b.movReg32(rd: 1, rm: 20)
        b.bl(toVA: lookupSurfaceVA)
        b.cbz64(rt: 0, label: "a_ret")
        b.movReg64(rd: 25, rm: 0)              // x25 = surface (+1)
        b.movReg64(rd: 0, rm: 19)
        b.movReg32(rd: 1, rm: 21)
        b.addImm64(rd: 2, rn: 31, imm: 0x100)  // &err
        b.bl(toVA: lookupEventRefVA)
        b.cbnz64(rt: 0, label: "a_got_ref")
        b.ldr32(rt: 24, rn: 31, byteOffset: 0x100)
        b.b(label: "a_rel_surface")
        b.label("a_got_ref")
        b.movReg64(rd: 26, rm: 0)              // x26 = eventRef (+1)
        b.ldr64(rt: 0, rn: 26, byteOffset: 0x10) // eventRef->fEvent
        b.cbz64(rt: 0, label: "a_rel_both")    // w24 is still kIOReturnBadArgument
        b.bl(toVA: getSignaledValueVA)
        b.cmpReg64(rn: 0, rm: 22)
        b.bCond(.hs, label: "a_ok")            // already signaled: skip insert, return 0
        b.bl(toVA: ensureLockVA)
        b.cbnz64(rt: 0, label: "a_got_lock")
        b.movIOReturn(rd: 24, low16: 0x02BD)   // kIOReturnNoMemory
        b.b(label: "a_rel_both")
        b.label("a_got_lock")
        b.movReg64(rd: 27, rm: 0)              // x27 = gLock
        b.movImm32(rd: 28, imm: 0)             // w28 = numPruned
        b.bl(toVA: lockVA)

        // Scan gNodes[0..<384] for coalesce match, first free slot (x9), surfaceCount (w10), oldest surface slot (x11).
        b.adrpAdd(rd: 8, targetVA: nodesVA)
        b.movImm64(rd: 9, imm: 0)              // x9 = firstFree
        b.movImm32(rd: 10, imm: 0)             // w10 = surfaceCount
        b.movImm64(rd: 11, imm: 0)             // x11 = firstSurfaceSlot
        b.movImm32(rd: 14, imm: UInt16(Self.poolCapacity))
        b.label("a_scan")
        b.ldr32(rt: 12, rn: 8, byteOffset: 0)
        b.cbnz32(rt: 12, label: "a_used")
        b.cbnz64(rt: 9, label: "a_next")
        b.movReg64(rd: 9, rm: 8)
        b.b(label: "a_next")
        b.label("a_used")
        b.cmpReg32(rn: 12, rm: 20)
        b.bCond(.ne, label: "a_next")
        b.addImm32(rd: 10, rn: 10, imm: 1)
        b.cbnz64(rt: 11, label: "a_chk_coal")
        b.movReg64(rd: 11, rm: 8)
        b.label("a_chk_coal")
        b.ldr64(rt: 13, rn: 8, byteOffset: 8)
        b.cmpReg64(rn: 13, rm: 26)
        b.bCond(.ne, label: "a_next")
        b.ldr32(rt: 13, rn: 8, byteOffset: 4)
        b.cmpReg32(rn: 13, rm: 23)
        b.bCond(.ne, label: "a_next")
        // Coalesce match: waitValue = max(old, x22); leave x26 non-zero so caller releases duplicate ref.
        b.ldr64(rt: 13, rn: 8, byteOffset: 0x10)
        b.cmpReg64(rn: 13, rm: 22)
        b.csel64(rd: 13, rn: 13, rm: 22, cond: .hs)
        b.str64(rt: 13, rn: 8, byteOffset: 0x10)
        b.b(label: "a_inserted")
        b.label("a_next")
        b.addImm64(rd: 8, rn: 8, imm: Self.nodeByteSize)
        b.subsImm32(rd: 14, rn: 14, imm: 1)
        b.bCond(.ne, label: "a_scan")

        // Not coalesced: check if we have a free slot AND surfaceCount < maxPerSurface (32).
        b.cbz64(rt: 9, label: "a_prune_reclaim")
        b.cmpImm32(rn: 10, imm: Self.maxPerSurface)
        b.bCond(.lo, label: "a_store_new")

        // Reclaim signaled entries globally (surfaceID=0 wildcard) into [sp+0x00..0x100).
        b.label("a_prune_reclaim")
        b.movReg64(rd: 19, rm: 11)             // save firstSurfaceSlot (uc no longer needed)
        b.adrpAdd(rd: 0, targetVA: nodesVA)
        b.movImm32(rd: 1, imm: 0)              // wildcard: prune signaled across all surfaces
        b.addImm64(rd: 2, rn: 31, imm: 0)      // sp
        b.movImm32(rd: 3, imm: UInt16(Self.maxPerSurface))
        b.movImm32(rd: 4, imm: 0)              // signaled only
        b.bl(toVA: pruneUnderLockVA)
        b.movReg32(rd: 28, rm: 0)              // w28 = numPruned

        // Re-scan for first free slot (x9) and updated per-surface count (w21) after global prune.
        b.adrpAdd(rd: 8, targetVA: nodesVA)
        b.movImm64(rd: 9, imm: 0)
        b.movImm32(rd: 21, imm: 0)
        b.movImm32(rd: 14, imm: UInt16(Self.poolCapacity))
        b.label("a_rescan")
        b.ldr32(rt: 12, rn: 8, byteOffset: 0)
        b.cbnz32(rt: 12, label: "a_rescan_used")
        b.cbnz64(rt: 9, label: "a_rescan_next")
        b.movReg64(rd: 9, rm: 8)
        b.b(label: "a_rescan_next")
        b.label("a_rescan_used")
        b.cmpReg32(rn: 12, rm: 20)
        b.bCond(.ne, label: "a_rescan_next")
        b.addImm32(rd: 21, rn: 21, imm: 1)
        b.label("a_rescan_next")
        b.addImm64(rd: 8, rn: 8, imm: Self.nodeByteSize)
        b.subsImm32(rd: 14, rn: 14, imm: 1)
        b.bCond(.ne, label: "a_rescan")
        // Use free slot x9 if available AND surface count w21 < maxPerSurface (32); else evict oldest x19.
        b.cbz64(rt: 9, label: "a_try_evict")
        b.cmpImm32(rn: 21, imm: Self.maxPerSurface)
        b.bCond(.lo, label: "a_store_new")
        b.label("a_try_evict")
        b.cbz64(rt: 19, label: "a_no_res")
        b.cmpImm32(rn: 28, imm: Self.maxPerSurface)
        b.bCond(.hs, label: "a_no_res")
        // Evict x19 only if it still belongs to w20 and its fence is already signaled
        // (getSignaledValue() >= waitValue; a null fEvent is reclaimable just like pruneUnderLock).
        b.ldr32(rt: 12, rn: 19, byteOffset: 0)
        b.cmpReg32(rn: 12, rm: 20)
        b.bCond(.ne, label: "a_no_res")
        b.ldr64(rt: 13, rn: 19, byteOffset: 8)
        b.ldr64(rt: 0, rn: 13, byteOffset: 0x10)
        b.cbz64(rt: 0, label: "a_evict_signaled")
        b.bl(toVA: getSignaledValueVA)
        b.ldr64(rt: 12, rn: 19, byteOffset: 0x10)
        b.cmpReg64(rn: 0, rm: 12)
        b.bCond(.lo, label: "a_no_res")
        b.label("a_evict_signaled")
        // Push x19's eventRef onto pruned list and reuse slot x19 for the new transaction.
        b.ldr64(rt: 13, rn: 19, byteOffset: 8)
        b.lsl64(rd: 12, rn: 28, shift: 3)
        b.addExtSp64(rd: 12, rm: 12)
        b.str64(rt: 13, rn: 12, byteOffset: 0)
        b.addImm32(rd: 28, rn: 28, imm: 1)
        b.movReg64(rd: 9, rm: 19)
        b.b(label: "a_store_new")

        b.label("a_no_res")
        b.movReg64(rd: 0, rm: 27)
        b.bl(toVA: unlockVA)
        b.addImm64(rd: 0, rn: 31, imm: 0)
        b.movReg32(rd: 1, rm: 28)
        b.bl(toVA: releaseListVA)
        b.movIOReturn(rd: 24, low16: 0x02BE)   // kIOReturnNoResources
        b.b(label: "a_rel_both")

        b.label("a_store_new")
        b.ldr32(rt: 12, rn: 9, byteOffset: 0)      // 0 = free slot, != 0 = evicted slot (count unchanged)
        b.cbnz32(rt: 12, label: "a_store_fields")
        b.adrpAdd(rd: 12, targetVA: activeCountVA)
        b.ldr64(rt: 13, rn: 12, byteOffset: 0)
        b.addImm64(rd: 13, rn: 13, imm: 1)
        b.stlr64(rt: 13, rn: 12)
        b.label("a_store_fields")
        b.str32(rt: 20, rn: 9, byteOffset: 0)
        b.str32(rt: 23, rn: 9, byteOffset: 4)
        b.str64(rt: 26, rn: 9, byteOffset: 8)
        b.str64(rt: 22, rn: 9, byteOffset: 0x10)
        b.movImm64(rd: 26, imm: 0)             // ownership transferred to pool slot

        b.label("a_inserted")
        b.movReg64(rd: 0, rm: 27)
        b.bl(toVA: unlockVA)
        b.addImm64(rd: 0, rn: 31, imm: 0)
        b.movReg32(rd: 1, rm: 28)
        b.bl(toVA: releaseListVA)

        // Matching 24B156 0x2bf9078..0x2bf90b4: on write transaction, bump [shared+0xc] and set [surface+fFlags] |= 0xc.
        b.cbz32(rt: 23, label: "a_ok")
        b.ldr64(rt: 0, rn: 25, byteOffset: 0x50) // surface->fLock
        b.cbz64(rt: 0, label: "a_ok")
        b.bl(toVA: lockVA)
        b.ldr64(rt: 16, rn: 25, byteOffset: 0x178) // surface->fShared (PAC 0xa39b)
        b.cbz64(rt: 16, label: "a_unlock_surf")
        b.addImm64(rd: 17, rn: 25, imm: 0x178)
        b.movk64Shift48(rd: 17, imm: Self.sharedSurfacePACDisc)
        b.emit(0xDAC1_1A30)                    // autda x16, x17
        b.movReg64(rd: 17, rm: 16)
        b.emit(0xDAC1_47F1)                    // xpacd x17
        b.cmpReg64(rn: 16, rm: 17)
        b.bCond(.eq, label: "a_pac_ok")
        b.emit(0xD438_8E40)                    // brk #0xc472
        b.label("a_pac_ok")
        b.ldr32(rt: 8, rn: 16, byteOffset: 0x0C)
        b.addImm32(rd: 8, rn: 8, imm: 1)
        b.str32(rt: 8, rn: 16, byteOffset: 0x0C)
        b.ldr32(rt: 8, rn: 25, byteOffset: site.surfaceFlagsOffset)
        b.emit(Self.orrW8W8_C)                 // orr w8, w8, #0xc
        b.str32(rt: 8, rn: 25, byteOffset: site.surfaceFlagsOffset)
        b.label("a_unlock_surf")
        b.ldr64(rt: 0, rn: 25, byteOffset: 0x50)
        b.bl(toVA: unlockVA)

        b.label("a_ok")
        b.movImm32(rd: 24, imm: 0)
        b.label("a_rel_both")
        b.movReg64(rd: 0, rm: 26)
        b.bl(toVA: releaseObjVA)
        b.label("a_rel_surface")
        b.movReg64(rd: 0, rm: 25)
        b.bl(toVA: releaseObjVA)
        b.label("a_ret")
        b.movReg32(rd: 0, rm: 24)
        b.addImm64(rd: 31, rn: 31, imm: 0x110)
        b.ldp(rt1: 29, rt2: 30, rn: 31, byteOffset: 0x50)
        b.ldp(rt1: 20, rt2: 19, rn: 31, byteOffset: 0x40)
        b.ldp(rt1: 22, rt2: 21, rn: 31, byteOffset: 0x30)
        b.ldp(rt1: 24, rt2: 23, rn: 31, byteOffset: 0x20)
        b.ldp(rt1: 26, rt2: 25, rn: 31, byteOffset: 0x10)
        b.ldpPost(rt1: 28, rt2: 27, rn: 31, byteOffset: 0x60)
        b.emit(Self.retabWord)

        // [sel58_query] (x0=uc, x1=scalarIn[5], x2=scalarOut[3]) -> kern_return_t
        let sel58VA = b.currentVA
        b.label("sel58_query")
        b.emit(Self.pacibsp)
        b.stpPre(rt1: 28, rt2: 27, rn: 31, byteOffset: -0x60)
        b.stp(rt1: 26, rt2: 25, rn: 31, byteOffset: 0x10)
        b.stp(rt1: 24, rt2: 23, rn: 31, byteOffset: 0x20)
        b.stp(rt1: 22, rt2: 21, rn: 31, byteOffset: 0x30)
        b.stp(rt1: 20, rt2: 19, rn: 31, byteOffset: 0x40)
        b.stp(rt1: 29, rt2: 30, rn: 31, byteOffset: 0x50)
        b.addImm64(rd: 29, rn: 31, imm: 0x50)
        // [sp+0x000..0x300) = captured[32] (768B), [sp+0x300..0x400) = pruned[32] (256B),
        // [sp+0x400]=tmpPort(4), [sp+0x408]=userBuf(8), [sp+0x410]=scalarOut(8),
        // [sp+0x418]=excludeFlags(4), [sp+0x41c]=pruneFlag(4).
        b.subImm64(rd: 31, rn: 31, imm: 0x420)
        b.movReg64(rd: 19, rm: 0)              // x19 = uc
        b.ldr32(rt: 20, rn: 1, byteOffset: 0)  // w20 = surfaceID
        b.ldr64(rt: 8, rn: 1, byteOffset: 8)   // userBuf
        b.str64(rt: 8, rn: 31, byteOffset: 0x408)
        b.ldr64(rt: 21, rn: 1, byteOffset: 0x10) // maxCount
        b.movImm64(rd: 9, imm: UInt16(Self.maxPerSurface))
        b.cmpReg64(rn: 21, rm: 9)
        b.csel64(rd: 21, rn: 21, rm: 9, cond: .lo) // cap = min(maxCount, 32)
        b.cmpImm64(rn: 8, imm: 0)
        b.csel64(rd: 21, rn: 21, rm: 31, cond: .ne) // if userBuf == NULL, cap = 0 (no leaked send rights)
        b.ldr32(rt: 8, rn: 1, byteOffset: 0x18) // excludeFlags
        b.str32(rt: 8, rn: 31, byteOffset: 0x418)
        b.ldr64(rt: 8, rn: 1, byteOffset: 0x20) // prune
        b.cmpImm64(rn: 8, imm: 0)
        b.cset32(rd: 8, cond: .ne)
        b.str32(rt: 8, rn: 31, byteOffset: 0x41C)
        b.str64(rt: 2, rn: 31, byteOffset: 0x410) // scalarOut

        b.movReg64(rd: 0, rm: 19)
        b.movReg32(rd: 1, rm: 20)
        b.bl(toVA: lookupSurfaceVA)
        b.cbnz64(rt: 0, label: "q_got_surf")
        b.movIOReturn(rd: 0, low16: 0x02C2)
        b.b(label: "q_epilogue")
        b.label("q_got_surf")
        b.movReg64(rd: 22, rm: 0)              // x22 = surface (+1)
        b.movImm32(rd: 24, imm: 0)             // totalAll = 0
        b.movImm32(rd: 25, imm: 0)             // totalMatching = 0
        b.movImm32(rd: 26, imm: 0)             // numWritten = 0

        b.adrpAdd(rd: 8, targetVA: dataVA)
        b.ldar64(rt: 23, rn: 8)                // x23 = gLock
        b.cbz64(rt: 23, label: "q_write_out")  // table never initialized -> empty (0, 0, 0)

        b.movReg64(rd: 0, rm: 23)
        b.bl(toVA: lockVA)
        b.adrpAdd(rd: 27, targetVA: nodesVA)
        b.movImm32(rd: 28, imm: UInt16(Self.poolCapacity))
        b.label("q_loop")
        b.ldr32(rt: 8, rn: 27, byteOffset: 0)
        b.cmpReg32(rn: 8, rm: 20)
        b.bCond(.ne, label: "q_next")
        b.addImm32(rd: 24, rn: 24, imm: 1)     // totalAll++
        b.ldr32(rt: 9, rn: 31, byteOffset: 0x418) // excludeFlags
        b.ldr32(rt: 10, rn: 27, byteOffset: 4)    // isWrite
        b.cbnz32(rt: 10, label: "q_chk_write")
        b.tbnz32(rt: 9, bit: 0, label: "q_next")  // read excluded when bit 0 set
        b.b(label: "q_matched")
        b.label("q_chk_write")
        b.tbnz32(rt: 9, bit: 1, label: "q_next")  // write excluded when bit 1 set
        b.label("q_matched")
        b.addImm32(rd: 25, rn: 25, imm: 1)     // totalMatching++
        b.cmpReg32(rn: 26, rm: 21)
        b.bCond(.hs, label: "q_next")          // numWritten >= cap
        b.ldr64(rt: 0, rn: 27, byteOffset: 8)  // eventRef
        b.bl(toVA: retainObjVA)                // atomic refcount++ safe under IOLock
        // dst = sp + numWritten * 24
        b.addShifted64(rd: 8, rn: 26, rm: 26, lsl: 1) // w26 * 3
        b.lsl64(rd: 8, rn: 8, shift: 3)               // * 8 = * 24
        b.addExtSp64(rd: 8, rm: 8)
        b.ldr64(rt: 9, rn: 27, byteOffset: 8)  // eventRef
        b.ldr64(rt: 10, rn: 27, byteOffset: 0x10) // waitValue
        b.ldr32(rt: 11, rn: 27, byteOffset: 4) // isWrite (0 or 1; zero-extended to x11)
        b.stp(rt1: 9, rt2: 10, rn: 8, byteOffset: 0)
        b.str64(rt: 11, rn: 8, byteOffset: 0x10)
        b.addImm32(rd: 26, rn: 26, imm: 1)     // numWritten++
        b.label("q_next")
        b.addImm64(rd: 27, rn: 27, imm: Self.nodeByteSize)
        b.subsImm32(rd: 28, rn: 28, imm: 1)
        b.bCond(.ne, label: "q_loop")

        // Optional prune while still holding gLock (collecting refs into [sp+0x300..0x400)).
        b.movImm32(rd: 28, imm: 0)
        b.ldr32(rt: 8, rn: 31, byteOffset: 0x41C)
        b.cbz32(rt: 8, label: "q_unlock")
        b.adrpAdd(rd: 0, targetVA: nodesVA)
        b.movReg32(rd: 1, rm: 20)
        b.addImm64(rd: 2, rn: 31, imm: 0x300)
        b.movImm32(rd: 3, imm: UInt16(Self.maxPerSurface))
        b.movImm32(rd: 4, imm: 0)
        b.bl(toVA: pruneUnderLockVA)
        b.movReg32(rd: 28, rm: 0)
        b.label("q_unlock")
        b.movReg64(rd: 0, rm: 23)
        b.bl(toVA: unlockVA)

        // OUTSIDE LOCK: release pruned refs, create Mach send rights, release captured refs, copyout.
        b.addImm64(rd: 0, rn: 31, imm: 0x300)
        b.movReg32(rd: 1, rm: 28)
        b.bl(toVA: releaseListVA)

        b.cbz32(rt: 26, label: "q_write_out")
        b.addImm64(rd: 27, rn: 31, imm: 0)     // cursor = sp
        b.movReg32(rd: 28, rm: 26)             // remaining = numWritten
        b.label("q_ser_loop")
        b.ldr64(rt: 21, rn: 27, byteOffset: 0) // eventRef
        b.str32(rt: 31, rn: 31, byteOffset: 0x400) // tmpPort = 0
        b.ldr64(rt: 0, rn: 19, byteOffset: 0xF8)   // uc->fOwningTask
        b.movReg64(rd: 1, rm: 21)
        b.addImm64(rd: 2, rn: 31, imm: 0x400)
        b.bl(toVA: makeSendRightVA)
        b.ldr32(rt: 8, rn: 31, byteOffset: 0x400)
        b.cmpImm32(rn: 0, imm: 0)
        b.csel32(rd: 8, rn: 8, rm: 31, cond: .eq) // port = (err == 0) ? tmpPort : 0 (zero-extended in x8)
        b.str64(rt: 8, rn: 27, byteOffset: 0)     // +0x00=port, +0x04=0 (+0x08=waitValue, +0x10=isWrite already set)
        b.movReg64(rd: 0, rm: 21)
        b.bl(toVA: releaseObjVA)
        b.addImm64(rd: 27, rn: 27, imm: Self.nodeByteSize)
        b.subsImm32(rd: 28, rn: 28, imm: 1)
        b.bCond(.ne, label: "q_ser_loop")

        // copyout(sp, userBuf, numWritten * 24); numWritten <= 32 so byteLen <= 768 (overflow impossible).
        b.ldr64(rt: 1, rn: 31, byteOffset: 0x408)
        b.cbz64(rt: 1, label: "q_write_out")
        b.addImm64(rd: 0, rn: 31, imm: 0)
        b.addShifted64(rd: 2, rn: 26, rm: 26, lsl: 1)
        b.lsl64(rd: 2, rn: 2, shift: 3)
        b.bl(toVA: copyoutVA)
        b.cbz32(rt: 0, label: "q_write_out")

        // copyout failed: deallocate minted send rights in uc->fOwningTask->itk_space,
        // zero scalarOut[0], and return kIOReturnVMError (0xe00002c0).
        b.ldr64(rt: 20, rn: 19, byteOffset: 0xF8) // uc->fOwningTask
        b.cbz64(rt: 20, label: "q_copyout_fail")
        b.ldr64(rt: 16, rn: 20, byteOffset: site.taskItkSpaceOffset)
        b.cbz64(rt: 16, label: "q_copyout_fail")
        b.addImm64(rd: 17, rn: 20, imm: site.taskItkSpaceOffset)
        b.movk64Shift48(rd: 17, imm: site.taskItkSpacePACDisc)
        b.emit(0xDAC1_1A30) // autda x16, x17
        b.movReg64(rd: 17, rm: 16)
        b.emit(0xDAC1_47F1) // xpacd x17
        b.cmpReg64(rn: 16, rm: 17)
        b.bCond(.eq, label: "q_space_ok")
        b.emit(0xD438_8E40) // brk #0xc472
        b.label("q_space_ok")
        b.movReg64(rd: 20, rm: 16) // authenticated ipc_space_t
        b.addImm64(rd: 27, rn: 31, imm: 0)
        b.movReg32(rd: 28, rm: 26)
        b.label("q_dealloc_loop")
        b.ldr32(rt: 1, rn: 27, byteOffset: 0)
        b.cbz32(rt: 1, label: "q_dealloc_next")
        b.movReg64(rd: 0, rm: 20)
        b.bl(toVA: machPortDeallocVA)
        b.label("q_dealloc_next")
        b.addImm64(rd: 27, rn: 27, imm: Self.nodeByteSize)
        b.subsImm32(rd: 28, rn: 28, imm: 1)
        b.bCond(.ne, label: "q_dealloc_loop")
        b.label("q_copyout_fail")
        b.movImm32(rd: 26, imm: 0)
        b.movIOReturn(rd: 23, low16: 0x02C0) // kIOReturnVMError
        b.b(label: "q_write_out_status")

        b.label("q_write_out")
        b.movImm32(rd: 23, imm: 0)
        b.label("q_write_out_status")
        b.ldr64(rt: 8, rn: 31, byteOffset: 0x410) // scalarOut
        b.stp(rt1: 26, rt2: 24, rn: 8, byteOffset: 0) // scalarOut[0]=numWritten, scalarOut[1]=totalAll
        b.str64(rt: 25, rn: 8, byteOffset: 0x10)      // scalarOut[2]=totalMatching
        b.movReg64(rd: 0, rm: 22)
        b.bl(toVA: releaseObjVA)
        b.movReg32(rd: 0, rm: 23)
        b.label("q_epilogue")
        b.addImm64(rd: 31, rn: 31, imm: 0x420)
        b.ldp(rt1: 29, rt2: 30, rn: 31, byteOffset: 0x50)
        b.ldp(rt1: 20, rt2: 19, rn: 31, byteOffset: 0x40)
        b.ldp(rt1: 22, rt2: 21, rn: 31, byteOffset: 0x30)
        b.ldp(rt1: 24, rt2: 23, rn: 31, byteOffset: 0x20)
        b.ldp(rt1: 26, rt2: 25, rn: 31, byteOffset: 0x10)
        b.ldpPost(rt1: 28, rt2: 27, rn: 31, byteOffset: 0x60)
        b.emit(Self.retabWord)

        // [trap12_prune] (x0=uc, x1=surfaceID) -> kern_return_t
        let trap12VA = b.currentVA
        b.label("trap12_prune")
        b.emit(Self.btiC)
        b.emit(Self.pacibsp)
        b.stpPre(rt1: 22, rt2: 21, rn: 31, byteOffset: -0x30)
        b.stp(rt1: 20, rt2: 19, rn: 31, byteOffset: 0x10)
        b.stp(rt1: 29, rt2: 30, rn: 31, byteOffset: 0x20)
        b.addImm64(rd: 29, rn: 31, imm: 0x20)
        b.subImm64(rd: 31, rn: 31, imm: 0x100) // pruned[32]
        b.movReg32(rd: 20, rm: 1)              // surfaceID
        b.bl(toVA: lookupSurfaceVA)
        b.cbnz64(rt: 0, label: "t12_got_surf")
        b.movIOReturn(rd: 0, low16: 0x02C2)
        b.b(label: "t12_epil")
        b.label("t12_got_surf")
        b.movReg64(rd: 19, rm: 0)              // surface (+1)
        b.adrpAdd(rd: 8, targetVA: dataVA)
        b.ldar64(rt: 21, rn: 8)                // gLock
        b.cbz64(rt: 21, label: "t12_done")
        b.movReg64(rd: 0, rm: 21)
        b.bl(toVA: lockVA)
        b.adrpAdd(rd: 0, targetVA: nodesVA)
        b.movReg32(rd: 1, rm: 20)
        b.addImm64(rd: 2, rn: 31, imm: 0)
        b.movImm32(rd: 3, imm: UInt16(Self.maxPerSurface))
        b.movImm32(rd: 4, imm: 0)              // signaled only
        b.bl(toVA: pruneUnderLockVA)
        b.movReg32(rd: 22, rm: 0)
        b.movReg64(rd: 0, rm: 21)
        b.bl(toVA: unlockVA)
        b.addImm64(rd: 0, rn: 31, imm: 0)
        b.movReg32(rd: 1, rm: 22)
        b.bl(toVA: releaseListVA)
        b.label("t12_done")
        b.movReg64(rd: 0, rm: 19)
        b.bl(toVA: releaseObjVA)
        b.movImm32(rd: 0, imm: 0)
        b.label("t12_epil")
        b.addImm64(rd: 31, rn: 31, imm: 0x100)
        b.ldp(rt1: 29, rt2: 30, rn: 31, byteOffset: 0x20)
        b.ldp(rt1: 20, rt2: 19, rn: 31, byteOffset: 0x10)
        b.ldpPost(rt1: 22, rt2: 21, rn: 31, byteOffset: 0x30)
        b.emit(Self.retabWord)

        let blockBWords = try b.finalize()

        // ---------- BLOCK A (Part 2): externalMethodShim + getTrapShim + freeCleanupShim + trap10_signal ----------
        let externalMethodEntryWord = a.wordCount
        guard externalMethodEntryWord == Self.blockAExternalMethodWordOffset else {
            throw PatchfinderError.invalidFixture(
                "externalMethodShim word offset drift: \(externalMethodEntryWord) != \(Self.blockAExternalMethodWordOffset)"
            )
        }
        a.label("externalMethodShim")
        a.subImm32(rd: 8, rn: 1, imm: 0x39)
        a.cmpImm32(rn: 8, imm: 2)
        a.bCond(.ls, label: "ext_new")
        a.bExternal(toVA: superExtVA)
        a.label("ext_new")
        // Reject any structure inputs/outputs or descriptors (bi == 0 && bo == 0 for sel 57..59).
        a.ldr32(rt: 9, rn: 2, byteOffset: 0x38)
        a.ldr64(rt: 10, rn: 2, byteOffset: 0x40)
        a.orrReg64(rd: 9, rn: 9, rm: 10)
        a.ldr32(rt: 10, rn: 2, byteOffset: 0x60)
        a.ldr64(rt: 11, rn: 2, byteOffset: 0x68)
        a.orrReg64(rd: 10, rn: 10, rm: 11)
        a.orrReg64(rd: 9, rn: 9, rm: 10)
        a.cbnz64(rt: 9, label: "ext_badarg")
        // Load scalarInputCount (w9), scalarOutputCount (w10), scalarInput (x11).
        a.ldr32(rt: 9, rn: 2, byteOffset: 0x28)
        a.ldr32(rt: 10, rn: 2, byteOffset: 0x50)
        a.ldr64(rt: 11, rn: 2, byteOffset: 0x20)
        a.cbz64(rt: 11, label: "ext_badarg")
        a.cbnz32(rt: 8, label: "ext_chk58")
        // sel[57]: si=4, so=0 -> tail-call trap11_append(uc, s[0], s[1], s[2], s[3])
        a.cmpImm32(rn: 9, imm: 4)
        a.bCond(.ne, label: "ext_badarg")
        a.cbnz32(rt: 10, label: "ext_badarg")
        a.ldr32(rt: 1, rn: 11, byteOffset: 0)
        a.ldr32(rt: 2, rn: 11, byteOffset: 8)
        a.ldp(rt1: 3, rt2: 4, rn: 11, byteOffset: 0x10)
        guard a.wordCount - externalMethodEntryWord == Self.externalMethodAppendBranchWordDelta else {
            throw PatchfinderError.invalidFixture(
                "externalMethod append branch delta drift: \(a.wordCount - externalMethodEntryWord) != \(Self.externalMethodAppendBranchWordDelta)"
            )
        }
        a.bExternal(toVA: trap11VA)
        a.label("ext_chk58")
        a.cmpImm32(rn: 8, imm: 1)
        a.bCond(.ne, label: "ext_59")
        // sel[58]: si=5, so=3 -> tail-call sel58_query(uc, scalarInput, scalarOutput)
        a.cmpImm32(rn: 9, imm: 5)
        a.bCond(.ne, label: "ext_badarg")
        a.cmpImm32(rn: 10, imm: 3)
        a.bCond(.ne, label: "ext_badarg")
        a.ldr64(rt: 2, rn: 2, byteOffset: 0x48)
        a.cbz64(rt: 2, label: "ext_badarg")
        a.movReg64(rd: 1, rm: 11)
        a.bExternal(toVA: sel58VA)
        a.label("ext_59")
        // sel[59]: si=1, so=0 -> tail-call trap12_prune(uc, s[0])
        a.cmpImm32(rn: 9, imm: 1)
        a.bCond(.ne, label: "ext_badarg")
        a.cbnz32(rt: 10, label: "ext_badarg")
        a.ldr32(rt: 1, rn: 11, byteOffset: 0)
        a.bExternal(toVA: trap12VA)
        a.label("ext_badarg")
        a.movIOReturn(rd: 0, low16: 0x02C2)
        a.emit(Self.retWord)

        // getTrapShim (replaces `cmp w2, #9` at getTargetAndTrapForIndex+4)
        let getTrapEntryWord = a.wordCount
        a.label("getTrapShim")
        a.cmpImm32(rn: 2, imm: 9)
        a.bCond(.hi, label: "gt_chk_new")
        a.bExternal(toVA: stockTrapBodyVA)
        a.label("gt_chk_new")
        a.subImm32(rd: 8, rn: 2, imm: 10)
        a.cmpImm32(rn: 8, imm: 2)
        a.bCond(.ls, label: "gt_new")
        a.bExternal(toVA: stockTrapNullVA)
        a.label("gt_new")
        a.str64(rt: 0, rn: 1, byteOffset: 0)    // *targetOut = uc
        a.adrpAdd(rd: 9, targetVA: trapsVA)
        a.addShifted64(rd: 10, rn: 8, rm: 8, lsl: 1) // w8 * 3
        a.addShifted64(rd: 0, rn: 9, rm: 10, lsl: 3) // x0 = &gTraps[w8]
        a.addImm64(rd: 9, rn: 0, imm: 8)
        a.ldar64(rt: 11, rn: 9)
        a.cbnz64(rt: 11, label: "gt_done")
        // Lazily sign trap handler with PACIA #0x705d (deterministic & wait-free).
        a.adr(rd: 16, label: "trap10_signal")
        a.cbz32(rt: 8, label: "gt_sign")
        a.adrExternal(rd: 16, targetVA: trap11VA)
        a.cmpImm32(rn: 8, imm: 1)
        a.bCond(.eq, label: "gt_sign")
        a.adrExternal(rd: 16, targetVA: trap12VA)
        a.label("gt_sign")
        a.movImm32(rd: 17, imm: Self.trapActionPACDiv)
        a.emit(0xDAC1_0230) // pacia x16, x17
        a.stlr64(rt: 16, rn: 9)
        a.label("gt_done")
        a.emit(Self.retWord)

        // freeCleanupShim (replaces `bl removeSurface` inside IOSurface::free)
        let freeCleanupEntryWord = a.wordCount
        guard freeCleanupEntryWord == Self.blockAFreeCleanupWordOffset else {
            throw PatchfinderError.invalidFixture(
                "freeCleanupShim word offset drift: \(freeCleanupEntryWord) != \(Self.blockAFreeCleanupWordOffset)"
            )
        }
        a.label("freeCleanupShim")
        a.adrpAdd(rd: 8, targetVA: activeCountVA)
        a.ldar64(rt: 9, rn: 8)
        a.cbnz64(rt: 9, label: "fc_has_entries")
        a.label("fc_fast")
        a.bExternal(toVA: removeSurfaceVA) // +0x10: recovered by locateSurfaceFreeSite
        a.label("fc_has_entries")
        a.subImm64(rd: 8, rn: 8, imm: 8)   // &gLock (dataVA)
        a.ldar64(rt: 9, rn: 8)
        a.cbz64(rt: 9, label: "fc_fast")
        a.emit(Self.pacibsp)
        a.stpPre(rt1: 24, rt2: 23, rn: 31, byteOffset: -0x40)
        a.stp(rt1: 22, rt2: 21, rn: 31, byteOffset: 0x10)
        a.stp(rt1: 20, rt2: 19, rn: 31, byteOffset: 0x20)
        a.stp(rt1: 29, rt2: 30, rn: 31, byteOffset: 0x30)
        a.addImm64(rd: 29, rn: 31, imm: 0x30)
        a.subImm64(rd: 31, rn: 31, imm: 0x100) // pruned[32]
        a.movReg64(rd: 19, rm: 0)              // root
        a.movReg64(rd: 20, rm: 1)              // surface
        a.movReg32(rd: 21, rm: 2)              // surfaceID
        a.movReg64(rd: 22, rm: 9)              // gLock
        a.label("fc_loop")
        a.movReg64(rd: 0, rm: 22)
        a.bl(toVA: lockVA)
        a.adrpAdd(rd: 0, targetVA: nodesVA)
        a.movReg32(rd: 1, rm: 21)
        a.addImm64(rd: 2, rn: 31, imm: 0)
        a.movImm32(rd: 3, imm: UInt16(Self.maxPerSurface))
        a.movImm32(rd: 4, imm: 1)              // pruneAll = 1
        a.bl(toVA: pruneUnderLockVA)
        a.movReg32(rd: 23, rm: 0)
        a.movReg64(rd: 0, rm: 22)
        a.bl(toVA: unlockVA)
        a.cbz32(rt: 23, label: "fc_done")
        a.addImm64(rd: 0, rn: 31, imm: 0)
        a.movReg32(rd: 1, rm: 23)
        a.bl(toVA: releaseListVA)
        a.cmpImm32(rn: 23, imm: Self.maxPerSurface)
        a.bCond(.eq, label: "fc_loop")
        a.label("fc_done")
        a.movReg64(rd: 0, rm: 19)
        a.movReg64(rd: 1, rm: 20)
        a.movReg32(rd: 2, rm: 21)
        a.bl(toVA: removeSurfaceVA)
        a.addImm64(rd: 31, rn: 31, imm: 0x100)
        a.ldp(rt1: 29, rt2: 30, rn: 31, byteOffset: 0x30)
        a.ldp(rt1: 20, rt2: 19, rn: 31, byteOffset: 0x20)
        a.ldp(rt1: 22, rt2: 21, rn: 31, byteOffset: 0x10)
        a.ldpPost(rt1: 24, rt2: 23, rn: 31, byteOffset: 0x40)
        a.emit(Self.retabWord)

        // trap10_signal(x0=uc, x1=surfaceID, x2=mode, x3=port, x4=value) -> kern_return_t
        a.label("trap10_signal")
        a.emit(Self.btiC)
        a.emit(Self.pacibsp)
        a.stpPre(rt1: 24, rt2: 23, rn: 31, byteOffset: -0x50)
        a.stp(rt1: 22, rt2: 21, rn: 31, byteOffset: 0x10)
        a.stp(rt1: 20, rt2: 19, rn: 31, byteOffset: 0x20)
        a.stp(rt1: 29, rt2: 30, rn: 31, byteOffset: 0x30)
        a.addImm64(rd: 29, rn: 31, imm: 0x30)
        // [sp+0x40] = outErr (4B)
        a.movReg64(rd: 19, rm: 0)              // uc
        a.movReg32(rd: 20, rm: 1)              // surfaceID
        a.movReg64(rd: 21, rm: 2)              // mode
        a.movReg32(rd: 22, rm: 3)              // port
        a.movReg64(rd: 23, rm: 4)              // value
        a.movIOReturn(rd: 24, low16: 0x02C2)   // kIOReturnBadArgument
        a.movReg64(rd: 0, rm: 19)
        a.movReg32(rd: 1, rm: 20)
        a.bl(toVA: lookupSurfaceVA)
        a.cbz64(rt: 0, label: "t10_ret")
        a.movReg64(rd: 20, rm: 0)              // surface (+1)
        a.movReg64(rd: 0, rm: 19)
        a.movReg32(rd: 1, rm: 22)
        a.addImm64(rd: 2, rn: 31, imm: 0x40)   // &err
        a.bl(toVA: lookupEventRefVA)
        a.cbnz64(rt: 0, label: "t10_got_ref")
        a.ldr32(rt: 24, rn: 31, byteOffset: 0x40)
        a.b(label: "t10_rel_surf")
        a.label("t10_got_ref")
        a.movReg64(rd: 22, rm: 0)              // eventRef (+1)
        a.cbz64(rt: 21, label: "t10_mode_ok")
        a.cmpImm64(rn: 21, imm: 2)
        a.bCond(.eq, label: "t10_mode_ok")
        a.movIOReturn(rd: 24, low16: 0x02C7)   // kIOReturnUnsupported
        a.b(label: "t10_rel_both")
        a.label("t10_mode_ok")
        a.ldr64(rt: 0, rn: 22, byteOffset: 0x10) // eventRef->fEvent
        a.cbz64(rt: 0, label: "t10_rel_both")  // w24 = kIOReturnBadArgument
        a.movReg64(rd: 1, rm: 23)              // value
        a.movImm32(rd: 2, imm: 1)              // flag = 1 (matches 24B156 0x2be4d14)
        a.bl(toVA: signalEventImplVA)
        a.movImm32(rd: 24, imm: 0)
        a.label("t10_rel_both")
        a.movReg64(rd: 0, rm: 22)
        a.bl(toVA: releaseObjVA)
        a.label("t10_rel_surf")
        a.movReg64(rd: 0, rm: 20)
        a.bl(toVA: releaseObjVA)
        a.label("t10_ret")
        a.movReg32(rd: 0, rm: 24)
        a.ldp(rt1: 29, rt2: 30, rn: 31, byteOffset: 0x30)
        a.ldp(rt1: 20, rt2: 19, rn: 31, byteOffset: 0x20)
        a.ldp(rt1: 22, rt2: 21, rn: 31, byteOffset: 0x10)
        a.ldpPost(rt1: 24, rt2: 23, rn: 31, byteOffset: 0x50)
        a.emit(Self.retabWord)

        let blockAWords = try a.finalize()
        return BuiltShims(
            blockA: blockAWords,
            blockB: blockBWords,
            externalMethodEntryWord: externalMethodEntryWord,
            getTrapEntryWord: getTrapEntryWord,
            freeCleanupEntryWord: freeCleanupEntryWord
        )
    }

    // MARK: - Minimal Symbolic ARM64 Assembler

    private struct MiniAssembler {
        enum Cond: UInt32 {
            case eq = 0x0, ne = 0x1, hs = 0x2, lo = 0x3
            case hi = 0x8, ls = 0x9
        }

        private enum FixupKind {
            case b(String)
            case bCond(Cond, String)
            case cbz(rt: UInt32, is64: Bool, nonZero: Bool, label: String)
            case tbnz32(rt: UInt32, bit: UInt32, label: String)
            case adr(rd: UInt32, label: String)
            case externalBranch(link: Bool, targetVA: UInt64)
            case externalADR(rd: UInt32, targetVA: UInt64)
            case adrpAdd(rd: UInt32, targetVA: UInt64)
        }

        let baseVA: UInt64
        private var words: [UInt32] = []
        private var labels: [String: Int] = [:]
        private var fixups: [(index: Int, kind: FixupKind)] = []

        init(baseVA: UInt64) {
            self.baseVA = baseVA
        }

        var wordCount: Int { words.count }
        var currentVA: UInt64 { baseVA + UInt64(words.count * 4) }

        mutating func label(_ name: String) {
            precondition(labels[name] == nil, "Duplicate label \(name)")
            labels[name] = words.count
        }

        mutating func emit(_ word: UInt32) {
            words.append(word)
        }

        mutating func b(label: String) {
            fixups.append((words.count, .b(label)))
            words.append(0)
        }

        mutating func bCond(_ cond: Cond, label: String) {
            fixups.append((words.count, .bCond(cond, label)))
            words.append(0)
        }

        mutating func cbz32(rt: UInt32, label: String) {
            fixups.append((words.count, .cbz(rt: rt, is64: false, nonZero: false, label: label)))
            words.append(0)
        }

        mutating func cbnz32(rt: UInt32, label: String) {
            fixups.append((words.count, .cbz(rt: rt, is64: false, nonZero: true, label: label)))
            words.append(0)
        }

        mutating func cbz64(rt: UInt32, label: String) {
            fixups.append((words.count, .cbz(rt: rt, is64: true, nonZero: false, label: label)))
            words.append(0)
        }

        mutating func cbnz64(rt: UInt32, label: String) {
            fixups.append((words.count, .cbz(rt: rt, is64: true, nonZero: true, label: label)))
            words.append(0)
        }

        mutating func tbnz32(rt: UInt32, bit: UInt32, label: String) {
            precondition(bit < 32)
            fixups.append((words.count, .tbnz32(rt: rt, bit: bit, label: label)))
            words.append(0)
        }

        mutating func adr(rd: UInt32, label: String) {
            fixups.append((words.count, .adr(rd: rd, label: label)))
            words.append(0)
        }

        mutating func adrExternal(rd: UInt32, targetVA: UInt64) {
            fixups.append((words.count, .externalADR(rd: rd, targetVA: targetVA)))
            words.append(0)
        }

        mutating func bl(toVA targetVA: UInt64) {
            fixups.append((words.count, .externalBranch(link: true, targetVA: targetVA)))
            words.append(0)
        }

        mutating func bExternal(toVA targetVA: UInt64) {
            fixups.append((words.count, .externalBranch(link: false, targetVA: targetVA)))
            words.append(0)
        }

        mutating func adrpAdd(rd: UInt32, targetVA: UInt64) {
            fixups.append((words.count, .adrpAdd(rd: rd, targetVA: targetVA)))
            words.append(0)
            words.append(0)
        }

        mutating func movReg64(rd: UInt32, rm: UInt32) {
            emit(0xAA00_03E0 | ((rm & 31) << 16) | (rd & 31))
        }

        mutating func movReg32(rd: UInt32, rm: UInt32) {
            emit(0x2A00_03E0 | ((rm & 31) << 16) | (rd & 31))
        }

        mutating func movImm32(rd: UInt32, imm: UInt16) {
            emit(0x5280_0000 | (UInt32(imm) << 5) | (rd & 31))
        }

        mutating func movImm64(rd: UInt32, imm: UInt16) {
            emit(0xD280_0000 | (UInt32(imm) << 5) | (rd & 31))
        }

        mutating func movIOReturn(rd: UInt32, low16: UInt16) {
            // 0xE000_0000 | low16 (IOReturn kIOReturn* error code).
            emit(0x5280_0000 | (UInt32(low16) << 5) | (rd & 31))
            emit(0x72BC_0000 | (rd & 31)) // movk wD, #0xe000, lsl #16
        }

        mutating func movk64Shift48(rd: UInt32, imm: UInt16) {
            emit(0xF2E0_0000 | (UInt32(imm) << 5) | (rd & 31))
        }

        mutating func addImm64(rd: UInt32, rn: UInt32, imm: UInt32) {
            precondition(imm < 0x1000)
            emit(0x9100_0000 | (imm << 10) | ((rn & 31) << 5) | (rd & 31))
        }

        mutating func subImm64(rd: UInt32, rn: UInt32, imm: UInt32) {
            precondition(imm < 0x1000)
            emit(0xD100_0000 | (imm << 10) | ((rn & 31) << 5) | (rd & 31))
        }

        mutating func addImm32(rd: UInt32, rn: UInt32, imm: UInt32) {
            precondition(imm < 0x1000)
            emit(0x1100_0000 | (imm << 10) | ((rn & 31) << 5) | (rd & 31))
        }

        mutating func subImm32(rd: UInt32, rn: UInt32, imm: UInt32) {
            precondition(imm < 0x1000)
            emit(0x5100_0000 | (imm << 10) | ((rn & 31) << 5) | (rd & 31))
        }

        mutating func subsImm32(rd: UInt32, rn: UInt32, imm: UInt32) {
            precondition(imm < 0x1000)
            emit(0x7100_0000 | (imm << 10) | ((rn & 31) << 5) | (rd & 31))
        }

        mutating func cmpImm32(rn: UInt32, imm: UInt32) {
            subsImm32(rd: 31, rn: rn, imm: imm)
        }

        mutating func cmpImm64(rn: UInt32, imm: UInt32) {
            precondition(imm < 0x1000)
            emit(0xF100_001F | (imm << 10) | ((rn & 31) << 5))
        }

        mutating func cmpReg32(rn: UInt32, rm: UInt32) {
            emit(0x6B00_001F | ((rm & 31) << 16) | ((rn & 31) << 5))
        }

        mutating func cmpReg64(rn: UInt32, rm: UInt32) {
            emit(0xEB00_001F | ((rm & 31) << 16) | ((rn & 31) << 5))
        }

        mutating func orrReg64(rd: UInt32, rn: UInt32, rm: UInt32) {
            emit(0xAA00_0000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31))
        }

        mutating func addShifted64(rd: UInt32, rn: UInt32, rm: UInt32, lsl shift: UInt32) {
            precondition(shift < 64)
            emit(0x8B00_0000 | ((rm & 31) << 16) | (shift << 10) | ((rn & 31) << 5) | (rd & 31))
        }

        mutating func subReg64(rd: UInt32, rn: UInt32, rm: UInt32) {
            emit(0xCB00_0000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31))
        }

        mutating func addExtSp64(rd: UInt32, rm: UInt32) {
            // ADD Xd, SP, Xm, UXTX #0 (0x8B20_63E0 | (rm << 16) | rd)
            emit(0x8B20_63E0 | ((rm & 31) << 16) | (rd & 31))
        }

        mutating func lsl64(rd: UInt32, rn: UInt32, shift: UInt32) {
            precondition(shift > 0 && shift < 64)
            let immr = (64 - shift) & 63
            let imms = 63 - shift
            emit(0xD340_0000 | (immr << 16) | (imms << 10) | ((rn & 31) << 5) | (rd & 31))
        }

        mutating func cset32(rd: UInt32, cond: Cond) {
            let inv = cond.rawValue ^ 1
            emit(0x1A9F_07E0 | (inv << 12) | (rd & 31))
        }

        mutating func csel32(rd: UInt32, rn: UInt32, rm: UInt32, cond: Cond) {
            emit(0x1A80_0000 | ((rm & 31) << 16) | (cond.rawValue << 12) | ((rn & 31) << 5) | (rd & 31))
        }

        mutating func csel64(rd: UInt32, rn: UInt32, rm: UInt32, cond: Cond) {
            emit(0x9A80_0000 | ((rm & 31) << 16) | (cond.rawValue << 12) | ((rn & 31) << 5) | (rd & 31))
        }

        mutating func ldr32(rt: UInt32, rn: UInt32, byteOffset: UInt32) {
            precondition(byteOffset % 4 == 0 && byteOffset / 4 < 0x1000)
            emit(0xB940_0000 | ((byteOffset / 4) << 10) | ((rn & 31) << 5) | (rt & 31))
        }

        mutating func str32(rt: UInt32, rn: UInt32, byteOffset: UInt32) {
            precondition(byteOffset % 4 == 0 && byteOffset / 4 < 0x1000)
            emit(0xB900_0000 | ((byteOffset / 4) << 10) | ((rn & 31) << 5) | (rt & 31))
        }

        mutating func ldr64(rt: UInt32, rn: UInt32, byteOffset: UInt32) {
            precondition(byteOffset % 8 == 0 && byteOffset / 8 < 0x1000)
            emit(0xF940_0000 | ((byteOffset / 8) << 10) | ((rn & 31) << 5) | (rt & 31))
        }

        mutating func str64(rt: UInt32, rn: UInt32, byteOffset: UInt32) {
            precondition(byteOffset % 8 == 0 && byteOffset / 8 < 0x1000)
            emit(0xF900_0000 | ((byteOffset / 8) << 10) | ((rn & 31) << 5) | (rt & 31))
        }

        mutating func ldrPost64(rt: UInt32, rn: UInt32, imm9: Int32) {
            precondition(imm9 >= -256 && imm9 <= 255)
            emit(0xF840_0400 | (UInt32(bitPattern: imm9 & 0x1FF) << 12) | ((rn & 31) << 5) | (rt & 31))
        }

        mutating func strPost64(rt: UInt32, rn: UInt32, imm9: Int32) {
            precondition(imm9 >= -256 && imm9 <= 255)
            emit(0xF800_0400 | (UInt32(bitPattern: imm9 & 0x1FF) << 12) | ((rn & 31) << 5) | (rt & 31))
        }

        mutating func stp(rt1: UInt32, rt2: UInt32, rn: UInt32, byteOffset: Int32) {
            precondition(byteOffset % 8 == 0 && byteOffset >= -512 && byteOffset <= 504)
            let imm7 = UInt32(bitPattern: (byteOffset / 8) & 0x7F)
            emit(0xA900_0000 | (imm7 << 15) | ((rt2 & 31) << 10) | ((rn & 31) << 5) | (rt1 & 31))
        }

        mutating func stpPre(rt1: UInt32, rt2: UInt32, rn: UInt32, byteOffset: Int32) {
            precondition(byteOffset % 8 == 0 && byteOffset >= -512 && byteOffset <= 504)
            let imm7 = UInt32(bitPattern: (byteOffset / 8) & 0x7F)
            emit(0xA980_0000 | (imm7 << 15) | ((rt2 & 31) << 10) | ((rn & 31) << 5) | (rt1 & 31))
        }

        mutating func ldp(rt1: UInt32, rt2: UInt32, rn: UInt32, byteOffset: Int32) {
            precondition(byteOffset % 8 == 0 && byteOffset >= -512 && byteOffset <= 504)
            let imm7 = UInt32(bitPattern: (byteOffset / 8) & 0x7F)
            emit(0xA940_0000 | (imm7 << 15) | ((rt2 & 31) << 10) | ((rn & 31) << 5) | (rt1 & 31))
        }

        mutating func ldpPost(rt1: UInt32, rt2: UInt32, rn: UInt32, byteOffset: Int32) {
            precondition(byteOffset % 8 == 0 && byteOffset >= -512 && byteOffset <= 504)
            let imm7 = UInt32(bitPattern: (byteOffset / 8) & 0x7F)
            emit(0xA8C0_0000 | (imm7 << 15) | ((rt2 & 31) << 10) | ((rn & 31) << 5) | (rt1 & 31))
        }

        mutating func ldar64(rt: UInt32, rn: UInt32) {
            emit(0xC8DF_FC00 | ((rn & 31) << 5) | (rt & 31))
        }

        mutating func stlr64(rt: UInt32, rn: UInt32) {
            emit(0xC89F_FC00 | ((rn & 31) << 5) | (rt & 31))
        }

        mutating func casal64(rs: UInt32, rt: UInt32, rn: UInt32) {
            emit(0xC8E0_FC00 | ((rs & 31) << 16) | ((rn & 31) << 5) | (rt & 31))
        }

        func finalize() throws -> [UInt32] {
            var out = words
            for (idx, kind) in fixups {
                let pc = baseVA + UInt64(idx * 4)
                switch kind {
                case .b(let name):
                    guard let targetIdx = labels[name] else {
                        throw PatchfinderError.invalidFixture("undefined label \(name)")
                    }
                    let delta = Int64(targetIdx - idx)
                    guard delta >= -(1 << 25), delta < (1 << 25) else {
                        throw PatchfinderError.invalidFixture("B \(name) out of range")
                    }
                    out[idx] = 0x1400_0000 | UInt32(bitPattern: Int32(delta & 0x03FF_FFFF))

                case .bCond(let cond, let name):
                    guard let targetIdx = labels[name] else {
                        throw PatchfinderError.invalidFixture("undefined label \(name)")
                    }
                    let delta = Int64(targetIdx - idx)
                    guard delta >= -(1 << 18), delta < (1 << 18) else {
                        throw PatchfinderError.invalidFixture("B.cond \(name) out of range")
                    }
                    out[idx] = 0x5400_0000 | (UInt32(bitPattern: Int32(delta & 0x7_FFFF)) << 5) | cond.rawValue

                case .cbz(let rt, let is64, let nonZero, let name):
                    guard let targetIdx = labels[name] else {
                        throw PatchfinderError.invalidFixture("undefined label \(name)")
                    }
                    let delta = Int64(targetIdx - idx)
                    guard delta >= -(1 << 18), delta < (1 << 18) else {
                        throw PatchfinderError.invalidFixture("CBZ/CBNZ \(name) out of range")
                    }
                    var op: UInt32 = is64 ? 0xB400_0000 : 0x3400_0000
                    if nonZero { op |= 0x0100_0000 }
                    out[idx] = op | (UInt32(bitPattern: Int32(delta & 0x7_FFFF)) << 5) | (rt & 31)

                case .tbnz32(let rt, let bit, let name):
                    guard let targetIdx = labels[name] else {
                        throw PatchfinderError.invalidFixture("undefined label \(name)")
                    }
                    let delta = Int64(targetIdx - idx)
                    guard delta >= -(1 << 13), delta < (1 << 13) else {
                        throw PatchfinderError.invalidFixture("TBNZ \(name) out of range")
                    }
                    out[idx] = 0x3700_0000 | ((bit & 31) << 19) | (UInt32(bitPattern: Int32(delta & 0x3FFF)) << 5) | (rt & 31)

                case .adr(let rd, let name):
                    guard let targetIdx = labels[name] else {
                        throw PatchfinderError.invalidFixture("undefined label \(name)")
                    }
                    let byteDelta = Int64(targetIdx - idx) * 4
                    guard byteDelta >= -(1 << 20), byteDelta < (1 << 20) else {
                        throw PatchfinderError.invalidFixture("ADR \(name) out of ±1 MiB range")
                    }
                    let imm = UInt32(bitPattern: Int32(byteDelta)) & 0x1F_FFFF
                    out[idx] = 0x1000_0000 | ((imm & 3) << 29) | (((imm >> 2) & 0x7_FFFF) << 5) | (rd & 31)

                case .externalADR(let rd, let targetVA):
                    let byteDelta = Int64(bitPattern: targetVA &- pc)
                    guard byteDelta >= -(1 << 20), byteDelta < (1 << 20) else {
                        throw PatchfinderError.invalidFixture("ADR external \(targetVA.hex) out of ±1 MiB range")
                    }
                    let imm = UInt32(bitPattern: Int32(byteDelta)) & 0x1F_FFFF
                    out[idx] = 0x1000_0000 | ((imm & 3) << 29) | (((imm >> 2) & 0x7_FFFF) << 5) | (rd & 31)

                case .externalBranch(let link, let targetVA):
                    let byteDelta = Int64(bitPattern: targetVA &- pc)
                    guard byteDelta % 4 == 0 else {
                        throw PatchfinderError.invalidFixture("unaligned branch to \(targetVA.hex)")
                    }
                    let imm26 = byteDelta >> 2
                    guard imm26 >= -(1 << 25), imm26 < (1 << 25) else {
                        throw PatchfinderError.invalidFixture("branch to \(targetVA.hex) out of ±128 MiB range")
                    }
                    let op: UInt32 = link ? 0x9400_0000 : 0x1400_0000
                    out[idx] = op | UInt32(bitPattern: Int32(imm26 & 0x03FF_FFFF))

                case .adrpAdd(let rd, let targetVA):
                    guard let adrp = ARM64.encodeADRP(register: rd, instructionOffset: pc, target: targetVA),
                          let add = ARM64.encodeAddImmediate(destination: rd, source: rd, immediate: UInt32(targetVA & 0xFFF))
                    else {
                        throw PatchfinderError.invalidFixture("ADRP+ADD to \(targetVA.hex) out of range")
                    }
                    out[idx] = adrp
                    out[idx + 1] = add
                }
            }
            return out
        }
    }

    // MARK: - Low-Level Decoding & Chained Pointer Helpers

    private func requireVA(forFileOffset offset: UInt64, layout: MachOLayout, label: String) throws -> UInt64 {
        guard let va = layout.virtualAddress(forFileOffset: offset) else {
            throw PatchfinderError.invalidFixture("unmapped file offset \(offset.hex) for \(label)")
        }
        return va
    }

    private func decodeChainedTargetOffset(
        at pointerOffset: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        let raw = try image.readUInt64(at: pointerOffset)
        guard raw != 0 else {
            throw PatchfinderError.noCandidate("null pointer at \(pointerOffset.hex)")
        }
        // Standard raw kernel VM pointer (e.g. standalone/synthetic Mach-O without chained fixups).
        if let direct = layout.fileOffset(forVirtualAddress: raw) {
            return direct
        }
        // arm64e kernelcache chained rebase/auth pointer: low 32 bits (auth) or 36 bits (rebase) offset from base VM.
        let baseVM = layout.segments.map(\.virtualAddress).min() ?? 0
        if (raw & (1 << 63)) != 0 {
            let delta = raw & 0xFFFF_FFFF
            let vm = baseVM &+ delta
            if let fo = layout.fileOffset(forVirtualAddress: vm) {
                return fo
            }
        } else {
            let delta = raw & 0xF_FFFF_FFFF
            let vm = baseVM &+ delta
            if let fo = layout.fileOffset(forVirtualAddress: vm) {
                return fo
            }
        }
        throw PatchfinderError.noCandidate("unmapped chained pointer \(raw.hex) at \(pointerOffset.hex)")
    }

    private func decodeADRPAddVA(
        at adrpOffset: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64? {
        let w0 = try image.readUInt32(at: adrpOffset)
        let w1 = try image.readUInt32(at: adrpOffset + 4)
        guard (w0 & 0x9F00_0000) == 0x9000_0000,
              (w1 & 0xFFC0_0000) == 0x9100_0000, // ADD Xd, Xn, #imm12
              let pcVA = layout.virtualAddress(forFileOffset: adrpOffset)
        else {
            return nil
        }
        let adrpRd = w0 & 0x1F
        let addRn = (w1 >> 5) & 0x1F
        guard adrpRd == addRn else { return nil }
        let page = ARM64.adrpTarget(instruction: w0, at: pcVA)
        let imm12 = UInt64((w1 >> 10) & 0xFFF)
        return page &+ imm12
    }

    private static func encodeBranch(
        from sourceOffset: UInt64,
        to targetOffset: UInt64,
        link: Bool,
        layout: MachOLayout,
        description: String
    ) throws -> UInt32 {
        guard let srcVM = layout.virtualAddress(forFileOffset: sourceOffset),
              let dstVM = layout.virtualAddress(forFileOffset: targetOffset)
        else {
            throw PatchfinderError.invalidFixture("\(description): unmapped offset")
        }
        let delta = Int64(bitPattern: dstVM &- srcVM)
        guard delta % 4 == 0 else {
            throw PatchfinderError.invalidFixture("\(description): unaligned branch delta")
        }
        let imm26 = delta >> 2
        guard imm26 >= -(1 << 25), imm26 < (1 << 25) else {
            throw PatchfinderError.invalidFixture("\(description): target out of ±128 MiB range")
        }
        let op: UInt32 = link ? 0x9400_0000 : 0x1400_0000
        return op | UInt32(bitPattern: Int32(imm26 & 0x03FF_FFFF))
    }

    private static func decodeBranchTarget(
        word: UInt32,
        link: Bool,
        at offset: UInt64,
        layout: MachOLayout
    ) -> UInt64? {
        let expected: UInt32 = link ? 0x9400_0000 : 0x1400_0000
        guard (word & 0xFC00_0000) == expected,
              let srcVM = layout.virtualAddress(forFileOffset: offset)
        else {
            return nil
        }
        var imm = Int64(word & 0x03FF_FFFF)
        if (imm & (1 << 25)) != 0 {
            imm -= (1 << 26)
        }
        let targetVM = UInt64(bitPattern: Int64(bitPattern: srcVM) &+ (imm << 2))
        return layout.fileOffset(forVirtualAddress: targetVM)
    }

    private static func contains(_ offset: UInt64, in ranges: [Range<UInt64>]) -> Bool {
        ranges.contains { $0.contains(offset) }
    }
}
