import Foundation

/// Semantically bridges `22H390` `com.apple.driver.AppleSmartBatteryManagerEmbedded`
/// (`AppleSmartBattery` + `AppleBatteryAuth`) to the multi-pack IORegistry schema
/// required by iOS 27 (`24B156`) `powerd`, `BatteryUsageUI`, `dasd`,
/// `batteryintelligenced`, `peakpowermanagerd`, `PowerUI`, and `Powerlog*`.
///
/// ## Root Cause (`docs/research/2026-12-19-hybrid27-round4-settings-battery-storage.md`)
/// On `24B156`, `AppleSmartBatteryManagerEmbedded` exposes `AppleSmartBatteryPack`
/// (with `ID`) and `AppleBatteryAuth` (with `PackIndex`). On `22H390`, the single-pack
/// driver exposes only `AppleSmartBattery -> AppleBatteryAuth -> AppleAuthCPRelay`
/// with no `AppleSmartBatteryPack`, no `ID`, and no `PackIndex`.
///
/// As a result, `24B156` `powerd`:
/// - fails `extractAuthStateFromService` (`IOObjectConformsTo(..., "AppleSmartBatteryPack")`)
///   with `kIOReturnNotFound` (`0xe00002f0`), logging `"Pack entry not found"`;
/// - leaves `authState = -1`, `serviceFlags = 0xa00004`, and `serviceState = -1`;
/// - fails `calculateNCCP` (`ncc=0 designCap=0`, `0xe00002d8`) because
///   `IOServiceMatching("AppleSmartBatteryPack")` matches nothing;
/// - causes `BatteryUsageUI` (`overallServiceState == -1`) to spin forever in its
///   1-second auth spinner (`setIsAuthSpinner:YES`).
///
/// ## Fix (hybrid-only; non-hybrid `boot-sep` stays unchanged)
/// All five hooks share one `244`-word (`976`-byte) cave inside the `[2304..2560)` slot
/// (`maxShimWords = 256`) of the longest zero run of `com.apple.kernel.__TEXT_EXEC,__text`
/// (`headSlackWords = 2304`, `tailReserveWords = 794`), disjoint from
/// `KernelHybridSysctlResolver` (`64`), `KernelHybridIOMFBResolver` (`256`),
/// `KernelHybridHIDEventResolver` (`512`), `KernelHybridIOGPUResolver` (`1024`),
/// `KernelHybridPrivGrantResolver` (`1536`), `KernelHybridWorkloopFlagResolver` (`1792`),
/// `KernelHybridIOSurfaceResolver` (`2048`), `KernelHybridSkywalkSysctlsResolver` (`2560`),
/// and tail-allocated `KernelExecSetuidResolver`:
///
/// 4. **Mirror top-level `"VirtualTemperature"` into `"BatteryData"` and onto `AppleSmartBatteryBank`:**
///    Hooks `AppleSmartBattery`'s unique `IORegistryEntry::setProperty(this, kBatteryDataSym, newDict)`
///    call. `24B156` `dasd` (`batteryTemperatureReader`) matches `AppleSmartBatteryPack` and reads
///    `BatteryData[@"VirtualTemperature"]`, whereas `22H390` publishes `"VirtualTemperature"` only
///    at the top level of `AppleSmartBattery`. The shim fetches `this->getProperty(kVirtualTempSym)`
///    (vtable `+0x108`, PAC `0x82eb`), writes it into the freshly constructed, unpublished `newDict`
///    via `OSDictionary::setObject` (vtable `+0xf0`, PAC `0x8d9e`), mirrors `newDict` to any
///    retained child conforming to `"AppleSmartBatteryBank"` via `getChildIterator(gIOServicePlane)`
///    (vtable `+0x180`, PAC `0x1e60`) + `OSMetaClassBase::metaCast(const char*)`, and tail-branches
///    to `IORegistryEntry::setProperty(OSSymbol const*, OSObject*)`.
///
/// 1. **Insert `"AppleSmartBatteryPack"` above `AppleSmartBattery` and `"AppleSmartBatteryBank"` above `AppleBatteryAuth`:**
///    Hooks both `OSMetaClass::OSMetaClass` calls through a shared `insertMetaHelper` that
///    allocates an immortal `0x28`-byte `OSMetaClass` via the kext's own
///    `OSObject::operator new(kallocView, 0x28)` helper (falling back cleanly to the
///    original superclass on allocation failure), zeroes it, constructs the intermediate
///    `OSMetaClass`, and links it above the stock class. Both `IOServiceMatching` and
///    `IOObjectConformsTo` match `"AppleSmartBatteryPack"` / `"AppleSmartBatteryBank"`,
///    while `getClassName()` remains `"AppleSmartBattery"` / `"AppleBatteryAuth"`.
/// 2. **Publish `"ID" = 0` and `"BankCount" = 1` on `AppleSmartBattery`:**
///    Hooks `AppleSmartBattery::start` immediately after `super::start` returns
///    non-zero, invokes `IORegistryEntry::setProperty` (vtable `+0xe0`, PAC `0x13f6`),
///    executes the displaced `STRH WZR, [X19, #imm]`, and resumes.
/// 3. **Publish `"PackIndex" = 0`, `"PackID" = 0`, `"BankID" = 0`, and initial `"BatteryData"` on `AppleBatteryAuth`:**
///    Hooks `AppleBatteryAuth::start` immediately before `registerService(0)` (vtable
///    `+0x2a0`, PAC `0x7d59`), publishes the three bank/pack identifiers, copies any
///    existing `"BatteryData"` safely from its retained parent via
///    `getParentIterator(gIOServicePlane)` (vtable `+0x168`, PAC `0x8a26`) +
///    `copyProperty(OSSymbol*)` (vtable `+0x138`, PAC `0xb3b6`), executes the displaced
///    `LDR X16, [X19]`, and resumes.
///
/// Authenticity and FDR trust (`isTrustedForUI`, `FdrValidationStatus`,
/// `TrustedBatteryEnabled`) are deliberately **not** modified.
public struct KernelHybridBatteryPackResolver: Sendable {
    public static let name = "kernel-hybrid-battery-pack"

    private static let batteryKextID = "com.apple.driver.AppleSmartBatteryManagerEmbedded"
    private static let kernelKextID = "com.apple.kernel"
    private static let asbClassName = "AppleSmartBattery"
    private static let abaClassName = "AppleBatteryAuth"
    private static let userClientClassName = "AppleSmartBatteryUserClient"
    private static let wakeSecondsProperty = "BatteryInvalidWakeSeconds"
    private static let batteryDataProperty = "BatteryData"
    private static let virtualTemperatureProperty = "VirtualTemperature"

    /// Fixed slot `[2304..2560)` inside `com.apple.kernel.__TEXT_EXEC,__text`'s
    /// longest zero run (`maxShimWords = 256`, strictly before `SkywalkSysctls` at `2560`).
    static let headSlackWords: UInt64 = 2304
    static let maxShimWords: UInt64 = 256
    static let tailReserveWords: UInt64 = 794

    private static let asbMetaEntryWord: UInt64 = 0
    private static let abaMetaEntryWord: UInt64 = 2
    private static let insertMetaHelperWord: UInt64 = 4
    private static let insertMetaCtorBranchOffset: UInt64 = 23 // verified by buildShim guard
    private static let authVtabHelperWord: UInt64 = 32
    private static let setU32PropHelperWord: UInt64 = 42
    private static let asbStartEntryWord: UInt64 = 55
    private static let asbStartDisplacedOffset: UInt64 = 9 // verified by buildShim guard
    private static let abaStartEntryWord: UInt64 = 66
    private static let batteryDataEntryWord: UInt64 = 143
    private static let batteryDataTailBranchOffsetFromEnd: UInt64 = 1
    // Note: actual emitted word count is computed dynamically and bounded by maxShimWords (256).
    static let batteryDataShimWordCount: UInt64 = 64
    static let shimWordCount: UInt64 = 256 // upper bound / slot budget for callers checking capacity

    private static let pacibsp: UInt32 = 0xD503_237F
    private static let btiC: UInt32 = 0xD503_245F
    private static let ldrX16FromX19: UInt32 = 0xF940_0270
    private static let brkC472: UInt32 = 0xD438_8E40
    private static let osMetaClassSize: UInt32 = 0x28

    /// C++ vtable slots observed in `22H390` `IORegistryEntry` / `IOService` / `OSDictionary` / `OSIterator`.
    private static let releaseVtabOffset: UInt32 = 0x28
    private static let releasePACDisc: UInt16 = 0x3A87
    private static let getNextObjectVtabOffset: UInt32 = 0x88
    private static let getNextObjectPACDisc: UInt16 = 0x1AC8
    private static let setPropertyU64VtabOffset: UInt32 = 0xE0
    private static let setPropertyU64PACDisc: UInt16 = 0x13F6
    private static let dictSetObjectVtabOffset: UInt32 = 0xF0
    private static let dictSetObjectPACDisc: UInt16 = 0x8D9E
    private static let getPropertySymVtabOffset: UInt32 = 0x108
    private static let getPropertySymPACDisc: UInt16 = 0x82EB
    private static let copyPropertySymVtabOffset: UInt32 = 0x138
    private static let copyPropertySymPACDisc: UInt16 = 0xB3B6
    private static let getParentIteratorVtabOffset: UInt32 = 0x168
    private static let getParentIteratorPACDisc: UInt16 = 0x8A26
    private static let getChildIteratorVtabOffset: UInt32 = 0x180
    private static let getChildIteratorPACDisc: UInt16 = 0x1E60
    private static let registerServiceVtabOffset: UInt32 = 0x2A0
    private static let registerServicePACDisc: UInt16 = 0x7D59
    private static let superStartVtabOffset: UInt32 = 0x2C0
    private static let superStartPACDisc: UInt16 = 0x3C68
    private static let startVtabIndex = 86 // +0x2b0
    private static let vtableAuthPACDisc: UInt16 = 0xCDA1

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        let kextRanges = try filesetRanges(bundleID: Self.batteryKextID, in: image, layout: layout)
        let kernelRanges = try filesetRanges(bundleID: Self.kernelKextID, in: image, layout: layout)

        let site = try locateSite(in: image, layout: layout, kextRanges: kextRanges, kernelRanges: kernelRanges)
        let cave: UInt64
        let shimWords: BuiltShim
        if let existingCave = site.existingCave {
            cave = existingCave
            let expectedShim = try buildShim(site: site, cave: cave, layout: layout)
            guard UInt64(expectedShim.words.count) <= Self.maxShimWords else {
                throw PatchfinderError.invalidFixture(
                    "hybrid battery-pack shim exceeded \(Self.maxShimWords)-word budget: \(expectedShim.words.count)"
                )
            }
            for (index, expectedWord) in expectedShim.words.enumerated() {
                let actual = try image.readUInt32(at: cave + UInt64(index * 4))
                guard actual == expectedWord else {
                    throw PatchfinderError.noCandidate(
                        "hybrid battery-pack already-applied cave mismatch at word \(index): \(actual.hex) != \(expectedWord.hex)"
                    )
                }
            }
            shimWords = expectedShim
        } else {
            cave = try resolvePaddingCave(
                site: site,
                searchRanges: kernelRanges.textExec,
                in: image,
                layout: layout
            )
            shimWords = try buildShim(site: site, cave: cave, layout: layout)
        }

        guard UInt64(shimWords.words.count) <= Self.maxShimWords else {
            throw PatchfinderError.invalidFixture(
                "hybrid battery-pack shim exceeded \(Self.maxShimWords)-word budget: \(shimWords.words.count)"
            )
        }

        let asbMetaCallPatch = try encodeBranch(
            link: true,
            from: site.asbMetaCallOffset,
            to: cave + shimWords.asbMetaEntryWord * 4,
            layout: layout,
            label: "AppleSmartBattery OSMetaClass ctor"
        )
        let abaMetaCallPatch = try encodeBranch(
            link: true,
            from: site.abaMetaCallOffset,
            to: cave + shimWords.abaMetaEntryWord * 4,
            layout: layout,
            label: "AppleBatteryAuth OSMetaClass ctor"
        )
        let asbStartPatch = try encodeBranch(
            link: false,
            from: site.asbStartHookOffset,
            to: cave + shimWords.asbStartEntryWord * 4,
            layout: layout,
            label: "AppleSmartBattery::start"
        )
        let abaStartPatch = try encodeBranch(
            link: false,
            from: site.abaStartHookOffset,
            to: cave + shimWords.abaStartEntryWord * 4,
            layout: layout,
            label: "AppleBatteryAuth::start"
        )
        let batteryDataPatch = try encodeBranch(
            link: true,
            from: site.batteryDataSetCallOffset,
            to: cave + shimWords.batteryDataEntryWord * 4,
            layout: layout,
            label: "AppleSmartBattery BatteryData VirtualTemperature + AppleSmartBatteryBank"
        )

        let existingOrigZero = Data(count: 4)
        var records: [PatchRecord] = []
        records.reserveCapacity(shimWords.words.count + 5)

        for (index, word) in shimWords.words.enumerated() {
            let wordOff = cave + UInt64(index * 4)
            var le = word.littleEndian
            let replacement = withUnsafeBytes(of: &le) { Data($0) }
            records.append(PatchRecord(
                id: "kernel.hybrid-battery-pack.shim.\(index)",
                component: "kernel",
                offset: wordOff,
                originalBytes: existingOrigZero,
                replacementBytes: replacement,
                summary: "Install hybrid multi-pack/multi-bank battery IORegistry compatibility shim word \(index)/\(shimWords.words.count).",
                evidence: [
                    "AppleSmartBatteryManagerEmbedded -> AppleSmartBatteryPack (ID=0, BankCount=1) + AppleSmartBatteryBank (PackID=0, BankID=0, BatteryData) + PackIndex=0",
                    "Cave inside com.apple.kernel.__TEXT_EXEC,__text (headSlack=\(Self.headSlackWords), max=\(Self.maxShimWords), tailReserve=\(Self.tailReserveWords))",
                ]
            ))
        }

        records.append(PatchRecord(
            id: "kernel.hybrid-battery-pack.asb-metaclass-ctor",
            component: "kernel",
            offset: site.asbMetaCallOffset,
            original: site.origAsbMetaCallWord,
            replacement: asbMetaCallPatch,
            summary: "Insert AppleSmartBatteryPack OSMetaClass above AppleSmartBattery during kext initialization.",
            evidence: [
                "Original BL target: \(site.osMetaClassCtorVA.hex)",
                "AppleSmartBattery classSize: \(UInt64(site.asbClassSize).hex)",
                "kalloc_type_view: \(site.kallocViewVA.hex) (OSObject::operator new \(site.osObjectNewVA.hex))",
            ]
        ))

        records.append(PatchRecord(
            id: "kernel.hybrid-battery-pack.aba-metaclass-ctor",
            component: "kernel",
            offset: site.abaMetaCallOffset,
            original: site.origAbaMetaCallWord,
            replacement: abaMetaCallPatch,
            summary: "Insert AppleSmartBatteryBank OSMetaClass above AppleBatteryAuth during kext initialization.",
            evidence: [
                "Original BL target: \(site.osMetaClassCtorVA.hex)",
                "AppleBatteryAuth classSize: \(UInt64(site.abaClassSize).hex)",
                "kalloc_type_view: \(site.kallocViewVA.hex) (OSObject::operator new \(site.osObjectNewVA.hex))",
            ]
        ))

        records.append(PatchRecord(
            id: "kernel.hybrid-battery-pack.asb-start-id",
            component: "kernel",
            offset: site.asbStartHookOffset,
            original: site.origAsbStartHookWord,
            replacement: asbStartPatch,
            summary: "Publish ID=0 and BankCount=1 on AppleSmartBattery after super::start succeeds.",
            evidence: [
                "AppleSmartBattery::start entry: \(site.asbStartVA.hex)",
                "Displaced STRH WZR, [X19, #imm]: \(site.origAsbStartHookWord.hex)",
                "Calls IORegistryEntry::setProperty(key, val, 32) at vtable +0xe0 (PAC 0x13f6)",
            ]
        ))

        records.append(PatchRecord(
            id: "kernel.hybrid-battery-pack.aba-start-packindex",
            component: "kernel",
            offset: site.abaStartHookOffset,
            original: Self.ldrX16FromX19,
            replacement: abaStartPatch,
            summary: "Publish PackIndex=0, PackID=0, BankID=0, and initial BatteryData on AppleBatteryAuth before registerService(0).",
            evidence: [
                "AppleBatteryAuth::start entry: \(site.abaStartVA.hex)",
                "Hook immediately before registerService(0) (+0x2a0, PAC 0x7d59)",
                "Copies BatteryData from retained parent via getParentIterator(+0x168) + copyProperty(+0x138)",
            ]
        ))

        records.append(PatchRecord(
            id: "kernel.hybrid-battery-pack.batterydata-virtualtemp",
            component: "kernel",
            offset: site.batteryDataSetCallOffset,
            original: site.origBatteryDataSetCallWord,
            replacement: batteryDataPatch,
            summary: "Mirror top-level VirtualTemperature into BatteryData and mirror BatteryData onto AppleSmartBatteryBank children.",
            evidence: [
                "Original BL target (IORegistryEntry::setProperty): \(site.setPropertySymVA.hex)",
                "BatteryData OSSymbol global: \(site.batteryDataSymVA.hex)",
                "VirtualTemperature OSSymbol global: \(site.virtualTempSymVA.hex)",
                "gIOServicePlane global: \(site.ioServicePlaneGlobalVA.hex)",
                "OSMetaClassBase::metaCast(const char*): \(site.metaCastCStrVA.hex)",
            ]
        ))

        return records
    }

    // MARK: - Internal types

    private struct BatterySite {
        let asbMetaCallOffset: UInt64
        let origAsbMetaCallWord: UInt32
        let abaMetaCallOffset: UInt64
        let origAbaMetaCallWord: UInt32
        let osMetaClassCtorVA: UInt64
        let asbClassSize: UInt16
        let abaClassSize: UInt16
        let kallocViewVA: UInt64
        let osObjectNewVA: UInt64
        let asbStartVA: UInt64
        let asbStartHookOffset: UInt64
        let origAsbStartHookWord: UInt32
        let abaStartVA: UInt64
        let abaStartHookOffset: UInt64
        let batteryDataSetCallOffset: UInt64
        let origBatteryDataSetCallWord: UInt32
        let setPropertySymVA: UInt64
        let batteryDataSymVA: UInt64
        let virtualTempSymVA: UInt64
        let ioServicePlaneGlobalVA: UInt64
        let metaCastCStrVA: UInt64
        let existingCave: UInt64?
    }

    private struct BuiltShim {
        let words: [UInt32]
        let asbMetaEntryWord: UInt64
        let abaMetaEntryWord: UInt64
        let asbStartEntryWord: UInt64
        let abaStartEntryWord: UInt64
        let batteryDataEntryWord: UInt64
        let insertMetaCtorBranchWord: UInt64
        let asbStartDisplacedWord: UInt64
        let batteryDataTailBranchWord: UInt64
    }

    private struct FilesetRanges {
        let cstring: [Range<UInt64>]
        let textExec: [Range<UInt64>]
    }

    private struct MetaClassSite {
        let callOffset: UInt64
        let classSize: UInt16
        let metaVtabVA: UInt64
        let blTargetVA: UInt64
        let blIsDirectToCtor: Bool
    }

    // MARK: - Semantic discovery

    private func locateSite(
        in image: BinaryImage,
        layout: MachOLayout,
        kextRanges: FilesetRanges,
        kernelRanges: FilesetRanges
    ) throws -> BatterySite {
        let asbStrOff = try uniqueCStringOffset(Self.asbClassName, in: kextRanges.cstring, image: image)
        let abaStrOff = try uniqueCStringOffset(Self.abaClassName, in: kextRanges.cstring, image: image)
        let ucStrOff = try uniqueCStringOffset(Self.userClientClassName, in: kextRanges.cstring, image: image)
        let wakeStrOff = try uniqueCStringOffset(Self.wakeSecondsProperty, in: kextRanges.cstring, image: image)
        let batteryDataStrOff = try uniqueCStringOffset(Self.batteryDataProperty, in: kextRanges.cstring, image: image)
        let virtualTempStrOff = try uniqueCStringOffset(Self.virtualTemperatureProperty, in: kextRanges.cstring, image: image)

        guard let asbStrVA = layout.virtualAddress(forFileOffset: asbStrOff),
              let abaStrVA = layout.virtualAddress(forFileOffset: abaStrOff),
              let ucStrVA = layout.virtualAddress(forFileOffset: ucStrOff),
              let wakeStrVA = layout.virtualAddress(forFileOffset: wakeStrOff),
              let batteryDataStrVA = layout.virtualAddress(forFileOffset: batteryDataStrOff),
              let virtualTempStrVA = layout.virtualAddress(forFileOffset: virtualTempStrOff)
        else {
            throw PatchfinderError.noCandidate("missing virtual address for battery kext cstrings")
        }

        let asbMeta = try locateMetaClassCtor(
            className: Self.asbClassName,
            classNameVA: asbStrVA,
            in: kextRanges.textExec,
            image: image,
            layout: layout
        )
        let abaMeta = try locateMetaClassCtor(
            className: Self.abaClassName,
            classNameVA: abaStrVA,
            in: kextRanges.textExec,
            image: image,
            layout: layout
        )
        let ucMeta = try locateMetaClassCtor(
            className: Self.userClientClassName,
            classNameVA: ucStrVA,
            in: kextRanges.textExec,
            image: image,
            layout: layout
        )

        guard asbMeta.classSize >= Self.osMetaClassSize, abaMeta.classSize >= Self.osMetaClassSize else {
            throw PatchfinderError.invalidFixture(
                "Battery classSize smaller than OSMetaClass (\(UInt64(Self.osMetaClassSize).hex))"
            )
        }

        let (kallocViewVA, osObjectNewVA) = try locateKallocViewAndOperatorNew(
            userClientClassSize: ucMeta.classSize,
            in: kextRanges.textExec,
            image: image,
            layout: layout
        )

        let asbVtabVA = try locateInstanceVtable(fromMetaVtabVA: asbMeta.metaVtabVA, in: image, layout: layout)
        let abaVtabVA = try locateInstanceVtable(fromMetaVtabVA: abaMeta.metaVtabVA, in: image, layout: layout)

        let asbStartVA = try readChainedVtableSlot(vtabVA: asbVtabVA, index: Self.startVtabIndex, in: image, layout: layout)
        let abaStartVA = try readChainedVtableSlot(vtabVA: abaVtabVA, index: Self.startVtabIndex, in: image, layout: layout)

        guard let asbStartOff = layout.fileOffset(forVirtualAddress: asbStartVA),
              let abaStartOff = layout.fileOffset(forVirtualAddress: abaStartVA)
        else {
            throw PatchfinderError.noCandidate("missing file offset for AppleSmartBattery::start or AppleBatteryAuth::start")
        }

        let asbStartInfo = try locateASBStartHook(
            startOffset: asbStartOff,
            wakeSecondsVA: wakeStrVA,
            in: image,
            layout: layout
        )
        let abaStartInfo = try locateABAStartHook(
            startOffset: abaStartOff,
            in: image,
            layout: layout
        )
        let batteryDataSymVA = try locateUniqueLoadedSymbolGlobal(
            cstringVA: batteryDataStrVA,
            label: Self.batteryDataProperty,
            in: kextRanges.textExec,
            image: image,
            layout: layout
        )
        let virtualTempSymVA = try locateUniqueLoadedSymbolGlobal(
            cstringVA: virtualTempStrVA,
            label: Self.virtualTemperatureProperty,
            in: kextRanges.textExec,
            image: image,
            layout: layout
        )
        let ioServicePlaneGlobalVA = try locateIOServicePlaneGlobal(
            in: kernelRanges,
            image: image,
            layout: layout
        )
        let metaCastCStrVA = try locateMetaCastCStr(
            in: kextRanges.textExec,
            kernelTextRanges: kernelRanges.textExec,
            image: image,
            layout: layout
        )
        let kernelTextRanges = kernelRanges.textExec
        let batteryDataSetInfo = try locateBatteryDataSetCall(
            batteryDataSymVA: batteryDataSymVA,
            in: kextRanges.textExec,
            kernelTextRanges: kernelTextRanges,
            image: image,
            layout: layout
        )

        // Distinguish clean vs already-applied state consistently across all 5 sites.
        let asbMetaCave = potentialCaveBase(
            targetVA: asbMeta.blTargetVA,
            expectedOffsetWithinCave: Self.asbMetaEntryWord * 4,
            kernelTextRanges: kernelTextRanges,
            image: image,
            layout: layout
        )
        let abaMetaCave = potentialCaveBase(
            targetVA: abaMeta.blTargetVA,
            expectedOffsetWithinCave: Self.abaMetaEntryWord * 4,
            kernelTextRanges: kernelTextRanges,
            image: image,
            layout: layout
        )

        let asbPatchedCave = asbStartInfo.existingCave
        let abaPatchedCave = abaStartInfo.existingCave
        let bdPatchedCave = batteryDataSetInfo.existingCave

        let existingCave: UInt64?
        let osMetaClassCtorVA: UInt64
        let origAsbMetaCallWord: UInt32
        let origAbaMetaCallWord: UInt32
        let origAsbStartHookWord: UInt32
        let setPropertySymVA: UInt64
        let origBatteryDataSetCallWord: UInt32

        let patchedCount = [asbMetaCave, abaMetaCave, asbPatchedCave, abaPatchedCave, bdPatchedCave].compactMap { $0 }.count
        if patchedCount == 0 {
            existingCave = nil
            osMetaClassCtorVA = asbMeta.blTargetVA
            guard abaMeta.blTargetVA == osMetaClassCtorVA else {
                throw PatchfinderError.noCandidate(
                    "OSMetaClass ctor mismatch: ASB \(osMetaClassCtorVA.hex) vs ABA \(abaMeta.blTargetVA.hex)"
                )
            }
            origAsbMetaCallWord = try image.readUInt32(at: asbMeta.callOffset)
            origAbaMetaCallWord = try image.readUInt32(at: abaMeta.callOffset)
            origAsbStartHookWord = asbStartInfo.hookWord
            setPropertySymVA = batteryDataSetInfo.targetVA
            origBatteryDataSetCallWord = batteryDataSetInfo.callWord
        } else if patchedCount == 5,
                  let mCave = asbMetaCave,
                  let amCave = abaMetaCave,
                  let sCave = asbPatchedCave,
                  let aCave = abaPatchedCave,
                  let bCave = bdPatchedCave,
                  mCave == amCave,
                  amCave == sCave,
                  sCave == aCave,
                  aCave == bCave {
            // Confirm mCave lies in kernel __text and recover original targets from fixed offsets.
            let caveByteLen = Self.maxShimWords * 4
            guard (mCave & 3) == 0,
                  kernelTextRanges.contains(where: { $0.lowerBound <= mCave && mCave + caveByteLen <= $0.upperBound }),
                  let caveVA = layout.virtualAddress(forFileOffset: mCave),
                  let asbMetaCallVA = layout.virtualAddress(forFileOffset: asbMeta.callOffset),
                  let abaMetaCallVA = layout.virtualAddress(forFileOffset: abaMeta.callOffset),
                  let bdCallVA = layout.virtualAddress(forFileOffset: batteryDataSetInfo.callOffset)
            else {
                throw PatchfinderError.noCandidate("hybrid battery-pack already-applied cave out of bounds")
            }
            let ctorWordIdx = Self.insertMetaHelperWord + Self.insertMetaCtorBranchOffset
            let ctorBranchWord = try image.readUInt32(at: mCave + ctorWordIdx * 4)
            guard let recoveredCtorVA = ARM64.branchLinkTarget(instruction: ctorBranchWord, at: caveVA + ctorWordIdx * 4),
                  let encodedOrigAsbMetaCall = ARM64.encodeDirectBranch(link: true, instructionOffset: asbMetaCallVA, target: recoveredCtorVA),
                  let encodedOrigAbaMetaCall = ARM64.encodeDirectBranch(link: true, instructionOffset: abaMetaCallVA, target: recoveredCtorVA)
            else {
                throw PatchfinderError.noCandidate("hybrid battery-pack could not recover original OSMetaClass ctor")
            }
            let displacedIdx = Self.asbStartEntryWord + Self.asbStartDisplacedOffset
            let displacedStrh = try image.readUInt32(at: mCave + displacedIdx * 4)
            guard Self.isStrhWzrX19(displacedStrh) else {
                throw PatchfinderError.noCandidate("hybrid battery-pack displaced STRH mismatch: \(displacedStrh.hex)")
            }
            // Recover batteryData tail branch (`b setPropertySymVA`, strictly opcode `B`, not `BL`)
            // from batteryDataShim. Ignore internal `b bd_child_loop` targeting inside the cave.
            let tailSearchStart = mCave + Self.batteryDataEntryWord * 4
            let tailSearchEnd = mCave + Self.maxShimWords * 4
            var externalBranches: [UInt64] = []
            var scanOff = tailSearchStart
            while scanOff + 4 <= tailSearchEnd {
                let w = try image.readUInt32(at: scanOff)
                if (w & 0xFC00_0000) == 0x1400_0000,
                   let va = layout.virtualAddress(forFileOffset: scanOff),
                   let tgt = ARM64.directBranchTarget(instruction: w, at: va),
                   tgt < caveVA || tgt >= caveVA + Self.maxShimWords * 4 {
                    externalBranches.append(tgt)
                }
                scanOff += 4
            }
            guard externalBranches.count == 1,
                  let recoveredSetProp = externalBranches.first,
                  let encodedOrigBdCall = ARM64.encodeDirectBranch(link: true, instructionOffset: bdCallVA, target: recoveredSetProp)
            else {
                throw PatchfinderError.noCandidate(
                    "hybrid battery-pack could not uniquely recover original BatteryData setProperty target (found \(externalBranches.count))"
                )
            }
            existingCave = mCave
            osMetaClassCtorVA = recoveredCtorVA
            origAsbMetaCallWord = encodedOrigAsbMetaCall
            origAbaMetaCallWord = encodedOrigAbaMetaCall
            origAsbStartHookWord = displacedStrh
            setPropertySymVA = recoveredSetProp
            origBatteryDataSetCallWord = encodedOrigBdCall
        } else {
            throw PatchfinderError.noCandidate(
                "hybrid battery-pack found inconsistent partial patch state (asbMeta=\(asbMetaCave?.hex ?? "clean"), abaMeta=\(abaMetaCave?.hex ?? "clean"), asb=\(asbPatchedCave?.hex ?? "clean"), aba=\(abaPatchedCave?.hex ?? "clean"), bd=\(bdPatchedCave?.hex ?? "clean"))"
            )
        }

        try validateSetPropertySymPrologue(atVA: setPropertySymVA, in: image, layout: layout)

        return BatterySite(
            asbMetaCallOffset: asbMeta.callOffset,
            origAsbMetaCallWord: origAsbMetaCallWord,
            abaMetaCallOffset: abaMeta.callOffset,
            origAbaMetaCallWord: origAbaMetaCallWord,
            osMetaClassCtorVA: osMetaClassCtorVA,
            asbClassSize: asbMeta.classSize,
            abaClassSize: abaMeta.classSize,
            kallocViewVA: kallocViewVA,
            osObjectNewVA: osObjectNewVA,
            asbStartVA: asbStartVA,
            asbStartHookOffset: asbStartInfo.hookOffset,
            origAsbStartHookWord: origAsbStartHookWord,
            abaStartVA: abaStartVA,
            abaStartHookOffset: abaStartInfo.hookOffset,
            batteryDataSetCallOffset: batteryDataSetInfo.callOffset,
            origBatteryDataSetCallWord: origBatteryDataSetCallWord,
            setPropertySymVA: setPropertySymVA,
            batteryDataSymVA: batteryDataSymVA,
            virtualTempSymVA: virtualTempSymVA,
            ioServicePlaneGlobalVA: ioServicePlaneGlobalVA,
            metaCastCStrVA: metaCastCStrVA,
            existingCave: existingCave
        )
    }

    private func locateMetaClassCtor(
        className: String,
        classNameVA: UInt64,
        in textRanges: [Range<UInt64>],
        image: BinaryImage,
        layout: MachOLayout
    ) throws -> MetaClassSite {
        let refs = try ARM64.adrpAddReferences(
            in: image,
            to: classNameVA,
            maximumInstructionGap: 2,
            scanRanges: textRanges,
            addressForFileOffset: { layout.virtualAddress(forFileOffset: $0) ?? $0 }
        )

        var matches: [MetaClassSite] = []
        for ref in refs {
            guard ref.addOffset == ref.adrpOffset + 4 else { continue }
            let addW = try image.readUInt32(at: ref.addOffset)
            // Expect x1 = className
            guard (addW & 0x1F) == 1 else { continue }
            guard ref.adrpOffset >= 8, ref.addOffset + 12 * 4 <= UInt64(image.count) else { continue }

            // Check preceding ADRP+ADD x0, &gMetaClass
            let adrpX0 = try image.readUInt32(at: ref.adrpOffset - 8)
            let addX0 = try image.readUInt32(at: ref.adrpOffset - 4)
            guard (adrpX0 & 0x9F00_001F) == 0x9000_0000,
                  (addX0 & 0xFFC0_03FF) == 0x9100_0000
            else { continue }

            // Check ADRP+LDR x2, superGOT; MOVZ w3, #classSize; BL target
            let adrpX2 = try image.readUInt32(at: ref.addOffset + 4)
            let ldrX2 = try image.readUInt32(at: ref.addOffset + 8)
            let movW3 = try image.readUInt32(at: ref.addOffset + 12)
            let blOff = ref.addOffset + 16
            let blW = try image.readUInt32(at: blOff)
            guard (adrpX2 & 0x9F00_001F) == 0x9000_0002,
                  (ldrX2 & 0xFFC0_03FF) == 0xF940_0042,
                  (movW3 & 0xFFE0_001F) == 0x5280_0003,
                  let blVA = layout.virtualAddress(forFileOffset: blOff),
                  let blTargetVA = ARM64.branchLinkTarget(instruction: blW, at: blVA)
            else { continue }

            // Extract metaclass vtable from following ADRP x16; ADD x16, x16, #off; ADD x16, x16, #0x10; MOV x17, x0; MOVK x17, #0xcda1, lsl #48; PACDA x16, x17; STR x16, [x0]
            let pAdrp = try image.readUInt32(at: blOff + 4)
            let pAdd1 = try image.readUInt32(at: blOff + 8)
            let pAdd2 = try image.readUInt32(at: blOff + 12)
            let pMov17 = try image.readUInt32(at: blOff + 16)
            let pMovk17 = try image.readUInt32(at: blOff + 20)
            let pPacda = try image.readUInt32(at: blOff + 24)
            let pStr = try image.readUInt32(at: blOff + 28)
            guard (pAdrp & 0x9F00_001F) == 0x9000_0010,
                  (pAdd1 & 0xFFC0_03FF) == 0x9100_0210,
                  pAdd2 == 0x9100_4210, // add x16, x16, #0x10
                  pMov17 == 0xAA00_03F1, // mov x17, x0
                  pMovk17 == 0xF2F9_B431, // movk x17, #0xcda1, lsl #48
                  pPacda == 0xDAC1_0A30, // pacda x16, x17
                  pStr == 0xF900_0010, // str x16, [x0]
                  let pAdrpVA = layout.virtualAddress(forFileOffset: blOff + 4)
            else { continue }

            let metaVtabVA = ARM64.adrpTarget(instruction: pAdrp, at: pAdrpVA)
                &+ ARM64.addImmediate(instruction: pAdd1)
                &+ 0x10
            let classSize = UInt16((movW3 >> 5) & 0xFFFF)
            matches.append(MetaClassSite(
                callOffset: blOff,
                classSize: classSize,
                metaVtabVA: metaVtabVA,
                blTargetVA: blTargetVA,
                blIsDirectToCtor: true
            ))
        }

        guard matches.count == 1 else {
            if matches.isEmpty {
                throw PatchfinderError.noCandidate("\(className) OSMetaClass constructor")
            }
            throw PatchfinderError.ambiguousAnchor("\(className) OSMetaClass constructor", count: matches.count)
        }
        return matches[0]
    }

    private func locateKallocViewAndOperatorNew(
        userClientClassSize: UInt16,
        in textRanges: [Range<UInt64>],
        image: BinaryImage,
        layout: MachOLayout
    ) throws -> (kallocViewVA: UInt64, osObjectNewVA: UInt64) {
        let movW0 = ARM64.encodeMOVZ32(destination: 0, immediate: userClientClassSize)!
        var candidates: Set<String> = []
        var found: [(UInt64, UInt64)] = []

        for range in textRanges {
            var off = (range.lowerBound + 3) & ~UInt64(3)
            while off + 8 <= range.upperBound {
                let w0 = try image.readUInt32(at: off)
                let w1 = try image.readUInt32(at: off + 4)
                if w0 == movW0,
                   let callVA = layout.virtualAddress(forFileOffset: off + 4),
                   let helperVA = ARM64.branchLinkTarget(instruction: w1, at: callVA),
                   let helperOff = layout.fileOffset(forVirtualAddress: helperVA),
                   textRanges.contains(where: { $0.lowerBound <= helperOff && helperOff + 20 <= $0.upperBound }) {
                    let h0 = try image.readUInt32(at: helperOff)
                    let h1 = try image.readUInt32(at: helperOff + 4)
                    let h2 = try image.readUInt32(at: helperOff + 8)
                    let h3 = try image.readUInt32(at: helperOff + 12)
                    let h4 = try image.readUInt32(at: helperOff + 16)
                    if h0 == Self.btiC,
                       h1 == 0xAA00_03E1, // mov x1, x0
                       (h2 & 0x9F00_001F) == 0x9000_0000, // adrp x0, view
                       (h3 & 0xFFC0_03FF) == 0x9100_0000, // add x0, x0, #off
                       (h4 & 0xFC00_0000) == 0x1400_0000, // b OSObject::operator new
                       let h2VA = layout.virtualAddress(forFileOffset: helperOff + 8),
                       let h4VA = layout.virtualAddress(forFileOffset: helperOff + 16),
                       let newVA = ARM64.directBranchTarget(instruction: h4, at: h4VA) {
                        let viewVA = ARM64.adrpTarget(instruction: h2, at: h2VA) &+ ARM64.addImmediate(instruction: h3)
                        let key = "\(viewVA.hex):\(newVA.hex)"
                        if candidates.insert(key).inserted {
                            guard let viewOff = layout.fileOffset(forVirtualAddress: viewVA),
                                  viewOff + 0x30 <= UInt64(image.count)
                            else { continue }
                            let rawSize = try image.readUInt32(at: viewOff + 0x2C) & 0x00FF_FFFF
                            guard rawSize >= Self.osMetaClassSize else {
                                throw PatchfinderError.invalidFixture(
                                    "kalloc_type_view at \(viewVA.hex) size \(rawSize.hex) smaller than \(Self.osMetaClassSize.hex)"
                                )
                            }
                            found.append((viewVA, newVA))
                        }
                    }
                }
                off += 4
            }
        }

        guard found.count == 1 else {
            if found.isEmpty {
                throw PatchfinderError.noCandidate("OSObject::operator new helper for \(Self.userClientClassName)")
            }
            throw PatchfinderError.ambiguousAnchor("OSObject::operator new helper", count: found.count)
        }
        return found[0]
    }

    /// Resolves the instance vtable from `metaVtab[0]` (`alloc()`), which tail-calls
    /// or pairs immediately with the class's default constructor (`ADRP+ADD+ADD+PACDA+STR`).
    private func locateInstanceVtable(
        fromMetaVtabVA metaVtabVA: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        let allocVA = try readChainedVtableSlot(vtabVA: metaVtabVA, index: 0, in: image, layout: layout)
        guard let allocOff = layout.fileOffset(forVirtualAddress: allocVA) else {
            throw PatchfinderError.noCandidate("metaVtab[0] alloc() file offset for \(metaVtabVA.hex)")
        }
        // In KC22, alloc() is `bti c; b OSMetaClass::alloc` (8 bytes) followed immediately by the constructor
        // which writes the instance vtable into `[x0]`. Scan up to 0x40 bytes from allocOff.
        var matches: [UInt64] = []
        var off = allocOff
        while off + 28 <= allocOff + 0x50, off + 28 <= UInt64(image.count) {
            let pAdrp = try image.readUInt32(at: off)
            let pAdd1 = try image.readUInt32(at: off + 4)
            let pAdd2 = try image.readUInt32(at: off + 8)
            let pMov17 = try image.readUInt32(at: off + 12)
            let pMovk17 = try image.readUInt32(at: off + 16)
            let pPacda = try image.readUInt32(at: off + 20)
            let pStr = try image.readUInt32(at: off + 24)
            if (pAdrp & 0x9F00_001F) == 0x9000_0010,
               (pAdd1 & 0xFFC0_03FF) == 0x9100_0210,
               pAdd2 == 0x9100_4210,
               pMov17 == 0xAA00_03F1,
               pMovk17 == 0xF2F9_B431,
               pPacda == 0xDAC1_0A30,
               pStr == 0xF900_0010,
               let adrpVA = layout.virtualAddress(forFileOffset: off) {
                let vtabVA = ARM64.adrpTarget(instruction: pAdrp, at: adrpVA)
                    &+ ARM64.addImmediate(instruction: pAdd1)
                    &+ 0x10
                matches.append(vtabVA)
            }
            off += 4
        }
        guard matches.count == 1 else {
            if matches.isEmpty {
                throw PatchfinderError.noCandidate("instance vtable from metaVtab \(metaVtabVA.hex)")
            }
            throw PatchfinderError.ambiguousAnchor("instance vtable from metaVtab \(metaVtabVA.hex)", count: matches.count)
        }
        return matches[0]
    }

    private func readChainedVtableSlot(
        vtabVA: UInt64,
        index: Int,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        let slotVA = vtabVA &+ UInt64(index * 8)
        guard let slotOff = layout.fileOffset(forVirtualAddress: slotVA),
              slotOff + 8 <= UInt64(image.count)
        else {
            throw PatchfinderError.noCandidate("vtable slot \(index) at \(slotVA.hex)")
        }
        let raw = try image.readUInt64(at: slotOff)
        guard raw != 0 else {
            throw PatchfinderError.noCandidate("null vtable slot \(index) at \(slotVA.hex)")
        }
        return decodeKernelChainedPointer(raw, layout: layout)
    }

    private func decodeKernelChainedPointer(_ raw: UInt64, layout: MachOLayout) -> UInt64 {
        // Already an unslid kernel virtual address.
        if (raw & 0xFFFF_FFF0_0000_0000) == 0xFFFF_FFF0_0000_0000 {
            return raw
        }
        // arm64e kernelcache chained auth rebase: low 32 bits are offset from kernel base virtual address.
        let textVA = layout.segments.first(where: { $0.name == "__TEXT" })?.virtualAddress
        let minVA = layout.segments.map(\.virtualAddress).filter { $0 != 0 }.min()
        let baseVA: UInt64 = textVA ?? minVA ?? 0xFFFF_FFF0_0700_4000
        return baseVA &+ (raw & 0x3FFF_FFFF)
    }

    private func locateASBStartHook(
        startOffset: UInt64,
        wakeSecondsVA: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> (hookOffset: UInt64, hookWord: UInt32, existingCave: UInt64?) {
        guard try image.readUInt32(at: startOffset) == Self.pacibsp else {
            throw PatchfinderError.noCandidate("AppleSmartBattery::start missing PACIBSP at \(startOffset.hex)")
        }
        let scanEnd = min(startOffset + 0x400, UInt64(image.count))
        guard scanEnd > startOffset + 16 else {
            throw PatchfinderError.noCandidate("AppleSmartBattery::start too short")
        }

        // Verify super::start (+0x2c0, PAC 0x3c68) -> cbz w0, fail -> hook site.
        var hookCandidates: [(offset: UInt64, word: UInt32, cave: UInt64?)] = []
        var off = startOffset
        while off + 16 <= scanEnd {
            let w0 = try image.readUInt32(at: off)      // movk x17, #0x3c68, lsl #48
            let w1 = try image.readUInt32(at: off + 4)  // blraa x8, x17
            let w2 = try image.readUInt32(at: off + 8)  // cbz w0, fail
            let hookOff = off + 12
            let w3 = try image.readUInt32(at: hookOff)
            if w0 == 0xF2E7_8D11, // movk x17, #0x3c68, lsl #48
               w1 == 0xD73F_0911, // blraa x8, x17
               (w2 & 0xFF00_001F) == 0x3400_0000 { // cbz w0, ...
                if Self.isStrhWzrX19(w3) {
                    hookCandidates.append((hookOff, w3, nil))
                } else if (w3 & 0xFC00_0000) == 0x1400_0000,
                          let hookVA = layout.virtualAddress(forFileOffset: hookOff),
                          let tgtVA = ARM64.directBranchTarget(instruction: w3, at: hookVA),
                          let tgtOff = layout.fileOffset(forVirtualAddress: tgtVA),
                          tgtOff >= Self.asbStartEntryWord * 4 {
                    hookCandidates.append((hookOff, w3, tgtOff - Self.asbStartEntryWord * 4))
                }
            }
            off += 4
        }

        guard hookCandidates.count == 1 else {
            if hookCandidates.isEmpty {
                throw PatchfinderError.noCandidate("AppleSmartBattery::start super::start hook site")
            }
            throw PatchfinderError.ambiguousAnchor("AppleSmartBattery::start hook site", count: hookCandidates.count)
        }

        // Corroborate that this function actually configures "BatteryInvalidWakeSeconds" via setProperty(+0xe0, 0x13f6).
        let wakeRefs = try ARM64.adrpAddReferences(
            in: image,
            to: wakeSecondsVA,
            maximumInstructionGap: 2,
            scanRanges: [startOffset..<scanEnd],
            addressForFileOffset: { layout.virtualAddress(forFileOffset: $0) ?? $0 }
        )
        guard wakeRefs.count == 1 else {
            throw PatchfinderError.noCandidate(
                "AppleSmartBattery::start missing unique BatteryInvalidWakeSeconds reference (found \(wakeRefs.count))"
            )
        }

        // Verify the call right after wakeSecondsRef uses setProperty(+0xe0, PAC 0x13f6, mov w3, #32).
        var sawSetProp = false
        let checkEnd = min(wakeRefs[0].addOffset + 8 * 4, scanEnd)
        var cOff = wakeRefs[0].addOffset
        while cOff + 8 <= checkEnd {
            let cw0 = try image.readUInt32(at: cOff)
            let cw1 = try image.readUInt32(at: cOff + 4)
            if cw0 == 0xF2E2_7ED1 && cw1 == 0xD73F_0911 { // movk x17, #0x13f6, lsl #48; blraa x8, x17
                sawSetProp = true
                break
            }
            cOff += 4
        }
        guard sawSetProp else {
            throw PatchfinderError.noCandidate("AppleSmartBattery::start missing setProperty(0xe0, PAC 0x13f6) anchor")
        }

        return (hookCandidates[0].offset, hookCandidates[0].word, hookCandidates[0].cave)
    }

    private func locateABAStartHook(
        startOffset: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> (hookOffset: UInt64, existingCave: UInt64?) {
        guard try image.readUInt32(at: startOffset) == Self.pacibsp else {
            throw PatchfinderError.noCandidate("AppleBatteryAuth::start missing PACIBSP at \(startOffset.hex)")
        }
        let scanEnd = min(startOffset + 0x140, UInt64(image.count))
        var candidates: [(offset: UInt64, cave: UInt64?)] = []
        var off = startOffset
        while off + 16 * 4 <= scanEnd {
            // Pattern:
            // +0:  ldr x16, [x19]  (or patched `b shimAbaStart`)
            // +4:  mov x17, x19
            // +8:  movk x17, #0xcda1, lsl #48
            // +12: autda x16, x17
            // +16: mov x17, x16
            // +20: xpacd x17
            // +24: cmp x16, x17
            // +28: b.eq +2
            // +32: brk #0xc472
            // +36: add x8, x16, #0x2a0
            // +40: ldr x9, [x16, #0x2a0]
            // +44: mov x0, x19
            // +48: mov w1, #0
            // +52: mov x17, x8
            // +56: movk x17, #0x7d59, lsl #48
            // +60: blraa x9, x17
            let w0 = try image.readUInt32(at: off)
            if try image.readUInt32(at: off + 4) == 0xAA13_03F1,
               try image.readUInt32(at: off + 8) == 0xF2F9_B431,
               try image.readUInt32(at: off + 12) == 0xDAC1_1A30,
               try image.readUInt32(at: off + 16) == 0xAA10_03F1,
               try image.readUInt32(at: off + 20) == 0xDAC1_47F1,
               try image.readUInt32(at: off + 24) == 0xEB11_021F,
               try image.readUInt32(at: off + 28) == 0x5400_0040,
               try image.readUInt32(at: off + 32) == Self.brkC472,
               try image.readUInt32(at: off + 36) == 0x910A_8208,
               try image.readUInt32(at: off + 40) == 0xF941_5209,
               try image.readUInt32(at: off + 44) == 0xAA13_03E0,
               try image.readUInt32(at: off + 48) == 0x5280_0001,
               try image.readUInt32(at: off + 52) == 0xAA08_03F1,
               try image.readUInt32(at: off + 56) == 0xF2EF_AB31,
               try image.readUInt32(at: off + 60) == 0xD73F_0931 {
                if w0 == Self.ldrX16FromX19 {
                    candidates.append((off, nil))
                } else if (w0 & 0xFC00_0000) == 0x1400_0000,
                          let hookVA = layout.virtualAddress(forFileOffset: off),
                          let tgtVA = ARM64.directBranchTarget(instruction: w0, at: hookVA),
                          let tgtOff = layout.fileOffset(forVirtualAddress: tgtVA),
                          tgtOff >= Self.abaStartEntryWord * 4 {
                    candidates.append((off, tgtOff - Self.abaStartEntryWord * 4))
                }
            }
            off += 4
        }

        guard candidates.count == 1 else {
            if candidates.isEmpty {
                throw PatchfinderError.noCandidate("AppleBatteryAuth::start registerService hook site")
            }
            throw PatchfinderError.ambiguousAnchor("AppleBatteryAuth::start hook site", count: candidates.count)
        }
        return (hookOffset: candidates[0].offset, existingCave: candidates[0].cave)
    }

    private func potentialCaveBase(
        targetVA: UInt64,
        expectedOffsetWithinCave: UInt64,
        kernelTextRanges: [Range<UInt64>],
        image: BinaryImage,
        layout: MachOLayout
    ) -> UInt64? {
        guard let targetOff = layout.fileOffset(forVirtualAddress: targetVA),
              targetOff >= expectedOffsetWithinCave
        else { return nil }
        let caveOff = targetOff - expectedOffsetWithinCave
        let caveByteLen = Self.maxShimWords * 4
        let helperOff = caveOff + Self.insertMetaHelperWord * 4
        guard (caveOff & 3) == 0,
              kernelTextRanges.contains(where: { $0.lowerBound <= caveOff && caveOff + caveByteLen <= $0.upperBound }),
              // Entry stubs at [0..1] (asbMeta) and [2..3] (abaMeta): ADR x4, ...; B insertMetaHelper
              ((try? image.readUInt32(at: caveOff)) ?? 0) & 0x9F00_001F == 0x1000_0004,
              ((try? image.readUInt32(at: caveOff + 4)) ?? 0) & 0xFC00_0000 == 0x1400_0000,
              ((try? image.readUInt32(at: caveOff + 8)) ?? 0) & 0x9F00_001F == 0x1000_0004,
              ((try? image.readUInt32(at: caveOff + 12)) ?? 0) & 0xFC00_0000 == 0x1400_0000,
              (try? image.readUInt32(at: helperOff)) == Self.pacibsp,
              (try? image.readUInt32(at: helperOff + 4)) == 0xD101_43FF, // sub sp, sp, #0x50
              (try? image.readUInt32(at: helperOff + 8)) == 0xA900_07E0, // stp x0, x1, [sp]
              (try? image.readUInt32(at: helperOff + 12)) == 0xA901_0FE2 // stp x2, x3, [sp, #0x10]
        else { return nil }
        return caveOff
    }

    // MARK: - Additional semantic anchors for AppleSmartBatteryBank

    /// Resolves `gIOServicePlane` from `makePlane("IOService")` in `com.apple.kernel`.
    /// Distinguishes `makePlane` from `OSSymbol::withCStringNoCopy("IOService")` by verifying
    /// the callee references both `"ParentLinks"` and `"ChildLinks"`.
    private func locateIOServicePlaneGlobal(
        in kernelRanges: FilesetRanges,
        image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        let ioServiceVA = try layout.virtualAddress(
            forFileOffset: uniqueCStringOffset("IOService", in: kernelRanges.cstring, image: image)
        )
        let parentLinksVA = try layout.virtualAddress(
            forFileOffset: uniqueCStringOffset("ParentLinks", in: kernelRanges.cstring, image: image)
        )
        let childLinksVA = try layout.virtualAddress(
            forFileOffset: uniqueCStringOffset("ChildLinks", in: kernelRanges.cstring, image: image)
        )
        guard let ioSvcVA = ioServiceVA, let parentVA = parentLinksVA, let childVA = childLinksVA else {
            throw PatchfinderError.noCandidate("missing VA for IOService/ParentLinks/ChildLinks cstrings")
        }

        let refs = try ARM64.adrpAddReferences(
            in: image,
            to: ioSvcVA,
            maximumInstructionGap: 1,
            scanRanges: kernelRanges.textExec,
            addressForFileOffset: { layout.virtualAddress(forFileOffset: $0) ?? $0 }
        )
        var globals: Set<UInt64> = []
        for ref in refs {
            guard ref.addOffset == ref.adrpOffset + 4,
                  ref.addOffset + 16 <= UInt64(image.count)
            else { continue }
            let addW = try image.readUInt32(at: ref.addOffset)
            let blW = try image.readUInt32(at: ref.addOffset + 4)
            let sAdrp = try image.readUInt32(at: ref.addOffset + 8)
            let sStr = try image.readUInt32(at: ref.addOffset + 12)
            guard (addW & 0x1F) == 0,
                  (sAdrp & 0x9F00_0000) == 0x9000_0000,
                  (sStr & 0xFFC0_001F) == 0xF900_0000,
                  (sAdrp & 0x1F) == ((sStr >> 5) & 0x1F),
                  let blVA = layout.virtualAddress(forFileOffset: ref.addOffset + 4),
                  let calleeVA = ARM64.branchLinkTarget(instruction: blW, at: blVA),
                  let calleeOff = layout.fileOffset(forVirtualAddress: calleeVA),
                  kernelRanges.textExec.contains(where: { $0.lowerBound <= calleeOff && calleeOff + 0x100 <= $0.upperBound }),
                  let sAdrpVA = layout.virtualAddress(forFileOffset: ref.addOffset + 8)
            else { continue }

            let bodyRange = calleeOff..<min(calleeOff + 0x200, UInt64(image.count))
            let parentRefs = try ARM64.adrpAddReferences(
                in: image,
                to: parentVA,
                maximumInstructionGap: 1,
                scanRanges: [bodyRange],
                addressForFileOffset: { layout.virtualAddress(forFileOffset: $0) ?? $0 }
            )
            let childRefs = try ARM64.adrpAddReferences(
                in: image,
                to: childVA,
                maximumInstructionGap: 1,
                scanRanges: [bodyRange],
                addressForFileOffset: { layout.virtualAddress(forFileOffset: $0) ?? $0 }
            )
            guard !parentRefs.isEmpty, !childRefs.isEmpty else { continue }
            let globalVA = ARM64.adrpTarget(instruction: sAdrp, at: sAdrpVA)
                &+ UInt64((sStr >> 10) & 0xFFF) * 8
            globals.insert(globalVA)
        }
        guard globals.count == 1, let resolved = globals.first else {
            throw PatchfinderError.noCandidate("expected unique gIOServicePlane global, found \(globals.count)")
        }
        return resolved
    }

    /// Semantically resolves `OSMetaClassBase::metaCast(const char *to)` from the battery kext's
    /// unique call site targeting a `com.apple.kernel` function that interns `to`, locks
    /// `sAllClassesLock`, queries `sAllClassesDict` (vtable `+0x128`, PAC `0x5837`), and checks
    /// `getMetaClass()` (vtable `+0x38`, PAC `0xfffc`).
    private func locateMetaCastCStr(
        in kextTextRanges: [Range<UInt64>],
        kernelTextRanges: [Range<UInt64>],
        image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        var found: Set<UInt64> = []
        for range in kextTextRanges {
            guard range.upperBound >= range.lowerBound + 16 else { continue }
            var off = (range.lowerBound + 3) & ~UInt64(3)
            let last = range.upperBound - 16
            while off <= last {
                let w0 = try image.readUInt32(at: off)
                let w1 = try image.readUInt32(at: off + 4)
                let w3 = try image.readUInt32(at: off + 12)
                if (w0 & 0x9F00_001F) == 0x9000_0001, // adrp x1, cstr
                   (w1 & 0xFFC0_03FF) == 0x9100_0021, // add  x1, x1, #off
                   let blVA = layout.virtualAddress(forFileOffset: off + 12),
                   let targetVA = ARM64.branchLinkTarget(instruction: w3, at: blVA),
                   let targetOff = layout.fileOffset(forVirtualAddress: targetVA),
                   kernelTextRanges.contains(where: { $0.lowerBound <= targetOff && targetOff + 0xE0 <= $0.upperBound }),
                   try verifyMetaCastCStrBody(at: targetOff, in: image) {
                    found.insert(targetVA)
                }
                off += 4
            }
        }
        guard found.count == 1, let resolved = found.first else {
            throw PatchfinderError.noCandidate("expected unique OSMetaClassBase::metaCast(const char*), found \(found.count)")
        }
        return resolved
    }

    private func verifyMetaCastCStrBody(at offset: UInt64, in image: BinaryImage) throws -> Bool {
        guard offset + 0xE0 <= UInt64(image.count) else { return false }
        let w0 = try image.readUInt32(at: offset)
        let w6 = try image.readUInt32(at: offset + 24)
        let w7 = try image.readUInt32(at: offset + 28)
        let w8 = try image.readUInt32(at: offset + 32)
        guard w0 == Self.pacibsp,
              w6 == 0xAA00_03F4, // mov x20, x0
              w7 == 0xAA01_03E0, // mov x0, x1
              (w8 & 0xFC00_0000) == 0x9400_0000 // bl OSSymbol::withCString
        else { return false }
        var sawDictLookupPAC = false
        var sawGetMetaClassPAC = false
        for step in 12..<56 {
            let w = try image.readUInt32(at: offset + UInt64(step * 4))
            if w == 0xF2EB_06F1 { sawDictLookupPAC = true }   // movk x17, #0x5837, lsl #48
            if w == 0xF2FF_FF91 { sawGetMetaClassPAC = true } // movk x17, #0xfffc, lsl #48
        }
        return sawDictLookupPAC && sawGetMetaClassPAC
    }

    // MARK: - Shim builder

    private func buildShim(
        site: BatterySite,
        cave: UInt64,
        layout: MachOLayout
    ) throws -> BuiltShim {
        guard let caveVA = layout.virtualAddress(forFileOffset: cave),
              let asbResumeVA = layout.virtualAddress(forFileOffset: site.asbStartHookOffset + 4),
              let abaResumeVA = layout.virtualAddress(forFileOffset: site.abaStartHookOffset + 4)
        else {
            throw PatchfinderError.noCandidate("missing VA for battery-pack shim cave or resume sites")
        }
        guard (site.virtualTempSymVA & 7) == 0,
              (site.batteryDataSymVA & 7) == 0,
              (site.ioServicePlaneGlobalVA & 7) == 0
        else {
            throw PatchfinderError.noCandidate("unaligned global pointer for BatteryPack shim")
        }

        var s = ShimAsm(baseVA: caveVA)

        func emitVCall(objReg: UInt32, slotOff: UInt32, pacDisc: UInt16, preCall: (() -> Void)? = nil) {
            if objReg != 0 {
                s.movReg64(rd: 0, rm: objReg)
            }
            s.bl(label: "authVtab")
            if slotOff < 0x100 {
                s.emit(0xF840_0E08 | ((slotOff & 0x1FF) << 12)) // ldr x8, [x16, #slotOff]!
            } else {
                s.emit(0xD280_0011 | (slotOff << 5))            // mov x17, #slotOff
                s.emit(0x8B11_0210)                              // add x16, x16, x17
                s.emit(0xF940_0208)                              // ldr x8, [x16]
            }
            s.movReg64(rd: 9, rm: 16)
            if let preCall {
                preCall()
            } else {
                s.movReg64(rd: 0, rm: objReg)
            }
            s.movReg64(rd: 17, rm: 9)
            s.emit(0xF2E0_0011 | (UInt32(pacDisc) << 5)) // movk x17, #pacDisc, lsl #48
            s.emit(0xD73F_0911)                           // blraa x8, x17
        }

        // [0..1] asbMetaShim: adr x4, "AppleSmartBatteryPack"; b insertMetaHelper
        let asbMetaEntry = UInt64(s.wordCount)
        s.adr(rd: 4, label: "str_pack")
        s.b(label: "insertMeta")

        // [2..3] abaMetaShim: adr x4, "AppleSmartBatteryBank"; b insertMetaHelper
        let abaMetaEntry = UInt64(s.wordCount)
        s.adr(rd: 4, label: "str_bank")
        s.b(label: "insertMeta")

        // [4..31] insertMetaHelper(x0=gMeta, x1=name, x2=super, w3=size, x4=newSuperName) (28w)
        let insertMetaEntry = UInt64(s.wordCount)
        precondition(insertMetaEntry == Self.insertMetaHelperWord)
        s.label("insertMeta")
        s.emit(Self.pacibsp)
        s.emit(0xD101_43FF) // sub sp, sp, #0x50
        s.emit(0xA900_07E0) // stp x0, x1, [sp, #0x00]
        s.emit(0xA901_0FE2) // stp x2, x3, [sp, #0x10]
        s.emit(0xF900_13E4) // str x4, [sp, #0x20]
        s.emit(0xA903_53F3) // stp x19, x20, [sp, #0x30]
        s.emit(0xA904_7BFD) // stp x29, x30, [sp, #0x40]
        s.emit(0x9101_03FD) // add x29, sp, #0x40
        s.adrpAdd(rd: 0, targetVA: site.kallocViewVA)
        s.emit(ARM64.encodeMOVZ32(destination: 1, immediate: UInt16(Self.osMetaClassSize))!)
        s.blExternal(toVA: site.osObjectNewVA)
        s.cbz64(rt: 0, label: "meta_fallback")
        s.emit(0xA900_7C1F) // stp xzr, xzr, [x0, #0x00]
        s.emit(0xA901_7C1F) // stp xzr, xzr, [x0, #0x10]
        s.emit(0xF900_101F) // str xzr, [x0, #0x20]
        s.movReg64(rd: 19, rm: 0)
        s.emit(0xF940_13E1) // ldr x1, [sp, #0x20] (newSuperName)
        s.emit(0xA941_0FE2) // ldp x2, x3, [sp, #0x10]
        s.blExternal(toVA: site.osMetaClassCtorVA)
        s.emit(0xF900_0BF3) // str x19, [sp, #0x10]
        s.label("meta_fallback")
        s.emit(0xA940_07E0) // ldp x0, x1, [sp, #0x00]
        s.emit(0xA941_0FE2) // ldp x2, x3, [sp, #0x10]
        let insertMetaCtorBranch = UInt64(s.wordCount) - insertMetaEntry
        precondition(insertMetaCtorBranch == Self.insertMetaCtorBranchOffset)
        s.blExternal(toVA: site.osMetaClassCtorVA)
        s.emit(0xA944_7BFD) // ldp x29, x30, [sp, #0x40]
        s.emit(0xA943_53F3) // ldp x19, x20, [sp, #0x30]
        s.emit(0x9101_43FF) // add sp, sp, #0x50
        s.emit(0xD65F_0FFF) // retab

        // [32..41] authVtab(x0=obj) -> x16=authenticated vtable (clobbers only x16, x17) (10w)
        precondition(UInt64(s.wordCount) == Self.authVtabHelperWord)
        s.label("authVtab")
        s.emit(0xF940_0010) // ldr x16, [x0]
        s.movReg64(rd: 17, rm: 0)
        s.emit(0xF2E0_0011 | (UInt32(Self.vtableAuthPACDisc) << 5))
        s.emit(0xDAC1_1A30) // autda x16, x17
        s.movReg64(rd: 17, rm: 16)
        s.emit(0xDAC1_47F1) // xpacd x17
        s.emit(0xEB11_021F) // cmp x16, x17
        s.emit(0x5400_0040) // b.eq +2
        s.emit(Self.brkC472)
        s.emit(0xD65F_03C0) // ret

        // [42..54] setU32Prop(x19=entry, x1=keyCStr, x2=val) (13w)
        precondition(UInt64(s.wordCount) == Self.setU32PropHelperWord)
        s.label("setU32Prop")
        s.emit(0xA9BF_7BFD) // stp x29, x30, [sp, #-0x10]!
        s.emit(0x9100_03FD) // mov x29, sp
        emitVCall(objReg: 19, slotOff: Self.setPropertyU64VtabOffset, pacDisc: Self.setPropertyU64PACDisc) {
            s.movReg64(rd: 0, rm: 19)
            s.emit(0x5280_0403) // mov w3, #32
        }
        s.emit(0xA8C1_7BFD) // ldp x29, x30, [sp], #0x10
        s.emit(0xD65F_03C0) // ret

        // [55..65] asbStartShim: publish ID=0 and BankCount=1 on AppleSmartBattery (11w)
        let asbStartEntry = UInt64(s.wordCount)
        precondition(asbStartEntry == Self.asbStartEntryWord)
        s.emit(0xA9BF_7BFD) // stp x29, x30, [sp, #-0x10]!
        s.emit(0x9100_03FD) // mov x29, sp
        s.adr(rd: 1, label: "str_id")
        s.emit(0xD280_0002) // mov x2, #0
        s.bl(label: "setU32Prop")
        s.adr(rd: 1, label: "str_bankcount")
        s.emit(0xD280_0022) // mov x2, #1
        s.bl(label: "setU32Prop")
        s.emit(0xA8C1_7BFD) // ldp x29, x30, [sp], #0x10
        let asbStartDisplacedOff = UInt64(s.wordCount) - asbStartEntry
        precondition(asbStartDisplacedOff == Self.asbStartDisplacedOffset)
        s.emit(site.origAsbStartHookWord)
        s.bExternal(toVA: asbResumeVA)

        // [66..113] abaStartShim: publish PackIndex=0, PackID=0, BankID=0, and initial BatteryData copy (48w)
        let abaStartEntry = UInt64(s.wordCount)
        precondition(abaStartEntry == Self.abaStartEntryWord)
        s.emit(0xA9BE_57F4) // stp x20, x21, [sp, #-0x20]!
        s.emit(0xA901_7BFD) // stp x29, x30, [sp, #0x10]
        s.emit(0x9100_43FD) // add x29, sp, #0x10
        s.adr(rd: 1, label: "str_packidx")
        s.emit(0xD280_0002) // mov x2, #0
        s.bl(label: "setU32Prop")
        s.adr(rd: 1, label: "str_packid")
        s.emit(0xD280_0002) // mov x2, #0
        s.bl(label: "setU32Prop")
        s.adr(rd: 1, label: "str_bankid")
        s.emit(0xD280_0002) // mov x2, #0
        s.bl(label: "setU32Prop")
        s.adrpLdr(rd: 1, targetVA: site.ioServicePlaneGlobalVA)
        s.cbz64(rt: 1, label: "aba_done")
        emitVCall(objReg: 19, slotOff: Self.getParentIteratorVtabOffset, pacDisc: Self.getParentIteratorPACDisc) {
            s.movReg64(rd: 0, rm: 19)
        }
        s.cbz64(rt: 0, label: "aba_done")
        s.movReg64(rd: 20, rm: 0) // x20 = parentIter (+1)
        emitVCall(objReg: 20, slotOff: Self.getNextObjectVtabOffset, pacDisc: Self.getNextObjectPACDisc)
        s.cbz64(rt: 0, label: "aba_rel_iter")
        s.movReg64(rd: 21, rm: 0) // x21 = parent (retained by x20)
        s.adrpLdr(rd: 1, targetVA: site.batteryDataSymVA)
        s.cbz64(rt: 1, label: "aba_rel_iter")
        emitVCall(objReg: 21, slotOff: Self.copyPropertySymVtabOffset, pacDisc: Self.copyPropertySymPACDisc) {
            s.movReg64(rd: 0, rm: 21)
        }
        s.cbz64(rt: 0, label: "aba_rel_iter")
        s.movReg64(rd: 21, rm: 0) // x21 = retained BatteryData copy
        s.adrpLdr(rd: 1, targetVA: site.batteryDataSymVA)
        s.movReg64(rd: 0, rm: 19)
        s.movReg64(rd: 2, rm: 21)
        s.blExternal(toVA: site.setPropertySymVA)
        emitVCall(objReg: 21, slotOff: Self.releaseVtabOffset, pacDisc: Self.releasePACDisc)
        s.label("aba_rel_iter")
        emitVCall(objReg: 20, slotOff: Self.releaseVtabOffset, pacDisc: Self.releasePACDisc)
        s.label("aba_done")
        s.emit(0xA941_7BFD) // ldp x29, x30, [sp, #0x10]
        s.emit(0xA8C2_57F4) // ldp x20, x21, [sp], #0x20
        s.emit(Self.ldrX16FromX19)
        s.bExternal(toVA: abaResumeVA)

        // [143..] batteryDataShim: mirror VirtualTemperature into newDict, then mirror newDict to AppleSmartBatteryBank children
        let batteryDataEntry = UInt64(s.wordCount)
        precondition(batteryDataEntry == Self.batteryDataEntryWord)
        s.emit(0xA9BE_57F6) // stp x22, x21, [sp, #-0x20]!
        s.emit(0xA901_7BFD) // stp x29, x30, [sp, #0x10]
        s.emit(0x9100_43FD) // add x29, sp, #0x10
        s.adrpLdr(rd: 1, targetVA: site.virtualTempSymVA)
        s.cbz64(rt: 1, label: "bd_mirror_bank")
        emitVCall(objReg: 20, slotOff: Self.getPropertySymVtabOffset, pacDisc: Self.getPropertySymPACDisc) {
            s.movReg64(rd: 0, rm: 20)
        }
        s.cbz64(rt: 0, label: "bd_mirror_bank")
        s.movReg64(rd: 2, rm: 0)
        s.adrpLdr(rd: 1, targetVA: site.virtualTempSymVA)
        emitVCall(objReg: 19, slotOff: Self.dictSetObjectVtabOffset, pacDisc: Self.dictSetObjectPACDisc) {
            s.movReg64(rd: 0, rm: 19)
        }
        s.label("bd_mirror_bank")
        s.adrpLdr(rd: 1, targetVA: site.ioServicePlaneGlobalVA)
        s.cbz64(rt: 1, label: "bd_tail")
        emitVCall(objReg: 20, slotOff: Self.getChildIteratorVtabOffset, pacDisc: Self.getChildIteratorPACDisc) {
            s.movReg64(rd: 0, rm: 20)
        }
        s.cbz64(rt: 0, label: "bd_tail")
        s.movReg64(rd: 21, rm: 0) // x21 = childIter (+1)
        s.label("bd_child_loop")
        emitVCall(objReg: 21, slotOff: Self.getNextObjectVtabOffset, pacDisc: Self.getNextObjectPACDisc)
        s.cbz64(rt: 0, label: "bd_rel_iter")
        s.movReg64(rd: 22, rm: 0) // x22 = child (retained by x21)
        s.adr(rd: 1, label: "str_bank")
        s.blExternal(toVA: site.metaCastCStrVA)
        s.cbz64(rt: 0, label: "bd_child_loop")
        s.adrpLdr(rd: 1, targetVA: site.batteryDataSymVA)
        s.cbz64(rt: 1, label: "bd_child_loop")
        s.movReg64(rd: 0, rm: 22)
        s.movReg64(rd: 2, rm: 19)
        s.blExternal(toVA: site.setPropertySymVA)
        s.b(label: "bd_child_loop")
        s.label("bd_rel_iter")
        emitVCall(objReg: 21, slotOff: Self.releaseVtabOffset, pacDisc: Self.releasePACDisc)
        s.label("bd_tail")
        s.adrpLdr(rd: 1, targetVA: site.batteryDataSymVA)
        s.movReg64(rd: 0, rm: 20)
        s.movReg64(rd: 2, rm: 19)
        s.emit(0xA941_7BFD) // ldp x29, x30, [sp, #0x10]
        s.emit(0xA8C2_57F6) // ldp x22, x21, [sp], #0x20
        let batteryDataTailBranch = UInt64(s.wordCount) - batteryDataEntry
        s.bExternal(toVA: site.setPropertySymVA)

        // Inline NUL-terminated ASCII keys
        s.label("str_pack")
        for w in packCStringWords("AppleSmartBatteryPack", expectedWords: 6) { s.emit(w) }
        s.label("str_bank")
        for w in packCStringWords("AppleSmartBatteryBank", expectedWords: 6) { s.emit(w) }
        s.label("str_id")
        for w in packCStringWords("ID", expectedWords: 1) { s.emit(w) }
        s.label("str_packidx")
        for w in packCStringWords("PackIndex", expectedWords: 3) { s.emit(w) }
        s.label("str_bankcount")
        for w in packCStringWords("BankCount", expectedWords: 3) { s.emit(w) }
        s.label("str_packid")
        for w in packCStringWords("PackID", expectedWords: 2) { s.emit(w) }
        s.label("str_bankid")
        for w in packCStringWords("BankID", expectedWords: 2) { s.emit(w) }

        let finalized = try s.finalize()
        return BuiltShim(
            words: finalized,
            asbMetaEntryWord: asbMetaEntry,
            abaMetaEntryWord: abaMetaEntry,
            asbStartEntryWord: asbStartEntry,
            abaStartEntryWord: abaStartEntry,
            batteryDataEntryWord: batteryDataEntry,
            insertMetaCtorBranchWord: insertMetaCtorBranch,
            asbStartDisplacedWord: asbStartDisplacedOff,
            batteryDataTailBranchWord: batteryDataTailBranch
        )
    }

    /// Minimal symbolic ARM64 emitter for `KernelHybridBatteryPackResolver`.
    private struct ShimAsm {
        private enum Fixup {
            case b(String)
            case bl(String)
            case cbz64(UInt32, String)
            case adr(UInt32, String)
            case externalBranch(link: Bool, targetVA: UInt64)
            case adrpAdd(UInt32, UInt64)
            case adrpLdr(UInt32, UInt64)
        }

        let baseVA: UInt64
        private var words: [UInt32] = []
        private var labels: [String: Int] = [:]
        private var fixups: [(Int, Fixup)] = []

        init(baseVA: UInt64) { self.baseVA = baseVA }
        var wordCount: Int { words.count }

        mutating func label(_ name: String) {
            precondition(labels[name] == nil, "duplicate label \(name)")
            labels[name] = words.count
        }
        mutating func emit(_ word: UInt32) { words.append(word) }
        mutating func movReg64(rd: UInt32, rm: UInt32) {
            emit(0xAA00_03E0 | ((rm & 31) << 16) | (rd & 31))
        }
        mutating func b(label: String) { fixups.append((words.count, .b(label))); words.append(0) }
        mutating func bl(label: String) { fixups.append((words.count, .bl(label))); words.append(0) }
        mutating func cbz64(rt: UInt32, label: String) { fixups.append((words.count, .cbz64(rt, label))); words.append(0) }
        mutating func adr(rd: UInt32, label: String) { fixups.append((words.count, .adr(rd, label))); words.append(0) }
        mutating func bExternal(toVA: UInt64) { fixups.append((words.count, .externalBranch(link: false, targetVA: toVA))); words.append(0) }
        mutating func blExternal(toVA: UInt64) { fixups.append((words.count, .externalBranch(link: true, targetVA: toVA))); words.append(0) }
        mutating func adrpAdd(rd: UInt32, targetVA: UInt64) { fixups.append((words.count, .adrpAdd(rd, targetVA))); words.append(0); words.append(0) }
        mutating func adrpLdr(rd: UInt32, targetVA: UInt64) { fixups.append((words.count, .adrpLdr(rd, targetVA))); words.append(0); words.append(0) }

        func finalize() throws -> [UInt32] {
            var out = words
            for (idx, kind) in fixups {
                let pc = baseVA + UInt64(idx * 4)
                switch kind {
                case .b(let name):
                    guard let tgt = labels[name] else { throw PatchfinderError.noCandidate("missing label \(name)") }
                    let d = Int64(tgt - idx)
                    guard d >= -(1 << 25), d < (1 << 25) else { throw PatchfinderError.noCandidate("B \(name) out of range") }
                    out[idx] = 0x1400_0000 | UInt32(bitPattern: Int32(d & 0x03FF_FFFF))
                case .bl(let name):
                    guard let tgt = labels[name] else { throw PatchfinderError.noCandidate("missing label \(name)") }
                    let d = Int64(tgt - idx)
                    guard d >= -(1 << 25), d < (1 << 25) else { throw PatchfinderError.noCandidate("BL \(name) out of range") }
                    out[idx] = 0x9400_0000 | UInt32(bitPattern: Int32(d & 0x03FF_FFFF))
                case .cbz64(let rt, let name):
                    guard let tgt = labels[name] else { throw PatchfinderError.noCandidate("missing label \(name)") }
                    let d = Int64(tgt - idx)
                    guard d >= -(1 << 18), d < (1 << 18) else { throw PatchfinderError.noCandidate("CBZ \(name) out of range") }
                    out[idx] = 0xB400_0000 | (UInt32(bitPattern: Int32(d & 0x7_FFFF)) << 5) | (rt & 31)
                case .adr(let rd, let name):
                    guard let tgt = labels[name] else { throw PatchfinderError.noCandidate("missing label \(name)") }
                    let byteDelta = Int64(tgt - idx) * 4
                    guard byteDelta >= -(1 << 20), byteDelta < (1 << 20) else { throw PatchfinderError.noCandidate("ADR \(name) out of range") }
                    let imm = UInt32(bitPattern: Int32(byteDelta)) & 0x1F_FFFF
                    out[idx] = 0x1000_0000 | ((imm & 3) << 29) | (((imm >> 2) & 0x7_FFFF) << 5) | (rd & 31)
                case .externalBranch(let link, let targetVA):
                    guard let word = ARM64.encodeDirectBranch(link: link, instructionOffset: pc, target: targetVA) else {
                        throw PatchfinderError.noCandidate("external branch out of range: \(pc.hex) -> \(targetVA.hex)")
                    }
                    out[idx] = word
                case .adrpAdd(let rd, let targetVA):
                    guard let adrp = ARM64.encodeADRP(register: rd, instructionOffset: pc, target: targetVA),
                          let add = ARM64.encodeAddImmediate(destination: rd, source: rd, immediate: UInt32(targetVA & 0xFFF))
                    else { throw PatchfinderError.noCandidate("ADRP+ADD out of range: \(pc.hex) -> \(targetVA.hex)") }
                    out[idx] = adrp
                    out[idx + 1] = add
                case .adrpLdr(let rd, let targetVA):
                    guard (targetVA & 7) == 0,
                          let adrp = ARM64.encodeADRP(register: 8, instructionOffset: pc, target: targetVA)
                    else { throw PatchfinderError.noCandidate("ADRP+LDR out of range/unaligned: \(pc.hex) -> \(targetVA.hex)") }
                    out[idx] = adrp
                    out[idx + 1] = 0xF940_0100 | (UInt32((targetVA & 0xFFF) >> 3) << 10) | (rd & 31)
                }
            }
            return out
        }
    }

    private func locateUniqueLoadedSymbolGlobal(
        cstringVA: UInt64,
        label: String,
        in textRanges: [Range<UInt64>],
        image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        let refs = try ARM64.adrpAddReferences(
            in: image,
            to: cstringVA,
            maximumInstructionGap: 2,
            scanRanges: textRanges,
            addressForFileOffset: { layout.virtualAddress(forFileOffset: $0) ?? $0 }
        )
        var initGlobals: Set<UInt64> = []
        for ref in refs {
            guard ref.addOffset == ref.adrpOffset + 4 else { continue }
            let addW = try image.readUInt32(at: ref.addOffset)
            guard (addW & 0x1F) == 0 else { continue } // x0 = cstring
            guard ref.addOffset + 16 <= UInt64(image.count) else { continue }
            let blW = try image.readUInt32(at: ref.addOffset + 4)
            let pAdrp = try image.readUInt32(at: ref.addOffset + 8)
            let pStr = try image.readUInt32(at: ref.addOffset + 12)
            guard (blW & 0xFC00_0000) == 0x9400_0000,
                  (pAdrp & 0x9F00_0000) == 0x9000_0000,
                  (pStr & 0xFFC0_001F) == 0xF900_0000,
                  let pAdrpVA = layout.virtualAddress(forFileOffset: ref.addOffset + 8)
            else { continue }
            let adrpRd = pAdrp & 0x1F
            let strRn = (pStr >> 5) & 0x1F
            guard adrpRd == strRn else { continue }
            let symVA = ARM64.adrpTarget(instruction: pAdrp, at: pAdrpVA)
                &+ UInt64((pStr >> 10) & 0xFFF) * 8
            initGlobals.insert(symVA)
        }
        guard !initGlobals.isEmpty else {
            throw PatchfinderError.noCandidate("OSSymbol global init for \(label)")
        }
        if initGlobals.count == 1 {
            return initGlobals.first!
        }
        // Multiple init sites exist (e.g. VirtualTemperature has a second write-only slot):
        // pick the unique global that is actually loaded via ADRP+LDR in __TEXT_EXEC,__text.
        var loaded: [UInt64] = []
        for symVA in initGlobals.sorted() {
            let loadCount = try countAdrpLdrReferences(to: symVA, in: textRanges, image: image, layout: layout)
            if loadCount > 0 {
                loaded.append(symVA)
            }
        }
        guard loaded.count == 1 else {
            if loaded.isEmpty {
                throw PatchfinderError.noCandidate("loaded OSSymbol global for \(label)")
            }
            throw PatchfinderError.ambiguousAnchor("loaded OSSymbol global for \(label)", count: loaded.count)
        }
        return loaded[0]
    }

    private func countAdrpLdrReferences(
        to targetVA: UInt64,
        in textRanges: [Range<UInt64>],
        image: BinaryImage,
        layout: MachOLayout
    ) throws -> Int {
        let targetPage = targetVA & ~UInt64(0xFFF)
        let targetOff = targetVA & 0xFFF
        guard (targetOff & 7) == 0 else { return 0 }
        let scaledImm = UInt32(targetOff >> 3)
        var count = 0
        for range in textRanges {
            var off = (range.lowerBound + 3) & ~UInt64(3)
            while off + 8 <= range.upperBound {
                let w0 = try image.readUInt32(at: off)
                if (w0 & 0x9F00_0000) == 0x9000_0000,
                   let pcVA = layout.virtualAddress(forFileOffset: off),
                   ARM64.adrpTarget(instruction: w0, at: pcVA) == targetPage {
                    let rd = w0 & 0x1F
                    let w1 = try image.readUInt32(at: off + 4)
                    if (w1 & 0xFFC0_0000) == 0xF940_0000,
                       ((w1 >> 5) & 0x1F) == rd,
                       ((w1 >> 10) & 0xFFF) == scaledImm {
                        count += 1
                    }
                }
                off += 4
            }
        }
        return count
    }

    private func locateBatteryDataSetCall(
        batteryDataSymVA: UInt64,
        in textRanges: [Range<UInt64>],
        kernelTextRanges: [Range<UInt64>],
        image: BinaryImage,
        layout: MachOLayout
    ) throws -> (callOffset: UInt64, callWord: UInt32, targetVA: UInt64, existingCave: UInt64?) {
        let scaledImm = UInt32((batteryDataSymVA & 0xFFF) >> 3)
        var candidates: [(UInt64, UInt32, UInt64, UInt64?)] = []
        for range in textRanges {
            var off = (range.lowerBound + 3) & ~UInt64(3)
            while off + 16 <= range.upperBound {
                let w0 = try image.readUInt32(at: off)      // ldr x1, [xB, #bdSymPageOff]
                let w1 = try image.readUInt32(at: off + 4)  // mov x0, x20
                let w2 = try image.readUInt32(at: off + 8)  // mov x2, x19
                let w3 = try image.readUInt32(at: off + 12) // bl setProperty / batteryDataShim
                if (w0 & 0xFFC0_001F) == 0xF940_0001,
                   ((w0 >> 10) & 0xFFF) == scaledImm,
                   w1 == 0xAA14_03E0,
                   w2 == 0xAA13_03E2,
                   let blVA = layout.virtualAddress(forFileOffset: off + 12),
                   let tgtVA = ARM64.branchLinkTarget(instruction: w3, at: blVA) {
                    let caveOff = potentialCaveBase(
                        targetVA: tgtVA,
                        expectedOffsetWithinCave: Self.batteryDataEntryWord * 4,
                        kernelTextRanges: kernelTextRanges,
                        image: image,
                        layout: layout
                    )
                    candidates.append((off + 12, w3, tgtVA, caveOff))
                }
                off += 4
            }
        }
        guard candidates.count == 1 else {
            if candidates.isEmpty {
                throw PatchfinderError.noCandidate("AppleSmartBattery BatteryData setProperty callsite")
            }
            throw PatchfinderError.ambiguousAnchor("AppleSmartBattery BatteryData setProperty callsite", count: candidates.count)
        }
        return candidates[0]
    }

    private func validateSetPropertySymPrologue(
        atVA targetVA: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws {
        guard let off = layout.fileOffset(forVirtualAddress: targetVA),
              off + 32 <= UInt64(image.count)
        else {
            throw PatchfinderError.noCandidate("missing file offset for IORegistryEntry::setProperty(OSSymbol*, OSObject*) at \(targetVA.hex)")
        }
        // Expect PACIBSP; STP x22,x21; STP x20,x19; STP x29,x30; ADD x29,sp,#0x20; CBZ x1,...; MOV x19,x2; CBZ x2,...
        let w0 = try image.readUInt32(at: off)
        let w5 = try image.readUInt32(at: off + 20)
        let w6 = try image.readUInt32(at: off + 24)
        let w7 = try image.readUInt32(at: off + 28)
        guard w0 == Self.pacibsp,
              (w5 & 0xFF00_001F) == 0xB400_0001, // cbz x1, ...
              w6 == 0xAA02_03F3,                 // mov x19, x2
              (w7 & 0xFF00_001F) == 0xB400_0002  // cbz x2, ...
        else {
            throw PatchfinderError.noCandidate("unexpected IORegistryEntry::setProperty(OSSymbol*, OSObject*) prologue at \(targetVA.hex)")
        }
    }

    private func packCStringWords(_ string: String, expectedWords: Int) -> [UInt32] {
        var bytes = Array(string.utf8)
        bytes.append(0)
        while bytes.count < expectedWords * 4 {
            bytes.append(0)
        }
        precondition(bytes.count == expectedWords * 4)
        var words: [UInt32] = []
        words.reserveCapacity(expectedWords)
        for i in stride(from: 0, to: bytes.count, by: 4) {
            let w = UInt32(bytes[i])
                | (UInt32(bytes[i + 1]) << 8)
                | (UInt32(bytes[i + 2]) << 16)
                | (UInt32(bytes[i + 3]) << 24)
            words.append(w)
        }
        return words
    }

    // MARK: - Cave selection

    private func resolvePaddingCave(
        site: BatterySite,
        searchRanges: [Range<UInt64>],
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        let minWords = Self.headSlackWords + Self.shimWordCount + Self.tailReserveWords
        var candidates: [(offset: UInt64, words: UInt64)] = []

        for range in searchRanges {
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            while cursor + 4 <= range.upperBound {
                if try image.readUInt32(at: cursor) == 0 {
                    let runStart = cursor
                    var words: UInt64 = 0
                    while cursor + 4 <= range.upperBound,
                          try image.readUInt32(at: cursor) == 0 {
                        words += 1
                        cursor += 4
                    }
                    if words >= minWords {
                        candidates.append((offset: runStart, words: words))
                    }
                } else {
                    cursor += 4
                }
            }
        }

        candidates.sort { $0.words == $1.words ? $0.offset < $1.offset : $0.words > $1.words }

        for candidate in candidates {
            let cave = candidate.offset + Self.headSlackWords * 4
            if let built = try? buildShim(site: site, cave: cave, layout: layout),
               UInt64(built.words.count) <= Self.maxShimWords,
               (try? encodeBranch(link: true, from: site.asbMetaCallOffset, to: cave + built.asbMetaEntryWord * 4, layout: layout, label: "asb-meta")) != nil,
               (try? encodeBranch(link: true, from: site.abaMetaCallOffset, to: cave + built.abaMetaEntryWord * 4, layout: layout, label: "aba-meta")) != nil,
               (try? encodeBranch(link: false, from: site.asbStartHookOffset, to: cave + built.asbStartEntryWord * 4, layout: layout, label: "asb")) != nil,
               (try? encodeBranch(link: false, from: site.abaStartHookOffset, to: cave + built.abaStartEntryWord * 4, layout: layout, label: "aba")) != nil,
               (try? encodeBranch(link: true, from: site.batteryDataSetCallOffset, to: cave + built.batteryDataEntryWord * 4, layout: layout, label: "batterydata")) != nil {
                return cave
            }
        }

        throw PatchfinderError.noCandidate("reachable padding cave for hybrid battery-pack compatibility shim")
    }

    // MARK: - Mach-O fileset helpers

    private func filesetRanges(
        bundleID: String,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> FilesetRanges {
        let entryOff = try findFilesetEntryOffset(bundleID: bundleID, in: image)
        let kCmdCount = try image.readUInt32(at: entryOff + 16)
        var kCmdOff = entryOff + 32
        var cstring: [Range<UInt64>] = []
        var textExec: [Range<UInt64>] = []

        for _ in 0..<kCmdCount {
            guard kCmdOff + 8 <= UInt64(image.count) else { break }
            let cmd = try image.readUInt32(at: kCmdOff)
            let cmdSize = UInt64(try image.readUInt32(at: kCmdOff + 4))
            guard cmdSize >= 8, kCmdOff + cmdSize <= UInt64(image.count) else { break }
            if cmd == 0x19, cmdSize >= 72 { // LC_SEGMENT_64
                let segName = try readFixedString(at: kCmdOff + 8, maxLen: 16, in: image)
                let sectCount = try image.readUInt32(at: kCmdOff + 64)
                var sectOff = kCmdOff + 72
                for _ in 0..<sectCount {
                    guard sectOff + 80 <= kCmdOff + cmdSize else { break }
                    let sectName = try readFixedString(at: sectOff, maxLen: 16, in: image)
                    let size = try image.readUInt64(at: sectOff + 40)
                    let fileOff = UInt64(try image.readUInt32(at: sectOff + 48))
                    if size > 0, fileOff + size <= UInt64(image.count) {
                        if segName == "__TEXT", sectName == "__cstring" {
                            cstring.append(fileOff..<(fileOff + size))
                        } else if segName == "__TEXT_EXEC", sectName == "__text" {
                            textExec.append(fileOff..<(fileOff + size))
                        }
                    }
                    sectOff += 80
                }
            }
            kCmdOff += cmdSize
        }

        guard !cstring.isEmpty, !textExec.isEmpty else {
            throw PatchfinderError.noCandidate("missing __cstring or __TEXT_EXEC,__text in \(bundleID)")
        }
        return FilesetRanges(cstring: cstring, textExec: textExec)
    }

    private func filesetExecutableTextRanges(bundleID: String, in image: BinaryImage) throws -> [Range<UInt64>] {
        let entryOff = try findFilesetEntryOffset(bundleID: bundleID, in: image)
        let kCmdCount = try image.readUInt32(at: entryOff + 16)
        var kCmdOff = entryOff + 32
        var ranges: [Range<UInt64>] = []

        for _ in 0..<kCmdCount {
            guard kCmdOff + 8 <= UInt64(image.count) else { break }
            let cmd = try image.readUInt32(at: kCmdOff)
            let cmdSize = UInt64(try image.readUInt32(at: kCmdOff + 4))
            guard cmdSize >= 8, kCmdOff + cmdSize <= UInt64(image.count) else { break }
            if cmd == 0x19, cmdSize >= 72 {
                let segName = try readFixedString(at: kCmdOff + 8, maxLen: 16, in: image)
                if segName == "__TEXT_EXEC" {
                    let sectCount = try image.readUInt32(at: kCmdOff + 64)
                    var sectOff = kCmdOff + 72
                    for _ in 0..<sectCount {
                        guard sectOff + 80 <= kCmdOff + cmdSize else { break }
                        let sectName = try readFixedString(at: sectOff, maxLen: 16, in: image)
                        let size = try image.readUInt64(at: sectOff + 40)
                        let fileOff = UInt64(try image.readUInt32(at: sectOff + 48))
                        if sectName == "__text", size > 0, fileOff + size <= UInt64(image.count) {
                            ranges.append(fileOff..<(fileOff + size))
                        }
                        sectOff += 80
                    }
                }
            }
            kCmdOff += cmdSize
        }

        guard !ranges.isEmpty else {
            throw PatchfinderError.noCandidate("missing __TEXT_EXEC,__text in \(bundleID)")
        }
        return ranges
    }

    private func findFilesetEntryOffset(bundleID: String, in image: BinaryImage) throws -> UInt64 {
        guard UInt64(image.count) >= 32 else {
            throw PatchfinderError.invalidFixture("image too small for Mach-O header")
        }
        let commandCount = try image.readUInt32(at: 16)
        var commandOffset: UInt64 = 32
        var hits: [UInt64] = []

        for _ in 0..<commandCount {
            guard commandOffset + 8 <= UInt64(image.count) else { break }
            let cmd = try image.readUInt32(at: commandOffset)
            let cmdSize = UInt64(try image.readUInt32(at: commandOffset + 4))
            guard cmdSize >= 8, commandOffset + cmdSize <= UInt64(image.count) else { break }
            if cmd == 0x8000_0035, cmdSize >= 28 { // LC_FILESET_ENTRY
                let fileOffset = try image.readUInt64(at: commandOffset + 16)
                let nameOffset = UInt64(try image.readUInt32(at: commandOffset + 24))
                if nameOffset < cmdSize {
                    let raw = try image.bytes(at: commandOffset + nameOffset, count: Int(cmdSize - nameOffset))
                    let entryName = String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
                    if entryName == bundleID {
                        hits.append(fileOffset)
                    }
                }
            }
            commandOffset += cmdSize
        }

        guard hits.count == 1 else {
            if hits.isEmpty {
                throw PatchfinderError.noCandidate("LC_FILESET_ENTRY \(bundleID)")
            }
            throw PatchfinderError.ambiguousAnchor("LC_FILESET_ENTRY \(bundleID)", count: hits.count)
        }
        return hits[0]
    }

    private func readFixedString(at offset: UInt64, maxLen: Int, in image: BinaryImage) throws -> String {
        let raw = try image.bytes(at: offset, count: maxLen)
        return String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
    }

    private func uniqueCStringOffset(
        _ value: String,
        in ranges: [Range<UInt64>],
        image: BinaryImage
    ) throws -> UInt64 {
        let needle = Data(value.utf8) + Data([0])
        var matches: [UInt64] = []
        for range in ranges {
            let chunk = try image.bytes(at: range.lowerBound, count: Int(range.upperBound - range.lowerBound))
            var searchStart = chunk.startIndex
            while let found = chunk.range(of: needle, in: searchStart..<chunk.endIndex) {
                let beforeOK = found.lowerBound == chunk.startIndex || chunk[found.lowerBound - 1] == 0
                if beforeOK {
                    matches.append(range.lowerBound + UInt64(found.lowerBound - chunk.startIndex))
                }
                searchStart = found.upperBound
            }
        }
        guard matches.count == 1 else {
            if matches.isEmpty {
                throw PatchfinderError.noCandidate("exact cstring \(value)")
            }
            throw PatchfinderError.ambiguousAnchor("exact cstring \(value)", count: matches.count)
        }
        return matches[0]
    }

    // MARK: - Instruction helpers

    private static func isStrhWzrX19(_ word: UInt32) -> Bool {
        // Unsigned-offset `STRH WZR, [X19, #imm]` (`0x7900_027F` | (imm12 << 10)).
        (word & 0xFFC0_03FF) == 0x7900_027F
    }

    private func encodeBranch(
        link: Bool,
        from fromOffset: UInt64,
        to toOffset: UInt64,
        layout: MachOLayout,
        label: String
    ) throws -> UInt32 {
        guard let fromVA = layout.virtualAddress(forFileOffset: fromOffset),
              let toVA = layout.virtualAddress(forFileOffset: toOffset)
        else {
            throw PatchfinderError.noCandidate("missing VA for \(label) branch")
        }
        return try encodeBranchVA(link: link, from: fromVA, to: toVA, label: label)
    }

    private func encodeBranchVA(
        link: Bool,
        from fromVA: UInt64,
        to toVA: UInt64,
        label: String
    ) throws -> UInt32 {
        guard let word = ARM64.encodeDirectBranch(link: link, instructionOffset: fromVA, target: toVA) else {
            throw PatchfinderError.noCandidate("branch out of range for \(label): \(fromVA.hex) -> \(toVA.hex)")
        }
        return word
    }

    private func encodeADRP(register: UInt32, at pcVA: UInt64, target: UInt64, label: String) throws -> UInt32 {
        guard let word = ARM64.encodeADRP(register: register, instructionOffset: pcVA, target: target) else {
            throw PatchfinderError.noCandidate("ADRP out of range for \(label): \(pcVA.hex) -> \(target.hex)")
        }
        return word
    }

    private func encodeAddImm(dst: UInt32, src: UInt32, imm: UInt32, label: String) throws -> UInt32 {
        guard let word = ARM64.encodeAddImmediate(destination: dst, source: src, immediate: imm) else {
            throw PatchfinderError.noCandidate("ADD immediate out of range for \(label): \(imm.hex)")
        }
        return word
    }

    private func encodeADR(register: UInt32, at pcVA: UInt64, target: UInt64, label: String) throws -> UInt32 {
        let delta = Int64(bitPattern: target) - Int64(bitPattern: pcVA)
        guard delta >= -(1 << 20), delta < (1 << 20), register < 32 else {
            throw PatchfinderError.noCandidate("ADR out of range for \(label): \(pcVA.hex) -> \(target.hex)")
        }
        let imm = UInt32(truncatingIfNeeded: delta) & 0x1F_FFFF
        let immlo = imm & 0x3
        let immhi = (imm >> 2) & 0x7_FFFF
        return 0x1000_0000 | (immlo << 29) | (immhi << 5) | register
    }
}
