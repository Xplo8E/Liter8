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
/// All four hooks share one 130-word (`520`-byte) cave inside the longest zero run
/// of `com.apple.kernel.__TEXT_EXEC,__text` at `headSlackWords = 2304`,
/// `tailReserveWords = 896`, disjoint from `KernelHybridSysctlResolver` (`64`),
/// `KernelHybridIOMFBResolver` (`256`), `KernelHybridHIDEventResolver` (`512`),
/// `KernelHybridIOGPUResolver` (`1024`), `KernelHybridPrivGrantResolver` (`1536`),
/// `KernelHybridWorkloopFlagResolver` (`1792`), `KernelHybridIOSurfaceResolver` (`2048`),
/// `KernelHybridSkywalkSysctlsResolver` (`2560`), and tail-allocated `KernelExecSetuidResolver`:
///
/// 4. **Mirror top-level `"VirtualTemperature"` into `"BatteryData"`:**
///    Hooks `AppleSmartBattery`'s unique `IORegistryEntry::setProperty(this, kBatteryDataSym, newDict)`
///    call. `24B156` `dasd` (`batteryTemperatureReader`) matches `AppleSmartBatteryPack` and reads
///    `BatteryData[@"VirtualTemperature"]`, whereas `22H390` publishes `"VirtualTemperature"` only
///    at the top level of `AppleSmartBattery`. The shim fetches `this->getProperty(kVirtualTempSym)`
///    (vtable `+0x108`, PAC `0x82eb`), writes it into the freshly constructed, unpublished `newDict`
///    via `OSDictionary::setObject` (vtable `+0xf0`, PAC `0x8d9e`), and tail-branches to
///    `IORegistryEntry::setProperty(OSSymbol const*, OSObject*)`.
///
/// 1. **Insert `"AppleSmartBatteryPack"` into `AppleSmartBattery`'s superclass chain:**
///    Hooks `AppleSmartBattery::gMetaClass`'s `BL OSMetaClass::OSMetaClass` call so it
///    allocates an immortal `0x28`-byte `OSMetaClass` via the kext's own
///    `OSObject::operator new(kallocView, 0x28)` helper (falling back cleanly to the
///    original superclass on allocation failure), zeroes it, constructs
///    `OSMetaClass(packMeta, "AppleSmartBatteryPack", IOPMPowerSource::gMetaClass, classSize)`,
///    and passes `packMeta` as `AppleSmartBattery`'s superclass. Both
///    `IOServiceMatching("AppleSmartBatteryPack")` and `IOObjectConformsTo(..., "AppleSmartBatteryPack")`
///    now match `AppleSmartBattery`, while `getClassName()` remains `"AppleSmartBattery"`
///    and all existing `AppleSmartBattery` / `IOPMPowerSource` matches stay intact.
/// 2. **Publish `"ID" = 0` on `AppleSmartBattery`:**
///    Hooks `AppleSmartBattery::start` immediately after `super::start` returns
///    non-zero, invokes `IORegistryEntry::setProperty("ID", 0, 32)` (vtable `+0xe0`,
///    PAC discriminator `0x13f6`), executes the displaced `STRH WZR, [X19, #imm]`, and
///    resumes.
/// 3. **Publish `"PackIndex" = 0` on `AppleBatteryAuth`:**
///    Hooks `AppleBatteryAuth::start` immediately before `registerService(0)` (vtable
///    `+0x2a0`, PAC discriminator `0x7d59`), invokes
///    `IORegistryEntry::setProperty("PackIndex", 0, 32)`, executes the displaced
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

    private static let metaShimOffsetWords: UInt64 = 0     // 27 words [0..26]
    private static let asbStartShimOffsetWords: UInt64 = 27 // 23 words [27..49]
    private static let abaStartShimOffsetWords: UInt64 = 50 // 23 words [50..72]
    private static let packStringOffsetWords: UInt64 = 73   // 6 words  [73..78] "AppleSmartBatteryPack\0\0\0"
    private static let idStringOffsetWords: UInt64 = 79     // 1 word   [79]     "ID\0\0"
    private static let packIdxStringOffsetWords: UInt64 = 80 // 3 words [80..82] "PackIndex\0\0\0"
    private static let batteryDataShimOffsetWords: UInt64 = 83 // 47 words [83..129]
    static let batteryDataShimWordCount: UInt64 = 47
    static let shimWordCount: UInt64 = 130

    /// Disjoint from `Sysctl` (64), `IOMFB` (256), `HIDEvent` (512),
    /// `IOGPU` (1024), `PrivGrant` (1536), `WorkloopFlag` (1792),
    /// `IOSurface` (2048), and tail caves (`Setuid` 3279..3354).
    static let headSlackWords: UInt64 = 2304
    static let tailReserveWords: UInt64 = 896

    private static let pacibsp: UInt32 = 0xD503_237F
    private static let btiC: UInt32 = 0xD503_245F
    private static let ldrX16FromX19: UInt32 = 0xF940_0270
    private static let brkC472: UInt32 = 0xD438_8E40
    private static let osMetaClassSize: UInt32 = 0x28

    /// C++ vtable slots observed in `22H390` `IORegistryEntry` / `IOService` / `OSDictionary`.
    private static let setPropertyU64VtabOffset: UInt32 = 0xE0
    private static let setPropertyU64PACDisc: UInt16 = 0x13F6
    private static let getPropertySymVtabOffset: UInt32 = 0x108
    private static let getPropertySymPACDisc: UInt16 = 0x82EB
    private static let dictSetObjectVtabOffset: UInt32 = 0xF0
    private static let dictSetObjectPACDisc: UInt16 = 0x8D9E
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
        let kernelTextRanges = try filesetExecutableTextRanges(bundleID: Self.kernelKextID, in: image)

        let site = try locateSite(in: image, layout: layout, kextRanges: kextRanges)
        let cave: UInt64
        if let existingCave = site.existingCave {
            cave = existingCave
            let expectedShim = try buildShim(site: site, cave: cave, layout: layout)
            for (index, expectedWord) in expectedShim.enumerated() {
                let actual = try image.readUInt32(at: cave + UInt64(index * 4))
                guard actual == expectedWord else {
                    throw PatchfinderError.noCandidate(
                        "hybrid battery-pack already-applied cave mismatch at word \(index): \(actual.hex) != \(expectedWord.hex)"
                    )
                }
            }
        } else {
            cave = try resolvePaddingCave(
                site: site,
                searchRanges: kernelTextRanges,
                in: image,
                layout: layout
            )
        }

        let shimWords = try buildShim(site: site, cave: cave, layout: layout)
        let metaCallPatch = try encodeBranch(
            link: true,
            from: site.asbMetaCallOffset,
            to: cave + Self.metaShimOffsetWords * 4,
            layout: layout,
            label: "AppleSmartBattery OSMetaClass ctor"
        )
        let asbStartPatch = try encodeBranch(
            link: false,
            from: site.asbStartHookOffset,
            to: cave + Self.asbStartShimOffsetWords * 4,
            layout: layout,
            label: "AppleSmartBattery::start"
        )
        let abaStartPatch = try encodeBranch(
            link: false,
            from: site.abaStartHookOffset,
            to: cave + Self.abaStartShimOffsetWords * 4,
            layout: layout,
            label: "AppleBatteryAuth::start"
        )
        let batteryDataPatch = try encodeBranch(
            link: true,
            from: site.batteryDataSetCallOffset,
            to: cave + Self.batteryDataShimOffsetWords * 4,
            layout: layout,
            label: "AppleSmartBattery BatteryData VirtualTemperature"
        )

        let existingOrigZero = Data(count: 4)
        var records: [PatchRecord] = []
        records.reserveCapacity(Int(Self.shimWordCount) + 4)

        for (index, word) in shimWords.enumerated() {
            let wordOff = cave + UInt64(index * 4)
            var le = word.littleEndian
            let replacement = withUnsafeBytes(of: &le) { Data($0) }
            records.append(PatchRecord(
                id: "kernel.hybrid-battery-pack.shim.\(index)",
                component: "kernel",
                offset: wordOff,
                originalBytes: existingOrigZero,
                replacementBytes: replacement,
                summary: "Install hybrid multi-pack battery IORegistry compatibility shim word \(index)/\(Self.shimWordCount).",
                evidence: [
                    "AppleSmartBatteryManagerEmbedded -> AppleSmartBatteryPack + ID=0 + PackIndex=0",
                    "Cave inside com.apple.kernel.__TEXT_EXEC,__text (headSlack=\(Self.headSlackWords), tailReserve=\(Self.tailReserveWords))",
                ]
            ))
        }

        records.append(PatchRecord(
            id: "kernel.hybrid-battery-pack.asb-metaclass-ctor",
            component: "kernel",
            offset: site.asbMetaCallOffset,
            original: site.origAsbMetaCallWord,
            replacement: metaCallPatch,
            summary: "Insert AppleSmartBatteryPack OSMetaClass above AppleSmartBattery during kext initialization.",
            evidence: [
                "Original BL target: \(site.osMetaClassCtorVA.hex)",
                "AppleSmartBattery classSize: \(UInt64(site.asbClassSize).hex)",
                "kalloc_type_view: \(site.kallocViewVA.hex) (OSObject::operator new \(site.osObjectNewVA.hex))",
            ]
        ))

        records.append(PatchRecord(
            id: "kernel.hybrid-battery-pack.asb-start-id",
            component: "kernel",
            offset: site.asbStartHookOffset,
            original: site.origAsbStartHookWord,
            replacement: asbStartPatch,
            summary: "Publish ID=0 on AppleSmartBattery after super::start succeeds.",
            evidence: [
                "AppleSmartBattery::start entry: \(site.asbStartVA.hex)",
                "Displaced STRH WZR, [X19, #imm]: \(site.origAsbStartHookWord.hex)",
                "Calls IORegistryEntry::setProperty(\"ID\", 0, 32) at vtable +0xe0 (PAC 0x13f6)",
            ]
        ))

        records.append(PatchRecord(
            id: "kernel.hybrid-battery-pack.aba-start-packindex",
            component: "kernel",
            offset: site.abaStartHookOffset,
            original: Self.ldrX16FromX19,
            replacement: abaStartPatch,
            summary: "Publish PackIndex=0 on AppleBatteryAuth before registerService(0).",
            evidence: [
                "AppleBatteryAuth::start entry: \(site.abaStartVA.hex)",
                "Hook immediately before registerService(0) (+0x2a0, PAC 0x7d59)",
                "Calls IORegistryEntry::setProperty(\"PackIndex\", 0, 32) at vtable +0xe0 (PAC 0x13f6)",
            ]
        ))

        records.append(PatchRecord(
            id: "kernel.hybrid-battery-pack.batterydata-virtualtemp",
            component: "kernel",
            offset: site.batteryDataSetCallOffset,
            original: site.origBatteryDataSetCallWord,
            replacement: batteryDataPatch,
            summary: "Mirror top-level VirtualTemperature into BatteryData before publishing BatteryData on AppleSmartBattery.",
            evidence: [
                "Original BL target (IORegistryEntry::setProperty): \(site.setPropertySymVA.hex)",
                "BatteryData OSSymbol global: \(site.batteryDataSymVA.hex)",
                "VirtualTemperature OSSymbol global: \(site.virtualTempSymVA.hex)",
            ]
        ))

        return records
    }

    // MARK: - Internal types

    private struct BatterySite {
        let asbMetaCallOffset: UInt64
        let origAsbMetaCallWord: UInt32
        let osMetaClassCtorVA: UInt64
        let asbClassSize: UInt16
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
        let existingCave: UInt64?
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
        kextRanges: FilesetRanges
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

        guard asbMeta.classSize >= Self.osMetaClassSize else {
            throw PatchfinderError.invalidFixture(
                "AppleSmartBattery classSize \(UInt64(asbMeta.classSize).hex) smaller than OSMetaClass (\(UInt64(Self.osMetaClassSize).hex))"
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
        let kernelTextRanges = try filesetExecutableTextRanges(bundleID: Self.kernelKextID, in: image)
        let batteryDataSetInfo = try locateBatteryDataSetCall(
            batteryDataSymVA: batteryDataSymVA,
            in: kextRanges.textExec,
            kernelTextRanges: kernelTextRanges,
            image: image,
            layout: layout
        )

        // Distinguish clean vs already-applied state consistently across all 4 sites.
        let metaAlreadyPatched = isPotentialCaveBranch(
            targetVA: asbMeta.blTargetVA,
            expectedOffsetWithinCave: Self.metaShimOffsetWords * 4,
            kernelTextRanges: kernelTextRanges,
            image: image,
            layout: layout
        )

        let asbPatchedCave = asbStartInfo.existingCave
        let abaPatchedCave = abaStartInfo.existingCave
        let bdPatchedCave = batteryDataSetInfo.existingCave
        let metaPatchedCave: UInt64? = metaAlreadyPatched
            ? layout.fileOffset(forVirtualAddress: asbMeta.blTargetVA).map { $0 - Self.metaShimOffsetWords * 4 }
            : nil

        let existingCave: UInt64?
        let osMetaClassCtorVA: UInt64
        let origAsbMetaCallWord: UInt32
        let origAsbStartHookWord: UInt32
        let setPropertySymVA: UInt64
        let origBatteryDataSetCallWord: UInt32

        let patchedCount = [metaPatchedCave, asbPatchedCave, abaPatchedCave, bdPatchedCave].compactMap { $0 }.count
        if patchedCount == 0 {
            existingCave = nil
            osMetaClassCtorVA = asbMeta.blTargetVA
            origAsbMetaCallWord = try image.readUInt32(at: asbMeta.callOffset)
            origAsbStartHookWord = asbStartInfo.hookWord
            setPropertySymVA = batteryDataSetInfo.targetVA
            origBatteryDataSetCallWord = batteryDataSetInfo.callWord
        } else if patchedCount == 4,
                  let mCave = metaPatchedCave,
                  let sCave = asbPatchedCave,
                  let aCave = abaPatchedCave,
                  let bCave = bdPatchedCave,
                  mCave == sCave,
                  sCave == aCave,
                  aCave == bCave {
            // Confirm mCave starts with pacibsp and recover the original OSMetaClass ctor target from word [22].
            let caveByteLen = Self.shimWordCount * 4
            guard (mCave & 3) == 0,
                  kernelTextRanges.contains(where: { $0.lowerBound <= mCave && mCave + caveByteLen <= $0.upperBound }),
                  let caveVA = layout.virtualAddress(forFileOffset: mCave),
                  let metaCallVA = layout.virtualAddress(forFileOffset: asbMeta.callOffset),
                  let bdCallVA = layout.virtualAddress(forFileOffset: batteryDataSetInfo.callOffset)
            else {
                throw PatchfinderError.noCandidate("hybrid battery-pack already-applied cave out of bounds")
            }
            let ctorBranchWord = try image.readUInt32(at: mCave + 22 * 4)
            guard let recoveredCtorVA = ARM64.branchLinkTarget(instruction: ctorBranchWord, at: caveVA + 22 * 4),
                  let encodedOrigMetaCall = ARM64.encodeDirectBranch(link: true, instructionOffset: metaCallVA, target: recoveredCtorVA)
            else {
                throw PatchfinderError.noCandidate("hybrid battery-pack could not recover original OSMetaClass ctor")
            }
            let displacedStrh = try image.readUInt32(at: mCave + (Self.asbStartShimOffsetWords + 21) * 4)
            guard Self.isStrhWzrX19(displacedStrh) else {
                throw PatchfinderError.noCandidate("hybrid battery-pack displaced STRH mismatch: \(displacedStrh.hex)")
            }
            let setPropTailWord = try image.readUInt32(at: mCave + (Self.batteryDataShimOffsetWords + 46) * 4)
            guard let recoveredSetPropVA = ARM64.directBranchTarget(
                instruction: setPropTailWord,
                at: caveVA + (Self.batteryDataShimOffsetWords + 46) * 4
            ),
                  let encodedOrigBdCall = ARM64.encodeDirectBranch(link: true, instructionOffset: bdCallVA, target: recoveredSetPropVA)
            else {
                throw PatchfinderError.noCandidate("hybrid battery-pack could not recover original BatteryData setProperty target")
            }
            existingCave = mCave
            osMetaClassCtorVA = recoveredCtorVA
            origAsbMetaCallWord = encodedOrigMetaCall
            origAsbStartHookWord = displacedStrh
            setPropertySymVA = recoveredSetPropVA
            origBatteryDataSetCallWord = encodedOrigBdCall
        } else {
            throw PatchfinderError.noCandidate(
                "hybrid battery-pack found inconsistent partial patch state (meta=\(metaPatchedCave?.hex ?? "clean"), asb=\(asbPatchedCave?.hex ?? "clean"), aba=\(abaPatchedCave?.hex ?? "clean"), bd=\(bdPatchedCave?.hex ?? "clean"))"
            )
        }

        // Cross-check AppleBatteryAuth's OSMetaClass ctor matches the same OSMetaClass::OSMetaClass target.
        guard abaMeta.blTargetVA == osMetaClassCtorVA else {
            throw PatchfinderError.noCandidate(
                "OSMetaClass ctor mismatch: ASB \(osMetaClassCtorVA.hex) vs ABA \(abaMeta.blTargetVA.hex)"
            )
        }
        try validateSetPropertySymPrologue(atVA: setPropertySymVA, in: image, layout: layout)

        return BatterySite(
            asbMetaCallOffset: asbMeta.callOffset,
            origAsbMetaCallWord: origAsbMetaCallWord,
            osMetaClassCtorVA: osMetaClassCtorVA,
            asbClassSize: asbMeta.classSize,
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
                          tgtOff >= Self.asbStartShimOffsetWords * 4 {
                    hookCandidates.append((hookOff, w3, tgtOff - Self.asbStartShimOffsetWords * 4))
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
                          tgtOff >= Self.abaStartShimOffsetWords * 4 {
                    candidates.append((off, tgtOff - Self.abaStartShimOffsetWords * 4))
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

    private func isPotentialCaveBranch(
        targetVA: UInt64,
        expectedOffsetWithinCave: UInt64,
        kernelTextRanges: [Range<UInt64>],
        image: BinaryImage,
        layout: MachOLayout
    ) -> Bool {
        guard let targetOff = layout.fileOffset(forVirtualAddress: targetVA),
              targetOff >= expectedOffsetWithinCave
        else { return false }
        let caveOff = targetOff - expectedOffsetWithinCave
        let caveByteLen = Self.shimWordCount * 4
        guard (caveOff & 3) == 0,
              kernelTextRanges.contains(where: { $0.lowerBound <= caveOff && caveOff + caveByteLen <= $0.upperBound }),
              (try? image.readUInt32(at: caveOff)) == Self.pacibsp,
              (try? image.readUInt32(at: caveOff + 4)) == 0xD101_03FF,
              (try? image.readUInt32(at: caveOff + 8)) == 0xA900_07E0,
              (try? image.readUInt32(at: caveOff + 12)) == 0xA901_0FE2,
              (try? image.readUInt32(at: caveOff + 16)) == 0xA902_53F3,
              (try? image.readUInt32(at: caveOff + 20)) == 0xA903_7BFD,
              (try? image.readUInt32(at: caveOff + 24)) == 0x9100_C3FD
        else { return false }
        return true
    }

    // MARK: - Shim builder

    private func buildShim(
        site: BatterySite,
        cave: UInt64,
        layout: MachOLayout
    ) throws -> [UInt32] {
        guard let caveVA = layout.virtualAddress(forFileOffset: cave),
              let asbResumeVA = layout.virtualAddress(forFileOffset: site.asbStartHookOffset + 4),
              let abaResumeVA = layout.virtualAddress(forFileOffset: site.abaStartHookOffset + 4)
        else {
            throw PatchfinderError.noCandidate("missing VA for battery-pack shim cave or resume sites")
        }

        let packStrVA = caveVA + Self.packStringOffsetWords * 4
        let idStrVA = caveVA + Self.idStringOffsetWords * 4
        let packIdxStrVA = caveVA + Self.packIdxStringOffsetWords * 4

        let metaBaseVA = caveVA + Self.metaShimOffsetWords * 4
        let kallocAdrp = try encodeADRP(register: 0, at: metaBaseVA + 7 * 4, target: site.kallocViewVA, label: "kallocView adrp")
        let kallocAdd = try encodeAddImm(dst: 0, src: 0, imm: UInt32(site.kallocViewVA & 0xFFF), label: "kallocView add")
        let blNew = try encodeBranchVA(link: true, from: metaBaseVA + 10 * 4, to: site.osObjectNewVA, label: "OSObject::operator new")
        let adrPackStr = try encodeADR(register: 1, at: metaBaseVA + 16 * 4, target: packStrVA, label: "AppleSmartBatteryPack str")
        let blCtorPack = try encodeBranchVA(link: true, from: metaBaseVA + 18 * 4, to: site.osMetaClassCtorVA, label: "OSMetaClass ctor (pack)")
        let blCtorAsb = try encodeBranchVA(link: true, from: metaBaseVA + 22 * 4, to: site.osMetaClassCtorVA, label: "OSMetaClass ctor (ASB)")

        // [0..26]: AppleSmartBattery OSMetaClass shim (27 words)
        let metaWords: [UInt32] = [
            Self.pacibsp,    // [0]  pacibsp
            0xD101_03FF,     // [1]  sub  sp, sp, #0x40
            0xA900_07E0,     // [2]  stp  x0, x1, [sp, #0x00]      ; (&ASB::gMetaClass, "AppleSmartBattery")
            0xA901_0FE2,     // [3]  stp  x2, x3, [sp, #0x10]      ; (&IOPMPowerSource::gMetaClass, classSize)
            0xA902_53F3,     // [4]  stp  x19, x20, [sp, #0x20]
            0xA903_7BFD,     // [5]  stp  x29, x30, [sp, #0x30]
            0x9100_C3FD,     // [6]  add  x29, sp, #0x30
            kallocAdrp,      // [7]  adrp x0, kallocView@PAGE
            kallocAdd,       // [8]  add  x0, x0, kallocView@PAGEOFF
            ARM64.encodeMOVZ32(destination: 1, immediate: UInt16(Self.osMetaClassSize))!, // [9] mov w1, #0x28
            blNew,           // [10] bl   OSObject::operator new
            0xB400_0120,     // [11] cbz  x0, +9 (-> [20], fallback to original superclass)
            0xA900_7C1F,     // [12] stp  xzr, xzr, [x0, #0x00]
            0xA901_7C1F,     // [13] stp  xzr, xzr, [x0, #0x10]
            0xF900_101F,     // [14] str  xzr, [x0, #0x20]
            0xAA00_03F3,     // [15] mov  x19, x0
            adrPackStr,      // [16] adr  x1, "AppleSmartBatteryPack"
            0xA941_0FE2,     // [17] ldp  x2, x3, [sp, #0x10]
            blCtorPack,      // [18] bl   OSMetaClass::OSMetaClass(packMeta, "AppleSmartBatteryPack", origSuper, classSize)
            0xF900_0BF3,     // [19] str  x19, [sp, #0x10]         ; replace saved x2 with packMeta
            0xA940_07E0,     // [20] ldp  x0, x1, [sp, #0x00]
            0xA941_0FE2,     // [21] ldp  x2, x3, [sp, #0x10]
            blCtorAsb,       // [22] bl   OSMetaClass::OSMetaClass(&ASB::gMetaClass, "AppleSmartBattery", x2, classSize)
            0xA943_7BFD,     // [23] ldp  x29, x30, [sp, #0x30]
            0xA942_53F3,     // [24] ldp  x19, x20, [sp, #0x20]
            0x9101_03FF,     // [25] add  sp, sp, #0x40
            0xD65F_0FFF,     // [26] retab
        ]

        // [27..49]: AppleSmartBattery::start setProperty("ID", 0, 32) (23 words)
        let asbBaseVA = caveVA + Self.asbStartShimOffsetWords * 4
        let asbWords = try buildSetPropertyShim(
            baseVA: asbBaseVA,
            keyVA: idStrVA,
            displaced: site.origAsbStartHookWord,
            resumeVA: asbResumeVA,
            label: "asb-start"
        )

        // [50..72]: AppleBatteryAuth::start setProperty("PackIndex", 0, 32) (23 words)
        let abaBaseVA = caveVA + Self.abaStartShimOffsetWords * 4
        let abaWords = try buildSetPropertyShim(
            baseVA: abaBaseVA,
            keyVA: packIdxStrVA,
            displaced: Self.ldrX16FromX19,
            resumeVA: abaResumeVA,
            label: "aba-start"
        )

        let packStrWords = packCStringWords("AppleSmartBatteryPack", expectedWords: 6)
        let idStrWords = packCStringWords("ID", expectedWords: 1)
        let packIdxStrWords = packCStringWords("PackIndex", expectedWords: 3)

        // [83..129]: Mirror top-level VirtualTemperature into BatteryData before setProperty (47 words)
        let batteryDataBaseVA = caveVA + Self.batteryDataShimOffsetWords * 4
        let batteryDataWords = try buildBatteryDataVirtualTempShim(
            baseVA: batteryDataBaseVA,
            batteryDataSymVA: site.batteryDataSymVA,
            virtualTempSymVA: site.virtualTempSymVA,
            setPropertySymVA: site.setPropertySymVA
        )

        let combined = metaWords + asbWords + abaWords + packStrWords + idStrWords + packIdxStrWords + batteryDataWords
        precondition(UInt64(combined.count) == Self.shimWordCount)
        return combined
    }

    private func buildBatteryDataVirtualTempShim(
        baseVA: UInt64,
        batteryDataSymVA: UInt64,
        virtualTempSymVA: UInt64,
        setPropertySymVA: UInt64
    ) throws -> [UInt32] {
        guard (virtualTempSymVA & 7) == 0, (batteryDataSymVA & 7) == 0 else {
            throw PatchfinderError.noCandidate("unaligned OSSymbol global for BatteryData/VirtualTemperature")
        }
        let vtAdrp1 = try encodeADRP(register: 8, at: baseVA + 2 * 4, target: virtualTempSymVA, label: "vtSym adrp 1")
        let vtLdr1 = UInt32(0xF940_0101) | (UInt32((virtualTempSymVA & 0xFFF) >> 3) << 10)
        let vtAdrp2 = try encodeADRP(register: 8, at: baseVA + 24 * 4, target: virtualTempSymVA, label: "vtSym adrp 2")
        let vtLdr2 = UInt32(0xF940_0101) | (UInt32((virtualTempSymVA & 0xFFF) >> 3) << 10)
        let bdAdrp = try encodeADRP(register: 8, at: baseVA + 41 * 4, target: batteryDataSymVA, label: "bdSym adrp")
        let bdLdr = UInt32(0xF940_0101) | (UInt32((batteryDataSymVA & 0xFFF) >> 3) << 10)
        let bSetProp = try encodeBranchVA(link: false, from: baseVA + 46 * 4, to: setPropertySymVA, label: "BatteryData setProperty tail")

        let movkVtab = UInt32(0xF2E0_0011) | (UInt32(Self.vtableAuthPACDisc) << 5)
        let movGetPropOff = UInt32(0xD280_0011) | (Self.getPropertySymVtabOffset << 5)
        let movkGetProp = UInt32(0xF2E0_0011) | (UInt32(Self.getPropertySymPACDisc) << 5)
        let ldrSetObjSlot = UInt32(0xF840_0E08) | ((Self.dictSetObjectVtabOffset & 0x1FF) << 12)
        let movkSetObj = UInt32(0xF2E0_0011) | (UInt32(Self.dictSetObjectPACDisc) << 5)

        let words: [UInt32] = [
            0xA9BF_7BFD,     // [0]  stp   x29, x30, [sp, #-0x10]!
            0x9100_03FD,     // [1]  mov   x29, sp
            vtAdrp1,         // [2]  adrp  x8, vtSym@PAGE
            vtLdr1,          // [3]  ldr   x1, [x8, vtSym@PAGEOFF]
            0xB400_04A1,     // [4]  cbz   x1, +37 (-> [41])
            0xF940_0290,     // [5]  ldr   x16, [x20]            ; AppleSmartBattery* vtable
            0xAA14_03F1,     // [6]  mov   x17, x20
            movkVtab,        // [7]  movk  x17, #0xcda1, lsl #48
            0xDAC1_1A30,     // [8]  autda x16, x17
            0xAA10_03F1,     // [9]  mov   x17, x16
            0xDAC1_47F1,     // [10] xpacd x17
            0xEB11_021F,     // [11] cmp   x16, x17
            0x5400_0040,     // [12] b.eq  +2 (-> [14])
            Self.brkC472,    // [13] brk   #0xc472
            movGetPropOff,   // [14] mov   x17, #0x108           ; IORegistryEntry::getProperty(OSSymbol const*)
            0x8B11_0210,     // [15] add   x16, x16, x17
            0xF940_0208,     // [16] ldr   x8, [x16]
            0xAA10_03E9,     // [17] mov   x9, x16
            0xAA14_03E0,     // [18] mov   x0, x20
            0xAA09_03F1,     // [19] mov   x17, x9
            movkGetProp,     // [20] movk  x17, #0x82eb, lsl #48
            0xD73F_0911,     // [21] blraa x8, x17
            0xB400_0260,     // [22] cbz   x0, +19 (-> [41])
            0xAA00_03E2,     // [23] mov   x2, x0                ; value = VirtualTemperature OSNumber*
            vtAdrp2,         // [24] adrp  x8, vtSym@PAGE
            vtLdr2,          // [25] ldr   x1, [x8, vtSym@PAGEOFF]
            Self.ldrX16FromX19, // [26] ldr x16, [x19]          ; fresh BatteryData OSDictionary* vtable
            0xAA13_03F1,     // [27] mov   x17, x19
            movkVtab,        // [28] movk  x17, #0xcda1, lsl #48
            0xDAC1_1A30,     // [29] autda x16, x17
            0xAA10_03F1,     // [30] mov   x17, x16
            0xDAC1_47F1,     // [31] xpacd x17
            0xEB11_021F,     // [32] cmp   x16, x17
            0x5400_0040,     // [33] b.eq  +2 (-> [35])
            Self.brkC472,    // [34] brk   #0xc472
            ldrSetObjSlot,   // [35] ldr   x8, [x16, #0xf0]!     ; OSDictionary::setObject(OSSymbol*, OSMetaClassBase*)
            0xAA10_03E9,     // [36] mov   x9, x16
            0xAA13_03E0,     // [37] mov   x0, x19
            0xAA09_03F1,     // [38] mov   x17, x9
            movkSetObj,      // [39] movk  x17, #0x8d9e, lsl #48
            0xD73F_0911,     // [40] blraa x8, x17
            bdAdrp,          // [41] adrp  x8, bdSym@PAGE
            bdLdr,           // [42] ldr   x1, [x8, bdSym@PAGEOFF]
            0xAA14_03E0,     // [43] mov   x0, x20
            0xAA13_03E2,     // [44] mov   x2, x19
            0xA8C1_7BFD,     // [45] ldp   x29, x30, [sp], #0x10
            bSetProp,        // [46] b     IORegistryEntry::setProperty(OSSymbol const*, OSObject*)
        ]
        precondition(UInt64(words.count) == Self.batteryDataShimWordCount)
        return words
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
                    let isCave = isPotentialCaveBranch(
                        targetVA: tgtVA,
                        expectedOffsetWithinCave: Self.batteryDataShimOffsetWords * 4,
                        kernelTextRanges: kernelTextRanges,
                        image: image,
                        layout: layout
                    )
                    let caveOff: UInt64? = isCave
                        ? layout.fileOffset(forVirtualAddress: tgtVA).map { $0 - Self.batteryDataShimOffsetWords * 4 }
                        : nil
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

    private func buildSetPropertyShim(
        baseVA: UInt64,
        keyVA: UInt64,
        displaced: UInt32,
        resumeVA: UInt64,
        label: String
    ) throws -> [UInt32] {
        let adrKey = try encodeADR(register: 1, at: baseVA + 14 * 4, target: keyVA, label: "\(label) key adr")
        let bResume = try encodeBranchVA(link: false, from: baseVA + 22 * 4, to: resumeVA, label: "\(label) resume")
        let movkVtab = UInt32(0xF2E0_0011) | (UInt32(Self.vtableAuthPACDisc) << 5)
        let movkSetProp = UInt32(0xF2E0_0011) | (UInt32(Self.setPropertyU64PACDisc) << 5)
        let ldrVtabSlot = UInt32(0xF840_0E08) | ((Self.setPropertyU64VtabOffset & 0x1FF) << 12) // ldr x8, [x16, #0xe0]!
        return [
            0xA9BF_7BFD,     // [0]  stp   x29, x30, [sp, #-0x10]!
            0x9100_03FD,     // [1]  mov   x29, sp
            Self.ldrX16FromX19, // [2] ldr x16, [x19]
            0xAA13_03F1,     // [3]  mov   x17, x19
            movkVtab,        // [4]  movk  x17, #0xcda1, lsl #48
            0xDAC1_1A30,     // [5]  autda x16, x17
            0xAA10_03F1,     // [6]  mov   x17, x16
            0xDAC1_47F1,     // [7]  xpacd x17
            0xEB11_021F,     // [8]  cmp   x16, x17
            0x5400_0040,     // [9]  b.eq  +2 (-> [11])
            Self.brkC472,    // [10] brk   #0xc472
            ldrVtabSlot,     // [11] ldr   x8, [x16, #0xe0]!
            0xAA10_03E9,     // [12] mov   x9, x16
            0xAA13_03E0,     // [13] mov   x0, x19
            adrKey,          // [14] adr   x1, key
            0xD280_0002,     // [15] mov   x2, #0
            0x5280_0403,     // [16] mov   w3, #32
            0xAA09_03F1,     // [17] mov   x17, x9
            movkSetProp,     // [18] movk  x17, #0x13f6, lsl #48
            0xD73F_0911,     // [19] blraa x8, x17
            0xA8C1_7BFD,     // [20] ldp   x29, x30, [sp], #0x10
            displaced,       // [21] displaced instruction
            bResume,         // [22] b     resumeVA
        ]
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
            if (try? buildShim(site: site, cave: cave, layout: layout)) != nil,
               (try? encodeBranch(link: true, from: site.asbMetaCallOffset, to: cave + Self.metaShimOffsetWords * 4, layout: layout, label: "meta")) != nil,
               (try? encodeBranch(link: false, from: site.asbStartHookOffset, to: cave + Self.asbStartShimOffsetWords * 4, layout: layout, label: "asb")) != nil,
               (try? encodeBranch(link: false, from: site.abaStartHookOffset, to: cave + Self.abaStartShimOffsetWords * 4, layout: layout, label: "aba")) != nil,
               (try? encodeBranch(link: true, from: site.batteryDataSetCallOffset, to: cave + Self.batteryDataShimOffsetWords * 4, layout: layout, label: "batterydata")) != nil {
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
