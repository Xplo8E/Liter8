import Foundation

/// Semantically bridges `22H390` `com.apple.driver.AppleHapticsSupportCallan`
/// (`AHSTemperatureReporter`) to the `AHSFirmwareReadyNotifier` IORegistry readiness
/// notification class required by iOS 27 (`24B156`) `AudioToolbox`
/// (`HapticServerManager::Initialize`), `audiomxd`, and `hapticd`.
///
/// ## Root Cause (`docs/research/2026-12-19-hybrid27-round6-haptics.md`)
/// On `24B156` (LEAP haptics driver), `AudioToolbox` waits for an IOKit first-match
/// notification on `"AHSFirmwareReadyNotifier"` before constructing `AVHapticServer`
/// and opening `AppleHapticsSupportUserClient`. On `22H390` (Callan haptics driver),
/// `"AHSFirmwareReadyNotifier"` does not exist, so `AVHapticServer` stays `nil` and
/// both `CHHapticEngine` and legacy `AudioServicesPlaySystemSound(4095)` fail.
///
/// A userland `DYLD_INTERPOSE(IOServiceMatching)` shim cannot intercept this call on
/// `24B156` because `AudioToolbox` calls `IOKit::IOServiceMatching` through a direct
/// dyld shared cache `__TEXT_STUBS` branch (`adrp x16; add x16; br x16`) with no GOT
/// indirection, and `audiomxd` spawns early via `xpcproxy`.
///
/// ## Fix (hybrid-only; non-hybrid `boot-sep` stays unchanged)
/// Uses a 34-word (`136`-byte) cave inside the longest zero run of
/// `com.apple.kernel.__TEXT_EXEC,__text` at `headSlackWords = 1280`,
/// `tailReserveWords = 1920`, strictly disjoint from `KernelHybridSysctlResolver` (`64`),
/// `KernelHybridIOMFBResolver` (`256`), `KernelHybridHIDEventResolver` (`512`),
/// `KernelHybridIOGPUResolver` (`1024`), `KernelHybridPrivGrantResolver` (`1536`),
/// `KernelHybridWorkloopFlagResolver` (`1792`), `KernelHybridIOSurfaceResolver` (`2048`),
/// `KernelHybridBatteryPackResolver` (`2304`), `KernelHybridSkywalkSysctlsResolver` (`2560`),
/// `KernelHybridDevMotionResolver` (`2816`), and tail-allocated `KernelExecSetuidResolver`:
///
/// - **Insert `"AHSFirmwareReadyNotifier"` into `AHSTemperatureReporter`'s superclass chain:**
///   Hooks `AHSTemperatureReporter::gMetaClass`'s `BL OSMetaClass::OSMetaClass` call during
///   kext static initialization so it allocates an immortal `0x28`-byte `OSMetaClass` via
///   `AHSTemperatureReporter`'s own `kalloc_type_view` (`kt_size >= 0x28`) and
///   `OSObject::operator new` (falling back cleanly to the stock superclass
///   `IOHIDEventService::gMetaClass` on allocation failure), zero-initializes it, registers
///   `OSMetaClass(readyMeta, "AHSFirmwareReadyNotifier", IOHIDEventService::gMetaClass, classSize)`,
///   and passes `readyMeta` as `AHSTemperatureReporter`'s superclass.
/// - **Why `AHSTemperatureReporter` (not `AppleHapticsSupportCallan`):**
///   `AppleHapticsSupportCallan` calls `registerService(0)` during early probe before AFU
///   delivers haptics firmware, whereas `AHSTemperatureReporter` is instantiated, started,
///   and registered only inside `setupFWSpecificHandlingPolicies()` after Callan firmware is
///   loaded and validated — matching LEAP's `AHSFirmwareReadyNotifier` timing semantics.
/// - Existing `AHSTemperatureReporter` and `IOHIDEventService` matching, `getClassName()`,
///   and `AppleHapticsSupportUserClient` selector ABI (`0..9`) remain completely unchanged.
public struct KernelHybridHapticsResolver: Sendable {
    public static let name = "kernel-hybrid-haptics"

    private static let callanKextID = "com.apple.driver.AppleHapticsSupportCallan"
    private static let kernelKextID = "com.apple.kernel"
    private static let tempReporterClassName = "AHSTemperatureReporter"
    private static let callanClassName = "AppleHapticsSupportCallan"
    private static let readyNotifierClassName = "AHSFirmwareReadyNotifier"

    private static let metaShimOffsetWords: UInt64 = 0     // 27 words [0..26]
    private static let readyStringOffsetWords: UInt64 = 27 // 7 words  [27..33] "AHSFirmwareReadyNotifier\0\0\0\0"
    static let codeWordCount: UInt64 = 27
    static let classNameByteCount: UInt64 = 28             // 24 ASCII + 4 NUL bytes (7 words)
    static let shimWordCount: UInt64 = 34

    /// Disjoint from `Sysctl` (64), `IOMFB` (256), `HIDEvent` (512),
    /// `IOGPU` (1024..1065), `PrivGrant` (1536), `WorkloopFlag` (1792),
    /// `IOSurface` (2048), `BatteryPack` (2304), `SkywalkSysctls` (2560),
    /// `DevMotion` (2816), and tail caves (`Setuid` 3279..3354).
    static let headSlackWords: UInt64 = 1280
    static let tailReserveWords: UInt64 = 1920

    private static let pacibsp: UInt32 = 0xD503_237F
    private static let osMetaClassSize: UInt32 = 0x28
    /// `OSMetaClass::alloc()` vtable slot index (`+0x68` into `OSMetaClass` vtable).
    private static let metaAllocVtabIndex = 13

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        let kextRanges = try filesetRanges(bundleID: Self.callanKextID, in: image)
        let kernelTextRanges = try filesetExecutableTextRanges(bundleID: Self.kernelKextID, in: image)

        let site = try locateSite(
            in: image,
            layout: layout,
            kextRanges: kextRanges,
            kernelTextRanges: kernelTextRanges
        )

        let cave: UInt64
        if let existingCave = site.existingCave {
            cave = existingCave
            let expectedShim = try buildShim(site: site, cave: cave, layout: layout)
            for (index, expectedWord) in expectedShim.codeWords.enumerated() {
                let actual = try image.readUInt32(at: cave + UInt64(index * 4))
                guard actual == expectedWord else {
                    throw PatchfinderError.noCandidate(
                        "hybrid haptics already-applied cave mismatch at word \(index): \(actual.hex) != \(expectedWord.hex)"
                    )
                }
            }
            let actualNameBytes = try image.bytes(
                at: cave + Self.readyStringOffsetWords * 4,
                count: Int(Self.classNameByteCount)
            )
            guard actualNameBytes == expectedShim.classNameBytes else {
                throw PatchfinderError.noCandidate(
                    "hybrid haptics already-applied class-name string mismatch at \((cave + Self.readyStringOffsetWords * 4).hex)"
                )
            }
        } else {
            cave = try resolvePaddingCave(
                site: site,
                searchRanges: kernelTextRanges,
                in: image,
                layout: layout
            )
        }

        let shim = try buildShim(site: site, cave: cave, layout: layout)
        let metaCallPatch = try encodeBranch(
            link: true,
            from: site.tempMetaCallOffset,
            to: cave + Self.metaShimOffsetWords * 4,
            layout: layout,
            label: "AHSTemperatureReporter OSMetaClass ctor"
        )

        let existingOrigZeroWord = Data(count: 4)
        var records: [PatchRecord] = []
        records.reserveCapacity(Int(Self.codeWordCount) + 2)

        for (index, word) in shim.codeWords.enumerated() {
            let wordOff = cave + UInt64(index * 4)
            var le = word.littleEndian
            let replacement = withUnsafeBytes(of: &le) { Data($0) }
            records.append(PatchRecord(
                id: "kernel.hybrid-haptics.shim.\(index)",
                component: "kernelcache",
                offset: wordOff,
                originalBytes: existingOrigZeroWord,
                replacementBytes: replacement,
                summary: "Install hybrid haptics AHSFirmwareReadyNotifier OSMetaClass shim word \(index)/\(Self.codeWordCount).",
                evidence: [
                    "AppleHapticsSupportCallan AHSTemperatureReporter -> AHSFirmwareReadyNotifier -> IOHIDEventService",
                    "Cave inside com.apple.kernel.__TEXT_EXEC,__text (headSlack=\(Self.headSlackWords), tailReserve=\(Self.tailReserveWords))",
                ]
            ))
        }

        // Emit the NUL-terminated 28-byte class name block as one record so the
        // trailing 4 NUL bytes (word [33]) are preflighted without producing a
        // zero-to-zero 4-byte record that GuardedPatchApplier would treat as `.applied`
        // rather than `.alreadyApplied` on idempotent re-application.
        records.append(PatchRecord(
            id: "kernel.hybrid-haptics.class-name",
            component: "kernelcache",
            offset: cave + Self.readyStringOffsetWords * 4,
            originalBytes: Data(count: Int(Self.classNameByteCount)),
            replacementBytes: shim.classNameBytes,
            summary: "Install inline NUL-terminated \"AHSFirmwareReadyNotifier\" class name for hybrid haptics OSMetaClass shim.",
            evidence: [
                "Referenced via PC-relative ADR x1 from shim word [16]",
                "24 ASCII bytes + 4 trailing NUL bytes (4-byte aligned, \(Self.classNameByteCount) bytes total)",
            ]
        ))

        records.append(PatchRecord(
            id: "kernel.hybrid-haptics.temp-reporter-metaclass-ctor",
            component: "kernelcache",
            offset: site.tempMetaCallOffset,
            original: site.origTempMetaCallWord,
            replacement: metaCallPatch,
            summary: "Insert AHSFirmwareReadyNotifier OSMetaClass above AHSTemperatureReporter during Callan kext initialization.",
            evidence: [
                "Original BL target (OSMetaClass::OSMetaClass): \(site.osMetaClassCtorVA.hex)",
                "AHSTemperatureReporter gMetaClass: \(site.tempMetaObjVA.hex), classSize: \(UInt64(site.tempClassSize).hex)",
                "kalloc_type_view: \(site.kallocViewVA.hex) (OSObject::operator new \(site.osObjectNewVA.hex))",
            ]
        ))

        return records
    }

    // MARK: - Internal types

    private struct HapticsSite {
        let tempMetaCallOffset: UInt64
        let origTempMetaCallWord: UInt32
        let tempMetaObjVA: UInt64
        let osMetaClassCtorVA: UInt64
        let tempClassSize: UInt16
        let kallocViewVA: UInt64
        let osObjectNewVA: UInt64
        let existingCave: UInt64?
    }

    private struct FilesetRanges {
        let cstring: [Range<UInt64>]
        let textExec: [Range<UInt64>]
    }

    private struct MetaClassSite {
        let callOffset: UInt64
        let metaObjVA: UInt64
        let classSize: UInt16
        let metaVtabVA: UInt64
        let blTargetVA: UInt64
    }

    private struct BuiltShim {
        let codeWords: [UInt32]
        let classNameBytes: Data
    }

    // MARK: - Semantic discovery

    private func locateSite(
        in image: BinaryImage,
        layout: MachOLayout,
        kextRanges: FilesetRanges,
        kernelTextRanges: [Range<UInt64>]
    ) throws -> HapticsSite {
        let tempStrOff = try uniqueCStringOffset(Self.tempReporterClassName, in: kextRanges.cstring, image: image)
        let callanStrOff = try uniqueCStringOffset(Self.callanClassName, in: kextRanges.cstring, image: image)

        guard let tempStrVA = layout.virtualAddress(forFileOffset: tempStrOff),
              let callanStrVA = layout.virtualAddress(forFileOffset: callanStrOff)
        else {
            throw PatchfinderError.noCandidate("missing virtual address for Callan kext cstrings")
        }

        // AHSTemperatureReporter inherits from external IOHIDEventService (ADRP+LDR x2).
        let tempMeta = try locateMetaClassCtor(
            className: Self.tempReporterClassName,
            classNameVA: tempStrVA,
            allowLocalSuperclass: false,
            in: kextRanges.textExec,
            image: image,
            layout: layout
        )
        // AppleHapticsSupportCallan inherits from same-kext AppleHapticsSupport (ADRP+ADD x2),
        // providing an independent unpatched anchor for OSMetaClass::OSMetaClass.
        let callanMeta = try locateMetaClassCtor(
            className: Self.callanClassName,
            classNameVA: callanStrVA,
            allowLocalSuperclass: true,
            in: kextRanges.textExec,
            image: image,
            layout: layout
        )

        guard tempMeta.classSize >= Self.osMetaClassSize else {
            throw PatchfinderError.invalidFixture(
                "AHSTemperatureReporter classSize \(UInt64(tempMeta.classSize).hex) smaller than OSMetaClass (\(UInt64(Self.osMetaClassSize).hex))"
            )
        }

        let (kallocViewVA, osObjectNewVA) = try locateAllocKallocViewAndOperatorNew(
            tempMeta: tempMeta,
            kextTextRanges: kextRanges.textExec,
            kernelTextRanges: kernelTextRanges,
            in: image,
            layout: layout
        )

        // Distinguish clean vs already-applied state cleanly and corroborate against
        // Callan's unpatched OSMetaClass::OSMetaClass call target.
        let metaAlreadyPatched = isPotentialCaveBranch(
            targetVA: tempMeta.blTargetVA,
            expectedOffsetWithinCave: Self.metaShimOffsetWords * 4,
            kernelTextRanges: kernelTextRanges,
            image: image,
            layout: layout
        )

        let existingCave: UInt64?
        let osMetaClassCtorVA: UInt64
        let origTempMetaCallWord: UInt32

        if metaAlreadyPatched {
            guard let caveOff = layout.fileOffset(forVirtualAddress: tempMeta.blTargetVA),
                  caveOff >= Self.metaShimOffsetWords * 4
            else {
                throw PatchfinderError.noCandidate("hybrid haptics already-applied cave file offset unavailable")
            }
            let baseCaveOff = caveOff - Self.metaShimOffsetWords * 4
            let caveByteLen = Self.shimWordCount * 4
            guard (baseCaveOff & 3) == 0,
                  kernelTextRanges.contains(where: { $0.lowerBound <= baseCaveOff && baseCaveOff + caveByteLen <= $0.upperBound }),
                  let caveVA = layout.virtualAddress(forFileOffset: baseCaveOff),
                  let metaCallVA = layout.virtualAddress(forFileOffset: tempMeta.callOffset)
            else {
                throw PatchfinderError.noCandidate("hybrid haptics already-applied cave out of bounds")
            }
            // Recover original OSMetaClass::OSMetaClass target from shim word [22].
            let ctorBranchWord = try image.readUInt32(at: baseCaveOff + 22 * 4)
            guard let recoveredCtorVA = ARM64.branchLinkTarget(instruction: ctorBranchWord, at: caveVA + 22 * 4),
                  let encodedOrigMetaCall = ARM64.encodeDirectBranch(
                      link: true,
                      instructionOffset: metaCallVA,
                      target: recoveredCtorVA
                  )
            else {
                throw PatchfinderError.noCandidate("hybrid haptics could not recover original OSMetaClass ctor from cave")
            }
            existingCave = baseCaveOff
            osMetaClassCtorVA = recoveredCtorVA
            origTempMetaCallWord = encodedOrigMetaCall
        } else {
            existingCave = nil
            osMetaClassCtorVA = tempMeta.blTargetVA
            origTempMetaCallWord = try image.readUInt32(at: tempMeta.callOffset)
        }

        // Independently corroborate OSMetaClass::OSMetaClass against AppleHapticsSupportCallan's
        // unpatched static initializer (this also catches any corrupted word [0] in an applied cave).
        guard callanMeta.blTargetVA == osMetaClassCtorVA else {
            throw PatchfinderError.noCandidate(
                "OSMetaClass ctor mismatch: AHSTemperatureReporter \(osMetaClassCtorVA.hex) vs AppleHapticsSupportCallan \(callanMeta.blTargetVA.hex)"
            )
        }
        guard let ctorOff = layout.fileOffset(forVirtualAddress: osMetaClassCtorVA),
              kernelTextRanges.contains(where: { $0.lowerBound <= ctorOff && ctorOff + 4 <= $0.upperBound })
        else {
            throw PatchfinderError.noCandidate(
                "OSMetaClass::OSMetaClass target \(osMetaClassCtorVA.hex) lies outside com.apple.kernel.__TEXT_EXEC,__text"
            )
        }

        return HapticsSite(
            tempMetaCallOffset: tempMeta.callOffset,
            origTempMetaCallWord: origTempMetaCallWord,
            tempMetaObjVA: tempMeta.metaObjVA,
            osMetaClassCtorVA: osMetaClassCtorVA,
            tempClassSize: tempMeta.classSize,
            kallocViewVA: kallocViewVA,
            osObjectNewVA: osObjectNewVA,
            existingCave: existingCave
        )
    }

    private func locateMetaClassCtor(
        className: String,
        classNameVA: UInt64,
        allowLocalSuperclass: Bool,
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

            // Preceding ADRP+ADD x0, &gMetaClass
            let adrpX0Off = ref.adrpOffset - 8
            let adrpX0 = try image.readUInt32(at: adrpX0Off)
            let addX0 = try image.readUInt32(at: ref.adrpOffset - 4)
            guard (adrpX0 & 0x9F00_001F) == 0x9000_0000,
                  (addX0 & 0xFFC0_03FF) == 0x9100_0000,
                  let adrpX0VA = layout.virtualAddress(forFileOffset: adrpX0Off)
            else { continue }
            let metaObjVA = ARM64.adrpTarget(instruction: adrpX0, at: adrpX0VA)
                &+ ARM64.addImmediate(instruction: addX0)

            // Following:
            //   ADRP x2, superPage; LDR x2, [x2, #gotOff]  (external superclass)
            //   or ADRP x2, superPage; ADD x2, x2, #off    (same-kext superclass when allowed)
            //   MOVZ w3, #classSize
            //   BL   OSMetaClass::OSMetaClass (or cave when already applied)
            let adrpX2 = try image.readUInt32(at: ref.addOffset + 4)
            let loadOrAddX2 = try image.readUInt32(at: ref.addOffset + 8)
            let movW3 = try image.readUInt32(at: ref.addOffset + 12)
            let blOff = ref.addOffset + 16
            let blW = try image.readUInt32(at: blOff)

            let superMatches = (loadOrAddX2 & 0xFFC0_03FF) == 0xF940_0042 // ldr x2, [x2, #imm]
                || (allowLocalSuperclass && (loadOrAddX2 & 0xFFC0_03FF) == 0x9100_0042) // add x2, x2, #imm

            guard (adrpX2 & 0x9F00_001F) == 0x9000_0002,
                  superMatches,
                  (movW3 & 0xFFE0_001F) == 0x5280_0003,
                  let blVA = layout.virtualAddress(forFileOffset: blOff),
                  let blTargetVA = ARM64.branchLinkTarget(instruction: blW, at: blVA)
            else { continue }

            // Extract metaclass vtable from following arm64e PACDA vtable store:
            //   ADRP  x16, metaVtabMinus10@PAGE
            //   ADD   x16, x16, #metaVtabMinus10@PAGEOFF
            //   ADD   x16, x16, #0x10
            //   MOV   x17, x0
            //   MOVK  x17, #0xcda1, lsl #48
            //   PACDA x16, x17
            //   STR   x16, [x0]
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
                metaObjVA: metaObjVA,
                classSize: classSize,
                metaVtabVA: metaVtabVA,
                blTargetVA: blTargetVA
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

    /// Follows `AHSTemperatureReporter::MetaClass::vtable[13]` (`alloc()`) and extracts
    /// the class's own `kalloc_type_view` and `OSObject::operator new(view, size)` target,
    /// corroborated by the immediate `ADRP+ADD x20, &AHSTemperatureReporter::gMetaClass`
    /// reference matching `tempMeta.metaObjVA`.
    private func locateAllocKallocViewAndOperatorNew(
        tempMeta: MetaClassSite,
        kextTextRanges: [Range<UInt64>],
        kernelTextRanges: [Range<UInt64>],
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> (kallocViewVA: UInt64, osObjectNewVA: UInt64) {
        let allocVA = try readChainedVtableSlot(
            vtabVA: tempMeta.metaVtabVA,
            index: Self.metaAllocVtabIndex,
            in: image,
            layout: layout
        )
        guard let allocOff = layout.fileOffset(forVirtualAddress: allocVA),
              let containingRange = kextTextRanges.first(where: { $0.lowerBound <= allocOff && allocOff + 4 <= $0.upperBound })
        else {
            throw PatchfinderError.noCandidate("AHSTemperatureReporter::MetaClass::alloc() at \(allocVA.hex) outside Callan __text")
        }
        guard try image.readUInt32(at: allocOff) == Self.pacibsp else {
            throw PatchfinderError.noCandidate("AHSTemperatureReporter::MetaClass::alloc() missing PACIBSP at \(allocOff.hex)")
        }

        let movW1ClassSize = ARM64.encodeMOVZ32(destination: 1, immediate: tempMeta.classSize)!
        let scanEnd = min(allocOff + 0x40, containingRange.upperBound)
        var matches: [(kallocViewVA: UInt64, osObjectNewVA: UInt64)] = []

        var off = allocOff
        while off + 7 * 4 <= scanEnd {
            // Expected sequence inside AHSTemperatureReporter::MetaClass::alloc():
            //   +0x00: adrp x0, kallocView@PAGE
            //   +0x04: add  x0, x0, #kallocView@PAGEOFF
            //   +0x08: mov  w1, #tempMeta.classSize
            //   +0x0c: bl   OSObject::operator new
            //   +0x10: mov  x19, x0
            //   +0x14: adrp x20, &AHSTemperatureReporter::gMetaClass@PAGE
            //   +0x18: add  x20, x20, #&AHSTemperatureReporter::gMetaClass@PAGEOFF
            let w0 = try image.readUInt32(at: off)
            let w1 = try image.readUInt32(at: off + 4)
            let w2 = try image.readUInt32(at: off + 8)
            let w3 = try image.readUInt32(at: off + 12)
            let w4 = try image.readUInt32(at: off + 16)
            let w5 = try image.readUInt32(at: off + 20)
            let w6 = try image.readUInt32(at: off + 24)

            if (w0 & 0x9F00_001F) == 0x9000_0000, // adrp x0, view
               (w1 & 0xFFC0_03FF) == 0x9100_0000, // add x0, x0, #off
               w2 == movW1ClassSize, // mov w1, #classSize
               w4 == 0xAA00_03F3, // mov x19, x0
               (w5 & 0x9F00_001F) == 0x9000_0014, // adrp x20, gMetaClass
               (w6 & 0xFFC0_03FF) == 0x9100_0294, // add x20, x20, #off
               let w0VA = layout.virtualAddress(forFileOffset: off),
               let w3VA = layout.virtualAddress(forFileOffset: off + 12),
               let w5VA = layout.virtualAddress(forFileOffset: off + 20),
               let newVA = ARM64.branchLinkTarget(instruction: w3, at: w3VA) {
                let referencedMetaVA = ARM64.adrpTarget(instruction: w5, at: w5VA)
                    &+ ARM64.addImmediate(instruction: w6)
                guard referencedMetaVA == tempMeta.metaObjVA else {
                    off += 4
                    continue
                }
                let viewVA = ARM64.adrpTarget(instruction: w0, at: w0VA)
                    &+ ARM64.addImmediate(instruction: w1)
                guard let viewOff = layout.fileOffset(forVirtualAddress: viewVA),
                      viewOff + 0x30 <= UInt64(image.count)
                else {
                    off += 4
                    continue
                }
                // OSObject::operator new verifies `(view->kt_size & 0x00FFFFFF) >= size`.
                let rawSize = try image.readUInt32(at: viewOff + 0x2C) & 0x00FF_FFFF
                guard rawSize >= Self.osMetaClassSize, rawSize >= UInt32(tempMeta.classSize) else {
                    throw PatchfinderError.invalidFixture(
                        "kalloc_type_view at \(viewVA.hex) size \(rawSize.hex) smaller than required (\(UInt64(tempMeta.classSize).hex))"
                    )
                }
                guard let newOff = layout.fileOffset(forVirtualAddress: newVA),
                      kernelTextRanges.contains(where: { $0.lowerBound <= newOff && newOff + 4 <= $0.upperBound })
                else {
                    throw PatchfinderError.noCandidate(
                        "OSObject::operator new target \(newVA.hex) lies outside com.apple.kernel.__TEXT_EXEC,__text"
                    )
                }
                matches.append((kallocViewVA: viewVA, osObjectNewVA: newVA))
            }
            off += 4
        }

        guard matches.count == 1 else {
            if matches.isEmpty {
                throw PatchfinderError.noCandidate("OSObject::operator new call in AHSTemperatureReporter::MetaClass::alloc()")
            }
            throw PatchfinderError.ambiguousAnchor("OSObject::operator new call in AHSTemperatureReporter::MetaClass::alloc()", count: matches.count)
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
        // arm64e kernelcache chained auth rebase: low 30 bits are offset from kernel base virtual address.
        let textVA = layout.segments.first(where: { $0.name == "__TEXT" })?.virtualAddress
        let minVA = layout.segments.map(\.virtualAddress).filter { $0 != 0 }.min()
        let baseVA: UInt64 = textVA ?? minVA ?? 0xFFFF_FFF0_0700_4000
        return baseVA &+ (raw & 0x3FFF_FFFF)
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
        site: HapticsSite,
        cave: UInt64,
        layout: MachOLayout
    ) throws -> BuiltShim {
        guard let caveVA = layout.virtualAddress(forFileOffset: cave) else {
            throw PatchfinderError.noCandidate("missing VA for hybrid haptics shim cave")
        }

        let readyStrVA = caveVA + Self.readyStringOffsetWords * 4
        let metaBaseVA = caveVA + Self.metaShimOffsetWords * 4

        let kallocAdrp = try encodeADRP(
            register: 0,
            at: metaBaseVA + 7 * 4,
            target: site.kallocViewVA,
            label: "kallocView adrp"
        )
        let kallocAdd = try encodeAddImm(
            dst: 0,
            src: 0,
            imm: UInt32(site.kallocViewVA & 0xFFF),
            label: "kallocView add"
        )
        let blNew = try encodeBranchVA(
            link: true,
            from: metaBaseVA + 10 * 4,
            to: site.osObjectNewVA,
            label: "OSObject::operator new"
        )
        let adrReadyStr = try encodeADR(
            register: 1,
            at: metaBaseVA + 16 * 4,
            target: readyStrVA,
            label: "AHSFirmwareReadyNotifier str"
        )
        let blCtorReady = try encodeBranchVA(
            link: true,
            from: metaBaseVA + 18 * 4,
            to: site.osMetaClassCtorVA,
            label: "OSMetaClass ctor (AHSFirmwareReadyNotifier)"
        )
        let blCtorTemp = try encodeBranchVA(
            link: true,
            from: metaBaseVA + 22 * 4,
            to: site.osMetaClassCtorVA,
            label: "OSMetaClass ctor (AHSTemperatureReporter)"
        )

        // [0..26]: AHSTemperatureReporter OSMetaClass superclass-insertion shim (27 words).
        // Calling convention matches OSMetaClass::OSMetaClass(x0=this, x1=className, x2=superClass, x3=classSize)
        // and returns x0 (= &AHSTemperatureReporter::gMetaClass) for the caller's PACDA vtable store.
        let codeWords: [UInt32] = [
            Self.pacibsp,    // [0]  pacibsp                       ; PAC-sign LR (IB/SP), BTI landing pad
            0xD101_03FF,     // [1]  sub  sp, sp, #0x40            ; 16-byte aligned frame
            0xA900_07E0,     // [2]  stp  x0, x1, [sp, #0x00]      ; (&AHSTemperatureReporter::gMetaClass, "AHSTemperatureReporter")
            0xA901_0FE2,     // [3]  stp  x2, x3, [sp, #0x10]      ; (&IOHIDEventService::gMetaClass, classSize)
            0xA902_53F3,     // [4]  stp  x19, x20, [sp, #0x20]    ; preserve callee-saved x19/x20
            0xA903_7BFD,     // [5]  stp  x29, x30, [sp, #0x30]    ; save FP/PAC-signed LR
            0x9100_C3FD,     // [6]  add  x29, sp, #0x30           ; frame pointer
            kallocAdrp,      // [7]  adrp x0, kallocView@PAGE      ; AHSTemperatureReporter kalloc_type_view
            kallocAdd,       // [8]  add  x0, x0, kallocView@PAGEOFF
            ARM64.encodeMOVZ32(destination: 1, immediate: UInt16(Self.osMetaClassSize))!, // [9] mov w1, #0x28
            blNew,           // [10] bl   OSObject::operator new   ; allocate immortal 0x28-byte OSMetaClass
            0xB400_0120,     // [11] cbz  x0, +9 (-> [20], fallback to stock superclass IOHIDEventService)
            0xA900_7C1F,     // [12] stp  xzr, xzr, [x0, #0x00]    ; zero readyMeta[0x00..0x0f]
            0xA901_7C1F,     // [13] stp  xzr, xzr, [x0, #0x10]    ; zero readyMeta[0x10..0x1f]
            0xF900_101F,     // [14] str  xzr, [x0, #0x20]         ; zero readyMeta[0x20..0x27]
            0xAA00_03F3,     // [15] mov  x19, x0                  ; save readyMeta in x19
            adrReadyStr,     // [16] adr  x1, "AHSFirmwareReadyNotifier"
            0xA941_0FE2,     // [17] ldp  x2, x3, [sp, #0x10]      ; x2 = origSuper, x3 = classSize
            blCtorReady,     // [18] bl   OSMetaClass::OSMetaClass(readyMeta, "AHSFirmwareReadyNotifier", origSuper, classSize)
            0xF900_0BF3,     // [19] str  x19, [sp, #0x10]         ; replace saved x2 with readyMeta
            0xA940_07E0,     // [20] ldp  x0, x1, [sp, #0x00]      ; restore &AHSTemperatureReporter::gMetaClass & name
            0xA941_0FE2,     // [21] ldp  x2, x3, [sp, #0x10]      ; load readyMeta (or origSuper on fallback) & classSize
            blCtorTemp,      // [22] bl   OSMetaClass::OSMetaClass(&AHSTemperatureReporter::gMetaClass, ..., x2, classSize)
            0xA943_7BFD,     // [23] ldp  x29, x30, [sp, #0x30]    ; restore FP/LR (x0 preserved)
            0xA942_53F3,     // [24] ldp  x19, x20, [sp, #0x20]    ; restore x19/x20 (x0 preserved)
            0x9101_03FF,     // [25] add  sp, sp, #0x40            ; unwind stack frame
            0xD65F_0FFF,     // [26] retab                         ; authenticate LR (IB/SP) and return x0
        ]

        let classNameBytes = packCStringData(Self.readyNotifierClassName, expectedBytes: Int(Self.classNameByteCount))
        precondition(UInt64(codeWords.count) == Self.codeWordCount)
        precondition(UInt64(classNameBytes.count) == Self.classNameByteCount)
        precondition(Self.codeWordCount + Self.classNameByteCount / 4 == Self.shimWordCount)
        return BuiltShim(codeWords: codeWords, classNameBytes: classNameBytes)
    }

    private func packCStringData(_ string: String, expectedBytes: Int) -> Data {
        var bytes = Array(string.utf8)
        bytes.append(0)
        while bytes.count < expectedBytes {
            bytes.append(0)
        }
        precondition(bytes.count == expectedBytes)
        return Data(bytes)
    }

    // MARK: - Cave selection

    private func resolvePaddingCave(
        site: HapticsSite,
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
               (try? encodeBranch(
                   link: true,
                   from: site.tempMetaCallOffset,
                   to: cave + Self.metaShimOffsetWords * 4,
                   layout: layout,
                   label: "meta"
               )) != nil {
                return cave
            }
        }

        throw PatchfinderError.noCandidate("reachable padding cave for hybrid haptics compatibility shim")
    }

    // MARK: - Mach-O fileset helpers

    private func filesetRanges(
        bundleID: String,
        in image: BinaryImage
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
