import Foundation

/// Semantically bridges `22H390` `com.apple.iokit.IOGPUFamily` (`IOGPUDeviceUserClient`
/// and `IOGPUDevice::new_resource`) to iOS 27 (`24B156`) `IOGPU.framework` ABI
/// expectations when booting `24B156` userland on `22H390` XNU (`boot-hybrid-sep`).
///
/// ## Why this must live in the kernel
/// On `24B156`, `IOGPU.framework` inside `dyld_shared_cache` invokes `IOKit`
/// (`IOConnectCall*`) through direct PC-relative `ADRP+ADD+BR` stubs, bypassing GOTs
/// and preventing userland `DYLD_INTERPOSE` hooks from translating arguments.
///
/// ## Verified `22H390` vs `24B156` `IOGPUFamily` ABI Delta
/// Cross-referencing `22H390` `IOGPUFamily` (`56` selectors `0..55` in both entitled
/// and restricted dispatch tables) with `24B156` `IOGPUFamily` / `IOGPU.framework`
/// (`55` selectors `0..54`) yields exact parity on `0..5` and four breaking changes:
///
/// 1. **`IOGPUDeviceUserClient::externalMethod` selector shift (`-1` for `sel >= 6`):**
///    `24B156` removed `22H390` `sel = 6` (`_IOGPUDeviceCreateWithAPIProperty`), shifting
///    `22H390` `7..55` to `6..54`. Without translation, `24B156` `IOGPUCommandQueueCreate`
///    (`sel=6`) hits `sel=6`, `IOGPUResourceCreate` (`sel=8`) hits `s_delete_command_queue`
///    (`0xe00002c2`), and `IOGPUCommandQueueSubmitCommandBuffers` (`sel=25`) misses `26`.
///    `sel >= 55` routes to `IOUserClient::externalMethod` (superclass).
/// 2. **`s_new_command_queue` (`24B156` `sel=6` -> `22H390` `sel=7`) input size:**
///    `24B156` marks `checkStructureInputSize` variable (`0xFFFFFFFF`, enforcing `>= 0x408`).
///    Relaxing both `dispatch[7]` (`0x408 -> 0xFFFFFFFF`) and guarding `args->structureInput != NULL && args->structureInputSize >= 0x408` preserves fail-closed bounds.
/// 3. **`s_submit_command_buffers` (`24B156` `sel=25` -> `22H390` `sel=26`) scalar output:**
///    `24B156` `_IOGPUCommandQueueSubmitCommandBuffers` unconditionally passes
///    `scalarOutputCount = 1`, which `22H390` `dispatch[26]` (`so = 0`) rejects with
///    `kIOReturnBadArgument`. Both tables (`[26]` and `[82]`) are updated `so: 0 -> 1`,
///    and `s_submit_command_buffers` initializes `args->scalarOutput[0] = 0`.
/// 4. **`IOGPUNewResourceReturnData` output struct growth (`0x50 + extra -> 0x58 + extra`):**
///    `24B156` `IOGPUDevice::new_resource` inserts an 8-byte zeroed field at `+0x18`,
///    shifting `+0x18..+(0x50 + extra - 1)` down by `+8` bytes (`flags` `+0x18 -> +0x20`,
///    `resourceID` `+0x1c -> +0x24`, `residentSize` `+0x20 -> +0x28`, `+0x28 -> +0x30`,
///    `+0x30..+0x4f -> +0x38..+0x57`, driver `extra` `+0x50 -> +0x58`). Updating
///    `IOGPUDevice::new_resource`'s size floor (`#0x50 -> #0x58`) rejects undersized buffers
///    before allocation, and `s_new_resource`'s epilogue shifts valid outputs backwards
///    in place when `ret == 0`.
public struct KernelHybridIOGPUResolver: Sendable {
    public static let name = "kernel-hybrid-iogpu"

    private static let shimWordCount: UInt64 = 41
    /// Placed at `1024` words from the start of the `com.apple.kernel.__TEXT_EXEC`
    /// zero run (`headSlackWords = 1024`, `tailReserveWords = 1280`) so this cave
    /// remains strictly disjoint from `KernelHybridSysctlResolver` (`headSlack = 64`),
    /// `KernelHybridIOMFBResolver` (`headSlack = 256`), `KernelHybridHIDEventResolver`
    /// (`headSlack = 512`, `169` words), `KernelHybridAKSPassthroughResolver`,
    /// `KernelHybridCoreCaptureResolver`, and tail-allocated caves (`1024` words).
    private static let headSlackWords: UInt64 = 1024
    private static let tailReserveWords: UInt64 = 1280

    private static let shimExtOffsetWords: UInt64 = 0
    private static let shimNewCQOffsetWords: UInt64 = 8
    private static let shimSubmitOffsetWords: UInt64 = 18
    private static let shimNewResOffsetWords: UInt64 = 23

    private static let newCQString =
        "static IOReturn IOGPUDeviceUserClient::s_new_command_queue(IOGPUDeviceUserClient *, void *, IOExternalMethodArguments *)"
    private static let newResString =
        "static IOReturn IOGPUDeviceUserClient::s_new_resource(IOGPUDeviceUserClient *, void *, IOExternalMethodArguments *)"
    private static let submitString =
        "static IOReturn IOGPUDeviceUserClient::s_submit_command_buffers(IOGPUDeviceUserClient *, void *, IOExternalMethodArguments *)"

    private static let variableStructureSize: UInt32 = 0xFFFF_FFFF
    private static let commandQueueMinStructSize: UInt32 = 0x408
    private static let cmpW1Hex37: UInt32 = 0x7100_DC3F        // cmp w1, #0x37
    private static let cmpX3Hex58: UInt32 = 0xF101_607F        // cmp x3, #0x58
    private static let ldrW8X4: UInt32 = 0xB940_0088           // ldr w8, [x4]
    private static let addX9X9Hex50: UInt32 = 0x9101_4129      // add x9, x9, #0x50
    private static let addX9X9Hex58: UInt32 = 0x9101_6129      // add x9, x9, #0x58
    private static let cmpX9X8: UInt32 = 0xEB08_013F           // cmp x9, x8
    private static let movX23X2: UInt32 = 0xAA02_03F7          // mov x23, x2
    private static let movX0X19: UInt32 = 0xAA13_03E0          // mov x0, x19
    private static let retab: UInt32 = 0xD65F_0FFF             // retab
    private static let addX4X23Hex60: UInt32 = 0x9101_82E4     // add x4, x23, #0x60

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        let site = try locateIOGPUSite(in: image, layout: layout)

        let cave: UInt64
        if let existingCave = site.existingCave {
            cave = existingCave
            let expectedShim = try buildShim(site: site, cave: cave, layout: layout)
            for (index, expectedWord) in expectedShim.enumerated() {
                let actual = try image.readUInt32(at: cave + UInt64(index * 4))
                guard actual == expectedWord else {
                    throw PatchfinderError.noCandidate(
                        "IOGPU hybrid already-applied shim mismatch at word \(index)"
                    )
                }
            }
        } else {
            cave = try resolvePaddingCave(site: site, in: image, layout: layout)
        }

        let shimWords = try buildShim(site: site, cave: cave, layout: layout)
        let extBranch = try Self.encodeBranch(
            from: site.externalMethodHookOffset,
            to: cave + Self.shimExtOffsetWords * 4,
            layout: layout,
            description: "IOGPUDeviceUserClient::externalMethod selector remap hook"
        )
        let cqBranch = try Self.encodeBranch(
            from: site.newCommandQueueHookOffset,
            to: cave + Self.shimNewCQOffsetWords * 4,
            layout: layout,
            description: "IOGPUDeviceUserClient::s_new_command_queue size guard hook"
        )
        let submitBranch = try Self.encodeBranch(
            from: site.submitHookOffset,
            to: cave + Self.shimSubmitOffsetWords * 4,
            layout: layout,
            description: "IOGPUDeviceUserClient::s_submit_command_buffers scalarOutput hook"
        )
        let newResBranch = try Self.encodeBranch(
            from: site.newResourceEpilogueHookOffset,
            to: cave + Self.shimNewResOffsetWords * 4,
            layout: layout,
            description: "IOGPUDeviceUserClient::s_new_resource return shift hook"
        )

        var records: [PatchRecord] = []
        records.reserveCapacity(Int(Self.shimWordCount) + 9)

        records.append(PatchRecord(
            id: "kernel.hybrid-iogpu.entitled-new-command-queue-size",
            component: "kernelcache",
            offset: site.entitledNewCommandQueueSizeOffset,
            original: Self.commandQueueMinStructSize,
            replacement: Self.variableStructureSize,
            summary: "Allow variable command-queue structureInputSize in entitled dispatch table",
            evidence: [
                "IOExternalMethodDispatch[7] @ \(site.entitledTableOffset.hex) -> \(site.newCommandQueuePrologue.hex)",
                "checkStructureInputSize: \(Self.commandQueueMinStructSize.hex) -> \(Self.variableStructureSize.hex)",
            ]
        ))
        records.append(PatchRecord(
            id: "kernel.hybrid-iogpu.restricted-new-command-queue-size",
            component: "kernelcache",
            offset: site.restrictedNewCommandQueueSizeOffset,
            original: Self.commandQueueMinStructSize,
            replacement: Self.variableStructureSize,
            summary: "Allow variable command-queue structureInputSize in restricted dispatch table",
            evidence: [
                "IOExternalMethodDispatch[7] @ \(site.restrictedTableOffset.hex) -> \(site.newCommandQueuePrologue.hex)",
                "checkStructureInputSize: \(Self.commandQueueMinStructSize.hex) -> \(Self.variableStructureSize.hex)",
            ]
        ))
        records.append(PatchRecord(
            id: "kernel.hybrid-iogpu.entitled-submit-scalar-out",
            component: "kernelcache",
            offset: site.entitledSubmitScalarOutOffset,
            original: UInt32(0),
            replacement: UInt32(1),
            summary: "Accept 1 scalar output in entitled s_submit_command_buffers dispatch entry",
            evidence: [
                "IOExternalMethodDispatch[26] @ \(site.entitledTableOffset.hex) -> \(site.submitPrologue.hex)",
                "24B156 _IOGPUCommandQueueSubmitCommandBuffers passes scalarOutputCount = 1",
            ]
        ))
        records.append(PatchRecord(
            id: "kernel.hybrid-iogpu.restricted-submit-scalar-out",
            component: "kernelcache",
            offset: site.restrictedSubmitScalarOutOffset,
            original: UInt32(0),
            replacement: UInt32(1),
            summary: "Accept 1 scalar output in restricted s_submit_command_buffers dispatch entry",
            evidence: [
                "IOExternalMethodDispatch[26] @ \(site.restrictedTableOffset.hex) -> \(site.submitPrologue.hex)",
                "24B156 _IOGPUCommandQueueSubmitCommandBuffers passes scalarOutputCount = 1",
            ]
        ))
        records.append(PatchRecord(
            id: "kernel.hybrid-iogpu.new-resource-return-size-floor",
            component: "kernelcache",
            offset: site.deviceNewResourceReturnSizeOffset,
            original: Self.addX9X9Hex50,
            replacement: Self.addX9X9Hex58,
            summary: "Require 0x58 + driverExtra output bytes in IOGPUDevice::new_resource before allocation",
            evidence: [
                "IOGPUDevice::new_resource @ \(site.deviceNewResourceEntry.hex)",
                "add x9, x9, #0x50 -> add x9, x9, #0x58 before cmp x9, x8",
            ]
        ))

        for (index, word) in shimWords.enumerated() {
            records.append(PatchRecord(
                id: "kernel.hybrid-iogpu.shim.\(index)",
                component: "kernelcache",
                offset: cave + UInt64(index * 4),
                original: UInt32(0),
                replacement: word,
                summary: "Hybrid IOGPU ABI bridge shim word \(index)",
                evidence: ["com.apple.kernel __TEXT_EXEC zero cave @ \(cave.hex)"]
            ))
        }

        records.append(PatchRecord(
            id: "kernel.hybrid-iogpu.external-method-hook",
            component: "kernelcache",
            offset: site.externalMethodHookOffset,
            original: Self.cmpW1Hex37,
            replacement: extBranch,
            summary: "Remap IOGPUDeviceUserClient selectors >= 6 (+1) in externalMethod",
            evidence: ["IOGPUDeviceUserClient::externalMethod cmp w1, #0x37 @ \(site.externalMethodHookOffset.hex)"]
        ))
        records.append(PatchRecord(
            id: "kernel.hybrid-iogpu.new-command-queue-hook",
            component: "kernelcache",
            offset: site.newCommandQueueHookOffset,
            original: site.newCommandQueueDisplacedSubSp,
            replacement: cqBranch,
            summary: "Enforce non-null structureInput and size >= 0x408 in s_new_command_queue",
            evidence: ["IOGPUDeviceUserClient::s_new_command_queue+4 @ \(site.newCommandQueueHookOffset.hex)"]
        ))
        records.append(PatchRecord(
            id: "kernel.hybrid-iogpu.submit-command-buffers-hook",
            component: "kernelcache",
            offset: site.submitHookOffset,
            original: site.submitDisplacedSubSp,
            replacement: submitBranch,
            summary: "Zero scalarOutput[0] in s_submit_command_buffers for 24B156 IOGPU.framework",
            evidence: ["IOGPUDeviceUserClient::s_submit_command_buffers+4 @ \(site.submitHookOffset.hex)"]
        ))
        records.append(PatchRecord(
            id: "kernel.hybrid-iogpu.new-resource-return-hook",
            component: "kernelcache",
            offset: site.newResourceEpilogueHookOffset,
            original: Self.movX0X19,
            replacement: newResBranch,
            summary: "Shift IOGPUNewResourceReturnData [+0x18..] up by +8 in s_new_resource epilogue",
            evidence: ["IOGPUDeviceUserClient::s_new_resource epilogue @ \(site.newResourceEpilogueHookOffset.hex)"]
        ))

        return records
    }

    // MARK: - Site & Fileset Discovery

    private struct IOGPUSlices {
        let textRanges: [Range<UInt64>]
        let execRanges: [Range<UInt64>]
        let dataConstRanges: [Range<UInt64>]
    }

    private struct IOGPUSite {
        let entitledTableOffset: UInt64
        let restrictedTableOffset: UInt64
        let entitledNewCommandQueueSizeOffset: UInt64
        let restrictedNewCommandQueueSizeOffset: UInt64
        let entitledSubmitScalarOutOffset: UInt64
        let restrictedSubmitScalarOutOffset: UInt64

        let externalMethodHookOffset: UInt64
        let externalMethodSuperOffset: UInt64

        let newCommandQueuePrologue: UInt64
        let newCommandQueueHookOffset: UInt64
        let newCommandQueueDisplacedSubSp: UInt32

        let submitPrologue: UInt64
        let submitHookOffset: UInt64
        let submitDisplacedSubSp: UInt32

        let newResourceEpilogueHookOffset: UInt64
        let deviceNewResourceEntry: UInt64
        let deviceNewResourceReturnSizeOffset: UInt64

        let existingCave: UInt64?
    }

    private func locateIOGPUFamilySlices(in image: BinaryImage, layout: MachOLayout) throws -> IOGPUSlices {
        let fileType = try image.readUInt32(at: 12)
        let commandCount = try image.readUInt32(at: 16)
        var commandOffset: UInt64 = 32
        var iogpuHeaderOffset: UInt64?
        var hasFilesetEntries = false

        for _ in 0..<commandCount {
            let cmd = try image.readUInt32(at: commandOffset)
            let cmdSize = UInt64(try image.readUInt32(at: commandOffset + 4))
            guard cmdSize >= 8, commandOffset + cmdSize <= UInt64(image.count) else {
                throw PatchfinderError.invalidFixture("malformed load command while scanning IOGPUFamily fileset")
            }
            if cmd == 0x8000_0035 { // LC_FILESET_ENTRY
                hasFilesetEntries = true
                let fileOffset = try image.readUInt64(at: commandOffset + 16)
                let nameOffset = UInt64(try image.readUInt32(at: commandOffset + 24))
                if nameOffset < cmdSize {
                    let raw = try image.bytes(at: commandOffset + nameOffset, count: Int(cmdSize - nameOffset))
                    let entryName = String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
                    if entryName == "com.apple.iokit.IOGPUFamily" {
                        iogpuHeaderOffset = fileOffset
                        break
                    }
                }
            }
            commandOffset += cmdSize
        }

        if fileType == 12 || hasFilesetEntries {
            guard let hdr = iogpuHeaderOffset else {
                throw PatchfinderError.missingAnchor("com.apple.iokit.IOGPUFamily fileset entry")
            }
            let innerCmds = try image.readUInt32(at: hdr + 16)
            var innerOff = hdr + 32
            var textRanges: [Range<UInt64>] = []
            var execRanges: [Range<UInt64>] = []
            var dataConstRanges: [Range<UInt64>] = []
            for _ in 0..<innerCmds {
                let cmd = try image.readUInt32(at: innerOff)
                let cmdSize = UInt64(try image.readUInt32(at: innerOff + 4))
                guard cmdSize >= 8, innerOff + cmdSize <= UInt64(image.count) else { break }
                if cmd == MachOLayout.segment64, cmdSize >= 72 {
                    let rawName = try image.bytes(at: innerOff + 8, count: 16)
                    let segName = String(decoding: rawName.prefix { $0 != 0 }, as: UTF8.self)
                    let fileOff = try image.readUInt64(at: innerOff + 40)
                    let fileSize = try image.readUInt64(at: innerOff + 48)
                    if fileSize > 0, fileOff + fileSize <= UInt64(image.count) {
                        switch segName {
                        case "__TEXT":
                            textRanges.append(fileOff..<(fileOff + fileSize))
                        case "__TEXT_EXEC":
                            execRanges.append(fileOff..<(fileOff + fileSize))
                        case "__DATA_CONST":
                            dataConstRanges.append(fileOff..<(fileOff + fileSize))
                        default:
                            break
                        }
                    }
                }
                innerOff += cmdSize
            }
            guard !textRanges.isEmpty, !execRanges.isEmpty, !dataConstRanges.isEmpty else {
                throw PatchfinderError.missingAnchor("com.apple.iokit.IOGPUFamily segments")
            }
            return IOGPUSlices(textRanges: textRanges, execRanges: execRanges, dataConstRanges: dataConstRanges)
        }

        let textRanges = layout.segments.filter { $0.name == "__TEXT" && $0.fileSize > 0 }.map(\.fileRange)
        let execRanges = layout.executableFileRanges
        let dataConstRanges = layout.segments.filter { $0.name == "__DATA_CONST" && $0.fileSize > 0 }.map(\.fileRange)
        guard !textRanges.isEmpty, !execRanges.isEmpty, !dataConstRanges.isEmpty else {
            throw PatchfinderError.invalidFixture("IOGPU Mach-O missing __TEXT / __TEXT_EXEC / __DATA_CONST")
        }
        return IOGPUSlices(textRanges: textRanges, execRanges: execRanges, dataConstRanges: dataConstRanges)
    }

    private func locateIOGPUSite(in image: BinaryImage, layout: MachOLayout) throws -> IOGPUSite {
        let slices = try locateIOGPUFamilySlices(in: image, layout: layout)

        let (newCQPrologue, newCQEnd) = try resolveUniqueHandler(
            anchorString: Self.newCQString,
            in: image,
            layout: layout,
            slices: slices,
            description: "IOGPUDeviceUserClient::s_new_command_queue"
        )
        let (newResPrologue, newResEnd) = try resolveUniqueHandler(
            anchorString: Self.newResString,
            in: image,
            layout: layout,
            slices: slices,
            description: "IOGPUDeviceUserClient::s_new_resource"
        )
        let (submitPrologue, submitEnd) = try resolveUniqueHandler(
            anchorString: Self.submitString,
            in: image,
            layout: layout,
            slices: slices,
            description: "IOGPUDeviceUserClient::s_submit_command_buffers"
        )

        let (entitledTable, restrictedTable) = try findDispatchTables(
            newCQPrologue: newCQPrologue,
            newResPrologue: newResPrologue,
            submitPrologue: submitPrologue,
            in: image,
            layout: layout,
            slices: slices
        )

        let (extHookOffset, extSuperOffset, existingExtCave) = try locateExternalMethodHook(
            entitledTable: entitledTable,
            restrictedTable: restrictedTable,
            in: image,
            layout: layout,
            slices: slices
        )

        let cqHookOffset = newCQPrologue + 4
        let cqWord = try image.readUInt32(at: cqHookOffset)
        let cqPatchedTarget: UInt64?
        let cqDisplaced: UInt32
        if Self.isSubSpImmediate(cqWord) {
            cqPatchedTarget = nil
            cqDisplaced = cqWord
        } else if let target = Self.decodeUnconditionalBranchTarget(word: cqWord, at: cqHookOffset, layout: layout) {
            let displaced = try image.readUInt32(at: target + 5 * 4)
            guard Self.isSubSpImmediate(displaced) else {
                throw PatchfinderError.noCandidate("s_new_command_queue shim missing displaced sub sp instruction")
            }
            cqPatchedTarget = target
            cqDisplaced = displaced
        } else {
            throw PatchfinderError.noCandidate("s_new_command_queue+4 has unexpected instruction \(cqWord.hex)")
        }

        let submitHookOffset = submitPrologue + 4
        let submitWord = try image.readUInt32(at: submitHookOffset)
        let submitPatchedTarget: UInt64?
        let submitDisplaced: UInt32
        if Self.isSubSpImmediate(submitWord) {
            submitPatchedTarget = nil
            submitDisplaced = submitWord
        } else if let target = Self.decodeUnconditionalBranchTarget(word: submitWord, at: submitHookOffset, layout: layout) {
            let displaced = try image.readUInt32(at: target + 3 * 4)
            guard Self.isSubSpImmediate(displaced) else {
                throw PatchfinderError.noCandidate("s_submit_command_buffers shim missing displaced sub sp instruction")
            }
            submitPatchedTarget = target
            submitDisplaced = displaced
        } else {
            throw PatchfinderError.noCandidate("s_submit_command_buffers+4 has unexpected instruction \(submitWord.hex)")
        }

        let (newResEpilogueHookOffset, existingNewResCave) = try locateNewResourceEpilogue(
            start: newResPrologue,
            end: newResEnd,
            in: image,
            layout: layout
        )

        let (deviceNewResEntry, deviceNewResSizeOff, deviceNewResPatched) = try locateDeviceNewResourceReturnFloor(
            newResStart: newResPrologue,
            newResEnd: newResEnd,
            in: image,
            layout: layout,
            slices: slices
        )
        _ = newCQEnd
        _ = submitEnd

        let entitledCQSizeOff = entitledTable + 7 * 24 + 12
        let restrictedCQSizeOff = restrictedTable + 7 * 24 + 12
        let entitledSubmitSOOff = entitledTable + 26 * 24 + 16
        let restrictedSubmitSOOff = restrictedTable + 26 * 24 + 16

        let cqSizePatched = try image.readUInt32(at: entitledCQSizeOff) == Self.variableStructureSize
        let resCQSizePatched = try image.readUInt32(at: restrictedCQSizeOff) == Self.variableStructureSize
        let submitSOPatched = try image.readUInt32(at: entitledSubmitSOOff) == 1
        let resSubmitSOPatched = try image.readUInt32(at: restrictedSubmitSOOff) == 1

        let patchedFlags = [
            existingExtCave != nil,
            cqPatchedTarget != nil,
            submitPatchedTarget != nil,
            existingNewResCave != nil,
            cqSizePatched,
            resCQSizePatched,
            submitSOPatched,
            resSubmitSOPatched,
            deviceNewResPatched,
        ]
        let existingCave: UInt64?
        if patchedFlags.allSatisfy({ !$0 }) {
            existingCave = nil
        } else if patchedFlags.allSatisfy({ $0 }),
                  let extCave = existingExtCave,
                  let cqCave = cqPatchedTarget,
                  let subCave = submitPatchedTarget,
                  let resCave = existingNewResCave,
                  cqCave == extCave + Self.shimNewCQOffsetWords * 4,
                  subCave == extCave + Self.shimSubmitOffsetWords * 4,
                  resCave == extCave + Self.shimNewResOffsetWords * 4 {
            existingCave = extCave
        } else {
            throw PatchfinderError.noCandidate("partially patched or mismatched IOGPU hybrid state")
        }

        return IOGPUSite(
            entitledTableOffset: entitledTable,
            restrictedTableOffset: restrictedTable,
            entitledNewCommandQueueSizeOffset: entitledCQSizeOff,
            restrictedNewCommandQueueSizeOffset: restrictedCQSizeOff,
            entitledSubmitScalarOutOffset: entitledSubmitSOOff,
            restrictedSubmitScalarOutOffset: restrictedSubmitSOOff,
            externalMethodHookOffset: extHookOffset,
            externalMethodSuperOffset: extSuperOffset,
            newCommandQueuePrologue: newCQPrologue,
            newCommandQueueHookOffset: cqHookOffset,
            newCommandQueueDisplacedSubSp: cqDisplaced,
            submitPrologue: submitPrologue,
            submitHookOffset: submitHookOffset,
            submitDisplacedSubSp: submitDisplaced,
            newResourceEpilogueHookOffset: newResEpilogueHookOffset,
            deviceNewResourceEntry: deviceNewResEntry,
            deviceNewResourceReturnSizeOffset: deviceNewResSizeOff,
            existingCave: existingCave
        )
    }

    private func resolveUniqueHandler(
        anchorString: String,
        in image: BinaryImage,
        layout: MachOLayout,
        slices: IOGPUSlices,
        description: String
    ) throws -> (prologue: UInt64, end: UInt64) {
        let stringOffsets = findStringMatches(anchorString, in: image, ranges: slices.textRanges)
        guard !stringOffsets.isEmpty else {
            throw PatchfinderError.missingAnchor("\(description) string")
        }
        guard stringOffsets.count == 1, let stringOff = stringOffsets.first else {
            throw PatchfinderError.ambiguousAnchor("\(description) string", count: stringOffsets.count)
        }
        guard let stringVM = layout.virtualAddress(forFileOffset: stringOff) else {
            throw PatchfinderError.invalidFixture("unmapped anchor string \(description)")
        }

        let refs = try ARM64.adrpAddReferences(
            in: image,
            to: stringVM,
            maximumInstructionGap: 8,
            scanRanges: slices.execRanges,
            addressForFileOffset: { layout.virtualAddress(forFileOffset: $0) ?? 0 }
        )
        guard !refs.isEmpty else {
            throw PatchfinderError.noCandidate("no ADRP+ADD xref to \(description)")
        }

        var prologues = Set<UInt64>()
        for ref in refs {
            guard let p = findPacibspPrologueBefore(ref.adrpOffset, in: image, execRanges: slices.execRanges) else {
                throw PatchfinderError.noCandidate("xref at \(ref.adrpOffset.hex) for \(description) has no PACIBSP prologue")
            }
            prologues.insert(p)
        }
        guard prologues.count == 1, let prologue = prologues.first else {
            throw PatchfinderError.ambiguousCandidate("\(description) resolved to \(prologues.count) functions", offsets: Array(prologues).sorted())
        }
        let funcEnd = findFunctionEndAfter(prologue, in: image, execRanges: slices.execRanges)
        return (prologue: prologue, end: funcEnd)
    }

    private func findDispatchTables(
        newCQPrologue: UInt64,
        newResPrologue: UInt64,
        submitPrologue: UInt64,
        in image: BinaryImage,
        layout: MachOLayout,
        slices: IOGPUSlices
    ) throws -> (entitled: UInt64, restricted: UInt64) {
        let cqEntry = ARM64.functionEntry(forPrologue: newCQPrologue, in: image)
        let resEntry = ARM64.functionEntry(forPrologue: newResPrologue, in: image)
        let submitEntry = ARM64.functionEntry(forPrologue: submitPrologue, in: image)

        var matches: [UInt64] = []
        for range in slices.dataConstRanges {
            var cursor = (range.lowerBound + 7) & ~UInt64(7)
            let tableBytes: UInt64 = 56 * 24
            while cursor + tableBytes <= range.upperBound {
                if try isValid56EntryTable(
                    at: cursor,
                    cqTargets: [newCQPrologue, cqEntry],
                    resTargets: [newResPrologue, resEntry],
                    submitTargets: [submitPrologue, submitEntry],
                    in: image,
                    layout: layout,
                    execRanges: slices.execRanges
                ) {
                    matches.append(cursor)
                    cursor += tableBytes
                } else {
                    cursor += 8
                }
            }
        }

        guard matches.count == 2 else {
            if matches.isEmpty {
                throw PatchfinderError.noCandidate("IOGPUDeviceUserClient 56-entry dispatch tables")
            }
            throw PatchfinderError.ambiguousCandidate("expected 2 IOGPUDeviceUserClient dispatch tables, found \(matches.count)", offsets: matches)
        }

        let first = matches[0]
        let second = matches[1]

        // Verify the two tables have consistent state on patched slots and agree on sel 0..5.
        for sel in UInt64(0)..<6 {
            let fn0 = decodePointer(try image.readUInt64(at: first + sel * 24), layout: layout)
            let fn1 = decodePointer(try image.readUInt64(at: second + sel * 24), layout: layout)
            guard fn0 != nil, fn0 == fn1 else {
                throw PatchfinderError.noCandidate("IOGPUDeviceUserClient tables disagree on sel \(sel)")
            }
        }

        let firstCQ = try image.readUInt32(at: first + 7 * 24 + 12)
        let secondCQ = try image.readUInt32(at: second + 7 * 24 + 12)
        let firstSO = try image.readUInt32(at: first + 26 * 24 + 16)
        let secondSO = try image.readUInt32(at: second + 26 * 24 + 16)
        guard firstCQ == secondCQ, firstSO == secondSO else {
            throw PatchfinderError.noCandidate("IOGPUDeviceUserClient dispatch tables are inconsistently patched")
        }

        // First table is entitled (more active non-stub entries in upper selectors),
        // second table is restricted. Verify externalMethod references both identically.
        return (entitled: first, restricted: second)
    }

    private func isValid56EntryTable(
        at offset: UInt64,
        cqTargets: [UInt64],
        resTargets: [UInt64],
        submitTargets: [UInt64],
        in image: BinaryImage,
        layout: MachOLayout,
        execRanges: [Range<UInt64>]
    ) throws -> Bool {
        // Fast check on semantic anchor entries [7], [9], [26] first.
        guard let fn7 = decodePointer(try image.readUInt64(at: offset + 7 * 24), layout: layout),
              cqTargets.contains(fn7)
        else { return false }
        let si7 = try image.readUInt32(at: offset + 7 * 24 + 8)
        let bi7 = try image.readUInt32(at: offset + 7 * 24 + 12)
        let so7 = try image.readUInt32(at: offset + 7 * 24 + 16)
        let bo7 = try image.readUInt32(at: offset + 7 * 24 + 20)
        guard si7 == 0,
              (bi7 == Self.commandQueueMinStructSize || bi7 == Self.variableStructureSize),
              so7 == 0,
              bo7 == 0x10
        else { return false }

        guard let fn9 = decodePointer(try image.readUInt64(at: offset + 9 * 24), layout: layout),
              resTargets.contains(fn9)
        else { return false }
        let si9 = try image.readUInt32(at: offset + 9 * 24 + 8)
        let bi9 = try image.readUInt32(at: offset + 9 * 24 + 12)
        let so9 = try image.readUInt32(at: offset + 9 * 24 + 16)
        let bo9 = try image.readUInt32(at: offset + 9 * 24 + 20)
        guard si9 == 0, bi9 == Self.variableStructureSize, so9 == 0, bo9 == Self.variableStructureSize else {
            return false
        }

        guard let fn26 = decodePointer(try image.readUInt64(at: offset + 26 * 24), layout: layout),
              submitTargets.contains(fn26)
        else { return false }
        let si26 = try image.readUInt32(at: offset + 26 * 24 + 8)
        let bi26 = try image.readUInt32(at: offset + 26 * 24 + 12)
        let so26 = try image.readUInt32(at: offset + 26 * 24 + 16)
        let bo26 = try image.readUInt32(at: offset + 26 * 24 + 20)
        guard si26 == 4, bi26 == Self.variableStructureSize, (so26 == 0 || so26 == 1), bo26 == 0 else {
            return false
        }

        // Verify slot [6] (deleted in 24B156) matches expected si=0, bi=0x10, so=0, bo=var.
        guard try image.readUInt32(at: offset + 6 * 24 + 8) == 0,
              try image.readUInt32(at: offset + 6 * 24 + 12) == 0x10,
              try image.readUInt32(at: offset + 6 * 24 + 16) == 0,
              try image.readUInt32(at: offset + 6 * 24 + 20) == Self.variableStructureSize
        else { return false }

        // Validate structural bounds across all 56 dispatch entries.
        for idx in UInt64(0)..<56 {
            let entryOff = offset + idx * 24
            guard let fn = decodePointer(try image.readUInt64(at: entryOff), layout: layout),
                  execRanges.contains(where: { $0.contains(fn) })
            else { return false }
            let si = try image.readUInt32(at: entryOff + 8)
            let bi = try image.readUInt32(at: entryOff + 12)
            let so = try image.readUInt32(at: entryOff + 16)
            let bo = try image.readUInt32(at: entryOff + 20)
            guard si <= 32, so <= 32,
                  (bi <= 0x4000 || bi == Self.variableStructureSize),
                  (bo <= 0x4000 || bo == Self.variableStructureSize)
            else { return false }
        }
        return true
    }

    private func locateExternalMethodHook(
        entitledTable: UInt64,
        restrictedTable: UInt64,
        in image: BinaryImage,
        layout: MachOLayout,
        slices: IOGPUSlices
    ) throws -> (hookOffset: UInt64, superOffset: UInt64, existingCave: UInt64?) {
        guard let vm1 = layout.virtualAddress(forFileOffset: entitledTable),
              let vm2 = layout.virtualAddress(forFileOffset: restrictedTable)
        else {
            throw PatchfinderError.invalidFixture("unmapped dispatch tables")
        }
        let addrMap: (UInt64) -> UInt64 = { layout.virtualAddress(forFileOffset: $0) ?? 0 }
        let refs1 = try ARM64.adrpAddReferences(
            in: image, to: vm1, maximumInstructionGap: 8, scanRanges: slices.execRanges, addressForFileOffset: addrMap
        )
        let refs2 = try ARM64.adrpAddReferences(
            in: image, to: vm2, maximumInstructionGap: 8, scanRanges: slices.execRanges, addressForFileOffset: addrMap
        )
        guard !refs1.isEmpty, !refs2.isEmpty else {
            throw PatchfinderError.noCandidate("ADRP+ADD reference to IOGPUDeviceUserClient dispatch tables")
        }

        var funcs1 = Set<UInt64>()
        for r in refs1 {
            if let f = findFunctionHeadBefore(r.adrpOffset, in: image, execRanges: slices.execRanges) {
                funcs1.insert(f)
            }
        }
        var sharedFuncs = Set<UInt64>()
        for r in refs2 {
            if let f = findFunctionHeadBefore(r.adrpOffset, in: image, execRanges: slices.execRanges),
               funcs1.contains(f) {
                sharedFuncs.insert(f)
            }
        }
        guard sharedFuncs.count == 1, let extStart = sharedFuncs.first else {
            throw PatchfinderError.noCandidate("unique IOGPUDeviceUserClient::externalMethod enclosing dispatch tables")
        }

        let refsInExt1 = refs1.filter { findFunctionHeadBefore($0.adrpOffset, in: image, execRanges: slices.execRanges) == extStart }
        let refsInExt2 = refs2.filter { findFunctionHeadBefore($0.adrpOffset, in: image, execRanges: slices.execRanges) == extStart }
        let maxRef = max(refsInExt1.map(\.adrpOffset).min() ?? extStart, refsInExt2.map(\.adrpOffset).min() ?? extStart)
        var found: [(hook: UInt64, sup: UInt64, cave: UInt64?)] = []
        var cursor = extStart
        while cursor + 8 <= maxRef {
            let w0 = try image.readUInt32(at: cursor)
            let w1 = try image.readUInt32(at: cursor + 4)
            // Next instruction must be b.hi (cond == 0x8) to super::externalMethod.
            if (w1 & 0xFF00_001F) == 0x5400_0008,
               let supTarget = ARM64.conditionalTarget(instruction: w1, at: cursor + 4) {
                if w0 == Self.cmpW1Hex37 {
                    found.append((hook: cursor, sup: supTarget, cave: nil))
                } else if let caveTarget = Self.decodeUnconditionalBranchTarget(word: w0, at: cursor, layout: layout) {
                    found.append((hook: cursor, sup: supTarget, cave: caveTarget))
                }
            }
            cursor += 4
        }
        guard found.count == 1, let site = found.first else {
            throw PatchfinderError.noCandidate("expected 1 cmp w1, #0x37 + b.hi in externalMethod, found \(found.count)")
        }
        return (hookOffset: site.hook, superOffset: site.sup, existingCave: site.cave)
    }

    private func locateNewResourceEpilogue(
        start: UInt64,
        end: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> (hookOffset: UInt64, existingCave: UInt64?) {
        // Verify `mov x23, x2` sets x23 to `args` in prologue and x23 is never clobbered
        // before the epilogue `ldp`.
        var sawMovX23X2 = false
        var cursor = start
        var epilogueMatches: [(hook: UInt64, cave: UInt64?)] = []

        while cursor + 8 <= end {
            let w0 = try image.readUInt32(at: cursor)
            if w0 == Self.movX23X2 {
                sawMovX23X2 = true
            }
            let w1 = try image.readUInt32(at: cursor + 4)
            if Self.isLdpFramePair(w1) {
                // Verify a `retab` follows within 6 words of `ldp x29, x30`.
                var hasRetab = false
                for k in 1...6 {
                    let checkOff = cursor + 4 + UInt64(k * 4)
                    guard checkOff + 4 <= end else { break }
                    if try image.readUInt32(at: checkOff) == Self.retab {
                        hasRetab = true
                        break
                    }
                }
                if hasRetab {
                    if w0 == Self.movX0X19 {
                        epilogueMatches.append((hook: cursor, cave: nil))
                    } else if let target = Self.decodeUnconditionalBranchTarget(word: w0, at: cursor, layout: layout) {
                        epilogueMatches.append((hook: cursor, cave: target))
                    }
                }
            }
            cursor += 4
        }

        guard sawMovX23X2 else {
            throw PatchfinderError.noCandidate("s_new_resource missing expected `mov x23, x2` args save")
        }
        guard epilogueMatches.count == 1, let match = epilogueMatches.first else {
            throw PatchfinderError.noCandidate("s_new_resource expected 1 mov x0, x19 epilogue, found \(epilogueMatches.count)")
        }

        // Verify no other `ret` / `retab` exits exist before `match.hook`, and `x23` is untouched
        // between `mov x23, x2` and `match.hook`.
        var sawSave = false
        var p = start
        while p < match.hook {
            let w = try image.readUInt32(at: p)
            if w == ARM64.ret || w == Self.retab {
                throw PatchfinderError.noCandidate("s_new_resource contains early return at \(p.hex)")
            }
            if w == Self.movX23X2 {
                sawSave = true
            } else if sawSave, Self.writesRegisterX23(w) {
                throw PatchfinderError.noCandidate("s_new_resource writes x23 at \(p.hex) before epilogue")
            }
            p += 4
        }

        return (hookOffset: match.hook, existingCave: match.cave)
    }

    private func locateDeviceNewResourceReturnFloor(
        newResStart: UInt64,
        newResEnd: UInt64,
        in image: BinaryImage,
        layout: MachOLayout,
        slices: IOGPUSlices
    ) throws -> (entry: UInt64, addSizeOffset: UInt64, isPatched: Bool) {
        // Inside s_new_resource, locate `add x4, x23, #0x60` -> `bl new_resource_wrap`.
        var wrapCalls: [UInt64] = []
        var cursor = newResStart
        while cursor + 24 <= newResEnd {
            let w = try image.readUInt32(at: cursor)
            if w == Self.addX4X23Hex60 {
                for ahead in 1...6 {
                    let blOff = cursor + UInt64(ahead * 4)
                    guard blOff + 4 <= newResEnd else { break }
                    let bw = try image.readUInt32(at: blOff)
                    if let target = ARM64.branchLinkTarget(instruction: bw, at: blOff),
                       slices.execRanges.contains(where: { $0.contains(target) }) {
                        wrapCalls.append(target)
                        break
                    }
                }
            }
            cursor += 4
        }
        guard wrapCalls.count == 1, let wrapEntry = wrapCalls.first else {
            throw PatchfinderError.noCandidate("s_new_resource wrapper call count=\(wrapCalls.count)")
        }

        let wrapEnd = findFunctionEndAfter(wrapEntry, in: image, execRanges: slices.execRanges)
        var devTargets = Set<UInt64>()
        var wp = wrapEntry
        while wp + 4 <= wrapEnd {
            let w = try image.readUInt32(at: wp)
            if let t = ARM64.branchLinkTarget(instruction: w, at: wp),
               slices.execRanges.contains(where: { $0.contains(t) }) {
                devTargets.insert(t)
            }
            wp += 4
        }
        guard devTargets.count == 1, let devEntry = devTargets.first else {
            throw PatchfinderError.noCandidate("IOGPUDevice::new_resource wrapper inner call count=\(devTargets.count)")
        }

        let devEnd = min(findFunctionEndAfter(devEntry, in: image, execRanges: slices.execRanges), devEntry + 0x100)
        var sawCmpX3Hex58 = false
        var candidates: [(offset: UInt64, patched: Bool)] = []
        var dp = devEntry
        while dp + 16 <= devEnd {
            let w0 = try image.readUInt32(at: dp)
            if w0 == Self.cmpX3Hex58 {
                sawCmpX3Hex58 = true
            }
            if sawCmpX3Hex58,
               w0 == Self.ldrW8X4,
               dp + 24 <= devEnd {
                let w1 = try image.readUInt32(at: dp + 4)
                let w2 = try image.readUInt32(at: dp + 8)
                let w3 = try image.readUInt32(at: dp + 12)
                let w4 = try image.readUInt32(at: dp + 16)
                let w5 = try image.readUInt32(at: dp + 20)
                if Self.isLdrX0FromX0(w1),
                   Self.isLdrW9FromX0(w2),
                   (w3 == Self.addX9X9Hex50 || w3 == Self.addX9X9Hex58),
                   w4 == Self.cmpX9X8,
                   (w5 & 0xFF00_001F) == 0x5400_0008 {
                    candidates.append((offset: dp + 12, patched: w3 == Self.addX9X9Hex58))
                }
            }
            dp += 4
        }

        guard candidates.count == 1, let match = candidates.first else {
            throw PatchfinderError.noCandidate("IOGPUDevice::new_resource size-check anchor count=\(candidates.count)")
        }
        return (entry: devEntry, addSizeOffset: match.offset, isPatched: match.patched)
    }

    // MARK: - Shim Construction & Cave Selection

    private func buildShim(site: IOGPUSite, cave: UInt64, layout: MachOLayout) throws -> [UInt32] {
        // Part 1: externalMethod selector translator [0..7] (8 words)
        let extBase = cave + Self.shimExtOffsetWords * 4
        let extResumeBranch = try Self.encodeBranch(
            from: extBase + 6 * 4,
            to: site.externalMethodHookOffset + 4,
            layout: layout,
            description: "externalMethod shim resume"
        )
        let extSuperBranch = try Self.encodeBranch(
            from: extBase + 7 * 4,
            to: site.externalMethodSuperOffset,
            layout: layout,
            description: "externalMethod shim super"
        )
        let extWords: [UInt32] = [
            0x7100_183F, // [0] cmp  w1, #6           ; sel < 6?
            0x5400_0083, // [1] b.lo +4 (-> [5])      ; 0..5 -> keep sel
            0x7100_D83F, // [2] cmp  w1, #54          ; sel <= 54? (24B156 valid range)
            0x5400_0088, // [3] b.hi +4 (-> [7])      ; >= 55 -> super::externalMethod
            0x1100_0421, // [4] add  w1, w1, #1       ; 6..54 -> 7..55
            Self.cmpW1Hex37, // [5] cmp w1, #0x37     ; displaced check (not hi for <= 55)
            extResumeBranch, // [6] b externalMethodHook + 4
            extSuperBranch,  // [7] b externalMethodSuperOffset
        ]

        // Part 2: s_new_command_queue structureInput guard [8..17] (10 words)
        let cqBase = cave + Self.shimNewCQOffsetWords * 4
        let cqResumeBranch = try Self.encodeBranch(
            from: cqBase + 6 * 4,
            to: site.newCommandQueueHookOffset + 4,
            layout: layout,
            description: "s_new_command_queue shim resume"
        )
        let cqWords: [UInt32] = [
            0xF940_1848, // [0] ldr  x8, [x2, #0x30]       ; args->structureInput
            0xB400_00C8, // [1] cbz  x8, +6 (-> [7])       ; null -> kIOReturnBadArgument
            0xB940_3849, // [2] ldr  w9, [x2, #0x38]       ; args->structureInputSize
            0x7110_213F, // [3] cmp  w9, #0x408            ; min 0x408 bytes required
            0x5400_0063, // [4] b.lo +3 (-> [7])           ; < 0x408 -> kIOReturnBadArgument
            site.newCommandQueueDisplacedSubSp, // [5] sub sp, sp, #imm (displaced prologue)
            cqResumeBranch, // [6] b s_new_command_queue + 8
            0x5280_5840, // [7] mov  w0, #0x2c2
            0x72BC_0000, // [8] movk w0, #0xe000, lsl #16  ; kIOReturnBadArgument
            Self.retab,  // [9] retab (x30 still PAC-signed with caller sp)
        ]

        // Part 3: s_submit_command_buffers scalarOutput zeroing [18..22] (5 words)
        let submitBase = cave + Self.shimSubmitOffsetWords * 4
        let submitResumeBranch = try Self.encodeBranch(
            from: submitBase + 4 * 4,
            to: site.submitHookOffset + 4,
            layout: layout,
            description: "s_submit_command_buffers shim resume"
        )
        let submitWords: [UInt32] = [
            0xF940_2448, // [0] ldr  x8, [x2, #0x48]       ; args->scalarOutput
            0xB400_0048, // [1] cbz  x8, +2 (-> [3])       ; guard NULL scalarOutput
            0xF900_011F, // [2] str  xzr, [x8]             ; *scalarOutput = 0
            site.submitDisplacedSubSp, // [3] sub sp, sp, #imm (displaced prologue)
            submitResumeBranch, // [4] b s_submit_command_buffers + 8
        ]

        // Part 4: s_new_resource IOGPUNewResourceReturnData (+0x18.. -> +0x20..) [23..40] (18 words)
        let newResBase = cave + Self.shimNewResOffsetWords * 4
        let newResResumeBranch = try Self.encodeBranch(
            from: newResBase + 17 * 4,
            to: site.newResourceEpilogueHookOffset + 4,
            layout: layout,
            description: "s_new_resource epilogue resume"
        )
        let newResWords: [UInt32] = [
            0x3500_0213, // [ 0] cbnz w19, +16 (-> [16])   ; preserve error paths untouched
            0xB400_01F7, // [ 1] cbz  x23, +15 (-> [16])   ; defensive args check
            0xF940_2EE8, // [ 2] ldr  x8, [x23, #0x58]     ; out = args->structureOutput
            0xB400_01A8, // [ 3] cbz  x8, +13 (-> [16])    ; defensive NULL output check
            0xB940_62E9, // [ 4] ldr  w9, [x23, #0x60]     ; outSize = args->structureOutputSize
            0x7101_613F, // [ 5] cmp  w9, #0x58            ; require room for 24B156 +8 layout
            0x5400_0143, // [ 6] b.lo +10 (-> [16])
            0x9100_610A, // [ 7] add  x10, x8, #0x18       ; lower stop = &out[0x18]
            0x5100_2129, // [ 8] sub  w9, w9, #8           ; srcEndOff = outSize - 8
            0x8B29_410B, // [ 9] add  x11, x8, w9, uxtw    ; cursor = &out[outSize - 8]
            0xD100_056B, // [10] sub  x11, x11, #1         ; cursor--
            0x3940_016C, // [11] ldrb w12, [x11]           ; tmp = *cursor
            0x3900_216C, // [12] strb w12, [x11, #8]       ; *(cursor + 8) = tmp
            0xEB0A_017F, // [13] cmp  x11, x10             ; cursor > &out[0x18]?
            0x54FF_FF88, // [14] b.hi -4 (-> [10])
            0xF900_0D1F, // [15] str  xzr, [x8, #0x18]     ; zero inserted 8B field at +0x18
            Self.movX0X19,      // [16] mov x0, x19        ; displaced return value move
            newResResumeBranch, // [17] b epilogueHook + 4
        ]

        let combined = extWords + cqWords + submitWords + newResWords
        precondition(UInt64(combined.count) == Self.shimWordCount)
        return combined
    }

    private func resolvePaddingCave(
        site: IOGPUSite,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        let searchRanges = try normalKernelExecutableRanges(in: image, layout: layout)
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
               (try? Self.encodeBranch(from: site.externalMethodHookOffset, to: cave + Self.shimExtOffsetWords * 4, layout: layout, description: "ext")) != nil,
               (try? Self.encodeBranch(from: site.newCommandQueueHookOffset, to: cave + Self.shimNewCQOffsetWords * 4, layout: layout, description: "cq")) != nil,
               (try? Self.encodeBranch(from: site.submitHookOffset, to: cave + Self.shimSubmitOffsetWords * 4, layout: layout, description: "submit")) != nil,
               (try? Self.encodeBranch(from: site.newResourceEpilogueHookOffset, to: cave + Self.shimNewResOffsetWords * 4, layout: layout, description: "newres")) != nil {
                return cave
            }
        }

        throw PatchfinderError.noCandidate("reachable padding cave for hybrid IOGPU ABI bridge shim")
    }

    private func normalKernelExecutableRanges(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> [Range<UInt64>] {
        let commandCount = try image.readUInt32(at: 16)
        var commandOffset: UInt64 = 32
        var filesetKernelOffset: UInt64?

        for _ in 0..<commandCount {
            let cmd = try image.readUInt32(at: commandOffset)
            let cmdSize = UInt64(try image.readUInt32(at: commandOffset + 4))
            guard cmdSize >= 8, commandOffset + cmdSize <= UInt64(image.count) else { break }
            if cmd == 0x8000_0035 { // LC_FILESET_ENTRY
                let fileOffset = try image.readUInt64(at: commandOffset + 16)
                let nameOffset = UInt64(try image.readUInt32(at: commandOffset + 24))
                if nameOffset < cmdSize {
                    let raw = try image.bytes(at: commandOffset + nameOffset, count: Int(cmdSize - nameOffset))
                    let entryName = String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
                    if entryName == "com.apple.kernel" {
                        filesetKernelOffset = fileOffset
                        break
                    }
                }
            }
            commandOffset += cmdSize
        }

        guard let kernelHeader = filesetKernelOffset else {
            return layout.executableFileRanges
        }

        let innerCommands = try image.readUInt32(at: kernelHeader + 16)
        var innerOffset = kernelHeader + 32
        var ranges: [Range<UInt64>] = []
        for _ in 0..<innerCommands {
            let cmd = try image.readUInt32(at: innerOffset)
            let cmdSize = UInt64(try image.readUInt32(at: innerOffset + 4))
            guard cmdSize >= 8, innerOffset + cmdSize <= UInt64(image.count) else { break }
            if cmd == MachOLayout.segment64, cmdSize >= 72 {
                let rawName = try image.bytes(at: innerOffset + 8, count: 16)
                let segName = String(decoding: rawName.prefix { $0 != 0 }, as: UTF8.self)
                let fileOff = try image.readUInt64(at: innerOffset + 40)
                let fileSize = try image.readUInt64(at: innerOffset + 48)
                if segName == "__TEXT_EXEC", fileSize > 0, fileOff + fileSize <= UInt64(image.count) {
                    ranges.append(fileOff..<(fileOff + fileSize))
                }
            }
            innerOffset += cmdSize
        }
        return ranges.isEmpty ? layout.executableFileRanges : ranges
    }

    // MARK: - Decoding & ARM64 Helpers

    private func findStringMatches(_ needle: String, in image: BinaryImage, ranges: [Range<UInt64>]) -> [UInt64] {
        let needleData = Data(needle.utf8) + Data([0])
        var hits: [UInt64] = []
        for range in ranges {
            var pos = range.lowerBound
            while pos < range.upperBound,
                  let hit = image.data.range(
                    of: needleData,
                    options: [],
                    in: Int(pos)..<Int(range.upperBound)
                  ) {
                // Ensure match starts at C-string boundary (preceded by NUL or range start).
                if hit.lowerBound == Int(range.lowerBound) || image.data[hit.lowerBound - 1] == 0 {
                    hits.append(UInt64(hit.lowerBound))
                }
                pos = UInt64(hit.lowerBound + 1)
            }
        }
        return hits
    }

    private func findPacibspPrologueBefore(
        _ offset: UInt64,
        in image: BinaryImage,
        execRanges: [Range<UInt64>]
    ) -> UInt64? {
        guard let range = execRanges.first(where: { $0.contains(offset) }) else { return nil }
        let floor = max(range.lowerBound, offset - min(offset - range.lowerBound, 0x4000))
        var cursor = offset & ~UInt64(3)
        while cursor >= floor {
            if (try? image.readUInt32(at: cursor)) == ARM64.pacibsp {
                return cursor
            }
            if cursor < 4 { break }
            cursor -= 4
        }
        return nil
    }

    private func findFunctionHeadBefore(
        _ offset: UInt64,
        in image: BinaryImage,
        execRanges: [Range<UInt64>]
    ) -> UInt64? {
        guard let range = execRanges.first(where: { $0.contains(offset) }) else { return nil }
        let floor = max(range.lowerBound, offset - min(offset - range.lowerBound, 0x4000))
        var cursor = offset & ~UInt64(3)
        while cursor >= floor {
            let w = try? image.readUInt32(at: cursor)
            if w == ARM64.pacibsp {
                return cursor
            }
            if w == ARM64.btiC {
                if cursor == range.lowerBound {
                    return cursor
                }
                if cursor >= floor + 4,
                   let prev = try? image.readUInt32(at: cursor - 4),
                   (prev == Self.retab || prev == ARM64.ret || (prev & 0xFC00_0000) == 0x1400_0000) {
                    return cursor
                }
            }
            if cursor < 4 { break }
            cursor -= 4
        }
        return nil
    }

    private func findFunctionEndAfter(
        _ start: UInt64,
        in image: BinaryImage,
        execRanges: [Range<UInt64>]
    ) -> UInt64 {
        guard let range = execRanges.first(where: { $0.contains(start) }) else { return start + 0x2000 }
        let end = min(range.upperBound, start + 0x4000)
        var cursor = start + 4
        while cursor + 4 <= end {
            let w = (try? image.readUInt32(at: cursor)) ?? 0
            if w == ARM64.pacibsp {
                return ARM64.functionEntry(forPrologue: cursor, in: image)
            }
            if w == ARM64.btiC, cursor > start + 4,
               let prev = try? image.readUInt32(at: cursor - 4),
               (prev == Self.retab || prev == ARM64.ret) {
                return cursor
            }
            cursor += 4
        }
        return end
    }

    private func decodePointer(_ raw: UInt64, layout: MachOLayout) -> UInt64? {
        if raw == 0 { return nil }
        if let direct = layout.fileOffset(forVirtualAddress: raw) {
            return direct
        }
        if (raw & (1 << 63)) != 0 {
            let off = raw & 0xFFFF_FFFF
            return off < UInt64(layout.image.count) ? off : nil
        }
        return nil
    }

    private static func isSubSpImmediate(_ word: UInt32) -> Bool {
        // `sub sp, sp, #imm` -> sf=1, op=1, S=0, 100010, sh, imm12, Rn=31, Rd=31
        (word & 0xFF00_03FF) == 0xD100_03FF
    }

    private static func isLdpFramePair(_ word: UInt32) -> Bool {
        // `ldp x29, x30, [sp, #imm]` -> 0xA940_7BFD | (imm7 << 15)
        (word & 0xFFC0_7FFF) == 0xA940_7BFD
    }

    private static func isLdrX0FromX0(_ word: UInt32) -> Bool {
        // `ldr x0, [x0, #imm]` -> 0xF940_0000 | (imm12 << 10)
        (word & 0xFFC0_03FF) == 0xF940_0000
    }

    private static func isLdrW9FromX0(_ word: UInt32) -> Bool {
        // `ldr w9, [x0, #imm]` -> 0xB940_0009 | (imm12 << 10)
        (word & 0xFFC0_03FF) == 0xB940_0009
    }

    private static func writesRegisterX23(_ word: UInt32) -> Bool {
        let rd = word & 0x1F
        // Direct branches, stores, compares (Rd == 31), CBZ/TBZ/NOP/PACIBSP/BTI do not write x23.
        let top = word & 0xFC00_0000
        if top == 0x1400_0000 || top == 0x9400_0000 { return false } // B / BL
        if (word & 0xFE00_0000) == 0xD600_0000 { return false }      // BR/BLR/RET
        if (word & 0x3E00_0000) == 0x3800_0000, ((word >> 22) & 0x3) == 0 { return false } // STR*/STUR*
        if (word & 0x3A00_0000) == 0x2800_0000, ((word >> 22) & 0x1) == 0 { return false } // STP
        if (word & 0xFE00_0000) == 0xD400_0000 || (word & 0xFFF0_0000) == 0xD500_0000 { return false } // SYS/HINT
        if (word & 0x7E00_0000) == 0x3400_0000 || (word & 0x7E00_0000) == 0x3600_0000 { return false } // CBZ/TBZ
        if (word & 0xFF00_0000) == 0x5400_0000 { return false } // B.cond
        if (word & 0x3E00_0000) == 0x2800_0000, ((word >> 22) & 0x1) == 1 {
            // LDP Rt, Rt2, ...
            let rt2 = (word >> 10) & 0x1F
            return rd == 23 || rt2 == 23
        }
        return rd == 23
    }

    private static func encodeBranch(
        from sourceOffset: UInt64,
        to targetOffset: UInt64,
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
            throw PatchfinderError.invalidFixture("\(description): branch target out of ±128 MiB range")
        }
        return 0x1400_0000 | UInt32(bitPattern: Int32(imm26 & 0x03FF_FFFF))
    }

    private static func decodeUnconditionalBranchTarget(
        word: UInt32,
        at offset: UInt64,
        layout: MachOLayout
    ) -> UInt64? {
        guard (word & 0xFC00_0000) == 0x1400_0000,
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
}
