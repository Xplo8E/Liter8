import Foundation

/// Reclaims an inactive Valeria callback owner at selector-8 registration.
///
/// Forced USB re-enumeration can leave the old `audiomxd` user client retained
/// at provider offset `0xd0`. The replacement `airplayd` selector-8 call then
/// reaches the class-command registration action and returns `kIOReturnBusy`.
/// That action already runs on the provider command gate, so it is the first
/// race-safe point that observes both the stale owner and the replacement.
///
/// The shim preserves stock behavior for a null or live owner. It invokes the
/// provider's existing direct clear routine only when the retained owner's
/// `IOService` state word has `kIOServiceInactiveState` (bit zero) set. Control
/// then resumes at the stock null-owner branch, which retains and installs the
/// new user client. The state word offset is derived per build; see
/// `ownerStateWordOffset` before changing the shim's `LDR`.
public struct KernelValeriaResolver: Sendable {
    public static let name = "kernel-valeria"

    public init() {}

    /// Offset of `IOService::_state` inside an `IOService` (or subclass)
    /// instance, derived on 22H390 from that one kernelcache. The 27 resolver
    /// uses the same number, but nothing here was copied from it: the value
    /// below is what the derivation produced, and re-deriving it on another
    /// build is mandatory before the shim is reused.
    ///
    /// 1. Owning class and range. `OSMetaClass::OSMetaClass(OSMetaClass *,
    ///    const char *, const OSMetaClass *, unsigned int)` is at file
    ///    `0x145db0c` (it stores its `classSize` argument at metaclass `+0x20`).
    ///    Its call sites in this image give `OSObject` 0x10, `IORegistryEntry`
    ///    0x28, `IOService` 0x88 and `IOUserClient` 0xd8; `IOService`'s call at
    ///    `0x14ff83c` names "IOService", stores its metaclass at
    ///    `0xfffffff00a42b7b8`, and names `&IORegistryEntry::metaClass`
    ///    (`0xfffffff00a429820`) as its superclass slot, while `IOUserClient`
    ///    names `0xfffffff00a42b7b8` as its superclass. So `IORegistryEntry`
    ///    occupies `0x10...0x27` and anything an `IOService` instance reads or
    ///    writes between 0x28 and 0x87 is an `IOService` field.
    /// 2. Reader. File `0x14f899c` is the out-of-line accessor
    ///    `ldr w0,[x0,#0x48]; ret` — `IOService::getState()`, a 32-bit field.
    /// 3. Writer. File `0x14e4cf4` sets bit 1 with
    ///    `ldr w8,[x19,#0x48]; orr w8,w8,#2; str w8,[x19,#0x48]`
    ///    (`kIOServiceRegisteredState`), and file `0x14e4eb0` clears bit 0 while
    ///    testing the pre-value (`and w8,w20,#0xfffffffe; str w8,[x0,#0x48];
    ///    tbz w20,#0`), which is `kIOServiceInactiveState`.
    /// 4. Cross-check. File `0x14f1330` sets bit 31 on the same word and then
    ///    tests bit 0; files `0x14f75a0` and `0x14f662c` mask a requested option
    ///    set against the same word and test bit 0 — the `requestTerminate`
    ///    guard. All five sites sit in the `IOService.cpp` cluster localised by
    ///    the `"%s[0x%qx]::terminatePhase1(%08llx)"` (file 0x9f8fe) and
    ///    `"...::requestTerminate(...)"` (file 0x9f96a) kprintf literals.
    /// 5. Not a look-alike. `+0x48` is also a field of `lck_grp_t` (the zeroing
    ///    stores at files `0x150178c` and `0x16286d8`), of `task`-shaped objects
    ///    and of several stack frames; the sites above are distinguished by the
    ///    `IOService` class range in step 1 and by the registered/inactive bit
    ///    semantics in steps 3 and 4.
    ///
    /// Shim word 6 (`ldr w9,[x8,#_state]`) is encoded from this constant in
    /// `buildRegistrationShim`; the template stores no instruction of its own,
    /// so the emitted word cannot disagree with the value derived here.
    static let ownerStateWordOffset: UInt32 = 0x48

    /// Records for the composite boot plans. A kernel profile may omit this
    /// family; its cave follows the scoped Sandbox shim's predecessor, which
    /// not every kernel has. `resolve` itself never skips.
    static func compositeRecords(in image: BinaryImage) throws -> [PatchRecord] {
        if KernelResolverProfileRegistry.detect(in: image)?.omittedResolvers.contains(name) == true {
            return []
        }
        return try Self().resolve(in: image)
    }

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        let ownerLoad = try resolveClassCommandRegistration(in: image, layout: layout)
        let directClear = try resolveDirectClear(in: image, layout: layout)
        let cave = try resolveCave(in: image, layout: layout)
        let shim = try buildRegistrationShim(
            at: cave,
            directClear: directClear,
            layout: layout
        )
        let redirectedOwnerLoad = try encodeBranch(
            link: true,
            from: ownerLoad,
            to: cave,
            layout: layout,
            description: "Valeria selector-8 owner load to inactive-owner shim"
        )

        var patches = [try valeriaPatch(
            id: "kernel.valeria.class-command-registration.inactive-owner-check",
            offset: ownerLoad,
            replacement: redirectedOwnerLoad,
            summary: "Reclaim only an inactive Valeria callback owner before selector-8 registration",
            evidence: [
                "Wi-Fi LLDB recorded selector 8 returning kIOReturnBusy on the first airplayd setup",
                "the retained owner is inactive while the replacement registers on the provider command gate",
            ],
            image: image
        )]

        for (index, item) in shim.enumerated() {
            patches.append(try valeriaPatch(
                id: "kernel.valeria.registration-shim.\(index)",
                offset: cave + UInt64(index * 4),
                replacement: item.word,
                summary: "Valeria inactive-owner registration shim: \(item.summary)",
                evidence: [
                    "reserved executable padding after the scoped Sandbox shim",
                    "the shim runs inside the stock selector-8 command-gate action",
                ],
                image: image
            ))
        }
        return patches
    }

    /// The 27 shape is tried first and the A12 shape only when 27 reports no
    /// candidate. An ambiguous 27 match is a real ambiguity in this image and
    /// must not be demoted to a variant fallback.
    private func resolveClassCommandRegistration(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        do {
            return try Self.classCommandRegistrationOwnerCheck.uniqueMatch(
                in: image,
                layout: layout
            )
        } catch PatchfinderError.noCandidate {
            // xnu-11417 built this setter with an extra `mov x9,x16` before the
            // authenticated call and routes that call's modifier through x17.
            return try Self.classCommandRegistrationOwnerCheckA12.uniqueMatch(
                in: image,
                layout: layout
            )
        }
    }

    private func resolveDirectClear(in image: BinaryImage, layout: MachOLayout) throws -> UInt64 {
        do {
            return try Self.directClear.uniqueMatch(in: image, layout: layout)
        } catch PatchfinderError.noCandidate {
            // iOS 27 beta 4 predates the BTI landing pad added to this kext's
            // function entries. The body and ownership semantics are the same.
            do {
                return try Self.legacyDirectClear.uniqueMatch(in: image, layout: layout)
            } catch PatchfinderError.noCandidate {
                // xnu-11417 zeroes the owner before the two action slots and
                // keeps the release block explicit instead of wildcarded.
                return try Self.a12DirectClear.uniqueMatch(in: image, layout: layout)
            }
        }
    }

    /// The public compatibility plan does not use the scoped Sandbox shim, but
    /// the complete plan does. Reserve its 33 words and place this independent
    /// registration shim immediately after them so both plans compose without
    /// overlapping records.
    ///
    /// A kernel without that predecessor tail has no shared reservation to
    /// append to; it uses `resolvePaddingCave` instead.
    private func resolveCave(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        let tail: UInt64
        do {
            tail = try Self.cavePredecessor.uniqueMatch(in: image, layout: layout)
        } catch PatchfinderError.noCandidate {
            // Only an absent predecessor tail selects the padding fallback. A
            // tail that resolves but whose reservation is non-executable or
            // not zero-filled is a defect in this image, not a reason to move
            // the shim somewhere unreviewed, so those guards stay fail-closed.
            return try resolvePaddingCave(in: image, layout: layout)
        }
        return try resolvePredecessorCave(behind: tail, in: image, layout: layout)
    }

    private func resolvePredecessorCave(
        behind tail: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        let sandboxCave = tail + UInt64(Self.cavePredecessor.values.count * 4)
        let cave = sandboxCave + UInt64(Self.sandboxReservedWords * 4)
        let completeRange = sandboxCave..<(cave
            + UInt64(Self.registrationShimTemplate.count * 4))
        let caveRange = cave..<completeRange.upperBound

        guard layout.executableFileRanges.contains(where: {
            $0.lowerBound <= completeRange.lowerBound && $0.upperBound >= completeRange.upperBound
        }) else {
            throw PatchfinderError.noCandidate("file-backed executable Valeria cave")
        }
        guard try image.bytes(
            at: completeRange.lowerBound,
            count: Int(completeRange.upperBound - completeRange.lowerBound)
        ).allSatisfy({ $0 == 0 }) else {
            throw PatchfinderError.noCandidate("zero-filled Valeria cave after Sandbox reservation")
        }

        // A direct branch into these words means the padding is not actually
        // unclaimed. Decode in virtual-address space because this shim calls
        // from a fileset kext into padding owned by the kernel Mach-O.
        for range in layout.executableFileRanges {
            var offset = (range.lowerBound + 3) & ~UInt64(3)
            while offset + 4 <= range.upperBound {
                let instruction = try image.readUInt32(at: offset)
                if let sourceAddress = layout.virtualAddress(forFileOffset: offset),
                   let targetAddress = ARM64.directBranchTarget(
                    instruction: instruction,
                    at: sourceAddress
                   ),
                   let target = layout.fileOffset(forVirtualAddress: targetAddress),
                   caveRange.contains(target)
                {
                    throw PatchfinderError.invalidFixture(
                        "direct branch at \(offset.hex) targets the proposed Valeria cave"
                    )
                }
                offset += 4
            }
        }

        // Kernel collections encode authenticated pointer targets in the low
        // word as file offsets. Reject a pre-existing pointer into our range.
        var pointerOffset: UInt64 = 0
        while pointerOffset + 8 <= UInt64(image.count) {
            let pointer = try image.readUInt64(at: pointerOffset)
            let target = UInt64(UInt32(truncatingIfNeeded: pointer))
            if pointer >> 32 != 0, caveRange.contains(target) {
                throw PatchfinderError.invalidFixture(
                    "chained pointer at \(pointerOffset.hex) targets the proposed Valeria cave"
                )
            }
            pointerOffset += 8
        }
        return cave
    }

    /// Padding-derived cave for a kernel that has no `cavePredecessor` tail.
    ///
    /// Selection is deliberately narrow, because "a run of zero bytes in the
    /// executable segment" is not by itself proof of anything:
    ///
    /// * At least twice the shim's own length, so a later plan asking for a
    ///   comparable amount of padding does not land on the same words.
    /// * Strictly inside one executable segment, and flanked by non-zero bytes,
    ///   which restricts the answer to alignment gaps between compiled functions
    ///   rather than a section or segment tail that a table or trampoline pool
    ///   may own.
    /// * The target of no `B`/`BL`, no `B.cond`, no `CBZ`/`CBNZ` and no
    ///   `TBZ`/`TBNZ` anywhere in the image, and the low word of no 8-byte
    ///   chained pointer anywhere in the image.
    ///
    /// Among survivors the smallest wins (ties by ascending offset), so the
    /// answer is a property of the image rather than of scan order.
    private func resolvePaddingCave(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        let shimWords = UInt64(Self.registrationShimTemplate.count)
        let minimumWords = shimWords * 2
        var candidates: [(offset: UInt64, words: UInt64)] = []

        for range in layout.executableFileRanges {
            var runStart: UInt64?
            var offset = (range.lowerBound + 3) & ~UInt64(3)
            while offset + 4 <= range.upperBound {
                if try image.readUInt32(at: offset) == 0 {
                    if runStart == nil { runStart = offset }
                } else {
                    if let start = runStart {
                        let words = (offset - start) / 4
                        if words >= minimumWords, start > range.lowerBound {
                            candidates.append((start, words))
                        }
                    }
                    runStart = nil
                }
                offset += 4
            }
            // A run that reaches the segment end is a segment tail, not padding.
        }

        candidates.sort { $0.words == $1.words ? $0.offset < $1.offset : $0.words < $1.words }
        // Only the first `shimWords` of the winning run is reserved below, which
        // is fine while this resolver is its only consumer.
        // shortcut: one consumer; a second padding-cave family must reserve the
        // whole run or salt the tie-break with its name - GuardedPatchApplier's
        // overlap preflight is the backstop.
        for candidate in candidates {
            let reserved = candidate.offset..<(candidate.offset + shimWords * 4)
            if try isUnreferenced(reserved, in: image, layout: layout) { return candidate.offset }
        }
        throw PatchfinderError.noCandidate(
            "unreferenced zero-filled executable padding for the Valeria shim"
        )
    }

    private func isUnreferenced(
        _ reserved: Range<UInt64>,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> Bool {
        for range in layout.executableFileRanges {
            var offset = (range.lowerBound + 3) & ~UInt64(3)
            while offset + 4 <= range.upperBound {
                let instruction = try image.readUInt32(at: offset)
                if let source = layout.virtualAddress(forFileOffset: offset) {
                    let target = ARM64.directBranchTarget(instruction: instruction, at: source)
                        ?? ARM64.anyConditionalTarget(instruction: instruction, at: source)
                    if let target,
                       let fileOffset = layout.fileOffset(forVirtualAddress: target),
                       reserved.contains(fileOffset)
                    {
                        return false
                    }
                }
                offset += 4
            }
        }
        // Kernel collections encode pointer targets in the low word as file
        // offsets, so a chained pointer into the range is a second owner.
        var pointerOffset: UInt64 = 0
        while pointerOffset + 8 <= UInt64(image.count) {
            let pointer = try image.readUInt64(at: pointerOffset)
            if pointer >> 32 != 0,
               reserved.contains(UInt64(UInt32(truncatingIfNeeded: pointer)))
            {
                return false
            }
            pointerOffset += 8
        }
        return true
    }

    private func buildRegistrationShim(
        at cave: UInt64,
        directClear: UInt64,
        layout: MachOLayout
    ) throws -> [(word: UInt32, summary: String)] {
        var shim = Self.registrationShimTemplate
        guard let stateLoad = ARM64.encodeLoadWordUnsigned(
            destination: 9,
            base: 8,
            byteOffset: Self.ownerStateWordOffset
        ) else {
            throw PatchfinderError.noCandidate(
                "owner state word offset \(Self.ownerStateWordOffset.hex) as an unsigned LDR immediate"
            )
        }
        shim[6].word = stateLoad
        shim[9].word = try encodeBranch(
            link: true,
            from: cave + 36,
            to: directClear,
            layout: layout,
            description: "Valeria inactive callback-owner clear"
        )
        return shim
    }

    private func encodeBranch(
        link: Bool,
        from source: UInt64,
        to target: UInt64,
        layout: MachOLayout,
        description: String
    ) throws -> UInt32 {
        guard let sourceAddress = layout.virtualAddress(forFileOffset: source),
              let targetAddress = layout.virtualAddress(forFileOffset: target),
              let encoded = ARM64.encodeDirectBranch(
                link: link,
                instructionOffset: sourceAddress,
                target: targetAddress
              )
        else {
            throw PatchfinderError.noCandidate(description)
        }
        return encoded
    }
}

private extension KernelValeriaResolver {
    // Selector 8 reaches the provider's +0x5c0 command-gate action. Its tail
    // differs from the adjacent message-callback action by storing X20 in the
    // second callback slot, which makes this owner check unique. PAC
    // discriminator immediates may drift between linked collections.
    static let classCommandRegistrationOwnerCheck = MaskedInstructionPattern(
        name: "IOUSBDeviceInterface class-command callback owner check",
        values: [
            0xF940_6A68, 0xB400_0008, 0x1100_4C00, 0x1400_0000,
            0xF900_6A61, 0xF940_0030, 0xAA01_03F1, 0xF2E0_0011,
            0xDAC1_1A30, 0xF842_0E08, 0xAA01_03E0, 0xF2E0_0010,
            0xD73F_0910, 0x5280_0000, 0xA90D_D27F, 0xA941_7BFD,
            0xA8C2_4FF4, 0xD65F_0FFF,
        ],
        masks: [
            0xFFFF_FFFF, 0xFF00_001F, 0xFFFF_FFFF, 0xFC00_0000,
            0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFE0_001F,
            0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFE0_001F,
            0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF,
            0xFFFF_FFFF, 0xFFFF_FFFF,
        ]
    )

    // xnu-11417 / iOS 18.7.12 shape of the same setter, measured at file
    // 0x2d31090 on 22H390 and unique in that image both exactly and under the
    // masks below. Still 20 words, but the authenticated call is built against
    // a different register pair:
    //   F9406A68  ldr   x8,[x19,#0xd0]      provider->_callbackOwner  (displaced)
    //   B4000068  cbz   x8,<adopt>          imm19 relinked, hence the CBZ mask
    //   11004C00  add   w0,w0,#0x13         0xE00002C2 + 0x13 = kIOReturnBusy
    //   1400000E  b     <epilogue>          imm26 relinked
    //   F9006A61  str   x1,[x19,#0xd0]      adopt the new owner
    //   F9400030  ldr   x16,[x1]            owner vtable
    //   AA0103F1  mov   x17,x1              signer key
    //   F2F9B431  movk  x17,#0xcda1,lsl#48  PAC discriminator, relinked
    //   DAC11A30  autda x16,x17
    //   F8420E08  ldr   x8,[x16,#0x20]!     method slot, pre-index
    //   AA1003E9  mov   x9,x16              no counterpart in the 27 shape
    //   AA0103E0  mov   x0,x1               receiver
    //   AA0903F1  mov   x17,x9              signer key
    //   F2E5C951  movk  x17,#0x2e4a,lsl#48  PAC discriminator, relinked
    //   D73F0911  blraa x8,x17             modifier reg; low 5 bits masked
    //   52800000  mov   w0,#0               kIOReturnSuccess
    //   A90DD27F  stp   xzr,x20,[x19,#0xd8] class-command action slot cleared
    //   A9417BFD  ldp   x29,x30,[sp,#0x10]
    //   A8C24FF4  ldp   x20,x19,[sp],#0x20
    //   D65F0FFF  retab
    // The 27 shape stops matching at index 10 (`AA0103E0` vs `AA1003E9`), so
    // these are two shapes, not one loose mask.
    static let classCommandRegistrationOwnerCheckA12 = MaskedInstructionPattern(
        name: "IOUSBDeviceInterface class-command callback owner check (A12)",
        values: [
            0xF940_6A68, 0xB400_0008, 0x1100_4C00, 0x1400_0000,
            0xF900_6A61, 0xF940_0030, 0xAA01_03F1, 0xF2E0_0011,
            0xDAC1_1A30, 0xF842_0E08, 0xAA10_03E9, 0xAA01_03E0,
            0xAA09_03F1, 0xF2E0_0011, 0xD73F_0900, 0x5280_0000,
            0xA90D_D27F, 0xA941_7BFD, 0xA8C2_4FF4, 0xD65F_0FFF,
        ],
        masks: [
            0xFFFF_FFFF, 0xFF00_001F, 0xFFFF_FFFF, 0xFC00_0000,
            0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFE0_001F,
            0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF,
            0xFFFF_FFFF, 0xFFE0_001F, 0xFFFF_FFE0, 0xFFFF_FFFF,
            0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF,
        ]
    )

    // BTI C; PACIBSP; save X20/X19 and FP/LR; establish FP; preserve provider;
    // load provider->_callbackOwner from +0xd0; skip release when null.
    static let directClear = MaskedInstructionPattern(
        name: "IOUSBDeviceInterface direct callback owner clear",
        values: [
            0xD503_245F, 0xD503_237F, 0xA9BE_4FF4, 0xA901_7BFD,
            0x9100_43FD, 0xAA00_03F3, 0xF940_6800, 0xB400_0000,
            0, 0, 0, 0, 0, 0, 0,
            0xA90D_7E7F, 0xF900_727F, 0x5280_0000,
        ],
        masks: [
            0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF,
            0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFF00_001F,
            0, 0, 0, 0, 0, 0, 0,
            0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF,
        ]
    )

    static let legacyDirectClear = MaskedInstructionPattern(
        name: "IOUSBDeviceInterface legacy direct callback owner clear",
        values: [
            0xD503_237F, 0xA9BE_4FF4, 0xA901_7BFD,
            0x9100_43FD, 0xAA00_03F3, 0xF940_6800, 0xB400_0000,
            0, 0, 0, 0, 0, 0, 0,
            0xA90D_7E7F, 0xF900_727F, 0x5280_0000,
        ],
        masks: [
            0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF,
            0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFF00_001F,
            0, 0, 0, 0, 0, 0, 0,
            0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF,
        ]
    )

    // xnu-11417 / iOS 18.7.12 shape of the release-and-zero routine, measured at
    // file 0x2d31228 on 22H390, 24 words, unique there exactly and masked. It
    // drops the leading `BTI C`, spells the authenticated release out instead of
    // wildcarding it, and clears the owner before the two action slots:
    //   D503237F  pacibsp
    //   A9BE4FF4  stp   x20,x19,[sp,#-0x20]!
    //   A9017BFD  stp   x29,x30,[sp,#0x10]
    //   910043FD  add   x29,sp,#0x10
    //   AA0003F3  mov   x19,x0                  keep the provider
    //   F9406800  ldr   x0,[x0,#0xd0]           retained owner (the anchor)
    //   B4000140  cbz   x0,<zero the slots>     imm19 relinked
    //   F9400010  ldr   x16,[x0]                owner vtable
    //   AA0003F1  mov   x17,x0
    //   F2F9B431  movk  x17,#0xcda1,lsl#48      PAC discriminator, relinked
    //   DAC11A30  autda x16,x17
    //   F8428E08  ldr   x8,[x16,#0x28]!         slot 5 == release, pre-index
    //   AA1003E9  mov   x9,x16
    //   AA0903F1  mov   x17,x9
    //   F2E750F1  movk  x17,#0x3a87,lsl#48      PAC discriminator, relinked
    //   D73F0911  blraa x8,x17                 modifier reg; low 5 bits masked
    //   91034268  add   x8,x19,#0xd0
    //   F9006A7F  str   xzr,[x19,#0xd0]         owner := 0
    //   F900051F  str   xzr,[x8,#8]             +0xd8 := 0
    //   F900727F  str   xzr,[x19,#0xe0]         +0xe0 := 0 (27 directClear slot 16)
    //   52800000  mov   w0,#0
    //   A9417BFD  ldp   x29,x30,[sp,#0x10]
    //   A8C24FF4  ldp   x20,x19,[sp],#0x20
    //   D65F0FFF  retab
    static let a12DirectClear = MaskedInstructionPattern(
        name: "IOUSBDeviceInterface direct callback owner clear (A12)",
        values: [
            0xD503_237F, 0xA9BE_4FF4, 0xA901_7BFD, 0x9100_43FD,
            0xAA00_03F3, 0xF940_6800, 0xB400_0000, 0xF940_0010,
            0xAA00_03F1, 0xF2E0_0011, 0xDAC1_1A30, 0xF842_8E08,
            0xAA10_03E9, 0xAA09_03F1, 0xF2E0_0011, 0xD73F_0900,
            0x9103_4268, 0xF900_6A7F, 0xF900_051F, 0xF900_727F,
            0x5280_0000, 0xA941_7BFD, 0xA8C2_4FF4, 0xD65F_0FFF,
        ],
        masks: [
            0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF,
            0xFFFF_FFFF, 0xFFFF_FFFF, 0xFF00_001F, 0xFFFF_FFFF,
            0xFFFF_FFFF, 0xFFE0_001F, 0xFFFF_FFFF, 0xFFFF_FFFF,
            0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFE0_001F, 0xFFFF_FFE0,
            0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF,
            0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF,
        ]
    )

    // Same reviewed function tail used to allocate the scoped Sandbox shim.
    // Its 33 words remain exclusively owned by KernelSandboxResolver.
    static let cavePredecessor = MaskedInstructionPattern(
        name: "completed function before shared kernel executable padding",
        values: [0xF940_07EF, 0xF82D_798F, 0x1400_0000, 0x9100_43FF, 0xD65F_03C0],
        masks:  [0xFFFF_FFFF, 0xFFFF_FFFF, 0xFC00_0000, 0xFFFF_FFFF, 0xFFFF_FFFF]
    )

    static let sandboxReservedWords = 33

    // The patched instruction originally loads callbackOwner into X8. The shim
    // reproduces that result for null and live owners. For an inactive owner,
    // it clears the retained owner while already on the provider command gate,
    // restores the replacement user client in X1, and returns X8 == 0 so the
    // existing CBZ enters the stock registration path.
    //
    // Word 6 is the owner's IOService state-word load and word 9 the clear
    // call; both are placeholders here and are encoded from
    // `ownerStateWordOffset` and the resolved routine in `buildRegistrationShim`.
    static let registrationShimTemplate: [(word: UInt32, summary: String)] = [
        (0xD503_245F, "BTI C - indirect-call landing pad"),
        (0xD503_237F, "PACIBSP - sign LR before making nested calls"),
        (0xA9BF_7BF5, "STP X21,LR,[SP,#-0x10]! - preserve client and signed return"),
        (0xAA01_03F5, "MOV X21,X1 - retain the replacement user client"),
        (0xF940_6A68, "LDR X8,[X19,#0xd0] - reproduce the displaced owner load"),
        (0xB400_00C8, "CBZ X8,restore - preserve the stock null-owner path"),
        (0, "LDR W9,[X8,#owner state] - read the exact IOService state word"),
        (0x3600_0089, "TBZ W9,#0,restore - keep a live owner busy"),
        (0xAA13_03E0, "MOV X0,X19 - pass the provider to direct clear"),
        (0, "BL direct-clear - release and zero the inactive owner"),
        (0xAA1F_03E8, "MOV X8,XZR - enter the stock registration branch"),
        (0xAA15_03E1, "MOV X1,X21 - restore the replacement user client"),
        (0xA8C1_7BF5, "LDP X21,LR,[SP],#0x10 - restore state and signed return"),
        (0xD65F_0FFF, "RETAB - authenticated return to selector-8 registration"),
    ]
}

private func valeriaPatch(
    id: String,
    offset: UInt64,
    replacement: UInt32,
    summary: String,
    evidence: [String],
    image: BinaryImage
) throws -> PatchRecord {
    PatchRecord(
        id: id,
        component: "kernelcache",
        offset: offset,
        original: try image.readUInt32(at: offset),
        replacement: replacement,
        summary: summary,
        evidence: evidence
    )
}
