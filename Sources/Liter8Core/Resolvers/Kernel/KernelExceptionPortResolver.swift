import Foundation

/// Clears the switch that kills a process for registering a non-identity-protected
/// exception handler.
///
/// XNU's `set_exception_behavior_allowed` (osfmk/kern/ipc_tt.c) requires tasks
/// whose IPC space policy is enhanced, which includes every platform binary, to
/// register exception ports with `EXCEPTION_STATE` or an identity-protected
/// behavior. Anything else raises `EXC_GUARD` flavor 6
/// (`kGUARD_EXC_EXCEPTION_BEHAVIOR_ENFORCE`) and returns `KERN_DENIED` while the
/// byte `thid_should_crash` is set. Liter8's trust-cache patches make every
/// binary a platform binary, so App Store apps whose crash SDK registers
/// `EXCEPTION_DEFAULT` die at launch (measured on n104 24B5099f: IPC policy 0x407
/// for the apps, identical to SpringBoard). With the byte clear the violation is
/// ignored and the handler is registered normally.
///
/// The byte was a boot-arg tunable in xnu-12377; 27.x kernels no longer carry the
/// boot-arg string, so it is patched in the image. It lives in `__DATA_CONST`,
/// holds 1, and no instruction writes it. It is found from the policy function,
/// the only code referencing `com.apple.security.only-one-exception-port`:
///
/// - every ADRP+LDRB in that function loads the same byte;
/// - one load is followed directly by TBZ/TBNZ on the loaded register, and the
///   function's only `MOV W2,#6 ; BL` (the guard call) is on that path;
/// - `SBFX Wd,Wt,#0,#1 ; MOV Wx,#0x35 ; AND` turns the byte into the
///   `KERN_DENIED` result.
public struct KernelExceptionPortResolver: Sendable {
    public static let name = "kernel-exception-port"
    static let anchor = "com.apple.security.only-one-exception-port"

    /// Boot-arg tunable that replaces the entitlement path before xnu-12377.
    static let tunableName = "thid_should_crash"

    /// MOVZ W2,#6: the guard flavor argument.
    private static let movW2Flavor6: UInt32 = 0x5280_00C2

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        do {
            return try entitlementPolicy(in: image, layout: layout)
        } catch PatchfinderError.noCandidate, PatchfinderError.missingAnchor {
            // On xnu-11417 and earlier the entitlement string may exist as data
            // with nothing referencing it: the policy lives behind the
            // `thid_should_crash` boot-arg tunable instead. Try that shape only
            // when the entitlement path found no anchor, try that shape. If
            // the tunable path also fails with no candidate, the thrown error
            // names both shapes; any other tunable-path diagnosis (ambiguous,
            // invalid patch) is more specific and is propagated unchanged.
            do {
                return try resolveTunablePolicy(in: image, layout: layout)
            } catch PatchfinderError.noCandidate(let tunable) {
                throw PatchfinderError.noCandidate(
                    "\(Self.name): \(Self.anchor) policy or \(tunable)"
                )
            }
        }
    }

    private func entitlementPolicy(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> [PatchRecord] {
        let anchors = image.findAll(Data([0]) + Data(Self.anchor.utf8) + Data([0]))
        guard let anchor = anchors.only else {
            if anchors.isEmpty { throw PatchfinderError.missingAnchor(Self.anchor) }
            throw PatchfinderError.ambiguousAnchor(Self.anchor, count: anchors.count)
        }
        let refs = try layout.adrpAddReferences(toFileOffset: anchor + 1)
        guard let ref = refs.only else {
            if refs.isEmpty { throw PatchfinderError.missingAnchor("\(Self.name) \(Self.anchor) reference") }
            throw PatchfinderError.ambiguousAnchor("\(Self.name) \(Self.anchor) reference", count: refs.count)
        }
        guard let start = ARM64.functionStart(beforeOrAt: ref.adrpOffset, in: image, layout: layout) else {
            throw PatchfinderError.noCandidate("\(Self.name) policy function")
        }
        let end = ARM64.nextFunctionStart(after: start, in: image, layout: layout)

        var loads: [(offset: UInt64, target: UInt64, rt: UInt32)] = []
        var guardCalls: [UInt64] = []
        var cursor = start
        while cursor + 8 <= end {
            let word = try image.readUInt32(at: cursor)
            let next = try image.readUInt32(at: cursor + 4)
            if let load = try byteLoad(adrp: word, at: cursor, next: next, layout: layout) {
                loads.append((cursor + 4, load.target, load.rt))
            }
            if word == Self.movW2Flavor6, ARM64.branchLinkTarget(instruction: next, at: cursor + 4) != nil {
                guardCalls.append(cursor)
            }
            cursor += 4
        }

        let targets = Set(loads.map(\.target))
        guard let byte = targets.only else {
            if targets.isEmpty { throw PatchfinderError.noCandidate("\(Self.name) enforcement byte load") }
            throw PatchfinderError.ambiguousCandidate("\(Self.name) enforcement byte", offsets: targets.sorted())
        }
        guard let guardCall = guardCalls.only else {
            if guardCalls.isEmpty { throw PatchfinderError.noCandidate("\(Self.name) flavor-6 guard call") }
            throw PatchfinderError.ambiguousCandidate("\(Self.name) flavor-6 guard call", offsets: guardCalls)
        }
        guard try loads.contains(where: { try gates(load: $0, guardCall: guardCall, image: image) }) else {
            throw PatchfinderError.noCandidate("\(Self.name) byte test whose bypass derives KERN_DENIED and skips the guard call")
        }
        guard let segment = layout.segments.first(where: { $0.fileRange.contains(byte) }),
              segment.name == "__DATA_CONST", !segment.isExecutable
        else {
            throw PatchfinderError.invalidPatch(id: Self.name, reason: "enforcement byte \(byte.hex) is not in __DATA_CONST")
        }
        // Stock is 1. 0 is this patch already applied; the record still names
        // 1 as the original so GuardedPatchApplier reports it as already applied.
        let current = try image.bytes(at: byte, count: 1)
        guard current == Data([1]) || current == Data([0]) else {
            throw PatchfinderError.invalidPatch(id: Self.name, reason: "enforcement byte \(byte.hex) is \(String(format: "%02x", current.first ?? 0)), expected 01")
        }

        return [
            PatchRecord(
                id: "kernel.exception-port.behavior-enforcement",
                component: "kernelcache",
                offset: byte,
                originalBytes: Data([1]),
                replacementBytes: Data([0]),
                summary: "Ignore non-identity-protected exception-port registrations instead of killing the caller",
                evidence: [
                    "only function referencing \(Self.anchor): \(start.hex)",
                    "all \(loads.count) ADRP+LDRB loads in it read \(byte.hex) (__DATA_CONST, value 1)",
                    "a load of it is tested by TBZ/TBNZ #0: one edge reaches MOV W2,#6 ; BL at \(guardCall.hex)",
                    "the other edge skips that call and turns the loaded register into KERN_DENIED (SBFX/MOV #0x35/AND W0)",
                ]
            ),
        ]
    }

    /// xnu-11417 and earlier declare the same enforcement decision as a
    /// boot-arg tunable rather than an entitlement check.
    ///
    /// Source (`osfmk/kern/ipc_tt.c`, xnu-11417.140.69):
    ///
    ///     TUNABLE(bool, thid_should_crash, "thid_should_crash", true);
    ///     static boolean_t set_exception_behavior_violation(task_t t, mask_t m) {
    ///             if (thid_should_crash) mach_port_guard_exception(0, 0, 6);
    ///             send_set_exception_telemetry(t, m);
    ///             return !thid_should_crash;    /* ignore the violation */
    ///     }
    ///
    /// The macro also emits a `struct startup_tunable_spec` in startup data:
    ///
    ///     +0x00  const char *name        (signed pointer to the boot-arg name)
    ///     +0x08  void     *var_addr      (signed pointer to the storage)
    ///     +0x10  uint32    var_len       (1 for a bool)
    ///     +0x14  uint8     var_is_bool
    ///
    /// so the storage address is readable without scanning code, and the code
    /// side then proves the byte is the crash decision: the only reference is
    /// an ADRP+LDRB whose function tests it and returns `!byte`. Clearing it
    /// makes the violation ignorable, which is what this patch states.
    ///
    /// Measured on 22H390 (xnu-11417.140.69, T8020): name 0x33a8b00, spec
    /// 0x33a8b18, storage 0x9d2b20 (__DATA_CONST, value 1), single reference
    /// 0xe9d96c in the function at 0xe9d948:
    ///     0xe9d96c  ldrb w8,[x23,#0xb20]     ; thid_should_crash
    ///     0xe9d970  cmp  w8, #1
    ///     0xe9d974  b.ne +0x1c               ; skip the guard call
    ///     0xe9da0c  ldrb w8,[x23,#0xb20]
    ///     0xe9da10  eor  w0, w8, #1          ; return !thid_should_crash
    private func resolveTunablePolicy(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> [PatchRecord] {
        let names = image.findAll(Data(Self.tunableName.utf8) + Data([0]))
        guard let name = names.only else {
            if names.isEmpty { throw PatchfinderError.missingAnchor("kernel-exception-port \(Self.tunableName)") }
            throw PatchfinderError.ambiguousAnchor("kernel-exception-port \(Self.tunableName)", count: names.count)
        }

        // Startup data stores these pointers unslid, so the low 32 bits are the
        // referenced object's file offset. Searching for that is what ties the
        // name to its descriptor; the field checks below reject a coincidental
        // match.
        var specs: [UInt64] = []
        var pointerOffset: UInt64 = 0
        while pointerOffset + 0x18 <= UInt64(image.count) {
            let value = try image.readUInt64(at: pointerOffset)
            if UInt64(UInt32(truncatingIfNeeded: value)) == name {
                specs.append(pointerOffset)
            }
            pointerOffset += 8
        }
        guard let spec = specs.only else {
            if specs.isEmpty { throw PatchfinderError.noCandidate("kernel-exception-port \(Self.tunableName) tunable record") }
            throw PatchfinderError.ambiguousCandidate(
                "kernel-exception-port \(Self.tunableName) tunable record",
                offsets: specs
            )
        }

        let storage = UInt64(UInt32(truncatingIfNeeded: try image.readUInt64(at: spec + 8)))
        let length = try image.readUInt32(at: spec + 0x10)
        let isBoolean = try image.readUInt32(at: spec + 0x14)
        guard length == 1, isBoolean == 1 else {
            throw PatchfinderError.invalidFixture(
                "\(Self.tunableName) descriptor at \(spec.hex) is not a one-byte boolean"
            )
        }
        guard storage + 1 <= UInt64(image.count),
              let segment = layout.segments.first(where: { $0.fileRange.contains(storage) }),
              !segment.isExecutable
        else {
            throw PatchfinderError.invalidPatch(
                id: Self.name,
                reason: "tunable storage \(storage.hex) is not in a data segment"
            )
        }

        // The byte must be decided by code, and that code must be the crash
        // policy: it tests the byte and returns its inverse.
        var loads: [(offset: UInt64, rt: UInt32)] = []
        for range in layout.executableFileRanges {
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            while cursor + 8 <= range.upperBound {
                let adrp = try image.readUInt32(at: cursor)
                let next = try image.readUInt32(at: cursor + 4)
                if let load = try byteLoad(adrp: adrp, at: cursor, next: next, layout: layout),
                   load.target == storage
                {
                    loads.append((cursor, load.rt))
                }
                cursor += 4
            }
        }
        guard let load = loads.only else {
            if loads.isEmpty { throw PatchfinderError.noCandidate("kernel-exception-port \(Self.tunableName) reader") }
            throw PatchfinderError.ambiguousCandidate(
                "kernel-exception-port \(Self.tunableName) reader",
                offsets: loads.map(\.offset)
            )
        }
        guard let start = ARM64.functionStart(beforeOrAt: load.offset, in: image, layout: layout) else {
            throw PatchfinderError.noCandidate("kernel-exception-port \(Self.tunableName) policy function")
        }
        let end = ARM64.nextFunctionStart(after: start, in: image, layout: layout)
        guard try testsLoadedByte(load: load, start: start, end: end, image: image) else {
            throw PatchfinderError.noCandidate(
                "kernel-exception-port \(Self.tunableName) byte test"
            )
        }
        guard try negatesLoadedByte(load: load, start: start, end: end, image: image) else {
            throw PatchfinderError.noCandidate(
                "kernel-exception-port \(Self.tunableName) inverted result"
            )
        }

        let current = try image.bytes(at: storage, count: 1)
        guard current == Data([1]) || current == Data([0]) else {
            throw PatchfinderError.invalidPatch(
                id: Self.name,
                reason: "enforcement byte \(storage.hex) is \(String(format: "%02x", current.first ?? 0)), expected 01"
            )
        }

        return [
            PatchRecord(
                id: "kernel.exception-port.behavior-enforcement",
                component: "kernelcache",
                offset: storage,
                originalBytes: Data([1]),
                replacementBytes: Data([0]),
                summary: "Ignore non-identity-protected exception-port registrations instead of killing the caller",
                evidence: [
                    "'\(Self.tunableName)' declared once at \(name.hex)",
                    "single startup tunable record at \(spec.hex) names it and stores a one-byte boolean at \(storage.hex) (\(segment.name), value 1)",
                    "single ADRP+LDRB reader at \(load.offset.hex) in the function at \(start.hex)",
                    "that function tests the byte and returns its inverse (EOR W0,W\(load.rt),#1)",
                ]
            ),
        ]
    }

    /// `CMP Wt,#1` (or a zero test of the same register) within six words of the
    /// load: this is the `if (thid_should_crash)` decision.
    private func testsLoadedByte(
        load: (offset: UInt64, rt: UInt32),
        start: UInt64,
        end: UInt64,
        image: BinaryImage
    ) throws -> Bool {
        var cursor = load.offset + 4
        let limit = min(load.offset + 24, end)
        while cursor + 4 <= limit {
            let word = try image.readUInt32(at: cursor)
            if word == 0x7100_041F | (load.rt << 5) { return true }   // CMP Wt,#1
            if word & 0xFF00_001F == 0x3400_0000 | load.rt { return true } // CBZ Wt only
            if word & 0xFFF8_001F == 0x3600_0000 | load.rt { return true } // TBZ Wt only
            cursor += 4
        }
        return false
    }

    /// `EOR W0,Wt,#1` inside the same function: `return !thid_should_crash`.
    private func negatesLoadedByte(
        load: (offset: UInt64, rt: UInt32),
        start: UInt64,
        end: UInt64,
        image: BinaryImage
    ) throws -> Bool {
        var cursor = start
        while cursor + 4 <= end {
            if try image.readUInt32(at: cursor) == 0x5200_0000 | (load.rt << 5) { return true }
            cursor += 4
        }
        return false
    }

    /// ADRP Xd,page followed by LDRB Wt,[Xd,#imm] (unsigned offset, fixed
    /// 0x39400000 with imm12/Rn/Rt varying). The page is computed in virtual
    /// addresses so code and data segments may slide differently.
    private func byteLoad(
        adrp: UInt32,
        at offset: UInt64,
        next: UInt32,
        layout: MachOLayout
    ) throws -> (target: UInt64, rt: UInt32)? {
        guard adrp & 0x9F00_0000 == 0x9000_0000,
              next & 0xFFC0_0000 == 0x3940_0000,
              (next >> 5) & 0x1F == adrp & 0x1F,
              let pc = layout.virtualAddress(forFileOffset: offset)
        else { return nil }
        let address = ARM64.adrpTarget(instruction: adrp, at: pc) + UInt64((next >> 10) & 0xFFF)
        guard let target = layout.fileOffset(forVirtualAddress: address) else { return nil }
        return (target, next & 0x1F)
    }

    /// The word after the load is TBZ/TBNZ Wt,#0 on the loaded register. One
    /// edge reaches the guard call: TBZ falls through into it, TBNZ branches to
    /// it, allowing the two argument moves before `MOV W2,#6`. The other edge,
    /// taken when the byte is clear, must reach `B` without the guard call and
    /// on the way compute the result from the same register: `SBFX Wd,Wt,#0,#1`,
    /// `MOVZ Wm,#0x35`, `AND W0,Wd,Wm` (either operand order).
    private func gates(
        load: (offset: UInt64, target: UInt64, rt: UInt32),
        guardCall: UInt64,
        image: BinaryImage
    ) throws -> Bool {
        let testSite = load.offset + 4
        let test = try image.readUInt32(at: testSite)
        // TBZ is 0x36000000, TBNZ 0x37000000; b5 and b40 zero select bit 0 of W.
        guard test & 0xFEF8_0000 == 0x3600_0000, test & 0x1F == load.rt,
              let target = ARM64.testBranchTarget(instruction: test, at: testSite)
        else { return false }
        let isTBNZ = test & 0x0100_0000 != 0
        let guardEdge = isTBNZ ? target : testSite + 4
        let bypassEdge = isTBNZ ? testSite + 4 : target
        guard guardCall >= guardEdge, guardCall - guardEdge <= 8 else { return false }
        // The guard path: from the guarded edge through MOV W2,#6 and its BL.
        let guardPath = guardEdge..<(guardCall + 8)
        return try bypassDeniesFromByte(from: bypassEdge, register: load.rt, guardPath: guardPath, image: image)
    }

    /// Straight-line walk of at most eight words from `start`, ending at a `B`
    /// whose target returns.
    private func bypassDeniesFromByte(
        from start: UInt64,
        register: UInt32,
        guardPath: Range<UInt64>,
        image: BinaryImage
    ) throws -> Bool {
        var derived = false
        var cursor = start
        for _ in 0..<8 {
            guard !guardPath.contains(cursor) else { return false }
            let word = try image.readUInt32(at: cursor)
            // B (unconditional): the path leaves, and must leave the function.
            if word & 0xFC00_0000 == 0x1400_0000 {
                guard let target = ARM64.directBranchTarget(instruction: word, at: cursor) else { return false }
                return try derived && returns(from: target, avoiding: guardPath, image: image)
            }
            // SBFX Wd,Wn,#0,#1 is SBFM Wd,Wn,#0,#0: 0x13000000 | Rn<<5 | Rd.
            if !derived, word & 0xFFFF_FC00 == 0x1300_0000, (word >> 5) & 0x1F == register {
                let sbfxRd = word & 0x1F
                let mov = try image.readUInt32(at: cursor + 4)
                let and = try image.readUInt32(at: cursor + 8)
                // MOVZ Wm,#0x35 is 0x528006A0 | Rd. AND Wd,Wn,Wm (shifted
                // register, LSL #0) is 0x0A000000 | Rm<<16 | Rn<<5 | Rd.
                guard mov & 0xFFFF_FFE0 == 0x5280_06A0,
                      and & 0xFFE0_FC00 == 0x0A00_0000,
                      and & 0x1F == 0
                else { return false }
                let operands = Set([(and >> 16) & 0x1F, (and >> 5) & 0x1F])
                guard operands == Set([sbfxRd, mov & 0x1F]) else { return false }
                derived = true
                cursor += 12
                continue
            }
            // Before the SBFX, anything that could overwrite the loaded register
            // breaks the data flow. Branches that only test registers are fine.
            let isTestBranch = word & 0x7E00_0000 == 0x3400_0000 || word & 0x7E00_0000 == 0x3600_0000
            if !derived, !isTestBranch, word & 0x1F == register { return false }
            cursor += 4
        }
        return false
    }

    /// The exit target is the function epilogue: straight-line code (register
    /// restores, AUTIBSP) reaching RET/RETAA/RETAB within twelve words, with no
    /// branch and nothing inside the guard path. A self-branch or a jump into
    /// the guard's BL fails here.
    private func returns(from start: UInt64, avoiding guardPath: Range<UInt64>, image: BinaryImage) throws -> Bool {
        var cursor = start
        for _ in 0..<12 {
            guard !guardPath.contains(cursor) else { return false }
            let word = try image.readUInt32(at: cursor)
            if ARM64.isReturn(word) { return true }
            // Any other branch: B/BL (0x14/0x94), B.cond (0x54, bit 4 clear),
            // CBZ/CBNZ/TBZ/TBNZ (0x34-0x37), and register branches (0xD6).
            let isBranch = word & 0x7C00_0000 == 0x1400_0000
                || word & 0xFF00_0010 == 0x5400_0000
                || word & 0x7C00_0000 == 0x3400_0000
                || word & 0xFE00_0000 == 0xD600_0000
            if isBranch { return false }
            cursor += 4
        }
        return false
    }
}

private extension Collection {
    var only: Element? { count == 1 ? first : nil }
}
