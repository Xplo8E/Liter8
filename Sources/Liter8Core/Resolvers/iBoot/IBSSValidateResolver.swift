import Capstone
import Foundation

public struct IBSSValidateResolver: Sendable {
    public static let name = "ibss-validate-asn1"
    static let anchor = "Unknown ASN1 type %llu\n"

    /// How the compiler reached the `b.ne` this resolver patches.
    private enum Predecessor {
        /// A call whose status lands in X8 (n104 24A5390f and the 24A43x
        /// builds). The branch jumps to the block that prints the anchor.
        case callLink
        /// An inline stack-canary compare (`cmp x9,x8`), measured on iBoot
        /// 11881.140.96. The branch jumps to the callback's
        /// `__stack_chk_fail` call, which then falls through to the print.
        case stackCanary
    }

    public init() {}

    /// Find the Image4 validation callback's final status gate.
    ///
    /// The site is the `b.ne` of the callback's exit compare followed by
    /// `mov x0,x20`, and `PatchRecord`s NOP the branch and force the return
    /// value to zero.
    ///
    /// Searching only for `BL; B.NE; MOV X0,X20` is unsafe: beta 4 contains 95
    /// similar shapes, so the anchor string `"Unknown ASN1 type %llu\n"` is the
    /// entry point of the search. The anchor's ADRP+ADD xref alone is **not**
    /// the site, though: on iBoot 11881.140.96 (22H390) that print is reached
    /// from the stack-canary failure, so the xref sits inside the
    /// `__stack_chk_fail` landing block and patching around it neutralises the
    /// wrong code (measured: it overwrote the panic call and its caller while
    /// the callback's real result, `mov x0,x20`, stayed live).
    ///
    /// What identifies the site is the epilogue shape plus a control-flow
    /// proof, for two measured predecessors of the `b.ne`:
    ///
    /// - `bl`: the n104 form. Proved by `b.ne` target + 8 materializing the
    ///   anchor, i.e. the branch enters the block that prints it.
    /// - `cmp x9,x8`: the 22H390 form, preceded by the inline canary load
    ///   `ldur x8,[x29,#-0x58]; adrp x9; add x9,x9,#imm; ldr x9,[x9]`
    ///   (registers fixed, immediates variable). Proved by the branch target
    ///   being a `bl` that no other direct branch in the image targets, and by
    ///   a `movn w20,#-1` inside the same function body: that word is the
    ///   callback's default-error status, which is what makes `x20` — and so
    ///   this `mov x0,x20` — the validation result rather than an unrelated
    ///   canary check whose fail block happens to precede the anchor print.
    ///
    /// Both forms additionally require `mov x0,x20` next and
    /// `ldp x29,x30,[sp,#0xd0]` in the epilogue. Zero or several surviving
    /// sites fail closed.
    ///
    /// Cost of the 22H390 form: NOPing this `b.ne` removes the canary abort. An
    /// overflow past `[x29,#-0x58]` no longer reaches `__stack_chk_fail`, and the
    /// function returns normally through `retab` instead of panicking. PAC still
    /// binds SP and the saved LR, so an overflow altering either is caught by
    /// `pacibsp` (function entry, 0x2bf20 on d331p) and `retab` (0x2c87c), which
    /// T8020 enforces as ARMv8.3; corruption confined to the locals the canary
    /// guards is not. `.result` alone would suffice — gaster ships that single
    /// word — and `.branch` is kept for plan-ID parity with n104, so the record
    /// count per plan is unchanged. The branch is patched only to keep control
    /// flowing into the record below, which is the load-bearing one: `.result`
    /// sets `x0 = 0`, the success value this callback's caller reads. NOPing the
    /// branch alone would still return the fail tail's `-1`.
    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        // The diagnostic string is the stable semantic anchor. The known
        // beta-4 patch offset is intentionally absent from production code.
        let anchors = image.findAll(utf8: Self.anchor, nulTerminated: true)
        guard let anchorOffset = anchors.only else {
            if anchors.isEmpty { throw PatchfinderError.missingAnchor(Self.anchor) }
            throw PatchfinderError.ambiguousAnchor(Self.anchor, count: anchors.count)
        }

        // Apple arm64 code normally materializes a nearby string with ADRP for
        // its 4 KiB page followed by ADD for the within-page offset.
        let references = try ARM64.adrpAddReferences(in: image, to: anchorOffset)
        guard !references.isEmpty else {
            throw PatchfinderError.noCandidate("\(Self.name) anchor xref")
        }

        let disassembler = try ARM64Disassembler()
        var candidates: [UInt64: Predecessor] = [:]
        for reference in references {
            // The validation branch is in the same small routine as the
            // diagnostic path. Search locally, then prove the control-flow
            // relationship and epilogue shape below.
            let lowerBound = reference.adrpOffset > 0x800 ? reference.adrpOffset - 0x800 : 0
            var cursor = lowerBound & ~UInt64(3)
            while cursor < reference.adrpOffset {
                if let predecessor = try predecessor(
                    ofBranchAt: cursor,
                    in: image,
                    referenceOffset: reference.adrpOffset,
                    disassembler: disassembler
                ) {
                    candidates[cursor] = predecessor
                }
                cursor += 4
            }
        }

        // Several xrefs may converge on the same branch; deduplicate that
        // harmless case but reject genuinely different candidates.
        let offsets = candidates.keys.sorted()
        guard let branchOffset = offsets.only, let predecessor = candidates[branchOffset] else {
            if offsets.isEmpty { throw PatchfinderError.noCandidate(Self.name) }
            throw PatchfinderError.ambiguousCandidate(Self.name, offsets: offsets)
        }

        // Read the pre-image from the selected binary rather than copying the
        // known beta-4 words. GuardedPatchApplier will require these exact bytes
        // before it writes anything.
        let originalBranch = try image.readUInt32(at: branchOffset)
        let originalMove = try image.readUInt32(at: branchOffset + 4)
        guard let branchDestination = ARM64.conditionalTarget(
            instruction: originalBranch, at: branchOffset
        ) else {
            throw PatchfinderError.noCandidate("\(Self.name) branch target")
        }
        let failTarget = branchDestination + 8
        let failXref = references.first { $0.adrpOffset == failTarget }?.adrpOffset ?? failTarget
        let commonEvidence = [
            "unique string anchor at \(anchorOffset.hex)",
            "ADRP+ADD xref at \(failXref.hex)",
            "conditional branch target contains anchor xref at target+8",
        ]
        let shape = switch predecessor {
        case .callLink:
            "preceding BL and following mov x0,x20 / ldp x29,x30,[sp,#0xd0]"
        case .stackCanary:
            "preceding inline stack-canary check "
                + "(ldur x8,[x29,#-0x58]; adrp x9; add x9,x9,#imm; ldr x9,[x9]; cmp x9,x8), "
                + "branch target is a BL that no other direct branch in the image targets, "
                + "a movn w20,#-1 inside the same function body makes x20 the default-error status, "
                + "and following mov x0,x20 / ldp x29,x30,[sp,#0xd0]"
        }
        let evidence = commonEvidence + [shape]

        return [
            PatchRecord(
                id: "ibss.validate-asn1.branch",
                component: "iBSS",
                offset: branchOffset,
                original: originalBranch,
                replacement: ARM64.nop,
                summary: "Bypass the ASN.1 validation failure branch",
                evidence: evidence
            ),
            PatchRecord(
                id: "ibss.validate-asn1.result",
                component: "iBSS",
                offset: branchOffset + 4,
                original: originalMove,
                replacement: ARM64.movX0Zero,
                summary: "Return success after bypassing validation",
                evidence: evidence
            ),
        ]
    }

    /// Prove that `branchOffset` is the callback's exit `b.ne` and report which
    /// predecessor shape reached it.
    ///
    /// Expected local shape:
    ///   {BL | canary check + CMP}; B.NE fail; MOV X0,X20; ...;
    ///   LDP X29,X30,[SP,#D0]  and  fail+8 materializes the unique string.
    private func predecessor(
        ofBranchAt branchOffset: UInt64,
        in image: BinaryImage,
        referenceOffset: UInt64,
        disassembler: ARM64Disassembler
    ) throws -> Predecessor? {
        guard branchOffset >= 4, branchOffset + 8 <= UInt64(image.count) else { return nil }
        let instructions = try disassembler.instructions(
            in: image,
            offset: branchOffset - 4,
            count: Int(min(UInt64(0x80), UInt64(image.count) - (branchOffset - 4)))
        )
        guard instructions.count >= 4 else { return nil }

        let previous = instructions[0]
        let branch = instructions[1]
        let move = instructions[2]
        guard previous.address == branchOffset - 4,
              branch.address == branchOffset, branch.mnemonic == "b.ne",
              move.address == branchOffset + 4, move.mnemonic == "mov",
              disassembler.registerName(of: move, operandAt: 0) == "x0",
              disassembler.registerName(of: move, operandAt: 1) == "x20",
              let destination = ARM64.conditionalTarget(
                  instruction: try image.readUInt32(at: branchOffset), at: branchOffset
              ),
              destination + 8 == referenceOffset,
              reloadsFrame(instructions.dropFirst(3), disassembler: disassembler)
        else { return nil }

        if previous.mnemonic == "bl" {
            return .callLink
        }

        // The 22H390 shape: the branch leaves the canary compare for the
        // callback's `__stack_chk_fail` call, which then falls through to the
        // anchor print. Requiring the canary block keeps this from matching the
        // 553 unrelated `cmp x9,x8; b.ne` pairs in the same image, and the two
        // corroborators below keep it from being an unrelated canary check
        // whose fail block merely precedes the anchor print.
        guard try hasInlineCanaryCheck(branchOffset: branchOffset, in: image),
              try image.readUInt32(at: destination) & 0xFC00_0000 == 0x9400_0000,
              try directBranchers(to: destination, in: image) == [branchOffset],
              try hasDefaultErrorStatus(inside: branchOffset - 20, in: image)
        else { return nil }
        return .stackCanary
    }

    /// The epilogue restores the frame pointer after the patched result:
    /// `ldp x29,x30,[sp,#0xd0]` somewhere in the following instructions.
    private func reloadsFrame(
        _ instructions: ArraySlice<Instruction>,
        disassembler: ARM64Disassembler
    ) -> Bool {
        instructions.contains { instruction in
            guard instruction.mnemonic == "ldp",
                  disassembler.registerName(of: instruction, operandAt: 0) == "x29",
                  disassembler.registerName(of: instruction, operandAt: 1) == "x30",
                  disassembler.memoryBaseName(of: instruction, operandAt: 2) == "sp",
                  let operands = instruction.aarch64?.operands,
                  operands.indices.contains(2)
            else { return false }
            return operands[2].mem.disp == 0xD0
        }
    }

    /// Inline stack-canary check immediately before the compare that feeds the
    /// branch, as measured in the iBoot 11881.140.96 callback:
    ///   LDUR X8,[X29,#-0x58]; ADRP X9; ADD X9,X9,#imm; LDR X9,[X9]; CMP X9,X8
    /// The canary is always loaded into X8 and the guard from X9, so the
    /// registers are fixed and only the ADRP page plus the ADD/LDR immediates
    /// vary.
    private func hasInlineCanaryCheck(branchOffset: UInt64, in image: BinaryImage) throws -> Bool {
        guard branchOffset >= 20 else { return false }
        let words = try readWords(in: image, at: branchOffset - 20, count: 5)
        guard words.count == 5 else { return false }
        return words[0] == 0xF85A_83A8                   // ldur x8,[x29,#-0x58]
            && words[1] & 0x9F00_001F == 0x9000_0009     // adrp x9, page
            && words[2] & 0xFF80_03FF == 0x9100_0129     // add x9,x9,#imm12
            && words[3] & 0xFFC0_03FF == 0xF940_0129     // ldr x9,[x9]
            && words[4] == 0xEB08_013F                   // cmp x9,x8
    }

    /// Does the function ending at `functionEnd` (its canary-load entry) carry
    /// `movn w20,#-1` in its own body?
    ///
    /// `x20` is the callback's status register: the fail arms force it to the
    /// default error (`-1`, word `12800014`) so the epilogue's `mov x0,x20`
    /// returns it. Finding that word inside this function is what proves the
    /// `b.ne`/`mov x0,x20` pair under test is the validation-result gate, not an
    /// unrelated canary check whose fail block happens to precede the anchor.
    ///
    /// The body is bounded by its own frame prologue — `pacibsp; sub sp,sp,#0xe0`
    /// — which must also save the `x29,x30` pair the epilogue reloads with
    /// `ldp x29,x30,[sp,#0xd0]`. Measured distance on 22H390 is 0x924 bytes. The
    /// 0x2000 cap bounds the backward walk for the prologue; the prologue,
    /// proved to be the enclosing function's by the absence of any return or
    /// nested prologue before `functionEnd`, delimits the body. A missing
    /// prologue fails closed.
    private func hasDefaultErrorStatus(inside functionEnd: UInt64, in image: BinaryImage) throws -> Bool {
        let cap: UInt64 = 0x2000
        let floor = functionEnd > cap ? functionEnd - cap : 0
        var prologue: UInt64?
        var cursor = functionEnd & ~UInt64(3)
        while cursor >= floor &+ 8, prologue == nil {
            cursor -= 4
            let words = try readWords(in: image, at: cursor, count: 2)
            if words.count == 2,
               words[0] == 0xD503_237F,   // pacibsp
               words[1] == 0xD103_83FF {  // sub sp,sp,#0xe0
                prologue = cursor
            }
        }
        guard let prologue else { return false }

        var savesFrame = false
        var setsDefaultError = false
        var scan = prologue + 8
        while scan < functionEnd {
            let word = try image.readUInt32(at: scan)
            // The body must be one uninterrupted function. The prologue search
            // is nearest-match within the cap, so a decoy `pacibsp; sub
            // sp,sp,#0xe0` earlier in the buffer could otherwise donate its body
            // to a site whose real frame has another size. A return or a second
            // entry before `functionEnd` proves this prologue does not enclose
            // the site.
            guard word != 0xD65F_0FFF,   // retab: return through the signed LR
                  word != 0xD65F_03C0,   // ret: plain return
                  word != 0xD503_237F    // pacibsp: another function's entry
            else { return false }
            if word == 0xA90D_7BFD { savesFrame = true }        // stp x29,x30,[sp,#0xd0]
            if word == 0x1280_0014 { setsDefaultError = true }  // movn w20,#-1
            scan += 4
        }
        return savesFrame && setsDefaultError
    }

    /// Offsets of every direct control transfer that lands exactly on `target`:
    /// `B`, `B.cond`, `CBZ`/`CBNZ` and `TBZ`/`TBNZ`. `BL` is excluded because a
    /// call does not enter the target block. The result is the complete set for
    /// the image, so an exact match proves no other direct branch enters the
    /// fail call's first instruction.
    ///
    /// One whole-image pass: fine for a ~2 MB iBoot payload, would need a
    /// streaming scan on a kernelcache-sized input.
    private func directBranchers(to target: UInt64, in image: BinaryImage) throws -> [UInt64] {
        let data = try image.bytes(at: 0, count: image.count)
        var found: [UInt64] = []
        data.withUnsafeBytes { raw in
            var offset = 0
            while offset + 4 <= raw.count {
                let word = raw.loadUnaligned(fromByteOffset: offset, as: UInt32.self).littleEndian
                let address = UInt64(offset)
                let destination: UInt64? = word & 0xFC00_0000 == 0x1400_0000
                    ? ARM64.directBranchTarget(instruction: word, at: address)
                    : ARM64.anyConditionalTarget(instruction: word, at: address)
                if destination == target { found.append(address) }
                offset += 4
            }
        }
        return found
    }

    /// Consecutive little-endian words, bounded by the image size.
    private func readWords(in image: BinaryImage, at offset: UInt64, count: Int) throws -> [UInt32] {
        let data = try image.bytes(at: offset, count: count * 4)
        return stride(from: 0, to: data.count - 3, by: 4).map {
            data.subdata(in: $0..<($0 + 4)).withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }.littleEndian
        }
    }
}

private extension Collection {
    var only: Element? { count == 1 ? first : nil }
}
