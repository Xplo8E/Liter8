import Capstone
import Foundation

public struct IBSSValidateResolver: Sendable {
    public static let name = "ibss-validate-asn1"
    static let anchor = "Unknown ASN1 type %llu\n"

    public init() {}

    /// Find the Image4 validation callback's final status gate.
    ///
    /// Searching only for `BL; B.NE; MOV X0,X20` is unsafe: beta 4 contains 95
    /// similar shapes. The error path for the correct callback, however, is the
    /// sole user of "Unknown ASN1 type %llu\n". We start at that string, recover
    /// its code xref, and then prove the branch reaches that exact error block.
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
        var candidates: [UInt64] = []
        for reference in references {
            // The validation branch is in the same small routine as the
            // diagnostic path. Search locally, then prove the control-flow
            // relationship and epilogue shape below.
            let lowerBound = reference.adrpOffset > 0x800 ? reference.adrpOffset - 0x800 : 0
            var cursor = lowerBound & ~UInt64(3)
            while cursor < reference.adrpOffset {
                if try matchesValidateSequence(
                    in: image,
                    branchOffset: cursor,
                    referenceOffset: reference.adrpOffset,
                    disassembler: disassembler
                ) {
                    candidates.append(cursor)
                }
                cursor += 4
            }
        }

        // Multiple xrefs may converge on the same branch; deduplicate that
        // harmless case but reject genuinely different candidates.
        candidates = Array(Set(candidates)).sorted()
        guard let branchOffset = candidates.only else {
            if candidates.isEmpty {
                // A12 (iOS 18, iBoot 11881.140.96) lays the same callback out
                // without a conditional branch: the validator's status lands
                // in X8 and the "unknown type" tail is an unconditional
                // fall-through that forces W20 = -1. Try that shape before
                // giving up; it is proved by control flow, not by build.
                return try resolveFallthroughVariant(in: image, anchorOffset: anchorOffset, references: references)
            }
            throw PatchfinderError.ambiguousCandidate(Self.name, offsets: candidates)
        }

        // Read the pre-image from the selected binary rather than copying the
        // known beta-4 words. GuardedPatchApplier will require these exact bytes
        // before it writes anything.
        let originalBranch = try image.readUInt32(at: branchOffset)
        let originalMove = try image.readUInt32(at: branchOffset + 4)
        let failTarget = branchTarget(of: originalBranch, at: branchOffset)! + 8
        let failXref = references.first { $0.adrpOffset == failTarget }?.adrpOffset ?? failTarget
        let commonEvidence = [
            "unique string anchor at \(anchorOffset.hex)",
            "ADRP+ADD xref at \(failXref.hex)",
            "conditional branch target contains anchor xref at target+8",
            "preceding BL and following mov x0,x20 / ldp x29,x30,[sp,#0xd0]",
        ]

        return [
            PatchRecord(
                id: "ibss.validate-asn1.branch",
                component: "iBSS",
                offset: branchOffset,
                original: originalBranch,
                replacement: ARM64.nop,
                summary: "Bypass the ASN.1 validation failure branch",
                evidence: commonEvidence
            ),
            PatchRecord(
                id: "ibss.validate-asn1.result",
                component: "iBSS",
                offset: branchOffset + 4,
                original: originalMove,
                replacement: ARM64.movX0Zero,
                summary: "Return success after bypassing validation",
                evidence: commonEvidence
            ),
        ]
    }

    /// A12 / iBoot 11881.140.96 layout of the same Image4 validation callback.
    ///
    /// Measured on 22H390 iBSS.d331p (payload SHA-256 7d989b87… is the d331
    /// wrapper family; d331p differs and is pinned by its own fixture). The
    /// callback is one large property dispatch. Its recognized-property arms
    /// set `W20 = 0` (success) then overwrite W20 with the handler's status;
    /// the unknown-type arm instead does:
    ///
    ///   BL   validator          ; status -> X8 (unused for the return)
    ///   BL   log
    ///   STR  X8, [SP]
    ///   ADRP X1, "Unknown ASN1 type %llu\\n"   ; the unique anchor xref
    ///   ADD  X1, X1, #imm
    ///   B    shared_fail          ; prints, then `MOV W20, #-1`
    ///
    /// There is no B.cond to NOP. The callback's return value is W20
    /// (`MOV X0, X20` in the epilogue), so the semantic equivalent of the
    /// A13 patch is to make this arm return success like a recognized
    /// property: replace the two BLs with `MOV W20, #0` and a branch to the
    /// common epilogue (`ldur x8,[x29,#-0x58]` stack-canary check). Nothing
    /// else in that epilogue depends on the skipped calls, X8/SP writes are
    /// dead, and the replaced BL has no PAC/BTI landing-pad requirement.
    private func resolveFallthroughVariant(
        in image: BinaryImage,
        anchorOffset: UInt64,
        references: [ADRPAddReference]
    ) throws -> [PatchRecord] {
        var candidates: [(call: UInt64, branch: UInt64, epilogue: UInt64)] = []

        for reference in references {
            // The anchor xref must be preceded by `STR X8,[SP]` and, before
            // that, two BLs; and followed by an unconditional B into the
            // shared fail tail. Walk back from the ADRP to find that exact
            // 6-instruction shape.
            guard reference.adrpOffset >= 12 else { continue }
            let call = reference.adrpOffset - 12
            let words = try readWords(in: image, at: call, count: 3)
            guard words.count == 3 else { continue }

            // STR X8,[SP]           = F90003E8
            guard words[2] == 0xF900_03E8 else { continue }
            // Both preceding words must be BL (opcode 100101 imm26).
            guard words[0] & 0xFC00_0000 == 0x9400_0000,
                  words[1] & 0xFC00_0000 == 0x9400_0000 else { continue }

            // ADD X1,X1,#imm directly after the ADRP, then an unconditional B.
            let addWord = try image.readUInt32(at: reference.adrpOffset + 4)
            guard addWord & 0xFF80_0000 == 0x9100_0000 else { continue }
            let branchAt = reference.adrpOffset + 8
            let tailWord = try image.readUInt32(at: branchAt)
            guard let failTail = ARM64.directBranchTarget(instruction: tailWord, at: branchAt) else { continue }

            // The shared fail tail must reach `MOV W20,#-1` (MOVN W20,#0 = 12800014) within
            // a small window: that is what makes this the unknown-type
            // failure arm rather than an unrelated print.
            let tail = try readWords(in: image, at: failTail, count: 8)
            guard let failIndex = tail.firstIndex(where: { $0 == 0x1280_0014 }) else { continue }

            // The callback returns W20 (`MOV X0,X20` in its epilogue). The
            // forced failure reaches that exit through logging detours, so
            // follow direct branches forward from the `MOV W20,#-1` (bounded
            // hops, no linear scan that could wander into another function)
            // until an exact epilogue shape appears:
            //   LDUR X8,[X29,#-0x58]; ADRP X9; ADD X9; LDR X9,[X9];
            //   CMP X9,X8; B.NE __stack_chk_fail; MOV X0,X20
            guard let epilogue = followToExit(from: failTail + UInt64(failIndex + 1) * 4, in: image) else { continue }

            candidates.append((call: call, branch: call + 4, epilogue: epilogue))
        }

        // Multiple xrefs converging on the same site are harmless; genuinely
        // different sites are not.
        let unique = Dictionary(candidates.map { ($0.call, $0) }, uniquingKeysWith: { first, _ in first })
            .values.sorted { $0.call < $1.call }
        guard let match = unique.only else {
            if unique.isEmpty { throw PatchfinderError.noCandidate(Self.name) }
            throw PatchfinderError.ambiguousCandidate(Self.name, offsets: unique.map(\.call))
        }

        let originalFirst = try image.readUInt32(at: match.call)
        let originalSecond = try image.readUInt32(at: match.branch)
        let xref = references.first { $0.adrpOffset == match.call + 12 }?.adrpOffset ?? match.call + 12
        let evidence = [
            "unique string anchor at \(anchorOffset.hex)",
            "ADRP+ADD xref at \(xref.hex)",
            "preceded by STR X8,[SP] and two BLs; followed by B into a tail ending in MOV W20,#-1",
            "callback returns W20 (MOV X0,X20 at \(match.epilogue.hex)); recognized arms set W20=0",
            "A12 fall-through variant: no conditional branch exists to NOP",
        ]

        guard let branchBack = ARM64.encodeDirectBranch(link: false, instructionOffset: match.branch, target: match.epilogue) else {
            throw PatchfinderError.noCandidate("\(Self.name) epilogue branch encodable")
        }

        return [
            PatchRecord(
                id: "ibss.validate-asn1.status",
                component: "iBSS",
                offset: match.call,
                original: originalFirst,
                replacement: 0x5280_0014, // MOV W20,#0
                summary: "Treat the unknown Image4 property type as success",
                evidence: evidence
            ),
            PatchRecord(
                id: "ibss.validate-asn1.branch",
                component: "iBSS",
                offset: match.branch,
                original: originalSecond,
                replacement: branchBack,
                summary: "Return through the common epilogue instead of the fail tail",
                evidence: evidence
            ),
        ]
    }

    /// Follow a chain of unconditional direct branches (each hop must land
    /// on or before a `B`, within a small budget) until the callback's exit
    /// shape is found. Returns the offset of its canary load.
    private func followToExit(from start: UInt64, in image: BinaryImage) -> UInt64? {
        var cursor = start
        var visited: Set<UInt64> = []
        for _ in 0..<12 {
            // Loop protection by visited-set: the exit may legitimately lie
            // before the fail tail (a backward branch), so direction is not
            // a valid termination criterion.
            guard visited.insert(cursor).inserted else { return nil }
            let words = (try? readWords(in: image, at: cursor, count: 8)) ?? []
            guard words.count == 8 else { return nil }
            if words[0] == 0xF85A_83A8,
               words[1] & 0x9F00_0000 == 0x9000_0000,
               words[2] & 0xFF80_0000 == 0x9100_0000,
               words[3] == 0xF940_0129,
               words[4] == 0xEB08_013F,
               ARM64.conditionalTarget(instruction: words[5], at: 0) != nil,
               words[6] == 0xAA14_03E0 {
                return cursor
            }
            // Not the exit. Two instructions may continue the walk: a direct
            // B jumps to the next block; a BL is a logging call that returns
            // to the following instruction, so control flow simply falls
            // through to cursor+4. Anything else is not on the exit path.
            if words[0] & 0xFC00_0000 == 0x9400_0000 {
                cursor += 4
                continue
            }
            guard words[0] & 0xFC00_0000 == 0x1400_0000,
                  let next = ARM64.directBranchTarget(instruction: words[0], at: cursor) else { return nil }
            cursor = next
        }
        return nil
    }

    /// Consecutive little-endian words, bounded by the image size.
    private func readWords(in image: BinaryImage, at offset: UInt64, count: Int) throws -> [UInt32] {
        let data = try image.bytes(at: offset, count: count * 4)
        return stride(from: 0, to: data.count - 3, by: 4).map {
            data.subdata(in: $0..<($0 + 4)).withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }.littleEndian
        }
    }

    private func matchesValidateSequence(
        in image: BinaryImage,
        branchOffset: UInt64,
        referenceOffset: UInt64,
        disassembler: ARM64Disassembler
    ) throws -> Bool {
        guard branchOffset >= 4, branchOffset + 8 <= UInt64(image.count) else { return false }
        // Expected local shape:
        //   BL validator; B.NE failure; MOV X0,X20; ...;
        //   failure+8 materializes the unique string; ...; LDP FP,LR,[SP,#D0]
        let instructions = try disassembler.instructions(
            in: image,
            offset: branchOffset - 4,
            count: Int(min(UInt64(0x80), UInt64(image.count) - (branchOffset - 4)))
        )
        guard instructions.count >= 4 else { return false }

        let previous = instructions[0]
        let branch = instructions[1]
        let move = instructions[2]
        guard previous.address == branchOffset - 4, previous.mnemonic == "bl",
              branch.address == branchOffset, branch.mnemonic == "b.ne",
              move.address == branchOffset + 4, move.mnemonic == "mov",
              disassembler.registerName(of: move, operandAt: 0) == "x0",
              disassembler.registerName(of: move, operandAt: 1) == "x20",
              let immediate = branch.aarch64?.operands.first?.imm,
              UInt64(bitPattern: immediate) + 8 == referenceOffset
        else { return false }

        return instructions.dropFirst(3).contains { instruction in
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

    private func branchTarget(of instruction: UInt32, at offset: UInt64) -> UInt64? {
        // Match B.cond and decode its signed imm19 branch displacement.
        guard instruction & 0xFF00_0010 == 0x5400_0000 else { return nil }
        let encoded = Int64((instruction >> 5) & 0x7FFFF)
        let signed = (encoded & (1 << 18)) == 0 ? encoded : encoded - (1 << 19)
        return UInt64(bitPattern: Int64(bitPattern: offset) &+ (signed << 2))
    }
}

private extension Collection {
    var only: Element? { count == 1 ? first : nil }
}
