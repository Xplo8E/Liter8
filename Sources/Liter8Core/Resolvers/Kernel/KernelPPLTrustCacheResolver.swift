import Foundation

/// T8020 enforces executable trust in PPL as well as AMFI. The AMFI query
/// stub alone does not give an ad-hoc binary a PPL code-signing trust level.
public struct KernelPPLTrustCacheResolver: Sendable {
    public static let name = "kernel-ppl-trust-cache"
    public init() {}

    private enum SignatureVariant: String {
        case xnu13432 = "t8020-loaded-trust-cache-v1"
        case xnu11417 = "t8020-loaded-trust-cache-xnu11417-v1"
    }

    private static let supportedPayload = "loaded-trust-cache-true-v1"

    static func requiredRecords(in image: BinaryImage) throws -> [PatchRecord] {
        guard KernelResolverProfileRegistry.detect(in: image)?.variants(for: name) != nil else {
            return []
        }
        return try Self().resolve(in: image)
    }

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let profile = KernelResolverProfileRegistry.detect(in: image)
        guard let profile, let variant = profile.variants(for: Self.name) else {
            throw PatchfinderError.unsupportedFirmwareProfile(
                resolver: Self.name,
                profile: profile?.id ?? "unidentified",
                variant: "unregistered"
            )
        }
        return try resolve(in: image, variant: variant, profileID: profile.id)
    }

    internal func resolve(
        in image: BinaryImage,
        variant: ResolverVariantProfile,
        profileID: String = "synthetic"
    ) throws -> [PatchRecord] {
        guard variant.support == .supported,
              variant.payload == Self.supportedPayload,
              let signature = SignatureVariant(rawValue: variant.signature) else {
            throw PatchfinderError.unsupportedFirmwareProfile(
                resolver: Self.name,
                profile: profileID,
                variant: variant.signature
            )
        }

        let layout = try MachOLayout(image: image)
        // Copy all 20 CDHash bytes into a local buffer, query loadable trust
        // caches (type 2), convert KERN_SUCCESS into a boolean. Keep the query,
        // stack canary, authenticated frame and return intact.
        //
        // Helper instructions (4-byte aligned, Mach-O executable segment):
        //   +0   0xd503237f  pacibsp
        //   +4   0xd100c3ff  sub   sp, sp, #0x30
        //   +8   0xa9027bfd  stp   x29, x30, [sp, #0x20]
        //   +12  0x910083fd  add   x29, sp, #0x20
        //   +16  0x90000008  adrp  x8, <canary_page>     (masked 0x9f00001f)
        //   +20  0x91000108  add   x8, x8, #0            (page-aligned guard)
        //   +24  0xf9400108  ldr   x8, [x8]
        //   +28  0xf81f83a8  stur  x8, [x29, #-0x8]
        //   +32  0x3dc00000  ldr   q0, [x0]              (CDHash bytes 0..15)
        //   +36  0x3d8003e0  str   q0, [sp]
        //   +40  0xb9401008  ldr   w8, [x0, #0x10]       (CDHash bytes 16..19)
        //   +44  0xb90013e8  str   w8, [sp, #0x10]
        //   +48  0x910003e1  mov   x1, sp
        //   +52  0x52800040  mov   w0, #2                (query type 2: loaded trust caches)
        //   +56  0xd2800002  mov   x2, #0
        //   +60  0x94000000  bl    <query>               (masked 0xfc000000)
        //   +64  0x7100001f  cmp   w0, #0                (KERN_SUCCESS)
        //   +68  0x1a9f17e0  cset  w0, eq                <-- patched to ARM64.movW0One (0x52800020)
        //   +72  0xf85f83a8  ldur  x8, [x29, #-0x8]
        //   +76  0x90000009  adrp  x9, <canary_page>     (masked 0x9f00001f)
        //   +80  0x91000129  add   x9, x9, #0
        //   +84  0xf9400129  ldr   x9, [x9]
        //   +88  0xeb08013f  cmp   x9, x8
        //   +92  0x54000081  b.ne  <stack_chk_fail>      (masked 0xff00001f)
        //   +96  0xa9427bfd  ldp   x29, x30, [sp, #0x20]
        //   +100 0x9100c3ff  add   sp, sp, #0x30
        //   +104 0xd65f0fff  retab
        let pattern = MaskedInstructionPattern(name: "PPL loaded trust-cache helper", referenceWords: [
            0xd503237f, 0xd100c3ff, 0xa9027bfd, 0x910083fd,
            0x90000008, 0x91000108, 0xf9400108, 0xf81f83a8,
            0x3dc00000, 0x3d8003e0, 0xb9401008, 0xb90013e8,
            0x910003e1, 0x52800040, 0xd2800002, 0x94000000,
            0x7100001f, 0x1a9f17e0,
            0xf85f83a8, 0x90000009, 0x91000129, 0xf9400129,
            0xeb08013f, 0x54000081, 0xa9427bfd, 0x9100c3ff, 0xd65f0fff,
        ])
        let entry = try pattern.uniqueMatch(in: image, layout: layout)
        guard let entryVA = layout.virtualAddress(forFileOffset: entry) else {
            throw PatchfinderError.noCandidate("mapped PPL trust-cache entry")
        }

        let callerEvidence: String
        switch signature {
        case .xnu13432:
            try verifyXNU13432Caller(in: image, layout: layout, entryVA: entryVA)
            callerEvidence = "unique direct caller maps true to trust level 9"
        case .xnu11417:
            try verifyXNU11417Caller(in: image, layout: layout, entryVA: entryVA)
            callerEvidence = "unique direct caller maps true to trust level 8"
        }

        let offset = entry + 17 * 4
        return [PatchRecord(
            id: "kernel.ppl.loaded-trust-cache-result", component: "kernelcache",
            offset: offset, original: try image.readUInt32(at: offset), replacement: ARM64.movW0One,
            summary: "Accept the loaded trust-cache decision in T8020 PPL",
            evidence: [
                "unique complete CDHash-copy/type-2-query/stack-canary function",
                callerEvidence,
                "only CSET W0,EQ changes; query, frame and RETAB remain intact",
            ]
        )]
    }

    private func verifyXNU13432Caller(
        in image: BinaryImage,
        layout: MachOLayout,
        entryVA: UInt64
    ) throws {
        // Independently verify the caller gives success trust level 9
        // (PMAP_CS_IN_LOADED_TRUST_CACHE), not a different trust decision:
        //   +0   0x94xxxxxx                     bl  <entryVA>
        //   +4   0x36000060  (exact)            tbz w0, #0, +0xc
        //   +8   0x52800128  (exact)            mov w8, #9
        //   +12  0x14xxxxxx  (mask 0xfc000000)  b   <disp26>
        var callers: [UInt64] = []
        for range in layout.executableFileRanges {
            var offset = (range.lowerBound + 3) & ~UInt64(3)
            while offset + 16 <= range.upperBound {
                if let address = layout.virtualAddress(forFileOffset: offset),
                   ARM64.branchLinkTarget(instruction: try image.readUInt32(at: offset), at: address) == entryVA,
                   try image.readUInt32(at: offset + 4) == 0x36000060,
                   try image.readUInt32(at: offset + 8) == 0x52800128,
                   try image.readUInt32(at: offset + 12) & 0xfc000000 == 0x14000000 {
                    callers.append(offset)
                }
                offset += 4
            }
        }
        guard callers.count == 1 else {
            throw PatchfinderError.ambiguousCandidate("PPL trust-level-9 caller", offsets: callers)
        }
    }

    private func verifyXNU11417Caller(
        in image: BinaryImage,
        layout: MachOLayout,
        entryVA: UInt64
    ) throws {
        // Collect every direct BL to the helper across all executable ranges
        // before inspecting the caller sequence, so an unexpected second direct
        // caller cannot be hidden behind an immediate filter.
        var directCallers: [(offset: UInt64, range: Range<UInt64>)] = []
        for range in layout.executableFileRanges {
            var offset = (range.lowerBound + 3) & ~UInt64(3)
            while offset + 4 <= range.upperBound {
                if let address = layout.virtualAddress(forFileOffset: offset),
                   ARM64.branchLinkTarget(instruction: try image.readUInt32(at: offset), at: address) == entryVA {
                    directCallers.append((offset, range))
                }
                offset += 4
            }
        }
        if directCallers.isEmpty {
            throw PatchfinderError.noCandidate("PPL trust-level-8 direct caller")
        }
        guard directCallers.count == 1, let caller = directCallers.first else {
            throw PatchfinderError.ambiguousCandidate(
                "PPL trust-level-8 direct caller",
                offsets: directCallers.map(\.offset)
            )
        }

        let offset = caller.offset
        let range = caller.range
        guard offset + 16 <= range.upperBound,
              let callerVA = layout.virtualAddress(forFileOffset: offset) else {
            throw PatchfinderError.noCandidate("PPL trust-level-8 caller")
        }
        let (rangeEndVA, endOverflow) = callerVA.addingReportingOverflow(range.upperBound - offset)
        guard !endOverflow else {
            throw PatchfinderError.noCandidate("PPL trust-level-8 caller")
        }

        // Verify the XNU 11417 loaded-trust-cache decision sequence at the
        // unique direct caller (`w0` carries the helper's bool return):
        //   +0   0x94xxxxxx                     bl   <entryVA>
        //          PC-relative BL (opcode 0x94000000, mask 0xfc000000) decoded
        //          at callerVA; confirms this site calls the verified helper.
        //   +4   0x34000000  (mask 0xff00001f)  cbz  w0, <forward>
        //          Fixed bits: sf=0 (32-bit w), op=0 (CBZ), Rt=0 (w0); variable
        //          bits: signed 19-bit imm19 word offset. Decoded at callerVA+4,
        //          targetVA must skip past both mov and str (targetVA > callerVA+12)
        //          and land on a 4-byte instruction strictly inside the caller's
        //          executable range (targetVA < rangeEndVA && rangeEndVA - targetVA >= 4).
        //   +8   0x52800108  (exact, mask 0xffffffff)  mov  w8, #8
        //          MOVZ W8, #8, LSL #0; PMAP_CS_IN_LOADED_TRUST_CACHE trust
        //          level on XNU 11417 (shifted to 9 by XNU 13432).
        //   +12  0xb90003e8  (mask 0xffc003ff)  str  w8, [sp, #imm]
        //          32-bit unsigned-offset STR: size=10, opc=00, Rn=31 (sp),
        //          Rt=8 (w8); variable bits: scaled imm12 (observed 0xb9003fe8 =
        //          `str w8, [sp, #0x3c]` on 22H390).
        let cbz = try image.readUInt32(at: offset + 4)
        let movW8 = try image.readUInt32(at: offset + 8)
        let strW8 = try image.readUInt32(at: offset + 12)
        guard cbz & 0xff00_001f == 0x3400_0000,
              let targetVA = ARM64.conditionalTarget(instruction: cbz, at: callerVA + 4),
              targetVA > callerVA + 12,
              targetVA < rangeEndVA,
              rangeEndVA - targetVA >= 4,
              movW8 == 0x5280_0108,
              strW8 & 0xffc0_03ff == 0xb900_03e8 else {
            throw PatchfinderError.noCandidate("PPL trust-level-8 caller")
        }
    }
}
