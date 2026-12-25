import Foundation

/// Profile-gated kernel patches for libkrw's tfp0 backend.
public struct KernelTFP0Resolver: Sendable {
    public static let variantKey = "kernel-tfp0"
    static let signatureID = "ios27-tfp0-v2"
    public static let xnu11417SignatureID = "ios18_7_12-22H390-tfp0-v1"
    public static let payloadID = "task-for-pid-zero-slide-v3"

    public init() {}
    /// Signature dispatch is explicit: each supported kernel profile names
    /// exactly one of these instruction-shape families, and an unknown name is
    /// refused rather than falling back to the iOS 27 patterns.
    private enum SignatureVariant: String, Sendable {
        case ios27 = "ios27-tfp0-v2"
        case xnu11417 = "ios18_7_12-22H390-tfp0-v1"
    }

    private static let slideFormat = "KernelCache slide: 0x%016lx\n"
    private static let slideRecordID = "kernel.tfp0.dyld-info-slide"

    // The count checks and final +8 store identify TASK_DYLD_INFO. The three
    // result instructions are ignored so clean and already-patched input match.
    // ios27-tfp0-v2 shape (XNU 13432):
    //   [0] ldr  w8,[x21]            load flavor from the caller's int
    //   [1] cmp  w8,#4               TASK_DYLD_INFO's lower-bound check
    //   [2] b.lo <count/out-of-range> cond LO branch; immediate relinked
    //   [3] ldr  x8,[x20,#0x3e0]     task->task_dyld_info.all_image_info_addr (ignored)
    //   [4] str  x8,[x22]            out->all_image_info_addr (ignored)
    //   [5] ldr  x8,[x20,#0x3e8]     task->task_dyld_info.all_image_info_size (ignored)
    //   [6] str  x8,[x22,#8]         out->all_image_info_size
    //   [7] ldr  w8,[x21]            reload flavor
    //   [8] cmp  w8,#5               next flavor range check
    //   [9] b.lo <count/out-of-range> cond LO branch; immediate relinked
    // allowDataLayoutDrift masks the unsigned LDR/STR displacement (0xFFC0_03FF),
    // pinning the width, operation and registers while the task struct field
    // offsets may move between builds; branch immediates are masked by the
    // shared pattern masks.
    private static let taskDyldInfoPattern = MaskedInstructionPattern(
        name: "TASK_DYLD_INFO result construction",
        referenceWords: [
            0xB940_02A8, 0x7100_111F, 0x5400_1A83,
            0xF941_F288, 0xF900_02C8, 0xF941_F688,
            0xF900_06C8, 0xB940_02A8, 0x7100_151F, 0x5400_24C3,
        ],
        allowDataLayoutDrift: true,
        ignoring: [3, 4, 5]
    )

    /// xnu-11417 shape of the same TASK_DYLD_INFO result construction on
    /// 22H390 (file 0xedb09c):
    ///   [0] ldr  w8,[x21]            flavor
    ///   [1] cmp  w8,#4
    ///   [2] b.lo                     cond LO; immediate relinked
    ///   [3] ldr  x8,[x20,#0x3f8]     task->task_dyld_info.all_image_info_addr (ignored)
    ///   [4] str  x8,[x22]            out->all_image_info_addr (ignored)
    ///   [5] ldr  x8,[x20,#0x400]     task->task_dyld_info.all_image_info_size (ignored)
    ///   [6] str  x8,[x22,#8]         out->all_image_info_size
    ///   [7] ldr  w8,[x21]            reload flavor
    ///   [8] cmp  w8,#5
    ///   [9] b.lo                     cond LO; immediate relinked
    /// The field offsets (+0x3f8/+0x400) and branch displacements differ from
    /// iOS 27; allowDataLayoutDrift masks the LDR/STR imm12 (0xFFC0_03FF) and
    /// the branch masks preserve the condition and register/width fields.
    private static let taskDyldInfoPatternXnu11417 = MaskedInstructionPattern(
        name: "TASK_DYLD_INFO result construction",
        referenceWords: [
            0xB940_02A8, 0x7100_111F, 0x5400_5683,
            0xF941_FE88, 0xF900_02C8, 0xF942_0288,
            0xF900_06C8, 0xB940_02A8, 0x7100_151F, 0x5400_38A3,
        ],
        allowDataLayoutDrift: true,
        ignoring: [3, 4, 5]
    )

    private struct Site: Sendable {
        let id: String
        let summary: String
        let name: String
        let words: [UInt32]
        let patchIndex: Int
        let replacement: UInt32
        let allowDataLayoutDrift: Bool
        var relaxedImmediates: [Int: UInt32] = [:]
    }

    // ios27-tfp0-v2 sites. Kept byte-for-byte equivalent to the reviewed
    // iOS 27 resolver so every existing iOS 27 profile resolves the same records.
    private static let sites = [
        // CMP X0,X9 becomes CMP XZR,XZR, forcing the success condition.
        Site(
            id: "kernel.tfp0.task-conversion",
            summary: "Make the task-conversion success edge unconditional",
            name: "tfp0 task conversion",
            words: [
                0xAA00_03E8, 0xAA13_03E0, 0x3400_0268, 0x5280_0008,
                0xEB01_001F, 0x5400_0240, 0xB0FE_D5A9, 0xF945_3129,
                0xEB09_001F, 0x5400_01C0, 0xEB09_003F, 0x5400_0160,
            ],
            patchIndex: 8,
            replacement: 0xEB1F_03FF,
            allowDataLayoutDrift: true
        ),
        // CBZ W23,reject becomes NOP, so PID 0 reaches task_for_pid().
        Site(
            id: "kernel.tfp0.pid-zero",
            summary: "Let task_for_pid continue when PID is zero",
            name: "tfp0 PID-zero gate",
            words: [
                0x9101_C3FD, 0xAA00_03E8, 0xB940_0000, 0xB940_0917,
                0xF940_0913, 0xB900_1FFF, 0xA900_FFFF, 0xF900_03FF,
                0x3400_07F7, 0x5280_0001, 0x5280_0002, 0x5280_0003,
                0xD280_0004, 0x9400_0000, 0xB400_0720, 0xAA00_03F4,
            ],
            patchIndex: 8,
            replacement: ARM64.nop,
            allowDataLayoutDrift: false
        ),
        // B.NE allowed becomes an unconditional B to the same target.
        //
        // The panic-path constant compared after the branch is a debug code
        // Apple bumps between builds (0xB60 through 27.2, 0xB64 on 27.3), so
        // its immediate is relaxed explicitly. The two trailing words (an
        // ADRP+ADD pair loading the next kernel address bound) are part of
        // the signature because they are what separates this site from a
        // structurally identical bounds check elsewhere in the same code,
        // whose tail is a MOVK+CMP pair on every measured build. True-site
        // tails confirmed on 24A435, 24A437, 24A446, 24B5084k, 24B5089g,
        // 24B5099f, 24B5110a, 24B119 and 24C69.
        Site(
            id: "kernel.tfp0.kernel-map",
            summary: "Skip the userspace kernel_pmap panic",
            name: "tfp0 kernel-map panic",
            words: [
                0xF2E4_A191, 0xDAC1_1A30, 0xAA10_03F1, 0xDAC1_47F1,
                0xEB11_021F, 0x5400_0040, 0xD438_8E40, 0xB000_59A8,
                0x9122_4108, 0xEB08_021F, 0x5400_0141, 0x5281_6C08,
                0xB0FE_7269, 0x9137_5D29,
            ],
            patchIndex: 10,
            replacement: 0x1400_000A,
            allowDataLayoutDrift: true,
            relaxedImmediates: [11: 0xFFE0_001F]
        ),
    ]

    // ios18_7_12-22H390-tfp0-v1 sites, decoded from the 22H390 kernelcache.
    //
    // Each site below records the exact original word at its patchIndex and
    // the bounded MaskedInstructionPattern used to rediscover it; no offset is
    // stored anywhere in this resolver.
    private static let sitesXnu11417 = [
        // task_conversion_eval_internal, 22H390 file 0xe9a2fc (12 words):
        //   [0] 0xaa0003e8 mov  x8,x0        exact: save caller task in X8
        //   [1] 0xaa1303e0 mov  x0,x19       exact: restore caller task into X0
        //   [2] 0x34000268 cbz  w8,+0x4c     mask 0xff00001f: 32-bit CBZ W8,
        //                                    imm19 relinked (deny if X8 == 0)
        //   [3] 0x52800008 mov  w8,#0        exact: default success result
        //   [4] 0xeb01001f cmp  x0,x1        exact: caller task vs victim task
        //   [5] 0x54000240 b.eq +0x48        mask 0xff00001f: EQ condition preserved
        //   [6] 0x90ffdea9 adrp x9,<page>    mask 0x9f00001f: X9 and ADRP opcode,
        //                                    page delta relinked
        //   [7] 0xf9474529 ldr  x9,[x9,#0xe88] mask 0xffc003ff (data layout drift):
        //                                    LD64 X9,[X9,#imm], imm12=0xe88 is
        //                                    the task->kernel_task global field
        //   [8] 0xeb00013f cmp  x9,x0        PATCH: CMP X9,X0 -> CMP XZR,XZR
        //                                    (ignored by the pattern so clean and
        //                                    already-patched input both match)
        //   [9] 0x540001c0 b.eq +0x38        mask 0xff00001f: EQ condition preserved
        //   [10] 0xeb01013f cmp  x9,x1       exact: kernel_task vs victim task
        //   [11] 0x54000160 b.eq +0x2c       mask 0xff00001f: EQ condition preserved
        //
        // The patched CMP X9,X0 is the kernel_task comparison for the caller
        // task; 0xEB1F03FF (CMP XZR,XZR) always sets Z=1, so the following
        // B.EQ returns w8=0 (KERN_SUCCESS) unconditionally.
        Site(
            id: "kernel.tfp0.task-conversion",
            summary: "Make the task-conversion success edge unconditional",
            name: "tfp0 task conversion",
            words: [
                0xAA00_03E8, 0xAA13_03E0, 0x3400_0268, 0x5280_0008,
                0xEB01_001F, 0x5400_0240, 0x90FF_DEA9, 0xF947_4529,
                0xEB00_013F, 0x5400_01C0, 0xEB01_013F, 0x5400_0160,
            ],
            patchIndex: 8,
            replacement: 0xEB1F_03FF,
            allowDataLayoutDrift: true
        ),
        // 22H390 task_for_pid wrapper, file 0x132c748 (16 words):
        //   [0]  0x9101c3fd add x29,sp,#0x70      exact: frame pointer
        //   [1]  0xaa0003e8 mov x8,x0             exact: save argument struct
        //   [2]  0xb9400000 ldr w0,[x0]           exact: load first arg word
        //   [3]  0xb9400917 ldr w23,[x8,#8]       exact: load PID at struct +8
        //   [4]  0xf9400913 ldr x19,[x8,#0x10]    exact: load out ptr at +0x10
        //   [5]  0xb9001fff str wzr,[sp,#0x1c]    exact: clear stack args
        //   [6]  0xa900ffff stp xzr,xzr,[sp,#8]   exact
        //   [7]  0xf90003ff str xzr,[sp]          exact
        //   [8]  0x34000c37 cbz w23,+0x184        PATCH -> NOP 0xd503201f.
        //                                         mask 0xff00001f pins W23 and
        //                                         CBZ; imm19 is relinked
        //   [9]  0x52800001 mov w1,#0             exact: zero helper args
        //   [10] 0x52800002 mov w2,#0             exact
        //   [11] 0x52800003 mov w3,#0             exact
        //   [12] 0xd2800004 mov x4,#0             exact
        //   [13] 0x97edc147 bl <helper>           mask 0xfc000000: BL opcode,
        //                                         destination relinked
        //   [14] 0xb4000b60 cbz x0,+0x16c         mask 0xff00001f: 64-bit CBZ X0
        //   [15] 0xaa0003f4 mov x20,x0            exact: keep helper result
        //
        // The original CBZ W23 branches to the rejection/return-5 path when the
        // caller-supplied PID word is zero; NOP lets PID 0 continue into the
        // helper that performs task_for_pid(0).
        Site(
            id: "kernel.tfp0.pid-zero",
            summary: "Let task_for_pid continue when PID is zero",
            name: "tfp0 PID-zero gate",
            words: [
                0x9101_C3FD, 0xAA00_03E8, 0xB940_0000, 0xB940_0917,
                0xF940_0913, 0xB900_1FFF, 0xA900_FFFF, 0xF900_03FF,
                0x3400_0C37, 0x5280_0001, 0x5280_0002, 0x5280_0003,
                0xD280_0004, 0x97ED_C147, 0xB400_0B60, 0xAA00_03F4,
            ],
            patchIndex: 8,
            replacement: ARM64.nop,
            allowDataLayoutDrift: false
        ),
        // 22H390 kernel-map userspace check, file 0xe9c42c (12 words):
        //   [0] 0xf2e4a191 movk x17,#0x250c,lsl #48  exact: PAC discriminator
        //   [1] 0xdac11a30 autda x16,x17             exact: authenticate pointer
        //   [2] 0xaa1003f1 mov  x17,x16              exact
        //   [3] 0xdac147f1 xpacd x17                 exact: strip PAC
        //   [4] 0xeb11021f cmp  x16,x17              exact: PAC round-trip check
        //   [5] 0x54000040 b.eq +8                   mask 0xff00001f: EQ
        //   [6] 0xd4388e40 brk  #0xc472              exact: trap on mismatch
        //   [7] 0x90012828 adrp x8,<page>            mask 0x9f00001f: X8, page relinked
        //   [8] 0x9103a108 add  x8,x8,#0xe8          mask 0xffc003ff (drift):
        //                                            ADD X8,X8,#imm, in-page offset
        //                                            of kernel_pmap relinked
        //   [9] 0xeb08021f cmp  x16,x8               exact: pointer == kernel_pmap?
        //   [10] 0x54000141 b.ne +0x28               PATCH -> 0x1400000a (B +0x28).
        //                                            mask 0xff00001f pins NE; imm19
        //                                            relinked
        //   [11] 0x528181c8 mov w8,#0xc0e            exact: panic code supplied to
        //                                            the "userspace has control
        //                                            access to a kernel map" call
        //
        // The original B.NE branches over the panic block when the authenticated
        // pointer is NOT kernel_pmap; 0x1400000A is an unconditional B to that
        // same +0x28 target, so the userspace kernel_pmap panic is skipped.
        Site(
            id: "kernel.tfp0.kernel-map",
            summary: "Skip the userspace kernel_pmap panic",
            name: "tfp0 kernel-map panic",
            words: [
                0xF2E4_A191, 0xDAC1_1A30, 0xAA10_03F1, 0xDAC1_47F1,
                0xEB11_021F, 0x5400_0040, 0xD438_8E40, 0x9001_2828,
                0x9103_A108, 0xEB08_021F, 0x5400_0141, 0x5281_81C8,
            ],
            patchIndex: 10,
            replacement: 0x1400_000A,
            allowDataLayoutDrift: true
        ),
    ]

    public static func requiredRecords(in image: BinaryImage) throws -> [PatchRecord] {
        let profile = KernelResolverProfileRegistry.detect(in: image)
        guard let variant = profile?.variants(for: variantKey) else {
            throw PatchfinderError.unsupportedFirmwareProfile(
                resolver: variantKey,
                profile: profile?.id ?? "unidentified",
                variant: "unregistered"
            )
        }
        guard variant.support == .supported,
              variant.payload == payloadID,
              SignatureVariant(rawValue: variant.signature) != nil
        else {
            throw PatchfinderError.unsupportedFirmwareProfile(
                resolver: variantKey,
                profile: profile?.id ?? "unidentified",
                variant: variant.signature
            )
        }
        return try Self().resolve(in: image)
    }

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let profile = KernelResolverProfileRegistry.detect(in: image)
        guard let profile, let variant = profile.variants(for: Self.variantKey) else {
            throw PatchfinderError.unsupportedFirmwareProfile(
                resolver: Self.variantKey,
                profile: profile?.id ?? "unidentified",
                variant: "unregistered"
            )
        }
        return try resolve(in: image, variant: variant, profileID: profile.id)
    }

    /// Dispatch on an explicit variant so tests can prove an unknown signature,
    /// payload or pending-research status fails closed without registering a
    /// fake profile.
    internal func resolve(
        in image: BinaryImage,
        variant: ResolverVariantProfile,
        profileID: String = "synthetic"
    ) throws -> [PatchRecord] {
        guard variant.support == .supported,
              variant.payload == Self.payloadID,
              let signature = SignatureVariant(rawValue: variant.signature)
        else {
            throw PatchfinderError.unsupportedFirmwareProfile(
                resolver: Self.variantKey,
                profile: profileID,
                variant: variant.signature
            )
        }
        switch signature {
        case .ios27:
            return try Self.resolve(
                in: image,
                sites: Self.sites,
                dyldPattern: Self.taskDyldInfoPattern,
                stockDyldInfoWords: Self.stockDyldInfoWords,
                signature: signature
            )
        case .xnu11417:
            return try Self.resolve(
                in: image,
                sites: Self.sitesXnu11417,
                dyldPattern: Self.taskDyldInfoPatternXnu11417,
                stockDyldInfoWords: Self.stockDyldInfoWordsXnu11417,
                signature: signature
            )
        }
    }

    private static func resolve(
        in image: BinaryImage,
        sites: [Site],
        dyldPattern: MaskedInstructionPattern,
        stockDyldInfoWords: [UInt32],
        signature: SignatureVariant
    ) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        let records = try sites.map { site in
            precondition(site.words.indices.contains(site.patchIndex))
            let pattern = MaskedInstructionPattern(
                name: site.name,
                referenceWords: site.words,
                allowDataLayoutDrift: site.allowDataLayoutDrift,
                ignoring: [site.patchIndex],
                relaxations: site.relaxedImmediates
            )
            let start = try pattern.uniqueMatch(in: image, layout: layout)
            let offset = start + UInt64(site.patchIndex * 4)
            let original = site.words[site.patchIndex]
            let current = try image.readUInt32(at: offset)
            guard current == original || current == site.replacement else {
                throw PatchfinderError.invalidPatch(
                    id: site.id,
                    reason: "unexpected instruction at \(offset.hex)"
                )
            }
            return PatchRecord(
                id: site.id,
                component: "kernelcache",
                offset: offset,
                original: original,
                replacement: site.replacement,
                summary: site.summary,
                evidence: ["unique \(pattern.name) instruction sequence"]
            )
        }
        return records + (try scopedSlideRecords(
            in: image,
            layout: layout,
            sites: sites,
            pattern: dyldPattern,
            stock: stockDyldInfoWords,
            signature: signature
        ))
    }

    private static let scopedSlideRecordID = "kernel.tfp0.dyld-info-slide-scoped"
    private static let caveRecordID = "kernel.tfp0.dyld-info-cave"
    private static let shimWords = 14
    // LDR X8,[X20,#0x3e0]; STR X8,[X22]; LDR X8,[X20,#0x3e8]; STR X8,[X22,#8].
    private static let stockDyldInfoWords: [UInt32] = [
        0xF941_F288, 0xF900_02C8, 0xF941_F688, 0xF900_06C8,
    ]
    // xnu-11417 / 22H390: task->task_dyld_info fields are at task+0x3f8 and
    // task+0x400; the four displaced instructions keep the same registers
    // (task in X20, out in X22) and 64-bit widths.
    private static let stockDyldInfoWordsXnu11417: [UInt32] = [
        0xF941_FE88, 0xF900_02C8, 0xF942_0288, 0xF900_06C8,
    ]
}

private extension KernelTFP0Resolver {
    /// Return the slide only when the queried task is the kernel task.
    ///
    /// The shipped slide patch rewrites the shared TASK_DYLD_INFO result path
    /// without testing which task was asked about, so every task loses its real
    /// dyld info. This routes the site through a cave that compares the task in
    /// X20 against `kernel_task` and replays the four displaced instructions
    /// unchanged for everyone else.
    private static func scopedSlideRecords(
        in image: BinaryImage,
        layout: MachOLayout,
        sites: [Site],
        pattern: MaskedInstructionPattern,
        stock: [UInt32],
        signature: SignatureVariant
    ) throws -> [PatchRecord] {
        let slide = try kernelSlideGlobal(in: image, layout: layout)
        let kernelTask = try kernelTaskGlobal(in: image, layout: layout, sites: sites)
        let sequence = try pattern.uniqueMatch(in: image, layout: layout)
        let site = sequence + 12
        let cave: UInt64
        switch signature {
        case .ios27:
            cave = try resolveCave(in: image, layout: layout, patchedSite: site)
        case .xnu11417:
            cave = try resolveXnu11417Cave(in: image, layout: layout, patchedSite: site)
        }

        // The four instructions the stock path needs. A clean image holds all
        // four; an already-patched one holds our branch in the first slot and
        // keeps the other three, so accept that state and replay the constant.
        let live = try (0..<4).map { try image.readUInt32(at: site + UInt64($0 * 4)) }
        let taskRegister = (stock[0] >> 5) & 0x1F
        let outputRegister = (stock[3] >> 5) & 0x1F
        // The shim hardcodes X8 as its kernel_task/slide scratch register and
        // expects the task and output registers to be distinct roles.
        let loadRegister = stock[0] & 0x1F
        let slideLoadRegister = stock[2] & 0x1F
        let storeRegister = stock[3] & 0x1F
        let clean = live == stock
        // Decode in virtual-address space, the same space the branch was
        // encoded in, then map back to compare file offsets.
        let liveBranchTarget = layout.virtualAddress(forFileOffset: site)
            .flatMap { ARM64.directBranchTarget(instruction: live[0], at: $0) }
            .flatMap { layout.fileOffset(forVirtualAddress: $0) }
        let applied = Array(live[1...]) == Array(stock[1...]) && liveBranchTarget == cave
        guard clean || applied,
              taskRegister != 31,
              outputRegister != 31,
              taskRegister != 8,
              outputRegister != 8,
              taskRegister != outputRegister,
              (stock[1] >> 5) & 0x1F == outputRegister,
              (stock[2] >> 5) & 0x1F == taskRegister,
              loadRegister == 8,
              slideLoadRegister == 8,
              storeRegister == 8
        else {
            throw PatchfinderError.invalidPatch(
                id: Self.caveRecordID,
                reason: "unexpected TASK_DYLD_INFO result construction"
            )
        }

        let (shim, branchToCave) = try buildScopedShim(
            site: site,
            cave: cave,
            kernelTask: kernelTask,
            slide: slide,
            stock: stock,
            taskRegister: taskRegister,
            outputRegister: outputRegister,
            layout: layout
        )

        let shimBytes = Self.instructionData(shim)
        let blank = Data(repeating: 0, count: shimBytes.count)
        let currentCave = try image.bytes(at: cave, count: shimBytes.count)
        guard currentCave == blank || currentCave == shimBytes else {
            throw PatchfinderError.invalidPatch(
                id: Self.caveRecordID,
                reason: "tfp0 cave at \(cave.hex) is neither clean padding nor this shim"
            )
        }

        let caveEvidence: String
        switch signature {
        case .ios27:
            caveEvidence = "zero-filled executable padding after the Sandbox and Valeria reservations"
        case .xnu11417:
            caveEvidence = "zero-filled executable padding after the unique xnu-11417 predecessor tail and the Valeria reservation"
        }
        return [
            PatchRecord(
                id: Self.caveRecordID,
                component: "kernelcache",
                offset: cave,
                originalBytes: blank,
                replacementBytes: shimBytes,
                summary: "kernel_task-scoped TASK_DYLD_INFO slide shim",
                evidence: [
                    caveEvidence,
                    "kernel_task recovered from the unique task-conversion ADRP/LDR pair",
                    "vm_kernel_slide recovered from the unique kernel slide log call",
                ]
            ),
            PatchRecord(
                id: Self.scopedSlideRecordID,
                component: "kernelcache",
                offset: site,
                original: stock[0],
                replacement: branchToCave,
                summary: "Route TASK_DYLD_INFO through the kernel_task-scoped slide shim",
                evidence: ["unique TASK_DYLD_INFO result construction"]
            ),
        ]
    }

    private static func buildScopedShim(
        site: UInt64,
        cave: UInt64,
        kernelTask: UInt64,
        slide: UInt64,
        stock: [UInt32],
        taskRegister: UInt32,
        outputRegister: UInt32,
        layout: MachOLayout
    ) throws -> (shim: [UInt32], branchToSite: UInt32) {
        guard let siteAddress = layout.virtualAddress(forFileOffset: site),
              let caveAddress = layout.virtualAddress(forFileOffset: cave),
              let branchToCave = ARM64.encodeDirectBranch(
                link: false, instructionOffset: siteAddress, target: caveAddress
              ),
              let kernelTaskPage = ARM64.encodeADRP(
                register: 8, instructionOffset: caveAddress, target: kernelTask
              ),
              let slidePage = ARM64.encodeADRP(
                register: 8, instructionOffset: caveAddress + 16, target: slide
              ),
              // Both tails rejoin the stock dispatch after the fourth word.
              let kernelReturn = ARM64.encodeDirectBranch(
                link: false, instructionOffset: caveAddress + 32, target: siteAddress + 16
              ),
              let stockReturn = ARM64.encodeDirectBranch(
                link: false, instructionOffset: caveAddress + 52, target: siteAddress + 16
              ),
              slide.isMultiple(of: 8), kernelTask.isMultiple(of: 8)
        else {
            throw PatchfinderError.invalidPatch(
                id: Self.caveRecordID,
                reason: "cannot encode the scoped TASK_DYLD_INFO shim"
            )
        }

        // CMP Xtask,X8: SUBS XZR, Xtask, X8; Rm=8 in bits 20-16, Rn=task in
        // bits 9-5, Rd=31 in bits 4-0.
        let compareTask = 0xEB08_001F | (taskRegister << 5)
        let shim: [UInt32] = [
            kernelTaskPage,                                   // ADRP X8,kernel_task@page
            0xF940_0108 | ((UInt32(kernelTask & 0xFFF) / 8) << 10),  // LDR X8,[X8,#off]
            compareTask,                                      // CMP Xtask,X8
            0x5400_00C1,                                      // B.NE stock (+6 words)
            slidePage,                                        // ADRP X8,vm_kernel_slide@page
            0xF940_0108 | ((UInt32(slide & 0xFFF) / 8) << 10),       // LDR X8,[X8,#off]
            0xF900_001F | (outputRegister << 5),              // STR XZR,[Xout]
            stock[3],                                         // STR X8,[Xout,#8] - the slide
            kernelReturn,                                     // B back past the fourth word
            stock[0], stock[1], stock[2], stock[3],           // stock path, replayed verbatim
            stockReturn,                                      // B back past the fourth word
        ]
        precondition(shim.count == Self.shimWords)
        return (shim, branchToCave)
    }

    /// `kernel_task`, taken from the ADRP/LDR pair the task-conversion site
    /// already uses to load it.
    private static func kernelTaskGlobal(
        in image: BinaryImage,
        layout: MachOLayout,
        sites: [Site]
    ) throws -> UInt64 {
        guard let site = sites.first(where: { $0.id == "kernel.tfp0.task-conversion" })
        else { throw PatchfinderError.missingAnchor("task-conversion site") }

        let pattern = MaskedInstructionPattern(
            name: site.name,
            referenceWords: site.words,
            allowDataLayoutDrift: site.allowDataLayoutDrift,
            ignoring: [site.patchIndex]
        )
        let start = try pattern.uniqueMatch(in: image, layout: layout)
        let pageOffset = start + 24
        let page = try image.readUInt32(at: pageOffset)
        let load = try image.readUInt32(at: pageOffset + 4)

        guard page & 0x9F00_0000 == 0x9000_0000,
              load & 0xFFC0_0000 == 0xF940_0000,
              (load >> 5) & 0x1F == page & 0x1F,
              let pageAddress = layout.virtualAddress(forFileOffset: pageOffset)
        else {
            throw PatchfinderError.noCandidate("kernel_task ADRP/LDR pair")
        }

        let address = ARM64.adrpTarget(instruction: page, at: pageAddress)
            &+ UInt64(Self.unsignedByteOffset(load))
        guard let fileOffset = layout.fileOffset(forVirtualAddress: address),
              layout.segments.contains(where: {
                $0.fileRange.contains(fileOffset) && !$0.isExecutable
              })
        else {
            throw PatchfinderError.invalidPatch(
                id: Self.caveRecordID,
                reason: "kernel_task does not resolve to mapped data"
            )
        }
        return address
    }

    /// Executable padding after the words KernelSandboxResolver and
    /// KernelValeriaResolver already own, so the three shims never overlap.
    private static func resolveCave(
        in image: BinaryImage,
        layout: MachOLayout,
        patchedSite: UInt64
    ) throws -> UInt64 {
        // Mirrors KernelValeriaResolver's reservations. A committed version
        // would share one owner for this padding instead of restating it.
        let predecessor = MaskedInstructionPattern(
            name: "completed function before shared kernel executable padding",
            values: [0xF940_07EF, 0xF82D_798F, 0x1400_0000, 0x9100_43FF, 0xD65F_03C0],
            masks:  [0xFFFF_FFFF, 0xFFFF_FFFF, 0xFC00_0000, 0xFFFF_FFFF, 0xFFFF_FFFF]
        )
        let sandboxReservedWords = 33
        let valeriaReservedWords = 14

        let tail = try predecessor.uniqueMatch(in: image, layout: layout)
        let sandboxCave = tail + UInt64(predecessor.values.count * 4)
        let cave = sandboxCave
            + UInt64(sandboxReservedWords * 4)
            + UInt64(valeriaReservedWords * 4)
        let caveRange = cave..<(cave + UInt64(Self.shimWords * 4))

        guard layout.executableFileRanges.contains(where: {
            $0.lowerBound <= caveRange.lowerBound && $0.upperBound >= caveRange.upperBound
        }) else {
            throw PatchfinderError.noCandidate("file-backed executable tfp0 cave")
        }
        try rejectDirectBranches(into: caveRange, in: image, layout: layout, patchedSite: patchedSite)
        return cave
    }

    /// xnu-11417 has no Sandbox shared-padding tail: its predecessor function
    /// ends differently, and KernelValeriaResolver's padding fallback owns the
    /// first 14 words of the zero-filled executable run that follows it.
    ///
    /// On 22H390 the five-word tail ending at file 0xe4583c is unique:
    ///   [0] 0x90ffdf42 (mask 0x9f00001f) adrp x2,<page>
    ///   [1] 0x912aa042 (mask 0xffc003ff) add  x2,x2,#0xaa8
    ///   [2] 0xf9400042 (mask 0xffc003ff) ldr  x2,[x2]
    ///   [3] 0x8b020000 (exact)           add  x0,x0,x2
    ///   [4] 0x17ffff33 (mask 0xfc000000) b    <relinked target>
    /// The zero run starts 20 bytes after the tail. The Valeria reservation
    /// occupies its first 14 words, so the scoped TFP0 shim takes the next 14
    /// words. The offset is derived from this semantic tail, never stored.
    private static func resolveXnu11417Cave(
        in image: BinaryImage,
        layout: MachOLayout,
        patchedSite: UInt64
    ) throws -> UInt64 {
        let predecessor = MaskedInstructionPattern(
            name: "xnu-11417 function tail before shared executable padding",
            referenceWords: [0x90FF_DF42, 0x912A_A042, 0xF940_0042, 0x8B02_0000, 0x17FF_FF33],
            allowDataLayoutDrift: true
        )
        let valeriaReservedWords = 14
        let tail = try predecessor.uniqueMatch(in: image, layout: layout)
        let paddingStart = tail + UInt64(predecessor.values.count * 4)
        let cave = paddingStart + UInt64(valeriaReservedWords * 4)
        let caveRange = cave..<(cave + UInt64(Self.shimWords * 4))

        guard layout.executableFileRanges.contains(where: {
            $0.lowerBound <= paddingStart && $0.upperBound >= caveRange.upperBound
        }) else {
            throw PatchfinderError.noCandidate("file-backed executable tfp0 cave")
        }
        guard !caveRange.contains(patchedSite) else {
            throw PatchfinderError.invalidFixture(
                "tfp0 cave at \(cave.hex) overlaps the TASK_DYLD_INFO site"
            )
        }
        // The words between the tail and the TFP0 slot are the Valeria padding
        // reservation. The slot itself is checked against zero or the applied
        // shim by scopedSlideRecords, which keeps re-resolution idempotent.
        guard try image.bytes(
            at: paddingStart,
            count: Int(valeriaReservedWords * 4)
        ).allSatisfy({ $0 == 0 }) else {
            throw PatchfinderError.noCandidate("zero-filled executable padding before tfp0 cave")
        }
        try rejectDirectBranches(into: caveRange, in: image, layout: layout, patchedSite: patchedSite)
        return cave
    }

    private static func rejectDirectBranches(
        into caveRange: Range<UInt64>,
        in image: BinaryImage,
        layout: MachOLayout,
        patchedSite: UInt64
    ) throws {
        for range in layout.executableFileRanges {
            var offset = (range.lowerBound + 3) & ~UInt64(3)
            while offset + 4 <= range.upperBound {
                // Skip the patched site itself (its branch is the one we are
                // about to install) and the cave's own words (an applied shim
                // contains internal relative branches that are not external
                // references to the padding).
                if offset == patchedSite || caveRange.contains(offset) {
                    offset += 4
                    continue
                }
                let instruction = try image.readUInt32(at: offset)
                if let sourceAddress = layout.virtualAddress(forFileOffset: offset) {
                    let targetAddress = ARM64.directBranchTarget(
                        instruction: instruction, at: sourceAddress
                    ) ?? ARM64.anyConditionalTarget(
                        instruction: instruction, at: sourceAddress
                    )
                    if let targetAddress,
                       let target = layout.fileOffset(forVirtualAddress: targetAddress),
                       caveRange.contains(target)
                    {
                        throw PatchfinderError.invalidFixture(
                            "branch at \(offset.hex) targets the proposed tfp0 cave"
                        )
                    }
                }
                offset += 4
            }
        }
    }

    private static func kernelSlideGlobal(in image: BinaryImage, layout: MachOLayout) throws -> UInt64 {
        let string = try unique(
            image.findAll(utf8: Self.slideFormat, nulTerminated: true),
            named: Self.slideFormat
        )
        let reference = try unique(
            try layout.adrpAddReferences(toFileOffset: string),
            named: "kernel slide format reference"
        )
        guard reference.adrpOffset >= 12,
              try image.readUInt32(at: reference.adrpOffset) & 0x1F == 0,
              ARM64.branchLinkTarget(
                instruction: try image.readUInt32(at: reference.addOffset + 4),
                at: reference.addOffset + 4
              ) != nil
        else {
            throw PatchfinderError.noCandidate("kernel slide formatter X0 argument")
        }

        // The log argument is loaded from vm_kernel_slide and spilled before
        // X0 is filled with the format-string address.
        let pageOffset = reference.adrpOffset - 12
        let page = try image.readUInt32(at: pageOffset)
        let load = try image.readUInt32(at: pageOffset + 4)
        let spill = try image.readUInt32(at: pageOffset + 8)
        let pageRegister = page & 0x1F
        let valueRegister = load & 0x1F
        guard page & 0x9F00_0000 == 0x9000_0000,
              pageRegister != 31,
              load & 0xFFC0_0000 == 0xF940_0000,
              valueRegister != 31,
              (load >> 5) & 0x1F == pageRegister,
              spill & 0xFFC0_0000 == 0xF900_0000,
              spill & 0x1F == valueRegister,
              (spill >> 5) & 0x1F == 31,
              let pageAddress = layout.virtualAddress(forFileOffset: pageOffset)
        else {
            throw PatchfinderError.noCandidate("vm_kernel_slide formatter argument load")
        }

        let address = ARM64.adrpTarget(instruction: page, at: pageAddress)
            &+ UInt64(Self.unsignedByteOffset(load))
        guard let fileOffset = layout.fileOffset(forVirtualAddress: address),
              layout.segments.contains(where: {
                $0.fileRange.contains(fileOffset) && !$0.isExecutable
              })
        else {
            throw PatchfinderError.invalidPatch(
                id: Self.slideRecordID,
                reason: "vm_kernel_slide does not resolve to mapped data"
            )
        }
        return address
    }

    private static func unique<T>(_ values: [T], named name: String) throws -> T {
        guard values.count == 1 else {
            if values.isEmpty { throw PatchfinderError.missingAnchor(name) }
            throw PatchfinderError.ambiguousAnchor(name, count: values.count)
        }
        return values[0]
    }

    private static func unsignedByteOffset(_ instruction: UInt32) -> UInt32 {
        ((instruction >> 10) & 0xFFF) * 8
    }

    private static func instructionData(_ words: [UInt32]) -> Data {
        Data(words.flatMap { word in
            withUnsafeBytes(of: word.littleEndian, Array.init)
        })
    }
}
