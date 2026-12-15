import Foundation

/// Makes `CommCenter` stop refusing a cellular data context because the device
/// has no real activation.
///
/// Two gates sit in series on the same path and both are resolved here. The
/// outer one, `canActivateWithoutOverrides`, refuses before it evaluates
/// anything; the inner one, `canActivateDataSettings`, refuses during the
/// evaluation. Fixing only the inner gate changes nothing observable for the
/// Internet connection, because the outer gate returns first and the evaluation
/// never runs.
///
/// Without this, on a device whose activation was short-circuited rather than
/// performed, the failure chain is:
///
///     kDataNotSupported{ActivationStatus failed in DataSettings }
///     kDataNotSupported{context is not assigned }
///     IMS APN: false      ims '' QS:kNotConfigured
///     dialed over CS because of no IMS reg     Call ended. VoIP: false
///
/// Activation fails first, so no data context is assigned, so IMS cannot
/// register on any transport, so voice falls back to a circuit-switched path
/// the network may not offer.
///
/// What this delivers, stated precisely: IMS registers, and calls and SMS work.
/// It does not deliver VoLTE. IMS takes either a cellular bearer or an IPsec
/// tunnel to the carrier over WiFi, and on this device only the second comes up,
/// because the `Internet` bearer is still never raised. So the result is WiFi
/// Calling and it needs WiFi enabled. `VoIP: true` in the log means "over IMS"
/// and says nothing about which radio carried it; the transport is visible only
/// in which interface holds the IMS agent, and here that is always `ipsec0`.
///
/// `mobileactivationd` logs what the existing patch
/// does: "Hactivation is enabled, short circuiting activation state to
/// Activated." That satisfies lockdown and Setup, which only ask for the
/// state, but CommCenter reads an `ActivationStatus` whose default
/// construction is `fManifestResult = 2, State = 3` with both flags clear, and
/// nothing ever fills it in.
///
/// The inner gate is the second of two in `canActivateDataSettings`:
///
///     if (a1->fFatalActivationBlocker[a2] == 1) { code = 67;  ... }   // passes
///     if ((vtable[1216](a1, a2) & 1) == 0)      { code = -3;  ... }   // fails
///
/// This resolver neutralises the branch that enters the `-3` block, so the
/// function falls through to its success path whatever the Registry-resolved
/// `DataServiceInterface` answered.
///
/// The outer gate is the first thing `canActivateWithoutOverrides` does:
///
///     index = -1;
///     fetchContextIndex(&index, ...);     // 0x921f8 on 24B5099f
///     if (index == -2) {                  // patch this branch
///         status = -3; reason = "context is not assigned"; return;
///     }
///     settings = this->vtable[0x90](1);   // -> canActivateDataSettings
///     settings = this->vtable[0x90](0);   // -> canActivateDataSettings
///
/// `-2` means no PDP context index has been allocated for this connection. The
/// allocation itself works on this device: `OTAActivation` and
/// `BootstrapRoamingInternetBypass` both hold one, and both are published as
/// network agents on `pdp_ip0`. `Internet` holds none, and cannot get one while
/// activation is refused, which is the circle this breaks.
///
/// Falling through is safe rather than merely convenient. The fetched index is
/// read exactly once in the whole function, by the comparison being patched,
/// and is never used again, so nothing downstream can index anything with it.
/// The replacement is an unconditional branch to the comparison's own target
/// rather than a `NOP`: a `NOP` would leave the flags undefined, since the
/// instruction before the branch is a load, and would fall into the `-3` block
/// every time, which is the opposite of the intent.
///
/// Why a binary patch rather than a runtime hook: the obvious approach is to
/// replace the virtual in the DataSettings vtable from an injected dylib, and
/// that does not work on this platform. Measured on n104ap 24B5099f,
/// `vm_protect` on those pages returns `KERN_PROTECTION_FAILURE` both with and
/// without `VM_PROT_COPY`, because `__DATA_CONST` max protection no longer
/// carries write once dyld has applied fixups, even though the Mach-O header
/// advertises `maxprot=rw-`. The device boots SPTM and TXM, so page
/// permissions are enforced below the kernel and the process cannot grant
/// itself write. Patching the file and re-signing, the way `coreauthd`,
/// `ctkd`, `mobileactivationd` and `lockdownd` already are, sidesteps that
/// entirely and needs no marker to survive a reboot.
///
/// Locating it. The anchor is the error string, which is deliberately not the
/// patch site:
///
///     blraa x8, x16            <- the ActivationStatus virtual call
///     tbz   w0, #0, failure    <- patch this to NOP
///     ...
///     failure: mov w8, #-3     <- the -3 status
///              str w8, [x19]
///              adrp x8, "ActivationStatus failed in DataSettings"
///
/// so the string reference gives the failure block, `MOVN W8,#2` gives its
/// first instruction, and the branch is then required to target that address
/// *and* to be immediately preceded by a `BLRAA`. The `BLRAA` requirement is
/// what distinguishes this branch from the unconditional jump the
/// FatalActivationBlocker path uses to reach the shared tail of the same block.
///
/// The outer gate is anchored the same way, on its own reason string, and then
/// on the shape of the block that precedes it:
///
///     cmn   w8, #2                              <- required
///     b.ne  <evaluation>                         <- patch this
///     ...                                        <- the -3 store, MOVN W8,#2
///     adrp  x9, "context is not assigned"       <- the anchor
///
/// Requiring the `CMN` as well as the `MOVN` is what makes this unambiguous
/// without an offset: `CommCenter` holds ten of these reason strings in one
/// table and each is referenced from exactly one site, but only this one is
/// reached by a comparison against `-2`. The two constants are found inside a
/// bounded window instead of at fixed deltas from the string, because the
/// compiler decides where the `-3` store lands: between the branch and the
/// string on 24B5099f, hoisted above the string materialisation on 22H390.
public struct CommCenterDataActivationResolver: Sendable {
    public static let name = "commcenter-data-activation"
    private static let anchor = "ActivationStatus failed in DataSettings"
    private static let contextAnchor = "context is not assigned"
    /// The whole message body of the refusal, without its log prefix. 24B5099f
    /// stores it as `activateDataSettings: can not ...`; 22H390 reformatted the
    /// line into a printf template, `#I %s: can not ...`, that takes the
    /// function name as an argument. The body is stable across both, the prefix
    /// is not, so the prefix is treated as optional and the body is matched as a
    /// NUL-terminated tail (`basebandStateLiteral(in:)`).
    static let basebandStateMessage =
        "can not activate with current baseband activated state"

    /// How far back a log prefix may extend before the message body. `#I %s: `
    /// is 7 bytes and `activateDataSettings: ` is 22; the margin is for the next
    /// reformatting, not for unbounded scanning.
    private static let logPrefixSearchBytes = 64

    /// `MOVN W8, #2`, i.e. `MOV W8, #-3`: the status stored by the failure
    /// block, and therefore its first instruction.
    private static let movnW8Three: UInt32 = 0x1280_0048

    /// `CMN W8, #2`, encoded as `ADDS WZR, W8, #2`: the comparison against the
    /// unassigned-context sentinel.
    private static let cmnW8Two: UInt32 = 0x3100_091F

    /// `B.cond` opcode class, and the `NE` condition in its low nibble.
    private static let conditionalBranchMask: UInt32 = 0xFF00_0010
    private static let conditionalBranchOpcode: UInt32 = 0x5400_0000
    private static let conditionNotEqual: UInt32 = 0x1

    /// How far back from the string reference the `-3` store may sit. It is two
    /// instructions in 24B5099f; a small window tolerates a reordering without
    /// letting an unrelated constant elsewhere in the function match.
    private static let failureBlockSearchWords = 6

    /// How far back from the context-gate reason string the `CMN`/`B.NE`/`MOVN`
    /// triple may sit. The compiler is free to hoist the `-3` store above the
    /// string materialisation (22H390, `MOVN` three words ahead) or to leave it
    /// between the branch and the string (24B5099f, one word ahead), so the
    /// constants are located by shape inside this window and never by delta.
    private static let contextGateSearchWords = 10

    /// `TBZ W0, #0, <label>`: 32-bit form, bit 0, Rt = W0. The displacement is
    /// masked out so only the tested register and bit are compared.
    private static let testBranchMask: UInt32 = 0xFFF8_001F
    private static let testBranchW0Bit0: UInt32 = 0x3600_0000

    /// `BLRAA Xn, Xm`, the authenticated indirect call every one of these gates
    /// branches on the result of.
    private static let blraaMask: UInt32 = 0xFFFF_FC00
    private static let blraaOpcode: UInt32 = 0xD73F_0800

    /// `MOV X17, #0x4C0` on 24B5099f, `MOV X17, #0x488` on 22H390: the vtable
    /// byte offset materialised before an authenticated gate call.
    /// The value is no longer a constant here; only its encoding is, so the
    /// expected slot can be derived from gate two's own prologue and required
    /// of gate three (`activationSlot(before:in:)`). The mask leaves `imm16`
    /// (bits 20-5) variable and fixes bits 22-21, the `hw` shift field, to 0 —
    /// that is what rejects `MOVZ X17,#imm,lsl #16`, since a shifted immediate
    /// is not a vtable byte offset.
    private static let movZX17Mask: UInt32 = 0xFFE0_001F
    private static let movZX17Opcode: UInt32 = 0xD280_0011 // MOVZ X17,#imm16
    /// `ADD X16, X16, X17`: folds the slot offset into the vtable base.
    /// Rd=16, Rn=16, Rm=17, imm6=0: `0x8B00_0000 | 17 << 16 | 16 << 5 | 16`.
    private static let addX16X16X17: UInt32 = 0x8B11_0210
    /// `LDR X8, [X16]`: loads the virtual out of the slotted table entry.
    private static let ldrX8X16: UInt32 = 0xF940_0208

    /// How far back from the `BLRAA` the slot constant may sit. It is five
    /// instructions in `activateDataSettings` and seven in
    /// `canActivateDataSettings`, the difference being one extra argument move.
    private static let slotSearchWords = 10
    /// How far the `TBZ` may jump backwards to reach the block that logs the
    /// refusal. The string reference is eight instructions into that block on
    /// 24B5099f.
    private static let refusalBlockSearchWords = 24

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        let context = try resolveContextGate(in: image, layout: layout)
        let activation = try resolveActivationStatusGate(in: image, layout: layout)
        // Gate three asks the same virtual as gate two, so its expected slot is
        // gate two's, read off gate two's own prologue rather than assumed.
        let basebandState = try resolveActivateBasebandStateGate(
            in: image,
            layout: layout,
            activationStatusSlot: activation.slot
        )
        return [context, activation.record, basebandState]
    }

    /// The third gate, in `activateDataSettings`, which asks the **same**
    /// virtual as the second and is the reason fixing the second alone was not
    /// enough.
    ///
    /// `canActivateDataSettings` answers "may this be activated". With gates one
    /// and two patched it answers yes, and the log shows it:
    ///
    ///     prepareToReactivate: can reactivate: t(OK )
    ///
    /// `activateDataSettings` then does the activation, and re-asks the
    /// identical question before touching the modem:
    ///
    ///     canActivateDataSettings  0x936e8   blraa vtable[0x4c0]; tbz w0,#0
    ///     activateDataSettings     0x9d7cd4  blraa vtable[0x4c0]; tbz w0,#0
    ///
    /// so the connection reaches `kActivating`, fails, and falls back:
    ///
    ///     activateDataSettings: can not activate with current baseband activated state
    ///     activateDataSettings: activate service: kDataConnectionInternet, ct kDataContextBB, result -1
    ///     handleActivationReturn_Sync: result = -1; err = -3
    ///     handleDataActivated: failed to activate
    ///
    /// which publishes an `Internet` network agent that never raises its
    /// bearer. `pdp_ip0` sits at `flags=8010` with no address, and because IMS
    /// has no cellular transport it registers over WiFi instead, which is why
    /// calls arrive only with WiFi Calling on.
    ///
    /// Anchored on the refusal string, which is unique, then on the `TBZ W0,#0`
    /// that jumps *backwards* into the block containing that string and must be
    /// preceded by a `BLRAA`. Which virtual that call dispatches is not assumed:
    /// the slot is read from the nearest gate-two-shaped prologue triplet
    /// (`activationSlot(before:in:)`) and required to equal gate two's. Naming a
    /// constant would pin nothing — the immediate itself moved from `0x4C0` to
    /// `0x488` between these two builds — and a constant could never prove the
    /// two gates ask the same virtual, which is the property that matters.
    private func resolveActivateBasebandStateGate(
        in image: BinaryImage,
        layout: MachOLayout,
        activationStatusSlot: UInt32
    ) throws -> PatchRecord {
        let anchorOffset = try Self.basebandStateLiteral(in: image)
        let reference = try uniqueReference(
            toFileOffset: anchorOffset,
            layout: layout,
            describedAs: "\(Self.name) baseband-state message xref"
        )
        guard let referenceAddress = layout.virtualAddress(forFileOffset: reference.adrpOffset) else {
            throw PatchfinderError.noCandidate("\(Self.name) baseband-state reference address")
        }

        var candidates: [UInt64] = []
        // A `TBZ` after a `BLRAA` whose prologue carries a slot, but a different
        // one, is not this gate. It is recorded so the refusal names the slot as
        // the discriminator instead of reporting only that nothing matched.
        var slotMismatches: [UInt64] = []
        for range in layout.executableFileRanges {
            var offset = (range.lowerBound + 3) & ~UInt64(3)
            while offset + 4 <= range.upperBound {
                defer { offset += 4 }
                let branch = try image.readUInt32(at: offset)
                guard branch & Self.testBranchMask == Self.testBranchW0Bit0, offset >= 4 else {
                    continue
                }
                guard let address = layout.virtualAddress(forFileOffset: offset),
                      let target = ARM64.testBranchTarget(instruction: branch, at: address)
                else { continue }

                // The refusal block is behind the branch and contains the
                // string reference, so the jump is backwards and short.
                guard target <= referenceAddress,
                      referenceAddress - target <= UInt64(Self.refusalBlockSearchWords * 4)
                else { continue }

                guard try image.readUInt32(at: offset - 4) & Self.blraaMask == Self.blraaOpcode
                else { continue }

                guard let slot = try Self.activationSlot(before: offset - 4, in: image) else {
                    continue
                }
                guard slot == activationStatusSlot else {
                    slotMismatches.append(offset)
                    continue
                }
                candidates.append(offset)
            }
        }

        guard let patchOffset = candidates.only else {
            if candidates.isEmpty, !slotMismatches.isEmpty {
                throw PatchfinderError.noCandidate(
                    "\(Self.name) baseband-state gate vtable slot"
                )
            }
            if candidates.isEmpty {
                throw PatchfinderError.noCandidate("\(Self.name) baseband-state gate")
            }
            throw PatchfinderError.ambiguousCandidate(
                "\(Self.name) baseband-state gate",
                offsets: candidates
            )
        }

        return PatchRecord(
            id: "commcenter.data-settings.activate-baseband-state",
            component: "CommCenter",
            offset: patchOffset,
            original: try image.readUInt32(at: patchOffset),
            replacement: ARM64.nop,
            summary: "Stop activateDataSettings refusing the activation it was just told it could do",
            evidence: [
                "single NUL-terminated \"\(Self.basebandStateMessage)\" literal at \(anchorOffset.hex)",
                "unique ADRP+ADD reference at \(reference.adrpOffset.hex)",
                "single TBZ W0,#0 branching back into that block, preceded by BLRAA",
                "MOV X17,#\(activationStatusSlot.hex) pins it to the same virtual as gate two",
            ]
        )
    }

    /// The vtable byte offset the authenticated call at `callOffset` dispatches,
    /// decoded from the prologue that sets it up:
    ///
    ///     mov  x17, #imm           <- the slot, returned here
    ///     ...
    ///     add  x16, x16, x17
    ///     ...
    ///     ldr  x8, [x16]
    ///
    /// The three are matched by *order* inside the `slotSearchWords` window in
    /// front of the call, never by fixed spacing, and both gates use this one
    /// rule. A build may schedule unrelated work into either gap without
    /// changing which virtual is dispatched, so requiring adjacency would refuse
    /// a prologue that is merely laid out differently. Order is the whole rule:
    /// an `add` or `ldr` that precedes the `movz` is a different prologue and
    /// yields no slot rather than a wrong one.
    ///
    /// This is what ties gate three to gate two. A constant set cannot: the slot
    /// moved from `0x4C0` on 24B5099f to `0x488` on 22H390, and a set would have
    /// to be re-measured on every build while also accepting a pair of gates
    /// that dispatch different virtuals. Reading gate two's own immediate makes
    /// "the same virtual as gate two" checkable instead of asserted.
    static func activationSlot(
        before callOffset: UInt64,
        in image: BinaryImage
    ) throws -> UInt32? {
        // Bounds are settled before any read: the lowest word the rules may
        // touch is the `movz`, two slots below the `ldr`.
        guard callOffset >= 8 else { return nil }
        let windowStart = callOffset >= UInt64(slotSearchWords * 4)
            ? callOffset - UInt64(slotSearchWords * 4)
            : 0

        // Nearest `ldr` first, so a function that sets up two slots resolves its
        // own: the triplet closest to the call wins, not the first in the window.
        var load = (callOffset - 4) & ~UInt64(3)
        while load >= windowStart + 8 {
            defer { load -= 4 }
            guard try image.readUInt32(at: load) == ldrX8X16 else { continue }

            for add in stride(from: load - 4, through: windowStart, by: -4)
            where (try image.readUInt32(at: add)) == addX16X16X17 {
                for move in stride(from: add - 4, through: windowStart, by: -4) {
                    let word = try image.readUInt32(at: move)
                    guard word & movZX17Mask == movZX17Opcode else { continue }
                    return (word >> 5) & 0xFFFF
                }
            }
        }
        return nil
    }

    /// The outer gate: stop `canActivateWithoutOverrides` returning before it
    /// has evaluated anything, just because no context index exists yet.
    private func resolveContextGate(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> PatchRecord {
        let anchorOffset = try uniqueLiteral(Self.contextAnchor, in: image)
        let reference = try uniqueReference(
            toFileOffset: anchorOffset,
            layout: layout,
            describedAs: "\(Self.name) context message xref"
        )

        // The anchor is the reason string. The failure block ends with it, but
        // the compiler decides where the `-3` store goes: 24B5099f keeps it
        // between the branch and the string (`CMN; B.NE; MOVN; ADRP`), 22H390
        // hoists it above the string materialisation (`CMN; B.NE; MOVN; STR;
        // ADRP` puts the branch two words earlier). So the three constants are
        // located by shape inside a bounded window rather than by fixed deltas.
        //
        //   cmn  w8, #2      <- the sentinel compare, immediately before...
        //   b.ne <evaluate>  <- ...the branch being patched
        //   ...
        //   mov  w8, #-3     <- the -3 status stored by the failure block
        let windowStart = reference.adrpOffset >= UInt64(Self.contextGateSearchWords * 4)
            ? reference.adrpOffset - UInt64(Self.contextGateSearchWords * 4)
            : 0
        var candidates: [UInt64] = []
        for compareOffset in stride(from: windowStart, to: reference.adrpOffset, by: 4) {
            guard try image.readUInt32(at: compareOffset) == Self.cmnW8Two else { continue }

            // `CMN` feeds the flags and the branch consumes them, so the branch
            // is the next instruction and no other shape is acceptable.
            let branchOffset = compareOffset + 4
            guard branchOffset + 4 <= reference.adrpOffset else { continue }
            let branch = try image.readUInt32(at: branchOffset)
            guard branch & Self.conditionalBranchMask == Self.conditionalBranchOpcode,
                  branch & 0xF == Self.conditionNotEqual
            else { continue }

            // The status store has to sit between the branch and the string, so
            // a `MOVN W8,#2` anywhere else in the function cannot stand in. It
            // is corroboration only, not identity: identity is the unique
            // ADRP+ADD reference to the reason string plus the `CMN`/`B.NE`
            // adjacency, exactly as the predecessor's terminator is for `ctkd`.
            var stores = false
            for storeOffset in stride(from: branchOffset + 4, to: reference.adrpOffset, by: 4)
                where (try image.readUInt32(at: storeOffset)) == Self.movnW8Three {
                stores = true
                break
            }
            guard stores else { continue }
            candidates.append(branchOffset)
        }

        guard candidates.count == 1, let branchOffset = candidates.first else {
            if candidates.isEmpty {
                throw PatchfinderError.noCandidate("\(Self.name) context gate")
            }
            throw PatchfinderError.ambiguousCandidate(
                "\(Self.name) context gate",
                offsets: candidates
            )
        }
        let branch = try image.readUInt32(at: branchOffset)

        // The target has to be code, not merely mappable. encodeDirectBranch
        // only needs both addresses to resolve, so a branch drifted to point
        // into a data section would encode here and this would forward the gate
        // into data. Same hole the vm_map_protect skip branch had; found by
        // sweeping for it rather than by hitting it.
        guard let code = layout.executableFileRanges.first(where: { $0.contains(branchOffset) }),
              let branchAddress = layout.virtualAddress(forFileOffset: branchOffset),
              let target = ARM64.conditionalTarget(instruction: branch, at: branchAddress),
              let targetOffset = layout.fileOffset(forVirtualAddress: target),
              code.contains(targetOffset),
              let replacement = ARM64.encodeDirectBranch(
                  link: false,
                  instructionOffset: branchAddress,
                  target: target
              )
        else {
            throw PatchfinderError.noCandidate("\(Self.name) context gate retarget")
        }

        return PatchRecord(
            id: "commcenter.data-connection.context-index",
            component: "CommCenter",
            offset: branchOffset,
            original: branch,
            replacement: replacement,
            summary: "Stop canActivateWithoutOverrides refusing before it evaluates, for want of a context index",
            evidence: [
                "unique \"\(Self.contextAnchor)\" literal at \(anchorOffset.hex)",
                "unique ADRP+ADD reference at \(reference.adrpOffset.hex)",
                "preceded by CMN W8,#2 and followed by MOVN W8,#2 "
                    + "within \(Self.contextGateSearchWords) words of the reason string",
                "B.NE retargeted to its own destination \(target.hex) unconditionally",
            ]
        )
    }

    /// The inner gate: stop `canActivateDataSettings` refusing because the
    /// device's `ActivationStatus` was never filled in.
    private func resolveActivationStatusGate(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> (record: PatchRecord, slot: UInt32) {
        let anchorOffset = try uniqueLiteral(Self.anchor, in: image)
        let reference = try uniqueReference(
            toFileOffset: anchorOffset,
            layout: layout,
            describedAs: "\(Self.name) message xref"
        )

        // Walk back from the string reference to the instruction that stores
        // the -3 status. That is the address the branch under test must target.
        var failureOffset: UInt64?
        var step = 1
        while step <= Self.failureBlockSearchWords {
            let candidate = reference.adrpOffset - UInt64(step * 4)
            guard candidate + 4 <= reference.adrpOffset else { break }
            if try image.readUInt32(at: candidate) == Self.movnW8Three {
                failureOffset = candidate
                break
            }
            step += 1
        }
        guard let failureOffset else {
            throw PatchfinderError.noCandidate("\(Self.name) failure block entry")
        }
        guard let failureAddress = layout.virtualAddress(forFileOffset: failureOffset) else {
            throw PatchfinderError.noCandidate("\(Self.name) failure block address")
        }

        var candidates: [UInt64] = []
        for range in layout.executableFileRanges {
            var offset = (range.lowerBound + 3) & ~UInt64(3)
            while offset + 4 <= range.upperBound {
                defer { offset += 4 }
                let branch = try image.readUInt32(at: offset)

                // TBZ W0, #0, <target>: 32-bit form, bit 0, Rt = W0.
                guard branch & Self.testBranchMask == Self.testBranchW0Bit0, offset >= 4
                else { continue }
                guard let address = layout.virtualAddress(forFileOffset: offset),
                      ARM64.testBranchTarget(instruction: branch, at: address) == failureAddress
                else { continue }

                // The gate is the branch on the virtual call's result, so the
                // preceding instruction must be an authenticated indirect call.
                let previous = try image.readUInt32(at: offset - 4)
                guard previous & Self.blraaMask == Self.blraaOpcode else { continue }

                candidates.append(offset)
            }
        }

        guard let patchOffset = candidates.only else {
            if candidates.isEmpty { throw PatchfinderError.noCandidate(Self.name) }
            throw PatchfinderError.ambiguousCandidate(Self.name, offsets: candidates)
        }

        // The slot gate three must match, read off this gate's own call setup.
        guard let slot = try Self.activationSlot(before: patchOffset - 4, in: image) else {
            throw PatchfinderError.noCandidate("\(Self.name) activation-status vtable slot")
        }

        let record = PatchRecord(
            id: "commcenter.data-settings.activation-status",
            component: "CommCenter",
            offset: patchOffset,
            original: try image.readUInt32(at: patchOffset),
            replacement: ARM64.nop,
            summary: "Stop canActivateDataSettings refusing a data context for activation status",
            evidence: [
                "unique \"\(Self.anchor)\" literal at \(anchorOffset.hex)",
                "unique ADRP+ADD reference at \(reference.adrpOffset.hex)",
                "MOVN W8,#2 failure-block entry at \(failureOffset.hex)",
                "single TBZ W0,#0 to that block preceded by BLRAA",
            ]
        )
        return (record, slot)
    }

    /// Locate the one NUL-terminated literal whose text ends with the refusal
    /// message and whose prefix, if any, is a log prefix ending in `": "`.
    ///
    /// The message body on its own is not NUL-terminated in either build, so a
    /// plain substring search finds it inside the longer literal and yields an
    /// offset no ADRP+ADD reference names. Requiring the match to end a literal
    /// keeps this a full-string match, and the optional prefix is what lets the
    /// same rule cover `activateDataSettings: <body>` and the printf template
    /// `#I %s: <body>` that replaced it on 22H390.
    static func basebandStateLiteral(in image: BinaryImage) throws -> UInt64 {
        let body = Data(basebandStateMessage.utf8)
        var literals: [UInt64] = []
        for match in image.findAll(body) {
            let tail = match + UInt64(body.count)
            guard tail < UInt64(image.count),
                  try image.bytes(at: tail, count: 1) == Data([0])
            else { continue }

            // Walk back to the start of the literal this body terminates.
            var start = match
            while start > 0, match - start < UInt64(logPrefixSearchBytes) {
                guard try image.bytes(at: start - 1, count: 1) != Data([0]) else { break }
                start -= 1
            }
            guard start > 0, try image.bytes(at: start - 1, count: 1) == Data([0]) else {
                continue
            }

            // A prefix must be absent or a log prefix closing with ": ".
            let prefixLength = match - start
            let closesLogPrefix: Bool
            if prefixLength == 0 {
                closesLogPrefix = true
            } else if prefixLength >= 2 {
                closesLogPrefix = try image.bytes(at: match - 2, count: 2) == Data(": ".utf8)
            } else {
                closesLogPrefix = false
            }
            guard closesLogPrefix else { continue }
            literals.append(start)
        }

        guard let literal = literals.only else {
            if literals.isEmpty { throw PatchfinderError.missingAnchor(basebandStateMessage) }
            throw PatchfinderError.ambiguousAnchor(basebandStateMessage, count: literals.count)
        }
        return literal
    }

    private func uniqueLiteral(_ literal: String, in image: BinaryImage) throws -> UInt64 {
        let anchors = image.findAll(utf8: literal, nulTerminated: true)
        guard let anchorOffset = anchors.only else {
            if anchors.isEmpty { throw PatchfinderError.missingAnchor(literal) }
            throw PatchfinderError.ambiguousAnchor(literal, count: anchors.count)
        }
        return anchorOffset
    }

    private func uniqueReference(
        toFileOffset offset: UInt64,
        layout: MachOLayout,
        describedAs description: String
    ) throws -> ADRPAddReference {
        let references = try layout.adrpAddReferences(toFileOffset: offset)
        guard let reference = references.only else {
            if references.isEmpty { throw PatchfinderError.noCandidate(description) }
            throw PatchfinderError.ambiguousCandidate(
                description,
                offsets: references.map(\.adrpOffset)
            )
        }
        return reference
    }
}

private extension Collection {
    var only: Element? { count == 1 ? first : nil }
}
