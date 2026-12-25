import Capstone
import Foundation
import Testing
@testable import Liter8Core

@Suite("KernelHybridIOSurfaceTransactionResolver")
struct KernelHybridIOSurfaceTransactionResolverTests {
    private static let baseVM: UInt64 = 0xFFFF_FFF0_0700_0000
    private static func vm(_ fo: UInt64) -> UInt64 { baseVM + fo }

    private static func writeUInt32(_ data: inout Data, at off: UInt64, _ val: UInt32) {
        var le = val.littleEndian
        withUnsafeBytes(of: &le) { data.replaceSubrange(Int(off)..<Int(off + 4), with: $0) }
    }

    private static func writeUInt64(_ data: inout Data, at off: UInt64, _ val: UInt64) {
        var le = val.littleEndian
        withUnsafeBytes(of: &le) { data.replaceSubrange(Int(off)..<Int(off + 8), with: $0) }
    }

    private static func writeName(_ data: inout Data, at off: UInt64, _ s: String) {
        let bytes = Array(s.utf8.prefix(16))
        data.replaceSubrange(Int(off)..<Int(off + UInt64(bytes.count)), with: bytes)
    }

    private static func encodeB(from src: UInt64, to dst: UInt64, link: Bool = false) -> UInt32 {
        let delta = Int64(dst) - Int64(src)
        precondition(delta % 4 == 0)
        return (link ? 0x9400_0000 : 0x1400_0000) | UInt32(bitPattern: Int32((delta >> 2) & 0x03FF_FFFF))
    }

    private static func encodeADRP(rd: UInt32, at src: UInt64, target: UInt64) -> UInt32 {
        ARM64.encodeADRP(register: rd, instructionOffset: vm(src), target: vm(target))!
    }

    private static func encodeAdd(rd: UInt32, rn: UInt32, imm: UInt32) -> UInt32 {
        ARM64.encodeAddImmediate(destination: rd, source: rn, immediate: imm)!
    }

    /// Builds a realistic two-entry `MH_FILESET` image (`com.apple.kernel` + `com.apple.iokit.IOSurface`)
    /// exercising the exact same fileset segment discovery path used on real `22H390` kernelcaches.
    private static func buildSyntheticFileset(
        dispatchCountWord: UInt32 = 0x5280_0724,
        trapCompareWord: UInt32 = 0x7100_245F,
        trapAuthDiv: UInt16 = 0x705D,
        dataInitProt: UInt32 = 3,
        dirtyDataGap: Bool = false,
        duplicateFreeSite: Bool = false,
        breakCave: Bool = false,
        includeMigSubsystem: Bool = true,
        includeTaskItkSpacePAC: Bool = true
    ) -> Data {
        // Layout:
        //   0x0000..0x1000: Top-level MH_FILESET header (2 LC_SEGMENT_64 + 2 LC_FILESET_ENTRY)
        //   0x1000..0x1800: com.apple.kernel Mach-O header (__TEXT)
        //   0x1800..0x2000: com.apple.kernel __DATA_CONST (mach_port MIG subsystem 3200)
        //   0x2000..0x7000: com.apple.kernel __TEXT_EXEC,__text (external helpers [0x2000..0x2200), cave [0x3000..0x7000) = 4096w)
        //   0x7000..0xB000: com.apple.kernel __DATA (__lock_grp [0x7000..0x7200), gap [0x7200..0xA000), __percpu [0xA000..0xA200))
        //   0xB000..0xC000: com.apple.iokit.IOSurface Mach-O header (__TEXT)
        //   0xC000..0xE000: com.apple.iokit.IOSurface __DATA_CONST
        //   0xE000..0xF000: com.apple.iokit.IOSurface __TEXT_EXEC
        let imgBaseVM: UInt64 = 0xFFFF_FFF0_0700_0000
        let kHdrFO: UInt64 = 0x1000
        let kDataConstFO: UInt64 = 0x1800
        let kDataConstSize: UInt64 = 0x0800
        let kExecFO: UInt64 = 0x2000
        let kExecSize: UInt64 = 0x5000
        let kDataFO: UInt64 = 0x7000
        let kDataSize: UInt64 = 0x4000
        let ioHdrFO: UInt64 = 0xB000
        let ioDataConstFO: UInt64 = 0xC000
        let ioDataConstSize: UInt64 = 0x2000
        let ioExecFO: UInt64 = 0xE000
        let ioExecSize: UInt64 = 0x1000
        let imgTotal: UInt64 = 0xF000

        func fvm(_ fo: UInt64) -> UInt64 { imgBaseVM + fo }
        var data = Data(count: Int(imgTotal))

        func writeMachHeader(at hdr: UInt64, fileType: UInt32, ncmds: UInt32, sizeofcmds: UInt32) {
            writeUInt32(&data, at: hdr, 0xFEED_FACF)
            writeUInt32(&data, at: hdr + 4, 0x0100_000C)
            writeUInt32(&data, at: hdr + 12, fileType)
            writeUInt32(&data, at: hdr + 16, ncmds)
            writeUInt32(&data, at: hdr + 20, sizeofcmds)
        }

        func writeSeg(
            at off: inout UInt64,
            name: String,
            fo: UInt64,
            size: UInt64,
            prot: UInt32,
            sections: [(String, UInt64, UInt64, UInt32)] = []
        ) {
            let cmdSize = UInt32(72 + sections.count * 80)
            writeUInt32(&data, at: off, 0x19)
            writeUInt32(&data, at: off + 4, cmdSize)
            writeName(&data, at: off + 8, name)
            writeUInt64(&data, at: off + 24, fvm(fo))
            writeUInt64(&data, at: off + 32, size)
            writeUInt64(&data, at: off + 40, fo)
            writeUInt64(&data, at: off + 48, size)
            writeUInt32(&data, at: off + 56, prot)
            writeUInt32(&data, at: off + 60, prot)
            writeUInt32(&data, at: off + 64, UInt32(sections.count))
            var sOff = off + 72
            for (sName, sFO, sSize, sFlags) in sections {
                writeName(&data, at: sOff, sName)
                writeName(&data, at: sOff + 16, name)
                writeUInt64(&data, at: sOff + 32, fvm(sFO))
                writeUInt64(&data, at: sOff + 40, sSize)
                writeUInt32(&data, at: sOff + 48, UInt32(sFO))
                writeUInt32(&data, at: sOff + 64, sFlags)
                sOff += 80
            }
            off += UInt64(cmdSize)
        }

        func writeFilesetEntry(at off: inout UInt64, name: String, entryFO: UInt64) {
            let nameBytes = Array(name.utf8) + [0]
            let paddedLen = (nameBytes.count + 7) & ~7
            let cmdSize = UInt32(32 + paddedLen)
            writeUInt32(&data, at: off, 0x8000_0035) // LC_FILESET_ENTRY
            writeUInt32(&data, at: off + 4, cmdSize)
            writeUInt64(&data, at: off + 8, fvm(entryFO))
            writeUInt64(&data, at: off + 16, entryFO)
            writeUInt32(&data, at: off + 24, 32) // entry_id offset
            data.replaceSubrange(Int(off + 32)..<Int(off + 32 + UInt64(nameBytes.count)), with: nameBytes)
            off += UInt64(cmdSize)
        }

        // Top-level MH_FILESET header: 1 covering segment + 2 LC_FILESET_ENTRY commands.
        var topCmd: UInt64 = 32
        writeSeg(at: &topCmd, name: "__TEXT", fo: 0, size: 0x2000, prot: 1)
        writeSeg(at: &topCmd, name: "__TEXT_EXEC", fo: kExecFO, size: kExecSize, prot: 5)
        writeSeg(at: &topCmd, name: "__DATA", fo: kDataFO, size: kDataSize, prot: dataInitProt)
        writeSeg(at: &topCmd, name: "__DATA_CONST", fo: ioHdrFO, size: 0x3000, prot: 1)
        writeSeg(at: &topCmd, name: "__PLK_TEXT_EXEC", fo: ioExecFO, size: ioExecSize, prot: 5)
        writeFilesetEntry(at: &topCmd, name: "com.apple.kernel", entryFO: kHdrFO)
        writeFilesetEntry(at: &topCmd, name: "com.apple.iokit.IOSurface", entryFO: ioHdrFO)
        writeMachHeader(at: 0, fileType: 0xC, ncmds: 7, sizeofcmds: UInt32(topCmd - 32))

        // com.apple.kernel Mach-O header
        var kCmd = kHdrFO + 32
        writeSeg(at: &kCmd, name: "__TEXT", fo: kHdrFO, size: 0x0800, prot: 1)
        writeSeg(at: &kCmd, name: "__DATA_CONST", fo: kDataConstFO, size: kDataConstSize, prot: 1)
        writeSeg(
            at: &kCmd,
            name: "__TEXT_EXEC",
            fo: kExecFO,
            size: kExecSize,
            prot: 5,
            sections: [("__text", kExecFO, kExecSize, 0x8000_0400)]
        )
        writeSeg(
            at: &kCmd,
            name: "__DATA",
            fo: kDataFO,
            size: kDataSize,
            prot: dataInitProt,
            sections: [
                ("__lock_grp", kDataFO, 0x200, 0),
                ("__percpu", kDataFO + 0x3000, 0x200, 0),
            ]
        )
        writeMachHeader(at: kHdrFO, fileType: 2, ncmds: 4, sizeofcmds: UInt32(kCmd - (kHdrFO + 32)))

        // com.apple.iokit.IOSurface Mach-O header
        var ioCmd = ioHdrFO + 32
        writeSeg(at: &ioCmd, name: "__TEXT", fo: ioHdrFO, size: 0x1000, prot: 1)
        writeSeg(at: &ioCmd, name: "__DATA_CONST", fo: ioDataConstFO, size: ioDataConstSize, prot: 1)
        writeSeg(at: &ioCmd, name: "__TEXT_EXEC", fo: ioExecFO, size: ioExecSize, prot: 5)
        writeMachHeader(at: ioHdrFO, fileType: 0xB, ncmds: 3, sizeofcmds: UInt32(ioCmd - (ioHdrFO + 32)))

        // External kernel helpers inside com.apple.kernel.__TEXT_EXEC [0x2000..0x2400)
        let superExt = kExecFO + 0x010
        let lckLock = kExecFO + 0x020
        let lckUnlock = kExecFO + 0x030
        let lookupPort = kExecFO + 0x040
        let makeSendRight = kExecFO + 0x050
        let safeMetaCast = kExecFO + 0x060
        let copyout = kExecFO + 0x070
        let ioLockAlloc = kExecFO + 0x080
        let ioLockFree = kExecFO + 0x0C0
        let makeSendRightHelper = kExecFO + 0x100
        let migStubDealloc = kExecFO + 0x140
        let machPortDealloc = kExecFO + 0x180

        for fn in [superExt, lckLock, lckUnlock, lookupPort, safeMetaCast, copyout, ioLockFree] {
            writeUInt32(&data, at: fn, 0xD65F_03C0) // ret
        }
        // iokit_make_send_right -> helper with task->itk_space PAC auth (0x318, disc 0x8280)
        writeUInt32(&data, at: makeSendRight + 0, 0xD503_237F)
        writeUInt32(&data, at: makeSendRight + 4, encodeB(from: makeSendRight + 4, to: makeSendRightHelper, link: true))
        writeUInt32(&data, at: makeSendRight + 8, 0xD65F_0FFF)
        if includeTaskItkSpacePAC {
            writeUInt32(&data, at: makeSendRightHelper + 0, 0xF941_8E90)  // ldr x16, [x20, #0x318]
            writeUInt32(&data, at: makeSendRightHelper + 4, 0xB400_0050)  // cbz x16, +8
            writeUInt32(&data, at: makeSendRightHelper + 8, 0x910C_6288)  // add x8, x20, #0x318
            writeUInt32(&data, at: makeSendRightHelper + 12, 0xAA08_03F1) // mov x17, x8
            writeUInt32(&data, at: makeSendRightHelper + 16, 0xF2F0_5011) // movk x17, #0x8280, lsl #48
            writeUInt32(&data, at: makeSendRightHelper + 20, 0xDAC1_1A30) // autda x16, x17
        }
        writeUInt32(&data, at: makeSendRightHelper + 24, 0xD65F_03C0)

        // mach_port MIG subsystem (start=3200, end=3243, maxSize=0x240, routine[6]=3206)
        if includeMigSubsystem {
            let migBase = kDataConstFO + 0x100
            writeUInt32(&data, at: migBase + 0, 3200)
            writeUInt32(&data, at: migBase + 4, 3243)
            writeUInt32(&data, at: migBase + 8, 0x240)
            writeUInt64(&data, at: migBase + 0x20 + 6 * 32, fvm(migStubDealloc))
        }
        writeUInt32(&data, at: migStubDealloc + 0, 0x7100_B11F) // cmp w8, #0x2c
        writeUInt32(&data, at: migStubDealloc + 4, 0xB940_0AA1) // ldr w1, [x21, #0x8]
        writeUInt32(&data, at: migStubDealloc + 8, encodeB(from: migStubDealloc + 8, to: machPortDealloc, link: true))
        writeUInt32(&data, at: migStubDealloc + 12, 0xD65F_0FFF)
        writeUInt32(&data, at: machPortDealloc + 0, 0x5100_0428) // sub w8, w1, #1
        writeUInt32(&data, at: machPortDealloc + 4, 0x3100_0D1F) // cmn w8, #3
        writeUInt32(&data, at: machPortDealloc + 8, 0xD65F_03C0)
        // IOLockAlloc body verification signature
        writeUInt32(&data, at: ioLockAlloc + 0, 0xD503_237F) // pacibsp
        writeUInt32(&data, at: ioLockAlloc + 4, 0x52A4_4008) // mov w8, #0x22000000
        writeUInt32(&data, at: ioLockAlloc + 8, 0x2900_2408) // stp w8, w9, [x0]
        writeUInt32(&data, at: ioLockAlloc + 12, 0xF900_041F) // str xzr, [x0, #8]
        writeUInt32(&data, at: ioLockAlloc + 16, 0xD65F_0FFF) // retab
        // Sentinel right before the 4096-word zero cave [0x3000..0x7000)
        writeUInt32(&data, at: kExecFO + 0x0FFC, 0xD503_201F)
        if breakCave {
            writeUInt32(&data, at: kExecFO + 0x2800, 0xD503_201F) // splits zero run below minWords
        }
        if dirtyDataGap {
            data[Int(kDataFO + 0x400)] = 0xAA
        }

        // IOSurface __DATA_CONST tables
        let metaSlot = ioDataConstFO + 0x040
        let dispTbl = ioDataConstFO + 0x100
        let restDispTbl = dispTbl + 57 * 40
        let trapTbl = ioDataConstFO + 0x1300
        let restTrapTbl = ioDataConstFO + 0x1400

        // IOSurface __TEXT_EXEC functions
        let genericFn = ioExecFO + 0x000
        let sel36Stub = ioExecFO + 0x010
        let sel36Inner = ioExecFO + 0x030
        let sel37Stub = ioExecFO + 0x070
        let sel37Inner = ioExecFO + 0x090
        let sel38Stub = ioExecFO + 0x110
        let sel38Inner = ioExecFO + 0x130
        let getSharedEv = ioExecFO + 0x170
        let sigZeroWrap = ioExecFO + 0x180
        let sigImpl = ioExecFO + 0x190
        let getSigVal = ioExecFO + 0x1A0
        let trap8Stub = ioExecFO + 0x1E0
        let trap8Inner = ioExecFO + 0x220
        let lookupSurf = ioExecFO + 0x240
        let extMethod = ioExecFO + 0x280
        let getTrap = extMethod + 0x30
        let surfFree = ioExecFO + 0x300
        let remSurf = ioExecFO + 0x380
        let flagsSite = ioExecFO + 0x3A0
        let lockSites = ioExecFO + 0x3E0

        // Populate dispatch table (57 primary + 57 restricted)
        for idx in 0..<114 {
            writeUInt64(&data, at: dispTbl + UInt64(idx) * 40, fvm(genericFn))
        }
        for idx in [27, 57 + 27] {
            writeUInt32(&data, at: dispTbl + UInt64(idx) * 40 + 12, 0x90)
        }
        writeUInt32(&data, at: dispTbl + 28 * 40 + 8, 1)
        writeUInt32(&data, at: dispTbl + 28 * 40 + 20, 0x90)
        writeUInt32(&data, at: dispTbl + 31 * 40 + 8, 3)
        writeUInt64(&data, at: dispTbl + 36 * 40, fvm(sel36Stub))
        writeUInt32(&data, at: dispTbl + 36 * 40 + 8, 1)
        writeUInt32(&data, at: dispTbl + 36 * 40 + 16, 2)
        writeUInt64(&data, at: dispTbl + 37 * 40, fvm(sel37Stub))
        writeUInt32(&data, at: dispTbl + 37 * 40 + 8, 2)
        writeUInt64(&data, at: dispTbl + 38 * 40, fvm(sel38Stub))
        writeUInt32(&data, at: dispTbl + 38 * 40 + 8, 1)
        writeUInt32(&data, at: dispTbl + 38 * 40 + 16, 4)

        // Populate trap table (10 entries, arm64e auth rebase)
        for idx in 0..<10 {
            let tgt = (idx == 8) ? trap8Stub : genericFn
            let encoded = (UInt64(1) << 63) | (UInt64(trapAuthDiv) << 32) | (tgt & 0xFFFF_FFFF)
            writeUInt64(&data, at: trapTbl + UInt64(idx) * 24 + 8, encoded)
            writeUInt64(&data, at: restTrapTbl + UInt64(idx) * 24 + 8, encoded)
        }

        // Generic stub
        writeUInt32(&data, at: genericFn, 0xD503_245F)
        writeUInt32(&data, at: genericFn + 4, 0xD65F_03C0)

        // sel[36] + inner (calls iokit_make_send_right after ldr x0, [x23, #0xf8])
        writeUInt32(&data, at: sel36Stub, 0xD503_237F)
        writeUInt32(&data, at: sel36Stub + 4, encodeB(from: sel36Stub + 4, to: sel36Inner, link: true))
        writeUInt32(&data, at: sel36Stub + 8, 0xD65F_0FFF)
        writeUInt32(&data, at: sel36Inner, 0xD503_237F)
        writeUInt32(&data, at: sel36Inner + 4, 0xF940_7EE0) // ldr x0, [x23, #0xf8]
        writeUInt32(&data, at: sel36Inner + 8, 0xAA15_03E1) // mov x1, x21
        writeUInt32(&data, at: sel36Inner + 12, 0xAA16_03E2) // mov x2, x22
        writeUInt32(&data, at: sel36Inner + 16, encodeB(from: sel36Inner + 16, to: makeSendRight, link: true))
        writeUInt32(&data, at: sel36Inner + 20, 0xD65F_0FFF)

        // sel[37] + inner
        writeUInt32(&data, at: sel37Stub, 0xD503_245F)
        writeUInt32(&data, at: sel37Stub + 4, encodeB(from: sel37Stub + 4, to: sel37Inner))
        writeUInt32(&data, at: sel37Inner, 0xF940_7C00) // ldr x0, [x0, #0xf8]
        writeUInt32(&data, at: sel37Inner + 4, encodeB(from: sel37Inner + 4, to: lookupPort, link: true))
        writeUInt32(&data, at: sel37Inner + 8, encodeADRP(rd: 8, at: sel37Inner + 8, target: metaSlot))
        writeUInt32(&data, at: sel37Inner + 12, encodeAdd(rd: 8, rn: 8, imm: UInt32(fvm(metaSlot) & 0xFFF)))
        writeUInt32(&data, at: sel37Inner + 16, 0xF940_0101) // ldr x1, [x8]
        writeUInt32(&data, at: sel37Inner + 20, encodeB(from: sel37Inner + 20, to: safeMetaCast, link: true))
        writeUInt32(&data, at: sel37Inner + 24, encodeB(from: sel37Inner + 24, to: getSharedEv, link: true))
        writeUInt32(&data, at: sel37Inner + 28, encodeB(from: sel37Inner + 28, to: sigZeroWrap, link: true))
        writeUInt32(&data, at: sel37Inner + 32, 0xD65F_0FFF)

        // getSharedEvent, signalZeroWrapper, signalImpl
        writeUInt32(&data, at: getSharedEv, 0xD503_245F)
        writeUInt32(&data, at: getSharedEv + 4, 0xF940_0800) // ldr x0, [x0, #0x10]
        writeUInt32(&data, at: getSharedEv + 8, 0xD65F_03C0)
        writeUInt32(&data, at: sigZeroWrap, 0xD503_245F)
        writeUInt32(&data, at: sigZeroWrap + 4, 0x5280_0002) // mov w2, #0
        writeUInt32(&data, at: sigZeroWrap + 8, encodeB(from: sigZeroWrap + 8, to: sigImpl))
        writeUInt32(&data, at: sigImpl, 0xD65F_03C0)

        // sel[38] + inner + getSignaledValue
        writeUInt32(&data, at: sel38Stub, 0xD503_245F)
        writeUInt32(&data, at: sel38Stub + 4, encodeB(from: sel38Stub + 4, to: sel38Inner))
        writeUInt32(&data, at: sel38Inner, encodeB(from: sel38Inner, to: getSharedEv, link: true))
        writeUInt32(&data, at: sel38Inner + 4, encodeB(from: sel38Inner + 4, to: getSigVal, link: true))
        writeUInt32(&data, at: sel38Inner + 8, 0xD65F_0FFF)
        writeUInt32(&data, at: getSigVal, 0xD503_245F)
        writeUInt32(&data, at: getSigVal + 4, 0xF2F9_7D71) // movk x17, #0xcbeb, lsl #48
        writeUInt32(&data, at: getSigVal + 8, 0xDAC1_1A30) // autda x16, x17
        writeUInt32(&data, at: getSigVal + 12, 0xC8DF_FE00) // ldar x0, [x16]
        writeUInt32(&data, at: getSigVal + 16, 0xD65F_03C0) // ret

        // trap[8] + inner + lookupSurface
        writeUInt32(&data, at: trap8Stub, 0xD503_237F)
        writeUInt32(&data, at: trap8Stub + 4, encodeB(from: trap8Stub + 4, to: trap8Inner, link: true))
        writeUInt32(&data, at: trap8Stub + 8, 0x5280_0082) // mov w2, #4
        writeUInt32(&data, at: trap8Stub + 12, encodeB(from: trap8Stub + 12, to: copyout, link: true))
        writeUInt32(&data, at: trap8Stub + 16, 0xD65F_0FFF)
        writeUInt32(&data, at: trap8Inner, 0xD503_237F)
        writeUInt32(&data, at: trap8Inner + 4, encodeB(from: trap8Inner + 4, to: lookupSurf, link: true))
        writeUInt32(&data, at: trap8Inner + 8, 0xD65F_0FFF)
        writeUInt32(&data, at: lookupSurf, 0xD503_237F)
        writeUInt32(&data, at: lookupSurf + 4, 0xF940_6C00) // ldr x0, [x0, #0xd8]
        writeUInt32(&data, at: lookupSurf + 8, encodeB(from: lookupSurf + 8, to: lckLock, link: true))
        writeUInt32(&data, at: lookupSurf + 12, 0xF940_6E60) // ldr x0, [x19, #0xd8]
        writeUInt32(&data, at: lookupSurf + 16, encodeB(from: lookupSurf + 16, to: lckUnlock, link: true))
        writeUInt32(&data, at: lookupSurf + 20, 0xD65F_0FFF)

        // externalMethod + getTargetAndTrapForIndex
        writeUInt32(&data, at: extMethod + 0x00, 0xD503_245F)
        writeUInt32(&data, at: extMethod + 0x04, encodeADRP(rd: 8, at: extMethod + 0x04, target: dispTbl))
        writeUInt32(&data, at: extMethod + 0x08, encodeAdd(rd: 8, rn: 8, imm: UInt32(fvm(dispTbl) & 0xFFF)))
        writeUInt32(&data, at: extMethod + 0x0C, 0x3944_9C09) // ldrb w9, [x0, #0x127]
        writeUInt32(&data, at: extMethod + 0x10, encodeADRP(rd: 10, at: extMethod + 0x10, target: restDispTbl))
        writeUInt32(&data, at: extMethod + 0x14, encodeAdd(rd: 10, rn: 10, imm: UInt32(fvm(restDispTbl) & 0xFFF)))
        writeUInt32(&data, at: extMethod + 0x18, 0x7100_013F) // cmp w9, #0
        writeUInt32(&data, at: extMethod + 0x1C, 0x9A88_1143) // csel x3, x10, x8, ne
        writeUInt32(&data, at: extMethod + 0x20, dispatchCountWord) // mov w4, #0x39
        writeUInt32(&data, at: extMethod + 0x24, 0xAA00_03E5) // mov x5, x0
        writeUInt32(&data, at: extMethod + 0x28, 0xD280_0006) // mov x6, #0
        writeUInt32(&data, at: extMethod + 0x2C, encodeB(from: extMethod + 0x2C, to: superExt))

        writeUInt32(&data, at: getTrap + 0x00, 0xD503_245F)
        writeUInt32(&data, at: getTrap + 0x04, trapCompareWord) // cmp w2, #9
        writeUInt32(&data, at: getTrap + 0x08, 0x5400_01C8) // b.hi +0x38
        writeUInt32(&data, at: getTrap + 0x0C, 0xF900_0020) // str x0, [x1]
        writeUInt32(&data, at: getTrap + 0x1C, encodeADRP(rd: 8, at: getTrap + 0x1C, target: trapTbl))
        writeUInt32(&data, at: getTrap + 0x20, encodeAdd(rd: 8, rn: 8, imm: UInt32(fvm(trapTbl) & 0xFFF)))
        writeUInt32(&data, at: getTrap + 0x3C, 0xD65F_03C0) // ret
        writeUInt32(&data, at: getTrap + 0x40, 0xD280_0000) // mov x0, #0
        writeUInt32(&data, at: getTrap + 0x44, 0xD65F_03C0) // ret

        // IOSurface::free() + removeSurface
        func writeFree(at base: UInt64) {
            writeUInt32(&data, at: base + 0x00, 0xD503_237F) // pacibsp
            writeUInt32(&data, at: base + 0x04, 0xB940_1262) // ldr w2, [x19, #0x10]
            writeUInt32(&data, at: base + 0x08, 0x3400_0102) // cbz w2, ...
            writeUInt32(&data, at: base + 0x0C, 0xF900_BE7F) // str xzr, [x19, #0x178]
            writeUInt32(&data, at: base + 0x10, 0xF901_7A7F) // str xzr, [x19, #0x2f0]
            writeUInt32(&data, at: base + 0x14, 0xD503_201F) // adrp placeholder
            writeUInt32(&data, at: base + 0x18, 0xD503_201F) // ldr placeholder
            writeUInt32(&data, at: base + 0x1C, 0xAA13_03E1) // mov x1, x19
            writeUInt32(&data, at: base + 0x20, encodeB(from: base + 0x20, to: remSurf, link: true))
            writeUInt32(&data, at: base + 0x24, 0xB900_127F) // str wzr, [x19, #0x10]
            writeUInt32(&data, at: base + 0x28, 0xD65F_0FFF) // retab
        }
        writeFree(at: surfFree)
        if duplicateFreeSite {
            writeFree(at: surfFree + 0x40)
        }
        writeUInt32(&data, at: remSurf, 0xD65F_03C0)

        // Shared +0xc / fFlags (0x3b8) bump sequence
        writeUInt32(&data, at: flagsSite + 0, 0xB940_0E08)  // ldr w8, [x16, #0xc]
        writeUInt32(&data, at: flagsSite + 4, 0x1100_0508)  // add w8, w8, #1
        writeUInt32(&data, at: flagsSite + 8, 0xB900_0E08)  // str w8, [x16, #0xc]
        writeUInt32(&data, at: flagsSite + 12, 0xB943_BA68) // ldr w8, [x19, #0x3b8]
        writeUInt32(&data, at: flagsSite + 16, 0x321E_0508) // orr w8, w8, #0xc
        writeUInt32(&data, at: flagsSite + 20, 0xB903_BA68) // str w8, [x19, #0x3b8]

        // IOLockAlloc & IOLockFree call sites
        writeUInt32(&data, at: lockSites + 0, encodeB(from: lockSites + 0, to: ioLockAlloc, link: true))
        writeUInt32(&data, at: lockSites + 4, 0xF900_6E60)  // str x0, [x19, #0xd8]
        writeUInt32(&data, at: lockSites + 8, 0xF940_2A60)  // ldr x0, [x19, #0x50]
        writeUInt32(&data, at: lockSites + 12, 0xB400_0040) // cbz x0, +8
        writeUInt32(&data, at: lockSites + 16, encodeB(from: lockSites + 16, to: ioLockFree, link: true))

        return data
    }

    @Test("Synthetic MH_FILESET resolves, disassembles cleanly, applies, and stays bijectively idempotent")
    func syntheticResolveApplyAndIdempotency() throws {
        let raw = Self.buildSyntheticFileset()
        let image = BinaryImage(data: raw)
        let resolver = KernelHybridIOSurfaceTransactionResolver()

        let records = try resolver.resolve(in: image)
        #expect(records.count > 200)
        #expect(Set(records.map(\.offset)).count == records.count)

        let blockARecs = records.filter { $0.id.hasPrefix("kernel.hybrid-iosurface-transaction.shim-a.") }
        let blockBRecs = records.filter { $0.id.hasPrefix("kernel.hybrid-iosurface-transaction.shim-b.") }
        #expect(!blockARecs.isEmpty && UInt64(blockARecs.count) <= KernelHybridIOSurfaceTransactionResolver.maxBlockAWords)
        #expect(!blockBRecs.isEmpty && UInt64(blockBRecs.count) <= KernelHybridIOSurfaceTransactionResolver.maxBlockBWords)
        #expect(records.count == blockARecs.count + blockBRecs.count + 3)

        // Verify every single emitted instruction word in Block A and Block B decodes cleanly via Capstone ARM64.
        let cs = try Disassembler(arch: CS_ARCH_AARCH64, mode: CS_MODE_LITTLE_ENDIAN)
        var blockABytes = Data()
        for r in blockARecs { blockABytes.append(r.replacementBytes) }
        var blockBBytes = Data()
        for r in blockBRecs { blockBBytes.append(r.replacementBytes) }
        let disA = cs.disassemble(code: blockABytes, address: 0xFFFF_FFF0_0700_0000)
        let disB = cs.disassemble(code: blockBBytes, address: 0xFFFF_FFF0_0700_2000)
        #expect(disA.count == blockARecs.count, "Every word in Block A must decode to a valid ARM64 instruction")
        #expect(disB.count == blockBRecs.count, "Every word in Block B must decode to a valid ARM64 instruction")

        // Verify IOSurface::free() starts with lock-free acquire load of gActiveCount before locking.
        let freeEntry = 203
        #expect(disA[freeEntry].mnemonic == "adrp")
        #expect(disA[freeEntry + 1].mnemonic == "add")
        #expect(disA[freeEntry + 2].mnemonic == "ldar")
        #expect(disA[freeEntry + 3].mnemonic == "cbnz")
        #expect(disA[freeEntry + 4].mnemonic == "b")

        // Verify sel[58] checks copyout return (cbz w0, ...), calls mach_port_deallocate,
        // zeroes scalarOut[0] (mov w26, #0), and sets kIOReturnVMError (0xe00002c0).
        let copyoutCheck = disB.enumerated().contains { idx, insn in
            insn.mnemonic == "bl" && idx + 1 < disB.count && disB[idx + 1].mnemonic == "cbz" && disB[idx + 1].operandString.hasPrefix("w0,")
        }
        #expect(copyoutCheck, "sel[58] must check copyout return value w0")
        let setsVMError = disB.enumerated().contains { idx, insn in
            insn.mnemonic == "mov" && insn.operandString == "w23, #0x2c0"
                && idx + 1 < disB.count && disB[idx + 1].mnemonic == "movk" && disB[idx + 1].operandString == "w23, #0xe000, lsl #16"
        }
        #expect(setsVMError, "sel[58] must return kIOReturnVMError (0xe00002c0) on copyout failure")
        let zerosNumWritten = disB.contains { $0.mnemonic == "mov" && $0.operandString == "w26, #0" }
        #expect(zerosNumWritten, "sel[58] must zero scalarOut[0] on copyout failure")

        // Apply + idempotent re-resolve + re-apply.
        let patched = try GuardedPatchApplier.apply(records, to: image).data
        let patchedImage = BinaryImage(data: patched)
        let rerun = try resolver.resolve(in: patchedImage)
        #expect(rerun == records)
        #expect(try GuardedPatchApplier.apply(rerun, to: patchedImage).data == patched)
    }

    @Test("Fails closed on wrong build, bad PAC, dirty/RO DATA gap, small cave, mixed state, and tampered shim")
    func failClosedNegativeGuards() throws {
        let resolver = KernelHybridIOSurfaceTransactionResolver()

        // 1. iOS 27 dispatch count (`mov w4, #0x3c`) rejected.
        #expect(throws: (any Error).self) {
            try resolver.resolve(in: BinaryImage(data: Self.buildSyntheticFileset(dispatchCountWord: 0x5280_0784)))
        }
        // 2. Wrong trap compare (`cmp w2, #0xc`) rejected.
        #expect(throws: (any Error).self) {
            try resolver.resolve(in: BinaryImage(data: Self.buildSyntheticFileset(trapCompareWord: 0x7100_305F)))
        }
        // 3. Unexpected PAC diversity on stock trap table rejected.
        #expect(throws: (any Error).self) {
            try resolver.resolve(in: BinaryImage(data: Self.buildSyntheticFileset(trapAuthDiv: 0x1234)))
        }
        // 4. Non-writable __DATA segment rejected.
        #expect(throws: (any Error).self) {
            try resolver.resolve(in: BinaryImage(data: Self.buildSyntheticFileset(dataInitProt: 1)))
        }
        // 5. Dirty (non-zero) __DATA inter-section gap rejected.
        #expect(throws: (any Error).self) {
            try resolver.resolve(in: BinaryImage(data: Self.buildSyntheticFileset(dirtyDataGap: true)))
        }
        // 6. Duplicate IOSurface::free site rejected.
        #expect(throws: (any Error).self) {
            try resolver.resolve(in: BinaryImage(data: Self.buildSyntheticFileset(duplicateFreeSite: true)))
        }
        // 7. Insufficient __TEXT_EXEC,__text cave rejected.
        #expect(throws: (any Error).self) {
            try resolver.resolve(in: BinaryImage(data: Self.buildSyntheticFileset(breakCave: true)))
        }
        // 7b. Missing mach_port MIG subsystem (mach_port_deallocate) rejected.
        #expect(throws: (any Error).self) {
            try resolver.resolve(in: BinaryImage(data: Self.buildSyntheticFileset(includeMigSubsystem: false)))
        }
        // 7c. Missing task->itk_space PAC auth inside iokit_make_send_right helper rejected.
        #expect(throws: (any Error).self) {
            try resolver.resolve(in: BinaryImage(data: Self.buildSyntheticFileset(includeTaskItkSpacePAC: false)))
        }

        // Mixed / partially patched states & tampered already-applied cave words.
        let clean = BinaryImage(data: Self.buildSyntheticFileset())
        let records = try resolver.resolve(in: clean)
        let patched = try GuardedPatchApplier.apply(records, to: clean).data

        // 8. Revert get-trap-hook while leaving external-method-hook & free-hook patched -> mixed state rejected.
        let trapHook = try #require(records.first { $0.id == "kernel.hybrid-iosurface-transaction.get-trap-hook" })
        var mixedTrap = patched
        mixedTrap.replaceSubrange(Int(trapHook.offset)..<Int(trapHook.offset + 4), with: trapHook.originalBytes)
        #expect(throws: (any Error).self) {
            try resolver.resolve(in: BinaryImage(data: mixedTrap))
        }

        // 9. Revert surface-free-hook -> mixed state rejected.
        let freeHook = try #require(records.first { $0.id == "kernel.hybrid-iosurface-transaction.surface-free-hook" })
        var mixedFree = patched
        mixedFree.replaceSubrange(Int(freeHook.offset)..<Int(freeHook.offset + 4), with: freeHook.originalBytes)
        #expect(throws: (any Error).self) {
            try resolver.resolve(in: BinaryImage(data: mixedFree))
        }

        // 10. Tamper single word in already-applied Block A -> rejected.
        let shimA5 = try #require(records.first { $0.id == "kernel.hybrid-iosurface-transaction.shim-a.5" })
        var corruptA = patched
        Self.writeUInt32(&corruptA, at: shimA5.offset, 0xD503_201F)
        #expect(throws: (any Error).self) {
            try resolver.resolve(in: BinaryImage(data: corruptA))
        }

        // 11. Tamper single word in already-applied Block B -> rejected.
        let shimB5 = try #require(records.first { $0.id == "kernel.hybrid-iosurface-transaction.shim-b.5" })
        var corruptB = patched
        Self.writeUInt32(&corruptB, at: shimB5.offset, 0xD503_201F)
        #expect(throws: (any Error).self) {
            try resolver.resolve(in: BinaryImage(data: corruptB))
        }
    }

    @Test("Exact 22H390 kernelcache resolves cleanly, disassembles 100%, is strictly disjoint from all sibling hybrid resolvers, and rejects 24B156")
    func exact22H390And24B156() throws {
        let kc22Path = "/Users/tretrauit/Documents/code/firmware-research/22H390/22H390__iPhone11,6/kernelcache.release.iPhone11,2_4_6"
        guard FileManager.default.fileExists(atPath: kc22Path) else {
            return
        }
        let image = BinaryImage(data: try Data(contentsOf: URL(fileURLWithPath: kc22Path)))
        let resolver = KernelHybridIOSurfaceTransactionResolver()
        let records = try resolver.resolve(in: image)

        let extRec = try #require(records.first { $0.id == "kernel.hybrid-iosurface-transaction.external-method-hook" })
        let trapRec = try #require(records.first { $0.id == "kernel.hybrid-iosurface-transaction.get-trap-hook" })
        let freeRec = try #require(records.first { $0.id == "kernel.hybrid-iosurface-transaction.surface-free-hook" })
        #expect(extRec.offset == 0x2CF_20CC)
        #expect(trapRec.offset == 0x2CF_20D4)
        #expect(freeRec.offset == 0x2CD_5A70)

        let blockARecs = records.filter { $0.id.hasPrefix("kernel.hybrid-iosurface-transaction.shim-a.") }
        let blockBRecs = records.filter { $0.id.hasPrefix("kernel.hybrid-iosurface-transaction.shim-b.") }
        #expect(records.count == 685) // 299 blockA + 383 blockB + 3 hooks
        #expect(blockARecs.count == 299)
        #expect(blockBRecs.count == 383)
        #expect(UInt64(blockARecs.count) <= KernelHybridIOSurfaceTransactionResolver.maxBlockAWords)
        #expect(UInt64(blockBRecs.count) <= KernelHybridIOSurfaceTransactionResolver.maxBlockBWords)
        #expect(blockARecs.first?.offset == 0xE4_8B98 + KernelHybridIOSurfaceTransactionResolver.headSlackWordsA * 4)
        #expect(blockBRecs.first?.offset == 0xE4_8B98 + KernelHybridIOSurfaceTransactionResolver.headSlackWordsB * 4)

        // Verify every single emitted word in Block A & Block B decodes cleanly via Capstone ARM64,
        // and spot-check exact branch/PAC/data-gap targets on 22H390.
        let cs = try Disassembler(arch: CS_ARCH_AARCH64, mode: CS_MODE_LITTLE_ENDIAN)
        var blockABytes = Data()
        for r in blockARecs { blockABytes.append(r.replacementBytes) }
        var blockBBytes = Data()
        for r in blockBRecs { blockBBytes.append(r.replacementBytes) }
        let disA = cs.disassemble(code: blockABytes, address: 0xFFFF_FFF0_0700_4000 + blockARecs[0].offset)
        let disB = cs.disassemble(code: blockBBytes, address: 0xFFFF_FFF0_0700_4000 + blockBRecs[0].offset)
        #expect(disA.count == blockARecs.count)
        #expect(disB.count == blockBRecs.count)
        // Verify key verified entry/helper opcodes in Block A & Block B:
        #expect(disA[139].mnemonic == "b" && disA[139].operandString == "0xfffffff00858fd58")
        #expect(disA[200].mnemonic == "pacia" && disA[200].operandString == "x16, x17")
        #expect(disA[205].mnemonic == "ldar" && disA[205].operandString == "x9, [x8]")
        #expect(disA[207].mnemonic == "b" && disA[207].operandString == "0xfffffff009cedca8")
        #expect(disA[250].mnemonic == "bti" && disA[250].operandString == "c")
        #expect(disB[0].mnemonic == "bti" && disB[0].operandString == "c")
        #expect(disB[319].mnemonic == "bl" && disB[319].operandString == "0xfffffff007e84660")
        #expect(disB[342].mnemonic == "bti" && disB[342].operandString == "c")

        // Verify strict byte-range disjointness against EVERY sibling hybrid resolver on real 22H390.
        let siblings: [(String, [PatchRecord])] = [
            ("iosurface", try KernelHybridIOSurfaceResolver().resolve(in: image)),
            ("iosurface-shared", try KernelHybridIOSurfaceSharedResolver().resolve(in: image)),
            ("sysctl", try KernelHybridSysctlResolver().resolve(in: image)),
            ("iomfb", try KernelHybridIOMFBResolver().resolve(in: image)),
            ("hidevent", try KernelHybridHIDEventResolver().resolve(in: image)),
            ("iogpu", try KernelHybridIOGPUResolver().resolve(in: image)),
            ("haptics", try KernelHybridHapticsResolver().resolve(in: image)),
            ("privgrant", try KernelHybridPrivGrantResolver().resolve(in: image)),
            ("aks", try KernelHybridAKSPassthroughResolver().resolve(in: image)),
            ("skywalk", try KernelHybridSkywalkSchemaResolver().resolve(in: image)),
            ("skywalk-metadata", try KernelHybridSkywalkMetadataResolver().resolve(in: image)),
            ("skywalk-sysctls", try KernelHybridSkywalkSysctlsResolver().resolve(in: image)),
            ("posixspawn", try KernelHybridPosixSpawnResolver().resolve(in: image)),
            ("corecapture", try KernelHybridCoreCaptureResolver().resolve(in: image)),
            ("batterypack", try KernelHybridBatteryPackResolver().resolve(in: image)),
            ("workloop-flag", try KernelHybridWorkloopFlagResolver().resolve(in: image)),
            ("devmotion", try KernelHybridDevMotionResolver().resolve(in: image)),
        ]
        var allCombined = records
        let ourRanges = records.map { $0.offset..<($0.offset + UInt64($0.originalBytes.count)) }
        for (name, siblingRecords) in siblings {
            for s in siblingRecords {
                let sRange = s.offset..<(s.offset + UInt64(s.originalBytes.count))
                for ours in ourRanges {
                    #expect(!ours.overlaps(sRange), "IOSurfaceTransaction \(ours) overlaps \(name) \(s.id) \(sRange)")
                }
            }
            allCombined.append(contentsOf: siblingRecords)
        }

        // Also verify zero overlap with the live 1339-record boot-kernel.json (which includes ExecSetuid & non-hybrid boot-sep).
        let bootJsonPath = "/Users/tretrauit/Documents/code/firmware-research/work-d331pap-hybrid27/patch-records/boot-kernel.json"
        if FileManager.default.fileExists(atPath: bootJsonPath) {
            let obj = try JSONSerialization.jsonObject(with: try Data(contentsOf: URL(fileURLWithPath: bootJsonPath)))
            let rawList = ((obj as? [String: Any])?["records"] as? [[String: Any]]) ?? (obj as? [[String: Any]]) ?? []
            var occupied = Set<UInt64>()
            for entry in rawList {
                // Skip prior-build records of this resolver; fresh sibling non-overlap is checked above.
                if let id = entry["id"] as? String, id.hasPrefix("kernel.hybrid-iosurface-transaction.") {
                    continue
                }
                let offVal: UInt64
                if let n = entry["offset"] as? UInt64 {
                    offVal = n
                } else if let i = entry["offset"] as? Int {
                    offVal = UInt64(i)
                } else if let s = entry["offset"] as? String {
                    let clean = s.hasPrefix("0x") ? String(s.dropFirst(2)) : s
                    offVal = try #require(UInt64(clean, radix: 16))
                } else {
                    continue
                }
                let byteLen: UInt64 = (entry["replacementHex"] as? String).map { UInt64($0.count / 2) } ?? 4
                for b in offVal..<(offVal + byteLen) { occupied.insert(b) }
            }
            for rec in records {
                for b in rec.offset..<(rec.offset + UInt64(rec.replacementBytes.count)) {
                    #expect(!occupied.contains(b), "Byte overlap with boot-kernel.json at \(String(format: "0x%llx", b)) (\(rec.id))")
                }
            }
        }

        // Combined GuardedPatchApplier application across our resolver + all 16 sibling hybrid resolvers!
        let combinedPatched = try GuardedPatchApplier.apply(allCombined, to: image).data
        let combinedImage = BinaryImage(data: combinedPatched)
        let rerunCombined = try resolver.resolve(in: combinedImage)
        #expect(rerunCombined == records)
        #expect(try GuardedPatchApplier.apply(rerunCombined, to: combinedImage).data == combinedPatched)

        // Confirm 24B156 kernelcache fails closed (already 60/13 native IOSurfaceTransaction).
        let kc24Path = "/Users/tretrauit/Documents/code/firmware-research/24B156/cryptex-sys/extracted/kc24.bin"
        if FileManager.default.fileExists(atPath: kc24Path) {
            let image24 = BinaryImage(data: try Data(contentsOf: URL(fileURLWithPath: kc24Path)))
            #expect(throws: (any Error).self) {
                try resolver.resolve(in: image24)
            }
        }
    }
}
