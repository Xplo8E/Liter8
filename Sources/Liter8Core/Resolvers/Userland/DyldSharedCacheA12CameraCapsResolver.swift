import CryptoKit
import Foundation

/// Restores authentic A12 iPhone camera capability tables (`D321-D331-D331p`
/// and `N84-N841`) inside `24B156` (iOS 27.2.1) `dyld_shared_cache_arm64e`:
/// - `.25.dylddata` (`dsc-a12-camera-caps-data`): places relocated 43-entry
///   capability tables, model strings, `"iOS 12.0"` release string, and
///   `22H390`-measured `0x228`-byte structs into verified zero tails right
///   before `page_starts[tailPage]` in `AVFCapture` and `CMCapture`'s
///   `__DATA_CONST` mappings, chaining every added pointer cleanly through
///   `dyld_cache_slide_info5` (`next * 8` in bits `[62:52]`) and updating
///   `CS_CodeDirectory` SHA-256 page slots.
/// - `.11` (`dsc-a12-camera-caps-avf`): retargets `AVFCapture`'s unique
///   41-entry capability table loader (`adrp x19; add x19; mov w28, #0x29`)
///   to the relocated 43-entry table (`#0x2b`) and updates `.11`'s page hash.
/// - `.13` (`dsc-a12-camera-caps-cm`): retargets `CMCapture`'s unique
///   41-entry capability table loader (`adrp x19; add x19; mov w28, #0x29`)
///   to the relocated 43-entry table (`#0x2b`) and updates `.13`'s page hash.
///
/// Root cause (measured on `24B156` + `22H390` `iPhone11,6` / `d331pap`):
/// - `24B156` dropped all A12 models (`D321`, `D331`, `D331p`, `N841`) from
///   the identical 41-entry static tables in both `AVFCapture` (`AVGQ*`, 177
///   keys) and `CMCapture` (`CMGQ*`, 138 keys). When
///   `FigCaptureGetModelSpecificName()` returns `"D331p"`, both loops exit
///   early and leave the entire capability dictionary empty — disabling dual
///   rear camera switching (`1x`/`2x`), zoom, live filters, Portrait, HDR,
///   Flash, Burst, and HEVC capability flags.
/// - `DYLD_INTERPOSE` cannot fix `AVFCapture` alone because `AVFCapture`
///   makes 95 direct intra-image `bl` calls to `_AVGestaltGet*Answer*` (84 to
///   `GetBool`), and third-party apps are excluded from `l8hybrid27.dylib`
///   under RootHide `whitelistMode=true`.
/// - `D321-D331-D331p` and `N84-N841` are never aliased to `D421-D431`
///   (which advertises Ultra Wide hardware absent on A12). Every field override
///   below was measured field-by-field from `22H390` `AVFCapture` against
///   `24B156`'s `N104` layout (all 141/141 shared scalar keys match verbatim
///   on both `N104` and `D431`, with 0 uncovered non-zero bytes in `0..<0x220`).
public struct DyldSharedCacheA12CameraCapsResolver: Sendable {
    public static let dataPlanName = "dsc-a12-camera-caps-data"
    public static let avfPlanName = "dsc-a12-camera-caps-avf"
    public static let cmPlanName = "dsc-a12-camera-caps-cm"
    public static let dataSubcacheFilename = "dyld_shared_cache_arm64e.25.dylddata"

    private static let component = "dyld_shared_cache"
    private static let avfInstallName = "/System/Library/PrivateFrameworks/AVFCapture.framework/AVFCapture"
    private static let cmInstallName = "/System/Library/PrivateFrameworks/CMCapture.framework/CMCapture"

    public enum Target: String, Sendable {
        case data
        case avf
        case cm
    }

    public struct RelocatedTable: Sendable, Equatable {
        public let target: Target
        public let originalTableVA: UInt64
        public let originalTableFileOffset: UInt64
        public let newTableVA: UInt64
        public let newTableFileOffset: UInt64
        public let originalEntryCount: UInt32
        public let newEntryCount: UInt32
        public let tailPageIndex: Int
        public let originalPageStart: UInt16
        public let cavePageOffset: UInt16
        public let firstEntries: [(nameVA: UInt64, structVA: UInt64)]

        public static func == (lhs: RelocatedTable, rhs: RelocatedTable) -> Bool {
            lhs.target == rhs.target
                && lhs.originalTableVA == rhs.originalTableVA
                && lhs.originalTableFileOffset == rhs.originalTableFileOffset
                && lhs.newTableVA == rhs.newTableVA
                && lhs.newTableFileOffset == rhs.newTableFileOffset
                && lhs.originalEntryCount == rhs.originalEntryCount
                && lhs.newEntryCount == rhs.newEntryCount
                && lhs.tailPageIndex == rhs.tailPageIndex
                && lhs.originalPageStart == rhs.originalPageStart
                && lhs.cavePageOffset == rhs.cavePageOffset
                && lhs.firstEntries.count == rhs.firstEntries.count
                && zip(lhs.firstEntries, rhs.firstEntries).allSatisfy {
                    $0.0.nameVA == $0.1.nameVA && $0.0.structVA == $0.1.structVA
                }
        }
    }

    struct FieldOverride: Sendable {
        let name: String
        let offset: Int
        let expectedN104: [UInt8]
        let value: [UInt8]
    }

    private static let originalEntryCount: UInt32 = 41
    private static let addedEntryCount: UInt32 = 2
    private static let newEntryCount: UInt32 = originalEntryCount + addedEntryCount
    private static let tableEntrySize = 16
    private static let structSize = 0x228
    private static let structScalarSize = 0x220
    private static let firstVersionPtrOffset = 0x220

    // Relocated cave layout (all 8-byte aligned, total 0x730 bytes):
    //   +0x000..+0x2B0: 43 table entries ({namePtr, structPtr}, 43 * 16 = 0x2B0)
    //   +0x2B0..+0x2C0: "D321-D331-D331p\0" (16 B)
    //   +0x2C0..+0x2D0: "N84-N841\0" (padded to 16 B)
    //   +0x2D0..+0x2E0: "iOS 12.0\0" (padded to 16 B)
    //   +0x2E0..+0x508: D321-D331-D331p capability struct (0x228 B; +0x220 -> "iOS 12.0")
    //   +0x508..+0x730: N84-N841 capability struct (0x228 B; +0x220 -> "iOS 12.0")
    private static let caveTableOffset = 0x000
    private static let caveD331StringOffset = 0x2B0
    private static let caveN841StringOffset = 0x2C0
    private static let caveVersionStringOffset = 0x2D0
    private static let caveD331StructOffset = 0x2E0
    private static let caveN841StructOffset = 0x508
    private static let caveTotalSize = 0x730
    private static let maxTailPageSearch = 32

    private static let d331ModelString = "D321-D331-D331p"
    private static let n841ModelString = "N84-N841"
    private static let firstSupportedVersionString = "iOS 12.0"

    // dyld_cache_slide_info5 header & pointer5 bitfield:
    //   bits [33: 0]: runtimeOffset (added to valueAdd = 0x180000000)
    //   bits [41:34]: high8 (must be 0 for plain DATA_CONST pointers)
    //   bits [51:42]: unused (must be 0)
    //   bits [62:52]: next (11 bits, stride 8 bytes)
    //   bit  [63]   : auth (0 for plain rebase pointers)
    private static let slideInfo5Version: UInt32 = 5
    private static let slideInfo5PageSize: UInt32 = 0x4000
    private static let slidePointer5RuntimeOffsetMask: UInt64 = 0x0000_0003_FFFF_FFFF
    private static let slidePointer5MidMask: UInt64 = 0x000F_FFFC_0000_0000
    private static let slidePointer5NextShift: UInt64 = 52
    private static let slidePointer5MaxNext: UInt64 = 0x7FF
    private static let slidePointer5AuthBit: UInt64 = 0x8000_0000_0000_0000

    private static let headerMappingWithSlideOffset = 0x138
    private static let headerMappingWithSlideCount = 0x13C
    private static let mappingWithSlideEntrySize: UInt64 = 56
    private static let maxMappingWithSlideCount: UInt32 = 4096

    // Authentic 22H390 D321-D331-D331p field deltas on top of 24B156 N104[0..<0x220].
    // Verified byte-for-byte against 22H390 AVFCapture table entries D321 (0x1e79cded0)
    // and D331-D331p (0x1e79ce060), which are identical.
    static let d331Overrides: [FieldOverride] = [
        FieldOverride(name: "AVGQBravoCameraVideoCapture4kMaxFPS", offset: 0x0E8, expectedN104: [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F], value: [0x1E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
        FieldOverride(name: "AVGQCaptureSessionMaxMultiCamRGBStreamsSupported", offset: 0x110, expectedN104: [0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], value: [0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
        FieldOverride(name: "AVGQDeviceSupportsAudioZoom", offset: 0x00A, expectedN104: [0x01], value: [0x00]),
        FieldOverride(name: "AVGQDeviceSupportsBravoCamera", offset: 0x00D, expectedN104: [0x00], value: [0x01]),
        FieldOverride(name: "AVGQDeviceSupportsBravoPortrait", offset: 0x00E, expectedN104: [0x00], value: [0x01]),
        FieldOverride(name: "AVGQDeviceSupportsCameraDeferredProcessing", offset: 0x010, expectedN104: [0x01], value: [0x00]),
        FieldOverride(name: "AVGQDeviceSupportsDeferredPortraitRendering", offset: 0x017, expectedN104: [0x01], value: [0x00]),
        FieldOverride(name: "AVGQDeviceSupportsExposureBiasWithoutExposureLock", offset: 0x019, expectedN104: [0x01], value: [0x00]),
        FieldOverride(name: "AVGQDeviceSupportsFrontFacingCameraZoomToggle", offset: 0x022, expectedN104: [0x01], value: [0x00]),
        FieldOverride(name: "AVGQDeviceSupportsHDREV0Capture", offset: 0x025, expectedN104: [0x00], value: [0x01]),
        FieldOverride(name: "AVGQDeviceSupportsLivePhotoAuto", offset: 0x029, expectedN104: [0x01], value: [0x00]),
        FieldOverride(name: "AVGQDeviceSupportsSpatialOverCapture", offset: 0x03E, expectedN104: [0x01], value: [0x00]),
        FieldOverride(name: "AVGQDeviceSupportsWideBravoCamera", offset: 0x04A, expectedN104: [0x01], value: [0x00]),
        FieldOverride(name: "AVGQDeviceSupportsWideBravoPortrait", offset: 0x04B, expectedN104: [0x01], value: [0x00]),
        FieldOverride(name: "AVGQFrontFacingCameraHFRCapability", offset: 0x055, expectedN104: [0x01], value: [0x00]),
        FieldOverride(name: "AVGQFrontFacingCameraHFRVideoCapture1080pMaxFPS", offset: 0x130, expectedN104: [0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], value: [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F]),
        FieldOverride(name: "AVGQFrontFacingCameraHFRVideoCapture720pMaxFPS", offset: 0x138, expectedN104: [0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], value: [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F]),
        FieldOverride(name: "AVGQFrontFacingCameraMaxPhotoZoomFactor", offset: 0x08C, expectedN104: [0x29, 0x21, 0xA7, 0x3F], value: [0x00, 0x00, 0xC0, 0x7F]),
        FieldOverride(name: "AVGQFrontFacingCameraVideoCapture4kMaxFPS", offset: 0x158, expectedN104: [0x3C, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], value: [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F]),
        FieldOverride(name: "AVGQRearFacingCameraSuperWideCameraCapability", offset: 0x077, expectedN104: [0x01], value: [0x00]),
        FieldOverride(name: "AVGQRearFacingLowLightCameraCapability", offset: 0x081, expectedN104: [0x01], value: [0x00]),
        FieldOverride(name: "AVGQRearFacingSuperWideCameraFocalLengthIn35mm", offset: 0x1B8, expectedN104: [0x0D, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], value: [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F]),
        FieldOverride(name: "AVGQRearFacingTeleCameraFocalLengthIn35mm", offset: 0x1C0, expectedN104: [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F], value: [0x34, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
        FieldOverride(name: "AVGQRearFacingTelephotoCameraCapability", offset: 0x082, expectedN104: [0x00], value: [0x01]),
        FieldOverride(name: "AVGQSuperWideCameraToWideCameraRelativeZoomFactor", offset: 0x0C8, expectedN104: [0x00, 0x00, 0x00, 0x40], value: [0x00, 0x00, 0xC0, 0x7F]),
        FieldOverride(name: "AVGQWideBravoCameraVideoCapture4kMaxFPS", offset: 0x218, expectedN104: [0x1E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], value: [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F]),
        FieldOverride(name: "AVGQWideCameraToTelephotoCameraRelativeZoomFactor", offset: 0x0D4, expectedN104: [0x00, 0x00, 0xC0, 0x7F], value: [0x00, 0x00, 0x00, 0x40]),
    ]

    // Authentic 22H390 N84-N841 field deltas on top of 24B156 N104[0..<0x220].
    // Verified byte-for-byte against 22H390 AVFCapture table entry N84-N841 (0x1e79cdd40).
    static let n841Overrides: [FieldOverride] = [
        FieldOverride(name: "AVGQAggregateDevicePhotoZoomFactor", offset: 0x0D8, expectedN104: [0xE8, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], value: [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F]),
        FieldOverride(name: "AVGQAggregateDeviceVideoZoomFactor", offset: 0x0E0, expectedN104: [0x58, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], value: [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F]),
        FieldOverride(name: "AVGQCaptureSessionMaxMultiCamRGBStreamsSupported", offset: 0x110, expectedN104: [0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], value: [0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
        FieldOverride(name: "AVGQDeviceHasAggregateCamera", offset: 0x006, expectedN104: [0x01], value: [0x00]),
        FieldOverride(name: "AVGQDeviceSupportsAudioZoom", offset: 0x00A, expectedN104: [0x01], value: [0x00]),
        FieldOverride(name: "AVGQDeviceSupportsCameraDeferredProcessing", offset: 0x010, expectedN104: [0x01], value: [0x00]),
        FieldOverride(name: "AVGQDeviceSupportsDeferredPortraitRendering", offset: 0x017, expectedN104: [0x01], value: [0x00]),
        FieldOverride(name: "AVGQDeviceSupportsExposureBiasWithoutExposureLock", offset: 0x019, expectedN104: [0x01], value: [0x00]),
        FieldOverride(name: "AVGQDeviceSupportsFrontFacingCameraZoomToggle", offset: 0x022, expectedN104: [0x01], value: [0x00]),
        FieldOverride(name: "AVGQDeviceSupportsHDREV0Capture", offset: 0x025, expectedN104: [0x00], value: [0x01]),
        FieldOverride(name: "AVGQDeviceSupportsLivePhotoAuto", offset: 0x029, expectedN104: [0x01], value: [0x00]),
        FieldOverride(name: "AVGQDeviceSupportsSingleCameraPortrait", offset: 0x03A, expectedN104: [0x00], value: [0x01]),
        FieldOverride(name: "AVGQDeviceSupportsSpatialOverCapture", offset: 0x03E, expectedN104: [0x01], value: [0x00]),
        FieldOverride(name: "AVGQDeviceSupportsWideBravoCamera", offset: 0x04A, expectedN104: [0x01], value: [0x00]),
        FieldOverride(name: "AVGQDeviceSupportsWideBravoPortrait", offset: 0x04B, expectedN104: [0x01], value: [0x00]),
        FieldOverride(name: "AVGQFrontFacingCameraHFRCapability", offset: 0x055, expectedN104: [0x01], value: [0x00]),
        FieldOverride(name: "AVGQFrontFacingCameraHFRVideoCapture1080pMaxFPS", offset: 0x130, expectedN104: [0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], value: [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F]),
        FieldOverride(name: "AVGQFrontFacingCameraHFRVideoCapture720pMaxFPS", offset: 0x138, expectedN104: [0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], value: [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F]),
        FieldOverride(name: "AVGQFrontFacingCameraMaxPhotoZoomFactor", offset: 0x08C, expectedN104: [0x29, 0x21, 0xA7, 0x3F], value: [0x00, 0x00, 0xC0, 0x7F]),
        FieldOverride(name: "AVGQFrontFacingCameraVideoCapture4kMaxFPS", offset: 0x158, expectedN104: [0x3C, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], value: [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F]),
        FieldOverride(name: "AVGQRearFacingCameraStageLightPortraitCaptureCapability", offset: 0x076, expectedN104: [0x01], value: [0x00]),
        FieldOverride(name: "AVGQRearFacingCameraSuperWideCameraCapability", offset: 0x077, expectedN104: [0x01], value: [0x00]),
        FieldOverride(name: "AVGQRearFacingLowLightCameraCapability", offset: 0x081, expectedN104: [0x01], value: [0x00]),
        FieldOverride(name: "AVGQRearFacingSuperWideCameraFocalLengthIn35mm", offset: 0x1B8, expectedN104: [0x0D, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], value: [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F]),
        FieldOverride(name: "AVGQSuperWideCameraToWideCameraRelativeZoomFactor", offset: 0x0C8, expectedN104: [0x00, 0x00, 0x00, 0x40], value: [0x00, 0x00, 0xC0, 0x7F]),
        FieldOverride(name: "AVGQWideBravoCameraVideoCapture4kMaxFPS", offset: 0x218, expectedN104: [0x1E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], value: [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F]),
    ]

    // Corroborating D421-D431 fields at entry[1] to distinguish the capability table
    // from any accidental run of 41 plain pointers inside .25.dylddata.
    private static let d421D431Corroborations: [(offset: Int, expected: [UInt8])] = [
        (0x000, [0x01]),                                                 // CameraCapability
        (0x00D, [0x01]),                                                 // DeviceSupportsBravoCamera
        (0x00E, [0x01]),                                                 // DeviceSupportsBravoPortrait
        (0x04A, [0x01]),                                                 // DeviceSupportsWideBravoCamera
        (0x077, [0x01]),                                                 // RearFacingCameraSuperWideCameraCapability
        (0x082, [0x01]),                                                 // RearFacingTelephotoCameraCapability
        (0x0C8, [0x00, 0x00, 0x00, 0x40]),                               // SuperWideToWideRelativeZoomFactor = 2.0
        (0x0D4, [0x00, 0x00, 0x00, 0x40]),                               // WideToTelephotoRelativeZoomFactor = 2.0
        (0x0D8, [0xD0, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),       // AggregateDevicePhotoZoomFactor = 2000
        (0x0E0, [0xB0, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),       // AggregateDeviceVideoZoomFactor = 1200
    ]

    // ARM64 loop-header instruction encodings shared by AVFCapture (0x1ae114e94)
    // and CMCapture (0x1b0dda574):
    //   +0x00: adrp x19, <tablePage>        (mask 0x9f00_001f == 0x9000_0013)
    //   +0x04: add  x19, x19, #<tableOff>   (mask 0xffc0_03ff == 0x9100_0273)
    //   +0x08: mov  w28, #41 or #43         (0x5280_053c or 0x5280_057c)
    //   +0x0c: adrp x25, <nsstringPage>     (mask 0x9f00_001f == 0x9000_0019)
    //   +0x10: mov  x27, x19                (0xaa13_03fb)
    //   +0x14: adrp x24, <dashPage>         (mask 0x9f00_001f == 0x9000_0018)
    //   +0x18: add  x24, x24, #<dashOff>    (mask 0xffc0_03ff == 0x9100_0318)
    //   +0x1c: lsl  x8, x26, #4             (0xd37c_ef48)
    //   +0x20: ldr  x0, [x25, #<off>]       (mask 0xffc0_03ff == 0xf940_0320)
    //   +0x24: ldr  x2, [x19, x8]           (0xf868_6a62)
    //   +0x28: bl   stringWithUTF8String:   (mask 0xfc00_0000 == 0x9400_0000)
    //   +0x2c: mov  x2, x24                 (0xaa18_03e2)
    //   +0x30: bl   componentsSeparatedBy:  (mask 0xfc00_0000 == 0x9400_0000)
    //   +0x34: mov  x2, x23                 (0xaa17_03e2)
    //   +0x38: bl   containsObject:         (mask 0xfc00_0000 == 0x9400_0000)
    //   +0x3c: cbnz w0, +0x18               (0x3500_00c0)
    //   +0x40: add  x26, x26, #1            (0x9100_075a)
    //   +0x44: add  x27, x27, #0x10         (0x9100_437b)
    //   +0x48: subs x28, x28, #1            (0xf100_079c)
    //   +0x4c: b.eq <notFound>              (mask 0xff00_001f == 0x5400_0000)
    //   +0x50: b    -0x34                   (0x17ff_fff3)
    //   +0x54: ldr  xR, [x27, #8]           (mask 0xffff_ffe0 == 0xf940_0760)
    //   +0x58: cbz  xR, <notFound>          (mask 0xff00_0000 == 0xb400_0000)
    private static let adrpX19Mask: UInt32 = 0x9F00_001F
    private static let adrpX19Value: UInt32 = 0x9000_0013
    private static let addX19X19Mask: UInt32 = 0xFFC0_03FF
    private static let addX19X19Value: UInt32 = 0x9100_0273
    private static let movW28FortyOne: UInt32 = 0x5280_053C
    private static let movW28FortyThree: UInt32 = 0x5280_057C
    private static let adrpX25Mask: UInt32 = 0x9F00_001F
    private static let adrpX25Value: UInt32 = 0x9000_0019
    private static let movX27X19: UInt32 = 0xAA13_03FB
    private static let adrpX24Mask: UInt32 = 0x9F00_001F
    private static let adrpX24Value: UInt32 = 0x9000_0018
    private static let addX24X24Mask: UInt32 = 0xFFC0_03FF
    private static let addX24X24Value: UInt32 = 0x9100_0318
    private static let lslX8X26Four: UInt32 = 0xD37C_EF48
    private static let ldrX0X25Mask: UInt32 = 0xFFC0_03FF
    private static let ldrX0X25Value: UInt32 = 0xF940_0320
    private static let ldrX2X19X8: UInt32 = 0xF868_6A62
    private static let blMask: UInt32 = 0xFC00_0000
    private static let blValue: UInt32 = 0x9400_0000
    private static let movX2X24: UInt32 = 0xAA18_03E2
    private static let movX2X23: UInt32 = 0xAA17_03E2
    private static let cbnzW0Plus0x18: UInt32 = 0x3500_00C0
    private static let addX26One: UInt32 = 0x9100_075A
    private static let addX27Sixteen: UInt32 = 0x9100_437B
    private static let subsX28One: UInt32 = 0xF100_079C
    private static let bEqMask: UInt32 = 0xFF00_001F
    private static let bEqValue: UInt32 = 0x5400_0000
    private static let bMinus0x34: UInt32 = 0x17FF_FFF3
    private static let ldrXRX27EightMask: UInt32 = 0xFFFF_FFE0
    private static let ldrXRX27EightValue: UInt32 = 0xF940_0760
    private static let cbzMask: UInt32 = 0xFF00_0000
    private static let cbzValue: UInt32 = 0xB400_0000

    public init() {}

    // MARK: - Public API

    /// Resolves `.25.dylddata` patch records and returns the exact relocation
    /// metadata discovered for both `AVFCapture` (`.11`) and `CMCapture` (`.13`).
    public func resolveData(
        in dataImage: BinaryImage
    ) throws -> (records: [PatchRecord], relocations: [RelocatedTable]) {
        let layout = try DyldSharedCacheLayout(image: dataImage)
        let codeLimit = layout.codeDirectory.codeLimit
        let slideMappings = try parseSlideInfo5Mappings(in: dataImage, codeLimit: codeLimit)

        var tables: [(table: DiscoveredTable, mapping: SlideInfo5Mapping)] = []
        for mapping in slideMappings {
            let discovered = try discoverCapabilityTables(in: dataImage, mapping: mapping)
            for t in discovered {
                tables.append((table: t, mapping: mapping))
            }
        }
        tables.sort { $0.table.tableVA < $1.table.tableVA }
        guard tables.count == 2 else {
            if tables.isEmpty {
                throw PatchfinderError.missingAnchor("AVFCapture/CMCapture 41-entry camera capability tables in .25.dylddata")
            }
            throw PatchfinderError.ambiguousAnchor(
                "AVFCapture/CMCapture 41-entry camera capability tables in .25.dylddata (expected 2)",
                count: tables.count
            )
        }

        let orderedTargets: [Target] = [.avf, .cm]
        var dataRecords: [PatchRecord] = []
        var relocations: [RelocatedTable] = []
        var appliedStates: [Bool] = []

        for (idx, (target, entry)) in zip(orderedTargets, tables).enumerated() {
            let nextTablePage = (idx + 1 < tables.count) ? tables[idx + 1].table.tablePageIndex : nil
            let resolved = try resolveTableRelocation(
                target: target,
                table: entry.table,
                upperBoundPage: nextTablePage,
                in: dataImage,
                mapping: entry.mapping
            )
            dataRecords.append(contentsOf: resolved.records)
            relocations.append(resolved.relocation)
            appliedStates.append(resolved.isAlreadyApplied)
        }

        guard let isAlreadyApplied = appliedStates.first,
              appliedStates.allSatisfy({ $0 == isAlreadyApplied })
        else {
            throw PatchfinderError.invalidFixture(
                "mixed patched and unpatched state between AVFCapture and CMCapture camera capability tables"
            )
        }

        let sortedData = dataRecords.sorted { $0.offset < $1.offset }
        try validateNonOverlapping(sortedData, codeLimit: codeLimit)
        let csRecords = try buildCodeSignatureRecords(
            for: sortedData,
            in: dataImage,
            codeDirectory: layout.codeDirectory,
            isAlreadyApplied: isAlreadyApplied
        )
        return (records: sortedData + csRecords, relocations: relocations)
    }

    /// Resolves `.11` (`AVFCapture`) or `.13` (`CMCapture`) using sibling
    /// `dyld_shared_cache_arm64e.25.dylddata` next to `codeURL`.
    public static func resolveCode(
        in codeImage: BinaryImage,
        siblingOf codeURL: URL,
        target: Target
    ) throws -> [PatchRecord] {
        guard target == .avf || target == .cm else {
            throw PatchfinderError.invalidFixture("resolveCode requires .avf or .cm target")
        }
        let siblingURL = codeURL.deletingLastPathComponent()
            .appendingPathComponent(dataSubcacheFilename)
        let resourceValues = try siblingURL.resourceValues(forKeys: [.isSymbolicLinkKey, .isRegularFileKey])
        guard resourceValues.isSymbolicLink != true, resourceValues.isRegularFile == true else {
            throw PatchfinderError.missingAnchor("regular non-symlink sibling \(dataSubcacheFilename)")
        }
        let dataImage = try BinaryImage(contentsOf: siblingURL)
        return try DyldSharedCacheA12CameraCapsResolver().resolveCode(
            in: codeImage,
            dataImage: dataImage,
            target: target
        )
    }

    /// Resolves `.11` (`AVFCapture`) or `.13` (`CMCapture`) using relocation
    /// metadata semantically derived from `dataImage` (`.25.dylddata`).
    public func resolveCode(
        in codeImage: BinaryImage,
        dataImage: BinaryImage,
        target: Target
    ) throws -> [PatchRecord] {
        guard target == .avf || target == .cm else {
            throw PatchfinderError.invalidFixture("resolveCode requires .avf or .cm target")
        }
        let (_, relocations) = try resolveData(in: dataImage)
        guard let reloc = relocations.first(where: { $0.target == target }) else {
            throw PatchfinderError.missingAnchor("relocation metadata for \(target.rawValue)")
        }

        let layout = try DyldSharedCacheLayout(image: codeImage)
        let codeLimit = layout.codeDirectory.codeLimit
        let installName = (target == .avf) ? Self.avfInstallName : Self.cmInstallName
        let dylib = try layout.dylib(named: installName)

        try verifyExpectedModelStrings(reloc: reloc, in: codeImage, layout: layout)

        guard let textSec = dylib.section(segment: "__TEXT", named: "__text"),
              let textRange = textSec.fileRange,
              textRange.upperBound <= codeLimit,
              textRange.upperBound - textRange.lowerBound >= 0x5C,
              textRange.lowerBound.isMultiple(of: 4)
        else {
            throw PatchfinderError.missingAnchor("\(installName) __TEXT,__text")
        }

        let resolved = try findAndBuildCodeRecord(
            target: target,
            installName: installName,
            reloc: reloc,
            textVirtualAddress: textSec.virtualAddress,
            textRange: textRange,
            in: codeImage
        )

        let codeRecords = [resolved.record]
        try validateNonOverlapping(codeRecords, codeLimit: codeLimit)
        let csRecords = try buildCodeSignatureRecords(
            for: codeRecords,
            in: codeImage,
            codeDirectory: layout.codeDirectory,
            isAlreadyApplied: resolved.isAlreadyApplied
        )
        return codeRecords + csRecords
    }

    // MARK: - Slide Info v5 Parsing

    private struct SlideInfo5Mapping {
        let virtualAddress: UInt64
        let size: UInt64
        let fileOffset: UInt64
        let slideInfoFileOffset: UInt64
        let pageSize: UInt64
        let pageStartsFileOffset: UInt64
        let pageStartsCount: Int
        let valueAdd: UInt64
        let pageStarts: [UInt16]

        func fileOffset(forVirtualAddress va: UInt64, byteLength: UInt64) -> UInt64? {
            guard va >= virtualAddress else { return nil }
            let delta = va - virtualAddress
            guard delta < size, byteLength <= size - delta else { return nil }
            return fileOffset + delta
        }

        func virtualAddress(forFileOffset fo: UInt64) -> UInt64? {
            guard fo >= fileOffset, fo < fileOffset + size else { return nil }
            return virtualAddress + (fo - fileOffset)
        }
    }

    private func parseSlideInfo5Mappings(
        in image: BinaryImage,
        codeLimit: UInt64
    ) throws -> [SlideInfo5Mapping] {
        let mapOff = UInt64(try image.readUInt32(at: UInt64(Self.headerMappingWithSlideOffset)))
        let mapCount = try image.readUInt32(at: UInt64(Self.headerMappingWithSlideCount))
        guard mapCount > 0, mapCount <= Self.maxMappingWithSlideCount else {
            throw PatchfinderError.invalidFixture("invalid mappingWithSlideCount \(mapCount)")
        }
        let tableBytes = UInt64(mapCount) * Self.mappingWithSlideEntrySize
        guard mapOff <= codeLimit, tableBytes <= codeLimit - mapOff else {
            throw PatchfinderError.invalidFixture("mappingWithSlide table exceeds signed bounds")
        }

        var candidates: [SlideInfo5Mapping] = []
        for idx in 0..<Int(mapCount) {
            let entry = mapOff + UInt64(idx) * Self.mappingWithSlideEntrySize
            let va = try image.readUInt64(at: entry)
            let size = try image.readUInt64(at: entry + 8)
            let fileOff = try image.readUInt64(at: entry + 16)
            let slideOff = try image.readUInt64(at: entry + 24)
            let slideSize = try image.readUInt64(at: entry + 32)
            let flags = try image.readUInt64(at: entry + 40)

            // Look for RW/DATA_CONST mapping carrying slide info v5 (`flags & 0x4` or non-empty slide info).
            guard slideSize >= 24,
                  slideOff <= codeLimit,
                  slideSize <= codeLimit - slideOff,
                  fileOff <= codeLimit,
                  size <= codeLimit - fileOff,
                  (flags & 0x4) != 0
            else {
                continue
            }

            let version = try image.readUInt32(at: slideOff)
            let pageSize = try image.readUInt32(at: slideOff + 4)
            let pageStartsCount = try image.readUInt32(at: slideOff + 8)
            let pad = try image.readUInt32(at: slideOff + 12)
            let valueAdd = try image.readUInt64(at: slideOff + 16)

            guard version == Self.slideInfo5Version,
                  pageSize == Self.slideInfo5PageSize,
                  pad == 0,
                  pageStartsCount > 0,
                  UInt64(pageStartsCount) * UInt64(pageSize) <= size
            else {
                continue
            }

            let startsOff = slideOff + 24
            let startsBytes = UInt64(pageStartsCount) * 2
            guard startsBytes <= slideSize - 24 else {
                throw PatchfinderError.invalidFixture("slide_info5 page_starts exceeds slideInfoSize")
            }

            var starts: [UInt16] = []
            starts.reserveCapacity(Int(pageStartsCount))
            for pg in 0..<Int(pageStartsCount) {
                let raw = try image.bytes(at: startsOff + UInt64(pg) * 2, count: 2)
                starts.append(UInt16(raw[0]) | (UInt16(raw[1]) << 8))
            }

            candidates.append(
                SlideInfo5Mapping(
                    virtualAddress: va,
                    size: size,
                    fileOffset: fileOff,
                    slideInfoFileOffset: slideOff,
                    pageSize: UInt64(pageSize),
                    pageStartsFileOffset: startsOff,
                    pageStartsCount: Int(pageStartsCount),
                    valueAdd: valueAdd,
                    pageStarts: starts
                )
            )
        }

        guard !candidates.isEmpty else {
            throw PatchfinderError.missingAnchor("DATA_CONST dyld_cache_slide_info5 mapping")
        }
        return candidates
    }

    // MARK: - Table Discovery in .25.dylddata

    private struct DiscoveredTable {
        let tableVA: UInt64
        let tableFileOffset: UInt64
        let tablePageIndex: Int
        let rawEntries: [UInt64]
        let decodedEntries: [(nameVA: UInt64, structVA: UInt64)]
        let maxStructEndVA: UInt64
    }

    private func discoverCapabilityTables(
        in image: BinaryImage,
        mapping: SlideInfo5Mapping
    ) throws -> [DiscoveredTable] {
        let totalWords = Int(Self.originalEntryCount) * 2
        let tableBytes = totalWords * 8
        var found: [DiscoveredTable] = []

        for pg in 0..<mapping.pageStartsCount {
            let pageStart = mapping.pageStarts[pg]
            guard pageStart < UInt16(mapping.pageSize), pageStart.isMultiple(of: 8) else {
                continue
            }
            let pageFO = mapping.fileOffset + UInt64(pg) * mapping.pageSize
            let pageBytes = try image.bytes(at: pageFO, count: Int(mapping.pageSize))

            var cursor = Int(pageStart)
            while cursor + 8 <= pageBytes.count {
                let firstWord = readUInt64LE(from: pageBytes, at: cursor)
                if cursor + tableBytes <= pageBytes.count,
                   let match = try tryMatchTable(
                       in: image,
                       mapping: mapping,
                       pageBytes: pageBytes,
                       pageIndex: pg,
                       startInPage: cursor
                   )
                {
                    found.append(match)
                    let lastWord = readUInt64LE(from: pageBytes, at: cursor + tableBytes - 8)
                    let lastNext = (lastWord >> Self.slidePointer5NextShift) & Self.slidePointer5MaxNext
                    if lastNext == 0 { break }
                    cursor += (tableBytes - 8) + Int(lastNext * 8)
                    continue
                }
                let next = (firstWord >> Self.slidePointer5NextShift) & Self.slidePointer5MaxNext
                if next == 0 { break }
                cursor += Int(next * 8)
            }
        }

        return found.sorted { $0.tableVA < $1.tableVA }
    }

    private func tryMatchTable(
        in image: BinaryImage,
        mapping: SlideInfo5Mapping,
        pageBytes: Data,
        pageIndex: Int,
        startInPage: Int
    ) throws -> DiscoveredTable? {
        let totalWords = Int(Self.originalEntryCount) * 2
        var rawWords: [UInt64] = []
        rawWords.reserveCapacity(totalWords)

        for i in 0..<totalWords {
            let q = readUInt64LE(from: pageBytes, at: startInPage + i * 8)
            // Every table pointer must be non-auth plain slide_pointer5 with mid bits zero.
            guard (q & Self.slidePointer5AuthBit) == 0,
                  (q & Self.slidePointer5MidMask) == 0
            else {
                return nil
            }
            if i < totalWords - 1 {
                let next = (q >> Self.slidePointer5NextShift) & Self.slidePointer5MaxNext
                guard next == 1 else { return nil }
            }
            rawWords.append(q)
        }

        // Decode entries and require name pointers outside mapping (< mapping.virtualAddress)
        // and struct pointers inside mapping with full 0x228-byte bounds.
        var decoded: [(nameVA: UInt64, structVA: UInt64)] = []
        decoded.reserveCapacity(Int(Self.originalEntryCount))
        var maxStructEndVA: UInt64 = 0

        for entryIdx in 0..<Int(Self.originalEntryCount) {
            let nameRO = rawWords[entryIdx * 2] & Self.slidePointer5RuntimeOffsetMask
            let structRO = rawWords[entryIdx * 2 + 1] & Self.slidePointer5RuntimeOffsetMask
            let nameVA = mapping.valueAdd + nameRO
            let structVA = mapping.valueAdd + structRO
            guard nameVA < mapping.virtualAddress else { return nil }
            guard mapping.fileOffset(forVirtualAddress: structVA, byteLength: UInt64(Self.structSize)) != nil else {
                return nil
            }
            maxStructEndVA = max(maxStructEndVA, structVA + UInt64(Self.structSize))
            decoded.append((nameVA: nameVA, structVA: structVA))
        }

        // Quick corroboration of entry[0] (N104) and entry[1] (D421-D431) field layout.
        guard let n104FO = mapping.fileOffset(forVirtualAddress: decoded[0].structVA, byteLength: UInt64(Self.structScalarSize)),
              let d431FO = mapping.fileOffset(forVirtualAddress: decoded[1].structVA, byteLength: UInt64(Self.structScalarSize))
        else {
            return nil
        }
        let n104Bytes = try image.bytes(at: n104FO, count: Self.structScalarSize)
        let d431Bytes = try image.bytes(at: d431FO, count: Self.structScalarSize)

        for ov in Self.d331Overrides {
            guard Array(n104Bytes[ov.offset..<(ov.offset + ov.expectedN104.count)]) == ov.expectedN104 else {
                return nil
            }
        }
        for ov in Self.n841Overrides {
            guard Array(n104Bytes[ov.offset..<(ov.offset + ov.expectedN104.count)]) == ov.expectedN104 else {
                return nil
            }
        }
        for (off, expected) in Self.d421D431Corroborations {
            guard Array(d431Bytes[off..<(off + expected.count)]) == expected else {
                return nil
            }
        }

        let tableFO = mapping.fileOffset + UInt64(pageIndex) * mapping.pageSize + UInt64(startInPage)
        let tableVA = mapping.virtualAddress + UInt64(pageIndex) * mapping.pageSize + UInt64(startInPage)

        // Skip our own relocated 43-entry cave table on already-applied re-runs
        // so only the two original 41-entry tables are returned.
        if startInPage + Self.caveTotalSize <= pageBytes.count {
            let e41NameRO = readUInt64LE(from: pageBytes, at: startInPage + Int(Self.originalEntryCount) * Self.tableEntrySize)
                & Self.slidePointer5RuntimeOffsetMask
            let e42NameRO = readUInt64LE(from: pageBytes, at: startInPage + (Int(Self.originalEntryCount) + 1) * Self.tableEntrySize)
                & Self.slidePointer5RuntimeOffsetMask
            let expectedE41StrVA = tableVA + UInt64(Self.caveD331StringOffset)
            let expectedE42StrVA = tableVA + UInt64(Self.caveN841StringOffset)
            let d331StrSlice = pageBytes[(startInPage + Self.caveD331StringOffset)..<(startInPage + Self.caveD331StringOffset + Self.d331ModelString.utf8.count + 1)]
            let n841StrSlice = pageBytes[(startInPage + Self.caveN841StringOffset)..<(startInPage + Self.caveN841StringOffset + Self.n841ModelString.utf8.count + 1)]
            let verStrSlice = pageBytes[(startInPage + Self.caveVersionStringOffset)..<(startInPage + Self.caveVersionStringOffset + Self.firstSupportedVersionString.utf8.count + 1)]
            var wantD331 = Data(Self.d331ModelString.utf8); wantD331.append(0)
            var wantN841 = Data(Self.n841ModelString.utf8); wantN841.append(0)
            var wantVer = Data(Self.firstSupportedVersionString.utf8); wantVer.append(0)
            if (mapping.valueAdd + e41NameRO) == expectedE41StrVA,
               (mapping.valueAdd + e42NameRO) == expectedE42StrVA,
               Data(d331StrSlice) == wantD331,
               Data(n841StrSlice) == wantN841,
               Data(verStrSlice) == wantVer
            {
                return nil
            }
        }

        return DiscoveredTable(
            tableVA: tableVA,
            tableFileOffset: tableFO,
            tablePageIndex: pageIndex,
            rawEntries: rawWords,
            decodedEntries: decoded,
            maxStructEndVA: maxStructEndVA
        )
    }

    // MARK: - Cave Selection & Payload Construction

    private struct ResolvedTable {
        let records: [PatchRecord]
        let relocation: RelocatedTable
        let isAlreadyApplied: Bool
    }

    private func resolveTableRelocation(
        target: Target,
        table: DiscoveredTable,
        upperBoundPage: Int?,
        in image: BinaryImage,
        mapping: SlideInfo5Mapping
    ) throws -> ResolvedTable {
        guard let n104FO = mapping.fileOffset(forVirtualAddress: table.decodedEntries[0].structVA, byteLength: UInt64(Self.structScalarSize)) else {
            throw PatchfinderError.outOfBounds(offset: table.decodedEntries[0].structVA, length: Self.structScalarSize)
        }
        let n104Scalar = try image.bytes(at: n104FO, count: Self.structScalarSize)
        let d331Scalar = try applyOverrides(Self.d331Overrides, onto: n104Scalar, label: "D321-D331-D331p")
        let n841Scalar = try applyOverrides(Self.n841Overrides, onto: n104Scalar, label: "N84-N841")

        let maxStructPage = Int((table.maxStructEndVA - 1 - mapping.virtualAddress) / mapping.pageSize)
        let searchStart = maxStructPage + 1
        let pageLimit = upperBoundPage.map { min($0, mapping.pageStartsCount) } ?? mapping.pageStartsCount
        let searchEnd = min(pageLimit, searchStart + Self.maxTailPageSearch)
        guard searchStart < searchEnd else {
            throw PatchfinderError.missingAnchor("\(target.rawValue) tail page search range")
        }

        var cleanCandidates: [(pg: Int, origStart: UInt16, caveOff: UInt16)] = []
        var appliedCandidates: [(pg: Int, origStart: UInt16, caveOff: UInt16)] = []

        for pg in searchStart..<searchEnd {
            let st = mapping.pageStarts[pg]
            guard st < UInt16(mapping.pageSize), st.isMultiple(of: 8) else { continue }
            let pgFO = mapping.fileOffset + UInt64(pg) * mapping.pageSize

            // Check for an exact already-applied cave starting at `st` FIRST so the
            // zero bytes still preceding an applied cave are never treated as a fresh target.
            if Int(st) + Self.caveTotalSize < Int(mapping.pageSize) {
                let current = try image.bytes(at: pgFO + UInt64(st), count: Self.caveTotalSize)
                let lastPtrOff = Self.caveN841StructOffset + Self.firstVersionPtrOffset
                let lastPtr = readUInt64LE(from: current, at: lastPtrOff)
                let next = (lastPtr >> Self.slidePointer5NextShift) & Self.slidePointer5MaxNext
                let recoveredOrigStart = Int(st) + Self.caveTotalSize
                let caveVA = mapping.virtualAddress + UInt64(pg) * mapping.pageSize + UInt64(st)
                if next == 1, recoveredOrigStart < Int(mapping.pageSize) {
                    let expected = try buildCavePayload(
                        caveVA: caveVA,
                        valueAdd: mapping.valueAdd,
                        originalEntries: table.rawEntries,
                        d331Scalar: d331Scalar,
                        n841Scalar: n841Scalar
                    )
                    if current == expected {
                        appliedCandidates.append((pg: pg, origStart: UInt16(recoveredOrigStart), caveOff: st))
                        continue
                    }
                }
                if hasRelocatedCaveMarkers(in: current) {
                    throw PatchfinderError.invalidFixture(
                        "corrupted previously relocated \(target.rawValue) camera capability cave at page \(pg) offset \(UInt64(st).hex)"
                    )
                }
            }

            if Int(st) >= Self.caveTotalSize {
                let candidateCaveOff = Int(st) - Self.caveTotalSize
                if candidateCaveOff.isMultiple(of: 8) {
                    let slice = try image.bytes(at: pgFO + UInt64(candidateCaveOff), count: Self.caveTotalSize)
                    if slice.allSatisfy({ $0 == 0 }) {
                        cleanCandidates.append((pg: pg, origStart: st, caveOff: UInt16(candidateCaveOff)))
                        continue
                    }
                }
            }
        }

        let total = cleanCandidates.count + appliedCandidates.count
        guard total == 1 else {
            if total == 0 {
                throw PatchfinderError.missingAnchor("\(target.rawValue) zero cave in __DATA_CONST tail page")
            }
            throw PatchfinderError.ambiguousAnchor("\(target.rawValue) zero cave in __DATA_CONST tail page", count: total)
        }

        let isAlreadyApplied = !appliedCandidates.isEmpty
        let chosen = isAlreadyApplied ? appliedCandidates[0] : cleanCandidates[0]
        let caveFO = mapping.fileOffset + UInt64(chosen.pg) * mapping.pageSize + UInt64(chosen.caveOff)
        let caveVA = mapping.virtualAddress + UInt64(chosen.pg) * mapping.pageSize + UInt64(chosen.caveOff)
        let payload = try buildCavePayload(
            caveVA: caveVA,
            valueAdd: mapping.valueAdd,
            originalEntries: table.rawEntries,
            d331Scalar: d331Scalar,
            n841Scalar: n841Scalar
        )
        let zeroPreimage = Data(repeating: 0, count: Self.caveTotalSize)
        let pageStartFO = mapping.pageStartsFileOffset + UInt64(chosen.pg) * 2
        let origStartBytes = littleEndianData(chosen.origStart)
        let newStartBytes = littleEndianData(chosen.caveOff)

        let records = [
            PatchRecord(
                id: "dsc.camera-caps.\(target.rawValue).cave",
                component: Self.component,
                offset: caveFO,
                originalBytes: zeroPreimage,
                replacementBytes: payload,
                summary: "Place relocated 43-entry \(target.rawValue) camera capability table and 22H390 A12 structs",
                evidence: [
                    "original 41-entry table at VA \(table.tableVA.hex) (fo \(table.tableFileOffset.hex))",
                    "relocated 43-entry table at VA \(caveVA.hex) (page \(chosen.pg), off \(UInt64(chosen.caveOff).hex))",
                    "added D321-D331-D331p and N84-N841 measured from 22H390 AVFCapture with iOS 12.0 version string",
                ]
            ),
            PatchRecord(
                id: "dsc.camera-caps.\(target.rawValue).page-start",
                component: Self.component,
                offset: pageStartFO,
                originalBytes: origStartBytes,
                replacementBytes: newStartBytes,
                summary: "Prepend \(target.rawValue) relocated camera capability pointers to slide_info5 page \(chosen.pg)",
                evidence: [
                    "page_starts[\(chosen.pg)] at \(pageStartFO.hex): \(UInt64(chosen.origStart).hex) -> \(UInt64(chosen.caveOff).hex)",
                    "last new pointer at +0x728 chains with next=1 directly to original start \(UInt64(chosen.origStart).hex)",
                ]
            ),
        ]

        let relocation = RelocatedTable(
            target: target,
            originalTableVA: table.tableVA,
            originalTableFileOffset: table.tableFileOffset,
            newTableVA: caveVA,
            newTableFileOffset: caveFO,
            originalEntryCount: Self.originalEntryCount,
            newEntryCount: Self.newEntryCount,
            tailPageIndex: chosen.pg,
            originalPageStart: chosen.origStart,
            cavePageOffset: chosen.caveOff,
            firstEntries: Array(table.decodedEntries.prefix(3))
        )
        return ResolvedTable(records: records, relocation: relocation, isAlreadyApplied: isAlreadyApplied)
    }

    private func hasRelocatedCaveMarkers(in cave: Data) -> Bool {
        guard cave.count == Self.caveTotalSize else { return false }
        var wantD331 = Data(Self.d331ModelString.utf8); wantD331.append(0)
        var wantN841 = Data(Self.n841ModelString.utf8); wantN841.append(0)
        var wantVer = Data(Self.firstSupportedVersionString.utf8); wantVer.append(0)
        let d331Slice = Data(cave[Self.caveD331StringOffset..<(Self.caveD331StringOffset + wantD331.count)])
        let n841Slice = Data(cave[Self.caveN841StringOffset..<(Self.caveN841StringOffset + wantN841.count)])
        let verSlice = Data(cave[Self.caveVersionStringOffset..<(Self.caveVersionStringOffset + wantVer.count)])
        return d331Slice == wantD331 && n841Slice == wantN841 && verSlice == wantVer
    }

    private func applyOverrides(
        _ overrides: [FieldOverride],
        onto base: Data,
        label: String
    ) throws -> Data {
        guard base.count == Self.structScalarSize else {
            throw PatchfinderError.invalidFixture("\(label) base struct size \(base.count) != \(Self.structScalarSize)")
        }
        var out = base
        for ov in overrides {
            guard ov.offset >= 0,
                  ov.offset + ov.expectedN104.count <= Self.structScalarSize,
                  ov.expectedN104.count == ov.value.count
            else {
                throw PatchfinderError.invalidFixture("\(label) override \(ov.name) out of bounds")
            }
            let current = Data(base[ov.offset..<(ov.offset + ov.expectedN104.count)])
            let expected = Data(ov.expectedN104)
            guard current == expected else {
                throw PatchfinderError.preimageMismatch(
                    id: "\(label).\(ov.name)",
                    offset: UInt64(ov.offset),
                    expected: expected,
                    found: current
                )
            }
            out.replaceSubrange(ov.offset..<(ov.offset + ov.value.count), with: ov.value)
        }
        return out
    }

    private func buildCavePayload(
        caveVA: UInt64,
        valueAdd: UInt64,
        originalEntries: [UInt64],
        d331Scalar: Data,
        n841Scalar: Data
    ) throws -> Data {
        guard originalEntries.count == Int(Self.originalEntryCount) * 2 else {
            throw PatchfinderError.invalidFixture("unexpected original entry word count \(originalEntries.count)")
        }
        var buf = Data(repeating: 0, count: Self.caveTotalSize)

        let d331StrVA = caveVA + UInt64(Self.caveD331StringOffset)
        let n841StrVA = caveVA + UInt64(Self.caveN841StringOffset)
        let verStrVA = caveVA + UInt64(Self.caveVersionStringOffset)
        let d331StructVA = caveVA + UInt64(Self.caveD331StructOffset)
        let n841StructVA = caveVA + UInt64(Self.caveN841StructOffset)

        // Entries 0..40: preserve exact original runtimeOffsets, chaining next=1 (+8 B).
        for i in 0..<originalEntries.count {
            let ro = originalEntries[i] & Self.slidePointer5RuntimeOffsetMask
            let encoded = try encodeSlidePointer5(targetVA: valueAdd + ro, valueAdd: valueAdd, nextBytes: 8)
            writeUInt64LE(encoded, into: &buf, at: Self.caveTableOffset + i * 8)
        }

        // Entry 41: D321-D331-D331p
        let e41Base = Self.caveTableOffset + Int(Self.originalEntryCount) * Self.tableEntrySize
        writeUInt64LE(
            try encodeSlidePointer5(targetVA: d331StrVA, valueAdd: valueAdd, nextBytes: 8),
            into: &buf,
            at: e41Base
        )
        writeUInt64LE(
            try encodeSlidePointer5(targetVA: d331StructVA, valueAdd: valueAdd, nextBytes: 8),
            into: &buf,
            at: e41Base + 8
        )

        // Entry 42: N84-N841; structPtr chains directly to D331 struct's +0x220 pointer slot.
        let e42Base = e41Base + Self.tableEntrySize
        let e42StructPtrOff = e42Base + 8
        let d331VerPtrOff = Self.caveD331StructOffset + Self.firstVersionPtrOffset
        let n841VerPtrOff = Self.caveN841StructOffset + Self.firstVersionPtrOffset

        writeUInt64LE(
            try encodeSlidePointer5(targetVA: n841StrVA, valueAdd: valueAdd, nextBytes: 8),
            into: &buf,
            at: e42Base
        )
        writeUInt64LE(
            try encodeSlidePointer5(
                targetVA: n841StructVA,
                valueAdd: valueAdd,
                nextBytes: UInt64(d331VerPtrOff - e42StructPtrOff)
            ),
            into: &buf,
            at: e42StructPtrOff
        )

        // NUL-terminated strings (zero-padded in 16-byte slots).
        buf.replaceSubrange(
            Self.caveD331StringOffset..<(Self.caveD331StringOffset + Self.d331ModelString.utf8.count),
            with: Self.d331ModelString.utf8
        )
        buf.replaceSubrange(
            Self.caveN841StringOffset..<(Self.caveN841StringOffset + Self.n841ModelString.utf8.count),
            with: Self.n841ModelString.utf8
        )
        buf.replaceSubrange(
            Self.caveVersionStringOffset..<(Self.caveVersionStringOffset + Self.firstSupportedVersionString.utf8.count),
            with: Self.firstSupportedVersionString.utf8
        )

        // Genuine 22H390-measured structs + "iOS 12.0" release pointers at +0x220.
        buf.replaceSubrange(
            Self.caveD331StructOffset..<(Self.caveD331StructOffset + Self.structScalarSize),
            with: d331Scalar
        )
        writeUInt64LE(
            try encodeSlidePointer5(
                targetVA: verStrVA,
                valueAdd: valueAdd,
                nextBytes: UInt64(n841VerPtrOff - d331VerPtrOff)
            ),
            into: &buf,
            at: d331VerPtrOff
        )

        buf.replaceSubrange(
            Self.caveN841StructOffset..<(Self.caveN841StructOffset + Self.structScalarSize),
            with: n841Scalar
        )
        // Last new pointer sits at +0x728; next=1 (+8 B) lands directly on origPageStart at +0x730.
        writeUInt64LE(
            try encodeSlidePointer5(targetVA: verStrVA, valueAdd: valueAdd, nextBytes: 8),
            into: &buf,
            at: n841VerPtrOff
        )

        return buf
    }

    private func encodeSlidePointer5(
        targetVA: UInt64,
        valueAdd: UInt64,
        nextBytes: UInt64
    ) throws -> UInt64 {
        guard targetVA >= valueAdd else {
            throw PatchfinderError.invalidFixture("slide_pointer5 target \(targetVA.hex) < valueAdd \(valueAdd.hex)")
        }
        let runtimeOffset = targetVA - valueAdd
        guard runtimeOffset <= Self.slidePointer5RuntimeOffsetMask else {
            throw PatchfinderError.invalidFixture("slide_pointer5 runtimeOffset \(runtimeOffset.hex) exceeds 34 bits")
        }
        guard nextBytes.isMultiple(of: 8), (nextBytes / 8) <= Self.slidePointer5MaxNext else {
            throw PatchfinderError.invalidFixture("slide_pointer5 nextBytes \(nextBytes.hex) invalid")
        }
        return runtimeOffset | ((nextBytes / 8) << Self.slidePointer5NextShift)
    }

    // MARK: - Code Subcache (.11 / .13) Verification & Patch

    private func verifyExpectedModelStrings(
        reloc: RelocatedTable,
        in codeImage: BinaryImage,
        layout: DyldSharedCacheLayout
    ) throws {
        let expectedNames = ["N104", "D421-D431", "D79"]
        guard reloc.firstEntries.count == expectedNames.count else {
            throw PatchfinderError.invalidFixture("missing corroborating model entries for \(reloc.target.rawValue)")
        }
        for (entry, expected) in zip(reloc.firstEntries, expectedNames) {
            let needed = expected.utf8.count + 1
            guard let fo = layout.fileOffset(forVirtualAddress: entry.nameVA, byteLength: UInt64(needed)) else {
                throw PatchfinderError.missingAnchor("\(reloc.target.rawValue) model string \(expected) at \(entry.nameVA.hex)")
            }
            let bytes = try codeImage.bytes(at: fo, count: needed)
            var want = Data(expected.utf8)
            want.append(0)
            guard bytes == want else {
                throw PatchfinderError.preimageMismatch(
                    id: "dsc.camera-caps.\(reloc.target.rawValue).model-string.\(expected)",
                    offset: fo,
                    expected: want,
                    found: bytes
                )
            }
        }
    }

    private func findAndBuildCodeRecord(
        target: Target,
        installName: String,
        reloc: RelocatedTable,
        textVirtualAddress: UInt64,
        textRange: Range<UInt64>,
        in codeImage: BinaryImage
    ) throws -> (record: PatchRecord, isAlreadyApplied: Bool) {
        let origPage = reloc.originalTableVA & ~UInt64(0xFFF)
        let origOff = UInt32(reloc.originalTableVA & 0xFFF)
        let newPage = reloc.newTableVA & ~UInt64(0xFFF)
        let newOff = UInt32(reloc.newTableVA & 0xFFF)

        var cleanHits: [UInt64] = []
        var appliedHits: [UInt64] = []

        var offset = textRange.lowerBound
        while offset + 0x5C <= textRange.upperBound {
            let w0 = try codeImage.readUInt32(at: offset)
            if (w0 & Self.adrpX19Mask) == Self.adrpX19Value {
                let w1 = try codeImage.readUInt32(at: offset + 0x04)
                let w2 = try codeImage.readUInt32(at: offset + 0x08)
                if (w1 & Self.addX19X19Mask) == Self.addX19X19Value,
                   (w2 == Self.movW28FortyOne || w2 == Self.movW28FortyThree),
                   try matchesLoopShape(in: codeImage, at: offset)
                {
                    let pc = textVirtualAddress + (offset - textRange.lowerBound)
                    let targetPage = decodeADRPPage(word: w0, pc: pc)
                    let targetOff = (w1 >> 10) & 0xFFF
                    let targetVA = targetPage + UInt64(targetOff)
                    if targetVA == reloc.originalTableVA, w2 == Self.movW28FortyOne {
                        cleanHits.append(offset)
                    } else if targetVA == reloc.newTableVA, w2 == Self.movW28FortyThree {
                        appliedHits.append(offset)
                    }
                }
            }
            offset += 4
        }

        let total = cleanHits.count + appliedHits.count
        guard total == 1 else {
            if total == 0 {
                throw PatchfinderError.missingAnchor("\(installName) 41-entry camera capability lookup loop")
            }
            throw PatchfinderError.ambiguousAnchor("\(installName) 41-entry camera capability lookup loop", count: total)
        }

        let isAlreadyApplied = !appliedHits.isEmpty
        let hitOffset = isAlreadyApplied ? appliedHits[0] : cleanHits[0]
        let hitPC = textVirtualAddress + (hitOffset - textRange.lowerBound)

        let origWords: [UInt32] = [
            try encodeADRP(rd: 19, pc: hitPC, targetPage: origPage),
            encodeAddImm64(rd: 19, rn: 19, imm12: origOff),
            Self.movW28FortyOne,
        ]
        let newWords: [UInt32] = [
            try encodeADRP(rd: 19, pc: hitPC, targetPage: newPage),
            encodeAddImm64(rd: 19, rn: 19, imm12: newOff),
            Self.movW28FortyThree,
        ]

        let record = PatchRecord(
            id: "dsc.camera-caps.\(target.rawValue).table-ref",
            component: Self.component,
            offset: hitOffset,
            originalBytes: encodeWords(origWords),
            replacementBytes: encodeWords(newWords),
            summary: "Retarget \(target.rawValue) camera capability lookup to relocated 43-entry table",
            evidence: [
                "\(installName) __TEXT,__text at \(hitOffset.hex) (VA \(hitPC.hex))",
                "table VA \(reloc.originalTableVA.hex) (41) -> \(reloc.newTableVA.hex) (43)",
            ]
        )
        return (record: record, isAlreadyApplied: isAlreadyApplied)
    }

    private func matchesLoopShape(in image: BinaryImage, at off: UInt64) throws -> Bool {
        let checks: [(UInt64, UInt32, UInt32)] = [
            (0x0C, Self.adrpX25Mask, Self.adrpX25Value),
            (0x10, 0xFFFF_FFFF, Self.movX27X19),
            (0x14, Self.adrpX24Mask, Self.adrpX24Value),
            (0x18, Self.addX24X24Mask, Self.addX24X24Value),
            (0x1C, 0xFFFF_FFFF, Self.lslX8X26Four),
            (0x20, Self.ldrX0X25Mask, Self.ldrX0X25Value),
            (0x24, 0xFFFF_FFFF, Self.ldrX2X19X8),
            (0x28, Self.blMask, Self.blValue),
            (0x2C, 0xFFFF_FFFF, Self.movX2X24),
            (0x30, Self.blMask, Self.blValue),
            (0x34, 0xFFFF_FFFF, Self.movX2X23),
            (0x38, Self.blMask, Self.blValue),
            (0x3C, 0xFFFF_FFFF, Self.cbnzW0Plus0x18),
            (0x40, 0xFFFF_FFFF, Self.addX26One),
            (0x44, 0xFFFF_FFFF, Self.addX27Sixteen),
            (0x48, 0xFFFF_FFFF, Self.subsX28One),
            (0x4C, Self.bEqMask, Self.bEqValue),
            (0x50, 0xFFFF_FFFF, Self.bMinus0x34),
            (0x54, Self.ldrXRX27EightMask, Self.ldrXRX27EightValue),
            (0x58, Self.cbzMask, Self.cbzValue),
        ]
        for (rel, mask, expected) in checks {
            if (try image.readUInt32(at: off + rel) & mask) != expected {
                return false
            }
        }
        return true
    }

    // MARK: - Instruction & Code Signature Helpers

    private func decodeADRPPage(word: UInt32, pc: UInt64) -> UInt64 {
        let immlo = Int64((word >> 29) & 0x3)
        let immhi = Int64((word >> 5) & 0x7_FFFF)
        var imm = (immhi << 2) | immlo
        if (imm & (1 << 20)) != 0 {
            imm -= (1 << 21)
        }
        let pcPage = Int64(pc & ~UInt64(0xFFF))
        return UInt64(bitPattern: pcPage + (imm << 12))
    }

    private func encodeADRP(rd: UInt32, pc: UInt64, targetPage: UInt64) throws -> UInt32 {
        let delta = Int64(targetPage & ~UInt64(0xFFF)) - Int64(pc & ~UInt64(0xFFF))
        guard (delta & 0xFFF) == 0 else {
            throw PatchfinderError.invalidFixture("ADRP target \(targetPage.hex) not 4 KiB aligned")
        }
        let pages = delta >> 12
        guard pages >= -(1 << 20), pages < (1 << 20) else {
            throw PatchfinderError.invalidFixture("ADRP target \(targetPage.hex) out of ±4 GiB range from \(pc.hex)")
        }
        let imm = UInt32(bitPattern: Int32(pages)) & 0x1F_FFFF
        let immlo = imm & 0x3
        let immhi = (imm >> 2) & 0x7_FFFF
        return 0x9000_0000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)
    }

    private func encodeAddImm64(rd: UInt32, rn: UInt32, imm12: UInt32) -> UInt32 {
        0x9100_0000 | ((imm12 & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F)
    }

    private func encodeWords(_ words: [UInt32]) -> Data {
        var out = Data(capacity: words.count * 4)
        for word in words {
            var le = word.littleEndian
            withUnsafeBytes(of: &le) { out.append(contentsOf: $0) }
        }
        return out
    }

    private func validateNonOverlapping(_ sorted: [PatchRecord], codeLimit: UInt64) throws {
        for record in sorted {
            guard !record.originalBytes.isEmpty,
                  record.originalBytes.count == record.replacementBytes.count
            else {
                throw PatchfinderError.invalidPatch(id: record.id, reason: "invalid record byte lengths")
            }
            guard record.offset <= codeLimit,
                  UInt64(record.originalBytes.count) <= codeLimit - record.offset
            else {
                throw PatchfinderError.invalidFixture(
                    "patch \(record.id) at \(record.offset.hex) exceeds CS_CodeDirectory codeLimit \(codeLimit.hex)"
                )
            }
        }
        for pair in zip(sorted, sorted.dropFirst()) {
            guard pair.0.offset + UInt64(pair.0.originalBytes.count) <= pair.1.offset else {
                throw PatchfinderError.overlappingPatches(offset: pair.1.offset)
            }
        }
    }

    private func buildCodeSignatureRecords(
        for sortedDataRecords: [PatchRecord],
        in image: BinaryImage,
        codeDirectory: DyldCacheCodeDirectory,
        isAlreadyApplied: Bool
    ) throws -> [PatchRecord] {
        let pageSize = codeDirectory.pageSize
        var recordsByPage: [Int: [PatchRecord]] = [:]

        for record in sortedDataRecords {
            let start = record.offset
            let end = start + UInt64(record.originalBytes.count)
            let firstPage = Int(start / pageSize)
            let lastPage = Int((end - 1) / pageSize)
            for pageIndex in firstPage...lastPage {
                recordsByPage[pageIndex, default: []].append(record)
            }
        }

        var csRecords: [PatchRecord] = []
        csRecords.reserveCapacity(recordsByPage.count)

        for pageIndex in recordsByPage.keys.sorted() {
            let pageStart = UInt64(pageIndex) * pageSize
            let pageEnd = min(pageStart + pageSize, codeDirectory.codeLimit)
            let currentSlice = try image.bytes(at: pageStart, count: Int(pageEnd - pageStart))

            var prePage = currentSlice
            var postPage = currentSlice

            for record in recordsByPage[pageIndex] ?? [] {
                let recStart = record.offset
                let recEnd = recStart + UInt64(record.originalBytes.count)
                let overlapStart = max(pageStart, recStart)
                let overlapEnd = min(pageEnd, recEnd)

                let pageSubStart = Int(overlapStart - pageStart)
                let pageSubEnd = Int(overlapEnd - pageStart)
                let recSubStart = Int(overlapStart - recStart)
                let recSubEnd = Int(overlapEnd - recStart)

                prePage.replaceSubrange(
                    pageSubStart..<pageSubEnd,
                    with: record.originalBytes[recSubStart..<recSubEnd]
                )
                postPage.replaceSubrange(
                    pageSubStart..<pageSubEnd,
                    with: record.replacementBytes[recSubStart..<recSubEnd]
                )
            }

            let preHash = Data(SHA256.hash(data: prePage))
            let postHash = Data(SHA256.hash(data: postPage))
            guard preHash != postHash else {
                throw PatchfinderError.invalidFixture(
                    "SHA-256 pre and post digests collided for page \(pageIndex)"
                )
            }

            let slotID = "dsc.codesignature.page-\(pageIndex)"
            let slotOffset = try codeDirectory.codeSlotOffset(forPage: pageIndex)
            let currentSlot = try image.bytes(at: slotOffset, count: Int(codeDirectory.hashSize))
            let expectedSlot = isAlreadyApplied ? postHash : preHash
            guard currentSlot == expectedSlot else {
                throw PatchfinderError.preimageMismatch(
                    id: slotID,
                    offset: slotOffset,
                    expected: expectedSlot,
                    found: currentSlot
                )
            }

            csRecords.append(
                PatchRecord(
                    id: slotID,
                    component: Self.component,
                    offset: slotOffset,
                    originalBytes: preHash,
                    replacementBytes: postHash,
                    summary: "Update CS_CodeDirectory SHA-256 slot for modified 16 KiB page \(pageIndex)",
                    evidence: [
                        "CS_CodeDirectory page \(pageIndex) (\(pageStart.hex)..\(pageEnd.hex))",
                        "hash slot at \(slotOffset.hex)",
                    ]
                )
            )
        }

        return csRecords
    }

    private func readUInt64LE(from data: Data, at offset: Int) -> UInt64 {
        data.withUnsafeBytes { raw in
            UInt64(littleEndian: raw.loadUnaligned(fromByteOffset: offset, as: UInt64.self))
        }
    }

    private func writeUInt64LE(_ value: UInt64, into data: inout Data, at offset: Int) {
        var le = value.littleEndian
        withUnsafeBytes(of: &le) { bytes in
            data.replaceSubrange(offset..<(offset + 8), with: bytes)
        }
    }

    private func littleEndianData(_ value: UInt16) -> Data {
        var le = value.littleEndian
        return withUnsafeBytes(of: &le) { Data($0) }
    }
}
