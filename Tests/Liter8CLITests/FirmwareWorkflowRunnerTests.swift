import Foundation
import Testing
import Liter8Core
@testable import Liter8CLI

@Suite("FirmwareWorkflowRunner")
struct FirmwareWorkflowRunnerTests {
    @Test func emptyOrHomogeneousRestoreWorkDirectoryDoesNotDetectHybrid() throws {
        let workDir = try makeTempWorkDirectory()
        defer { try? FileManager.default.removeItem(at: workDir) }

        #expect(FirmwareWorkflowRunner.bootManifestUsesHybridKernelPlan(in: workDir) == false)

        try writeJSON(["schema": 2, "mode": "restore"], to: workDir.appendingPathComponent("Ramdisk/liter8-boot.json"))
        try writeJSON(["schema": 2, "kernelPlan": "boot-sep"], to: workDir.appendingPathComponent("boot/liter8-boot.json"))

        #expect(FirmwareWorkflowRunner.bootManifestUsesHybridKernelPlan(in: workDir) == false)
        #expect(PackageManager.defaultFor(productVersion: "18.7.12", isHybridIOS27: false) == .sileo)
    }

    @Test func detectsHybridAfterGetRdOverwritesRamdiskWithRestoreMode() throws {
        let cases: [(String, [String: Any])] = [
            ("prepare-bundle.json", ["schema": 1, "omit_cryptex1_canary": true]),
            ("hybrid-bundle/hybrid-bundle.json", ["schema": 1, "omit_cryptex1_canary": true]),
            ("hybrid-bundle/hybrid-overlay-manifest.json", ["schema": 1, "donorFileCount": 18]),
            ("hybrid-bundle/preboot-stage/hybrid-cryptex-manifest.json", ["schema": 1, "omit_cryptex1_canary": true]),
            ("boot/liter8-boot.json", ["schema": 2, "mode": "normal", "kernelPlan": "boot-hybrid-sep"]),
            ("hybrid-bundle.json", ["schema": 1]),
            ("hybrid-overlay-manifest.json", ["schema": 1]),
            ("preboot-stage/hybrid-cryptex-manifest.json", ["schema": 1]),
            ("Ramdisk/liter8-boot.json", ["schema": 2, "kernelPlan": "boot-hybrid-sep"]),
        ]

        for (relPath, payload) in cases {
            let workDir = try makeTempWorkDirectory()
            defer { try? FileManager.default.removeItem(at: workDir) }

            // Simulate fw get-rd overwriting Ramdisk/liter8-boot.json with mode: restore (no kernelPlan)
            try writeJSON(
                ["schema": 2, "mode": "restore"],
                to: workDir.appendingPathComponent("Ramdisk/liter8-boot.json")
            )
            if relPath == "Ramdisk/liter8-boot.json" {
                try writeJSON(payload, to: workDir.appendingPathComponent(relPath))
            } else {
                try writeJSON(payload, to: workDir.appendingPathComponent(relPath))
            }

            let detected = FirmwareWorkflowRunner.bootManifestUsesHybridKernelPlan(in: workDir)
            #expect(detected == true, "expected hybrid detection for \(relPath)")
            #expect(PackageManager.defaultFor(productVersion: "18.7.12", isHybridIOS27: detected) == .irisin)
        }
    }

    @Test func rejectsSymlinkedManifestsAndSymlinkedParentDirectories() throws {
        let workDir = try makeTempWorkDirectory()
        defer { try? FileManager.default.removeItem(at: workDir) }

        let outsideDir = try makeTempWorkDirectory()
        defer { try? FileManager.default.removeItem(at: outsideDir) }

        let outsideManifest = outsideDir.appendingPathComponent("hybrid-bundle.json")
        try writeJSON(["schema": 1, "kernelPlan": "boot-hybrid-sep"], to: outsideManifest)

        let fm = FileManager.default
        // 1. Direct symlink for prepare-bundle.json
        try fm.createSymbolicLink(
            at: workDir.appendingPathComponent("prepare-bundle.json"),
            withDestinationURL: outsideManifest
        )
        #expect(FirmwareWorkflowRunner.bootManifestUsesHybridKernelPlan(in: workDir) == false)
        try fm.removeItem(at: workDir.appendingPathComponent("prepare-bundle.json"))

        // 2. Symlinked hybrid-bundle directory
        try fm.createSymbolicLink(
            at: workDir.appendingPathComponent("hybrid-bundle"),
            withDestinationURL: outsideDir
        )
        #expect(FirmwareWorkflowRunner.bootManifestUsesHybridKernelPlan(in: workDir) == false)
        try fm.removeItem(at: workDir.appendingPathComponent("hybrid-bundle"))

        // 3. Symlinked boot directory for boot/liter8-boot.json
        let outsideBootManifest = outsideDir.appendingPathComponent("liter8-boot.json")
        try writeJSON(["schema": 2, "kernelPlan": "boot-hybrid-sep"], to: outsideBootManifest)
        try fm.createSymbolicLink(
            at: workDir.appendingPathComponent("boot"),
            withDestinationURL: outsideDir
        )
        #expect(FirmwareWorkflowRunner.bootManifestUsesHybridKernelPlan(in: workDir) == false)
    }

    @Test func buildWorkflowContextPopulatesHybridUserlandWhenDualIPSWExtracted() throws {
        let workDir = try makeTempWorkDirectory()
        defer { try? FileManager.default.removeItem(at: workDir) }

        let bootProfile = try #require(
            DeviceWorkflowRegistry.profiles.first { $0.id == "iphone11,6-d331pap-22H390" }
        )
        let pair = try #require(try FirmwareWorkflowRunner.matchingHybridProfiles(forBootProfile: bootProfile))
        let bootDir = workDir.appendingPathComponent(pair.boot.extractedDirectoryName, isDirectory: true)
        let userlandDir = workDir.appendingPathComponent(pair.userland.extractedDirectoryName, isDirectory: true)

        try writeBuildManifest(profile: pair.boot, to: bootDir.appendingPathComponent("BuildManifest.plist"), extraComponents: [
            "iBSS": "Firmware/dfu/iBSS.d331p.RELEASE.im4p",
            "iBEC": "Firmware/dfu/iBEC.d331p.RELEASE.im4p",
            "iBoot": "Firmware/all_flash/iBoot.d331p.RELEASE.im4p",
            "DeviceTree": "Firmware/all_flash/DeviceTree.d331pap.im4p",
            "KernelCache": "kernelcache.release.iphone11",
            "StaticTrustCache": "Firmware/094-32673-046.dmg.aea.trustcache",
            "OS": "094-32673-046.dmg.aea",
            "RestoreRamDisk": "094-32147-046.dmg",
            "RestoreDeviceTree": "Firmware/all_flash/DeviceTree.d331pap.im4p",
            "RestoreKernelCache": "kernelcache.release.iphone11",
            "RestoreTrustCache": "Firmware/094-32147-046.dmg.trustcache",
            "SEP": "Firmware/all_flash/sep-firmware.d331p.RELEASE.im4p",
            "RestoreSEP": "Firmware/all_flash/sep-firmware.d331p.RELEASE.im4p",
        ])

        // Single-IPSW work directory stays boot-only without hybridUserland.
        let singleContext = try FirmwareWorkflowRunner.buildWorkflowContext(
            profile: bootProfile,
            sourceRoot: bootDir,
            workDirectory: workDir,
            hybridPair: pair,
            serialConsole: false
        )
        #expect(singleContext.hybridUserland == nil)

        // Adding valid extracted userland IPSW populates context.hybridUserland automatically.
        try writeBuildManifest(profile: pair.userland, to: userlandDir.appendingPathComponent("BuildManifest.plist"), extraComponents: [
            "OS": "043-99001-001.dmg.aea",
            "Cryptex1,SystemOS": "043-99002-002.dmg.aea",
        ])
        let hybridContext = try FirmwareWorkflowRunner.buildWorkflowContext(
            profile: bootProfile,
            sourceRoot: bootDir,
            workDirectory: workDir,
            hybridPair: pair,
            serialConsole: true
        )
        #expect(hybridContext.hybridUserland?.userlandProfileID == "iphone12,5-d431ap-24B156")
        #expect(hybridContext.hybridUserland?.build == "24B156")
        #expect(hybridContext.hybridUserland?.launchdSHA256 == pair.userland.launchdSHA256)
    }

    @Test func hybridMachMsgIsWiredIntoCLISupportAndHelpText() throws {
        #expect(resolverName(component: "kernel", plan: "hybrid-mach-msg") == KernelHybridMachMsgResolver.name)
        let discussion = Resolve.configuration.discussion ?? ""
        #expect(discussion.contains("hybrid-mach-msg"))

        // Dispatch reaches KernelHybridMachMsgResolver rather than throwing "unknown resolver".
        let emptyImage = BinaryImage(data: Data(count: 0x100))
        do {
            _ = try resolveRecords(
                named: KernelHybridMachMsgResolver.name,
                in: emptyImage,
                options: ResolverOptions()
            )
            Issue.record("expected empty image to fail closed in KernelHybridMachMsgResolver")
        } catch let error as PatchfinderError {
            guard case .invalidFixture = error else {
                Issue.record("expected PatchfinderError.invalidFixture, got \(error)")
                return
            }
        }

        // A valid Mach-O with no executable segment hits KernelHybridMachMsgResolver's exact guard.
        var nonExecMachO = Data(count: 0x100)
        func writeU32(_ off: Int, _ val: UInt32) {
            var le = val.littleEndian
            withUnsafeBytes(of: &le) { nonExecMachO.replaceSubrange(off..<(off + 4), with: $0) }
        }
        func writeU64(_ off: Int, _ val: UInt64) {
            var le = val.littleEndian
            withUnsafeBytes(of: &le) { nonExecMachO.replaceSubrange(off..<(off + 8), with: $0) }
        }
        writeU32(0, 0xFEED_FACF) // MH_MAGIC_64
        writeU32(16, 1)          // ncmds = 1
        writeU32(20, 72)         // sizeofcmds = 72
        writeU32(32, 0x19)       // LC_SEGMENT_64
        writeU32(36, 72)         // cmdsize = 72
        writeU64(56, 0x1000)     // vmaddr
        writeU64(64, 0x100)      // vmsize
        writeU64(72, 0)          // fileoff
        writeU64(80, 0x100)      // filesize
        writeU32(92, 0x1)        // initprot = VM_PROT_READ (non-executable)
        do {
            _ = try resolveRecords(
                named: KernelHybridMachMsgResolver.name,
                in: BinaryImage(data: nonExecMachO),
                options: ResolverOptions()
            )
            Issue.record("expected non-executable Mach-O to fail closed in KernelHybridMachMsgResolver")
        } catch let error as PatchfinderError {
            guard case .missingAnchor(let anchor) = error else {
                Issue.record("expected PatchfinderError.missingAnchor, got \(error)")
                return
            }
            #expect(anchor == "executable text ranges")
        }
    }

    private func makeTempWorkDirectory() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("liter8-cli-runner-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func writeJSON(_ object: [String: Any], to url: URL) throws {
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        let data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        try data.write(to: url)
    }

    private func writeBuildManifest(
        profile: DeviceWorkflowProfile,
        to url: URL,
        extraComponents: [String: String]
    ) throws {
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        var manifestDict: [String: [String: [String: String]]] = [:]
        for (name, path) in extraComponents {
            manifestDict[name] = ["Info": ["Path": path]]
        }
        let plist: [String: Any] = [
            "ProductVersion": profile.productVersion,
            "ProductBuildVersion": profile.build,
            "SupportedProductTypes": [profile.productType],
            "BuildIdentities": [
                [
                    "ApChipID": String(format: "0x%llx", profile.chipID),
                    "ApBoardID": String(format: "0x%llx", profile.boardID),
                    "Info": [
                        "DeviceClass": profile.deviceClass,
                        "Variant": "Customer Erase Install (IPSW)",
                    ],
                    "Manifest": manifestDict,
                ]
            ],
        ]
        let data = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        try data.write(to: url)
    }
}
