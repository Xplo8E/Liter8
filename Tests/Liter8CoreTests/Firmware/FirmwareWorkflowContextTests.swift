import Foundation
import Testing
@testable import Liter8Core

@Suite("FirmwareWorkflowContext")
struct FirmwareWorkflowContextTests {
    @Test func selectsNormalEraseIdentityAndExportsComponentPaths() throws {
        let profile = try #require(DeviceWorkflowRegistry.profiles.first)
        let source = try firmwareDirectory(identities: [
            identity(variant: "Research Developer Erase Install (IPSW)", ibss: "research/iBSS.im4p"),
            identity(variant: "Developer Erase Install (IPSW)", ibss: "release/iBSS.im4p"),
            identity(variant: "Developer Upgrade Install (IPSW)", ibss: "upgrade/iBSS.im4p"),
        ])
        defer { try? FileManager.default.removeItem(at: source) }

        let context = try FirmwareWorkflowContext.load(profile: profile, sourceRoot: source)

        #expect(context.variant == "Developer Erase Install (IPSW)")
        #expect(context.components["iBSS"] == "release/iBSS.im4p")
        #expect(context.components["RestoreKernelCache"] == "kernelcache.test")
        #expect(context.components["OS"] == "rootfs.dmg.aea")
        #expect(context.schema == 2)
        #expect(context.bootPlan.normalIBSSAdditionalPlans == [.skipDisplayInitialization])
        #expect(context.bootPlan.restoreIBSSAdditionalPlans == [.skipDisplayInitialization])
    }

    /// The board's optional-firmware list has to survive the Swift -> Python
    /// boundary, because Python is what decides the boot set from it. Schema 2
    /// carries it as a plain array; a non-empty list is the case that has never
    /// been exercised before the d331 profiles, and an encoding that dropped it
    /// would turn into "every image is mandatory" and refuse to boot.
    @Test func carriesOptionalPassthroughFirmwareThroughTheContext() throws {
        let profile = try #require(DeviceWorkflowRegistry.profiles.first {
            $0.id == "iphone11,6-d331pap-22H390"
        })
        let source = try firmwareDirectory(identities: [
            identity(
                variant: "Developer Erase Install (IPSW)",
                ibss: "release/iBSS.d331p.RELEASE.im4p",
                deviceClass: "d331pap",
                chipID: "0x8020",
                boardID: "0x1A"
            ),
        ])
        defer { try? FileManager.default.removeItem(at: source) }

        let context = try FirmwareWorkflowContext.load(profile: profile, sourceRoot: source)
        #expect(context.bootPlan.optionalPassthroughFirmware
            == ["Ap,SecurePageTableMonitor", "PMP"])

        let url = source.appendingPathComponent("context.json")
        try context.write(to: url)
        let document = try #require(
            JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any]
        )
        let bootPlan = try #require(document["bootPlan"] as? [String: Any])
        #expect(bootPlan["optionalPassthroughFirmware"] as? [String]
            == ["Ap,SecurePageTableMonitor", "PMP"])
        // Measured on hardware (2026-12-16): d331 iBoot refused the re-encoded
        // uncompressed iBEC while the still-compressed patched iBSS booted, so
        // this profile keeps the shipped LZFSE. The static trust cache and
        // tfp0 remain unmeasured on 22H390 and stay false.
        #expect(bootPlan["preservesIM4PCompression"] as? Bool == true)
        #expect(bootPlan["normalBootUsesStaticTrustCache"] as? Bool == false)
        #expect(bootPlan["supportsTFP0KernelTaskPort"] as? Bool == false)

        let decoded = try JSONDecoder().decode(
            FirmwareWorkflowContext.self, from: Data(contentsOf: url)
        )
        #expect(decoded.bootPlan == context.bootPlan)
    }

    @Test func rejectsTraversalInManifestComponent() throws {
        let profile = try #require(DeviceWorkflowRegistry.profiles.first)
        let source = try firmwareDirectory(identities: [
            identity(variant: "Developer Erase Install (IPSW)", ibss: "../iBSS.im4p"),
        ])
        defer { try? FileManager.default.removeItem(at: source) }

        #expect(throws: PatchfinderError.self) {
            try FirmwareWorkflowContext.load(profile: profile, sourceRoot: source)
        }
    }

    private func firmwareDirectory(identities: [[String: Any]]) throws -> URL {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("liter8-context-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let plist: [String: Any] = ["BuildIdentities": identities]
        let data = try PropertyListSerialization.data(
            fromPropertyList: plist,
            format: .binary,
            options: 0
        )
        try data.write(to: directory.appendingPathComponent("BuildManifest.plist"))
        return directory
    }

    private func identity(
        variant: String,
        ibss: String,
        deviceClass: String = "n104ap",
        chipID: String = "0x8030",
        boardID: String = "0x04"
    ) -> [String: Any] {
        [
            "ApBoardID": boardID,
            "ApChipID": chipID,
            "Info": ["DeviceClass": deviceClass, "Variant": variant],
            "Manifest": [
                "iBSS": entry(ibss),
                "iBEC": entry("Firmware/dfu/iBEC.test.im4p"),
                "RestoreDeviceTree": entry("Firmware/all_flash/DeviceTree.test.im4p"),
                "RestoreKernelCache": entry("kernelcache.test"),
                "RestoreRamDisk": entry("restore.dmg"),
                "OS": entry("rootfs.dmg.aea"),
            ],
        ]
    }

    private func entry(_ path: String) -> [String: Any] {
        ["Info": ["Path": path]]
    }
}
