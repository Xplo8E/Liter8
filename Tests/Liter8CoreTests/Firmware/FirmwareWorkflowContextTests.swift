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

        let context = try FirmwareWorkflowContext.load(profile: profile, sourceRoot: source, serialConsole: false)

        #expect(context.variant == "Developer Erase Install (IPSW)")
        #expect(context.components["iBSS"] == "release/iBSS.im4p")
        #expect(context.components["RestoreKernelCache"] == "kernelcache.test")
        #expect(context.components["OS"] == "rootfs.dmg.aea")
        #expect(context.schema == 3)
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

        let context = try FirmwareWorkflowContext.load(profile: profile, sourceRoot: source, serialConsole: false)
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
        // this profile keeps the shipped LZFSE. The static trust cache is
        // measured on hardware; tfp0 is resolver-verified on the shared 22H390
        // kernelcache with no device runtime run yet, and both profiles stay
        // experimental.
        #expect(bootPlan["preservesIM4PCompression"] as? Bool == true)
        #expect(bootPlan["normalBootUsesStaticTrustCache"] as? Bool == true)
        #expect(bootPlan["supportsTFP0KernelTaskPort"] as? Bool == true)

        let decoded = try JSONDecoder().decode(
            FirmwareWorkflowContext.self, from: Data(contentsOf: url)
        )
        #expect(decoded.bootPlan == context.bootPlan)
    }

    /// Swift owns the boot-argument literals and the TSS identity, because the
    /// resolvers bake the literal into iBSS and only the profile may decide
    /// which build a ticket is minted for. Python reads both from here, so a
    /// drift between the JSON and the source resolvers must fail a test rather
    /// than reach a device.
    @Test func exportsBootArgumentsAndTSSIdentityFromTheProfile() throws {
        let profile = try #require(DeviceWorkflowRegistry.profiles.first)
        let source = try firmwareDirectory(identities: [
            identity(variant: "Developer Erase Install (IPSW)", ibss: "release/iBSS.im4p"),
        ])
        defer { try? FileManager.default.removeItem(at: source) }

        let context = try FirmwareWorkflowContext.load(
            profile: profile, sourceRoot: source, serialConsole: false
        )

        // Compared against the explicit-serial variants: the plain properties
        // read this process's environment, which is not what the context used.
        #expect(context.bootArguments.restore == IBSSRamdiskResolver.bootArguments(serial: false))
        #expect(context.bootArguments.normal
            == IBSSBootArgsResolver.normalBootArguments(serial: false))
        #expect(!context.bootArguments.restore.contains(SerialConsole.argument))
        #expect(context.tss == FirmwareTSSIdentity(
            productType: profile.productType,
            deviceClass: profile.deviceClass,
            boardID: profile.boardID,
            chipID: profile.chipID,
            build: profile.build,
            productVersion: profile.productVersion
        ))

        // `--serial` arrives as a child-environment variable, so the context is
        // built from the flag instead. Dropping it here would leave SSHRD with
        // a literal that does not match the one baked into iBSS.
        let serial = try FirmwareWorkflowContext.load(
            profile: profile, sourceRoot: source, serialConsole: true
        )
        #expect(serial.bootArguments.restore
            == IBSSRamdiskResolver.bootArguments(serial: true))
        #expect(serial.bootArguments.restore.hasSuffix(SerialConsole.argument))
        #expect(serial.bootArguments.normal.hasSuffix(SerialConsole.argument))

        // Both new fields are required: an older launcher must not be able to
        // produce a context that decodes with the keys missing.
        let url = source.appendingPathComponent("context.json")
        try context.write(to: url)
        var document = try #require(
            JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any]
        )
        let tss = try #require(document["tss"] as? [String: Any])
        #expect(tss["boardID"] as? UInt64 == profile.boardID)
        #expect(tss["chipID"] as? UInt64 == profile.chipID)
        #expect((document["bootArguments"] as? [String: Any])?["restore"]
            as? String == context.bootArguments.restore)

        document.removeValue(forKey: "bootArguments")
        let stripped = try JSONSerialization.data(withJSONObject: document)
        #expect(throws: DecodingError.self) {
            try JSONDecoder().decode(FirmwareWorkflowContext.self, from: stripped)
        }
    }

    @Test func exportsNormalBootArgumentsWithAndWithoutSerialConsole() throws {
        let profile = try #require(DeviceWorkflowRegistry.profiles.first)
        let source = try firmwareDirectory(identities: [
            identity(variant: "Developer Erase Install (IPSW)", ibss: "release/iBSS.im4p"),
        ])
        defer { try? FileManager.default.removeItem(at: source) }

        let plain = try FirmwareWorkflowContext.load(
            profile: profile, sourceRoot: source, serialConsole: false
        )
        #expect(plain.bootArguments.normal == IBSSBootArgsResolver.normalBootArguments(serial: false))
        #expect(!plain.bootArguments.normal.contains(SerialConsole.argument))

        let plainURL = source.appendingPathComponent("context-plain.json")
        try plain.write(to: plainURL)
        let plainJSON = try #require(
            JSONSerialization.jsonObject(with: Data(contentsOf: plainURL)) as? [String: Any]
        )
        let plainArgs = try #require(plainJSON["bootArguments"] as? [String: Any])
        #expect(plainArgs["normal"] as? String == plain.bootArguments.normal)
        let decodedPlain = try JSONDecoder().decode(
            FirmwareWorkflowContext.self, from: Data(contentsOf: plainURL)
        )
        #expect(decodedPlain.bootArguments.normal == plain.bootArguments.normal)

        let serial = try FirmwareWorkflowContext.load(
            profile: profile, sourceRoot: source, serialConsole: true
        )
        #expect(serial.bootArguments.normal == IBSSBootArgsResolver.normalBootArguments(serial: true))
        #expect(serial.bootArguments.normal.hasSuffix(SerialConsole.argument))
        #expect(serial.bootArguments.normal == "\(plain.bootArguments.normal) \(SerialConsole.argument)")

        let serialURL = source.appendingPathComponent("context-serial.json")
        try serial.write(to: serialURL)
        let serialJSON = try #require(
            JSONSerialization.jsonObject(with: Data(contentsOf: serialURL)) as? [String: Any]
        )
        let serialArgs = try #require(serialJSON["bootArguments"] as? [String: Any])
        #expect(serialArgs["normal"] as? String == serial.bootArguments.normal)
        let decodedSerial = try JSONDecoder().decode(
            FirmwareWorkflowContext.self, from: Data(contentsOf: serialURL)
        )
        #expect(decodedSerial.bootArguments.normal == serial.bootArguments.normal)
    }

    @Test func rejectsTraversalInManifestComponent() throws {
        let profile = try #require(DeviceWorkflowRegistry.profiles.first)
        let source = try firmwareDirectory(identities: [
            identity(variant: "Developer Erase Install (IPSW)", ibss: "../iBSS.im4p"),
        ])
        defer { try? FileManager.default.removeItem(at: source) }

        #expect(throws: PatchfinderError.self) {
            try FirmwareWorkflowContext.load(profile: profile, sourceRoot: source, serialConsole: false)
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
