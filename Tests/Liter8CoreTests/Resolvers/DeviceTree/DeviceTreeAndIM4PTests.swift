import CryptoKit
import Foundation
import XCTest
@testable import Liter8Core

final class DeviceTreeAndIM4PTests: XCTestCase {
    private var researchRoot: URL {
        // Large Apple firmware files are local research inputs and are never
        // committed to the public package.
        liter8PrivateFixtureRoot(from: #filePath)
    }

    private func localFile(_ relativePath: String) throws -> URL {
        let url = researchRoot.appendingPathComponent(relativePath)
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw XCTSkip("local firmware fixture is absent: \(relativePath)")
        }
        return url
    }

    private func sha256(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    func testRestoreDeviceTreeMatchesPythonReferenceExactly() throws {
        let source = try Data(contentsOf: localFile("work-27.0b4-n104/DeviceTree.raw"))
        let result = try DeviceTreePatcher.patch(source, plan: .restore)

        XCTAssertEqual(result.data.count, 234_928)
        XCTAssertEqual(sha256(result.data), "f5bb2e901a5261051ee481af26348498c5697222d22a542cc6ef0b22aec4f54a")
        XCTAssertEqual(result.changes, [
            DeviceTreeChange(
                operation: "del-prop",
                path: "/defaults/content-protect",
                disposition: .removed
            ),
        ])
    }

    func testNormalDeviceTreeIsByteIdenticalToReviewedPythonOutput() throws {
        let source = try Data(contentsOf: localFile("work-27.0b4-n104/DeviceTree.raw"))
        let pythonOutput = try Data(contentsOf: localFile("work-27.0b4-n104/DeviceTree_patched.raw"))
        let result = try DeviceTreePatcher.patch(source, plan: .normal)

        XCTAssertEqual(result.data, pythonOutput)
        XCTAssertEqual(sha256(result.data), "bc942f707c4e3db063bdc2f8519d19d6c6d8baa77d11c9c0822618ce142c459b")
        XCTAssertEqual(result.changes.map(\.disposition), [.removed, .added, .added, .updated])
    }

    func testNormalDeviceTreePlanIsIdempotent() throws {
        let source = try Data(contentsOf: localFile("work-27.0b4-n104/DeviceTree.raw"))
        let first = try DeviceTreePatcher.patch(source, plan: .normal)
        let second = try DeviceTreePatcher.patch(first.data, plan: .normal)

        XCTAssertEqual(second.data, first.data)
        XCTAssertTrue(second.changes.allSatisfy { $0.disposition == .alreadyApplied })
    }

    func testVendorExtractsAndRepackagesDeviceTreeIM4P() throws {
        let im4pURL = try localFile("ipsw/n104_24A5390f/Firmware/all_flash/DeviceTree.n104ap.im4p")
        let rawURL = try localFile("work-27.0b4-n104/DeviceTree.raw")
        let expectedPayload = try Data(contentsOf: rawURL)
        let artifact = try FirmwareArtifact(contentsOf: im4pURL)

        XCTAssertEqual(artifact.kind, .im4p)
        XCTAssertEqual(artifact.fourcc, "dtre")
        XCTAssertEqual(artifact.payload, expectedPayload)

        let rebuilt = try artifact.encoded(replacingPayloadWith: expectedPayload)
        let roundTrip = try FirmwareArtifact(data: rebuilt)
        XCTAssertEqual(roundTrip.kind, .im4p)
        XCTAssertEqual(roundTrip.fourcc, "dtre")
        XCTAssertEqual(roundTrip.payload, expectedPayload)
    }

    func testDeviceTreeCanPatchAnIM4PWithoutLeavingSwift() throws {
        let im4pURL = try localFile("ipsw/n104_24A5390f/Firmware/all_flash/DeviceTree.n104ap.im4p")
        let artifact = try FirmwareArtifact(contentsOf: im4pURL)
        let patched = try DeviceTreePatcher.patch(artifact.payload, plan: .normal)
        let encoded = try artifact.encoded(replacingPayloadWith: patched.data)
        let reopened = try FirmwareArtifact(data: encoded)

        XCTAssertEqual(reopened.kind, .im4p)
        XCTAssertEqual(reopened.fourcc, "dtre")
        XCTAssertEqual(reopened.payload, patched.data)
        try DeviceTreePatcher.verify(reopened.payload, plan: .normal)
    }

    func testTXMRepackPreservesApplePAYPTail() throws {
        let url = try localFile("ipsw/n104_24A5390f/Firmware/txm.iphoneos.release.im4p")
        let original = try Data(contentsOf: url)
        let artifact = try FirmwareArtifact(data: original)
        XCTAssertEqual(artifact.fourcc, "trxm")

        // PAYP begins ten bytes before its ASCII marker. Preserve that entire
        // DER child, not merely the marker and bytes that follow it.
        let marker = Data("PAYP".utf8)
        guard let markerRange = original.range(of: marker, options: .backwards) else {
            return XCTFail("beta-4 TXM fixture has no PAYP metadata")
        }
        XCTAssertGreaterThanOrEqual(markerRange.lowerBound, 10)
        let expectedTail = original[(markerRange.lowerBound - 10)..<original.endIndex]

        let rebuilt = try artifact.encoded(replacingPayloadWith: artifact.payload)
        XCTAssertTrue(rebuilt.suffix(expectedTail.count).elementsEqual(expectedTail))

        let reopened = try FirmwareArtifact(data: rebuilt)
        XCTAssertEqual(reopened.fourcc, "trxm")
        XCTAssertEqual(reopened.payload, artifact.payload)
    }

    func testNormalWithSEPDeviceTreeRemovesContentProtectAndOmitsDiagnosticsProperties() throws {
        let priorDemote = ProcessInfo.processInfo.environment[APDemotion.environmentKey]
        unsetenv(APDemotion.environmentKey)
        defer { restoreEnvironment(APDemotion.environmentKey, value: priorDemote) }

        XCTAssertEqual(DeviceTreePatchPlan.normalWithSEP.rawValue, "devicetree-normal-sep")

        let source = makeSyntheticDeviceTree(
            defaults: [
                ("content-protect", littleEndianOne),
                ("preserve-me", Data("yes\0".utf8)),
            ],
            product: [
                ("product-name", Data("iPhone11,6\0".utf8)),
            ],
            chosen: [
                ("boot-flag", littleEndianUInt32(7)),
            ]
        )

        let sepResult = try DeviceTreePatcher.patch(source, plan: .normalWithSEP)
        XCTAssertEqual(sepResult.changes, [
            DeviceTreeChange(
                operation: "del-prop",
                path: "/defaults/content-protect",
                disposition: .removed
            ),
            DeviceTreeChange(
                operation: "set-prop",
                path: "/defaults/no-effaceable-storage",
                disposition: .added
            ),
            DeviceTreeChange(
                operation: "set-prop",
                path: "/chosen/ephemeral-storage",
                disposition: .added
            ),
        ])
        try DeviceTreePatcher.verify(sepResult.data, plan: .normalWithSEP)

        let parsed = try parseSyntheticDeviceTree(sepResult.data)
        XCTAssertNil(parsed["defaults"]?["content-protect"])
        XCTAssertEqual(parsed["defaults"]?["preserve-me"], Data("yes\0".utf8))
        XCTAssertEqual(parsed["defaults"]?["no-effaceable-storage"], littleEndianOne)
        XCTAssertNil(parsed["product"]?["boot-ios-diagnostics"])
        XCTAssertEqual(parsed["chosen"]?["ephemeral-storage"], littleEndianOne)
        XCTAssertNil(parsed["chosen"]?["effective-security-mode-sep"])
        XCTAssertEqual(parsed["product"]?["product-name"], Data("iPhone11,6\0".utf8))
        XCTAssertEqual(parsed["chosen"]?["boot-flag"], littleEndianUInt32(7))

        // Contrast with `.normal`, which adds the three diagnostics/ephemeral overrides.
        let normalResult = try DeviceTreePatcher.patch(source, plan: .normal)
        let normalParsed = try parseSyntheticDeviceTree(normalResult.data)
        XCTAssertEqual(normalParsed["defaults"]?["no-effaceable-storage"], littleEndianOne)
        XCTAssertEqual(normalParsed["product"]?["boot-ios-diagnostics"], littleEndianOne)
        XCTAssertEqual(normalParsed["chosen"]?["ephemeral-storage"], littleEndianOne)

        // Lossless round-trip and idempotency when re-patched.
        let second = try DeviceTreePatcher.patch(sepResult.data, plan: .normalWithSEP)
        XCTAssertEqual(second.data, sepResult.data)
        XCTAssertEqual(second.changes, [
            DeviceTreeChange(
                operation: "del-prop",
                path: "/defaults/content-protect",
                disposition: .alreadyApplied
            ),
            DeviceTreeChange(
                operation: "set-prop",
                path: "/defaults/no-effaceable-storage",
                disposition: .alreadyApplied
            ),
            DeviceTreeChange(
                operation: "set-prop",
                path: "/chosen/ephemeral-storage",
                disposition: .alreadyApplied
            ),
        ])
    }

    func testNormalWithSEPDeviceTreeVerifyFailsWhenContentProtectIsPresent() throws {
        let source = makeSyntheticDeviceTree(
            defaults: [("content-protect", littleEndianOne)],
            product: [],
            chosen: []
        )

        XCTAssertThrowsError(try DeviceTreePatcher.verify(source, plan: .normalWithSEP)) { error in
            XCTAssertEqual(
                error as? PatchfinderError,
                .deviceTreeVerificationFailed("/defaults/content-protect")
            )
        }
    }

    func testNormalWithSEPDeviceTreeAppliesAPDemotionOnlyWhenRequested() throws {
        let priorDemote = ProcessInfo.processInfo.environment[APDemotion.environmentKey]
        setenv(APDemotion.environmentKey, "1", 1)
        defer { restoreEnvironment(APDemotion.environmentKey, value: priorDemote) }

        let source = makeSyntheticDeviceTree(
            defaults: [("content-protect", littleEndianOne)],
            product: [],
            chosen: []
        )

        let result = try DeviceTreePatcher.patch(source, plan: .normalWithSEP)
        try DeviceTreePatcher.verify(result.data, plan: .normalWithSEP)

        let parsed = try parseSyntheticDeviceTree(result.data)
        XCTAssertNil(parsed["defaults"]?["content-protect"])
        XCTAssertEqual(parsed["defaults"]?["no-effaceable-storage"], littleEndianOne)
        XCTAssertNil(parsed["product"]?["boot-ios-diagnostics"])
        XCTAssertNil(parsed["product"]?["unique-model"])
        XCTAssertEqual(parsed["chosen"]?["ephemeral-storage"], littleEndianOne)
        XCTAssertEqual(parsed["chosen"]?["effective-security-mode-sep"], littleEndianOne)
    }

    func testNormalHybridSEPDeviceTreeDerivesUniqueModelFromCompatible() throws {
        let priorDemote = ProcessInfo.processInfo.environment[APDemotion.environmentKey]
        unsetenv(APDemotion.environmentKey)
        defer { restoreEnvironment(APDemotion.environmentKey, value: priorDemote) }

        XCTAssertEqual(DeviceTreePatchPlan.normalHybridSEP.rawValue, "devicetree-normal-hybrid-sep")

        let source = makeSyntheticDeviceTree(
            root: [("compatible", Data("D331pAP\0iPhone11,6\0AppleARM\0".utf8))],
            defaults: [("content-protect", littleEndianOne)],
            product: [("product-name", Data("iPhone XS Max\0".utf8))],
            chosen: []
        )

        // Non-hybrid `.normalWithSEP` must NOT gain `/product/unique-model` or the AMFI switch.
        let nonHybrid = try DeviceTreePatcher.patch(source, plan: .normalWithSEP)
        let nonHybridParsed = try parseSyntheticDeviceTree(nonHybrid.data)
        XCTAssertNil(nonHybridParsed["product"]?["unique-model"])
        XCTAssertNil(nonHybridParsed["chosen"]?["amfi-allows-trust-cache-load"])

        // The stock iBoot template publishes the switch as a 4-byte zero; the hybrid plan
        // updates it in place to 1 and leaves the non-hybrid plans untouched.
        let stockSwitch = makeSyntheticDeviceTree(
            root: [("compatible", Data("D331pAP\0iPhone11,6\0AppleARM\0".utf8))],
            defaults: [],
            product: [],
            chosen: [("amfi-allows-trust-cache-load", littleEndianUInt32(0))]
        )
        let switched = try DeviceTreePatcher.patch(stockSwitch, plan: .normalHybridSEP)
        XCTAssertTrue(switched.changes.contains(
            DeviceTreeChange(operation: "set-prop", path: "/chosen/amfi-allows-trust-cache-load", disposition: .updated)
        ))
        XCTAssertEqual(try parseSyntheticDeviceTree(switched.data)["chosen"]?["amfi-allows-trust-cache-load"], littleEndianOne)
        let stockNonHybrid = try DeviceTreePatcher.patch(stockSwitch, plan: .normalWithSEP)
        XCTAssertEqual(
            try parseSyntheticDeviceTree(stockNonHybrid.data)["chosen"]?["amfi-allows-trust-cache-load"],
            littleEndianUInt32(0)
        )

        let hybrid = try DeviceTreePatcher.patch(source, plan: .normalHybridSEP)
        XCTAssertEqual(hybrid.changes, [
            DeviceTreeChange(operation: "del-prop", path: "/defaults/content-protect", disposition: .removed),
            DeviceTreeChange(operation: "set-prop", path: "/defaults/no-effaceable-storage", disposition: .added),
            DeviceTreeChange(operation: "set-prop", path: "/chosen/ephemeral-storage", disposition: .added),
            DeviceTreeChange(operation: "set-prop", path: "/chosen/amfi-allows-trust-cache-load", disposition: .added),
            DeviceTreeChange(operation: "set-prop", path: "/product/unique-model", disposition: .added),
        ])
        try DeviceTreePatcher.verify(hybrid.data, plan: .normalHybridSEP)

        let parsed = try parseSyntheticDeviceTree(hybrid.data)
        XCTAssertNil(parsed["defaults"]?["content-protect"])
        XCTAssertEqual(parsed["defaults"]?["no-effaceable-storage"], littleEndianOne)
        XCTAssertEqual(parsed["chosen"]?["ephemeral-storage"], littleEndianOne)
        XCTAssertEqual(parsed["chosen"]?["amfi-allows-trust-cache-load"], littleEndianOne)
        XCTAssertNil(parsed["product"]?["boot-ios-diagnostics"])
        XCTAssertEqual(parsed["product"]?["unique-model"], Data("D331pAP\0".utf8))
        XCTAssertEqual(parsed["product"]?["product-name"], Data("iPhone XS Max\0".utf8))

        // Idempotent on re-application.
        let second = try DeviceTreePatcher.patch(hybrid.data, plan: .normalHybridSEP)
        XCTAssertEqual(second.data, hybrid.data)
        XCTAssertTrue(second.changes.allSatisfy { $0.disposition == .alreadyApplied })

        // Verify accepts DEV suffix boards as well.
        let devTree = makeSyntheticDeviceTree(
            root: [("compatible", Data("N104DEV\0iPhone12,1\0AppleARM\0".utf8))],
            defaults: [],
            product: [],
            chosen: []
        )
        let devResult = try DeviceTreePatcher.patch(devTree, plan: .normalHybridSEP)
        XCTAssertEqual(try parseSyntheticDeviceTree(devResult.data)["product"]?["unique-model"], Data("N104DEV\0".utf8))
    }

    func testNormalHybridSEPDeviceTreeGuardsInvalidAndMismatchedUniqueModel() throws {
        let priorDemote = ProcessInfo.processInfo.environment[APDemotion.environmentKey]
        unsetenv(APDemotion.environmentKey)
        defer { restoreEnvironment(APDemotion.environmentKey, value: priorDemote) }

        let invalidTrees: [(String, [(String, Data)])] = [
            ("missing compatible", []),
            ("unterminated compatible", [("compatible", Data("D331pAP".utf8))]),
            ("non-AP/DEV suffix", [("compatible", Data("iPhone11,6\0AppleARM\0".utf8))]),
            ("non-alphanumeric token", [("compatible", Data("D331-AP\0AppleARM\0".utf8))]),
            ("too short", [("compatible", Data("AP\0".utf8))]),
        ]
        for (label, rootProps) in invalidTrees {
            let tree = makeSyntheticDeviceTree(root: rootProps, defaults: [], product: [], chosen: [])
            XCTAssertThrowsError(try DeviceTreePatcher.patch(tree, plan: .normalHybridSEP), label)
        }

        // Verify fails when unique-model is absent or mismatched, and patch corrects a stale value.
        let missingUM = makeSyntheticDeviceTree(
            root: [("compatible", Data("D331pAP\0iPhone11,6\0AppleARM\0".utf8))],
            defaults: [("no-effaceable-storage", littleEndianOne)],
            product: [],
            chosen: [("ephemeral-storage", littleEndianOne), ("amfi-allows-trust-cache-load", littleEndianOne)]
        )
        XCTAssertThrowsError(try DeviceTreePatcher.verify(missingUM, plan: .normalHybridSEP)) { error in
            XCTAssertEqual(
                error as? PatchfinderError,
                .deviceTreeVerificationFailed("/product/unique-model")
            )
        }

        let mismatchedUM = makeSyntheticDeviceTree(
            root: [("compatible", Data("D331pAP\0iPhone11,6\0AppleARM\0".utf8))],
            defaults: [("no-effaceable-storage", littleEndianOne)],
            product: [("unique-model", Data("D431AP\0".utf8))],
            chosen: [("ephemeral-storage", littleEndianOne), ("amfi-allows-trust-cache-load", littleEndianOne)]
        )
        XCTAssertThrowsError(try DeviceTreePatcher.verify(mismatchedUM, plan: .normalHybridSEP)) { error in
            XCTAssertEqual(
                error as? PatchfinderError,
                .deviceTreeVerificationFailed("/product/unique-model")
            )
        }
        let repaired = try DeviceTreePatcher.patch(mismatchedUM, plan: .normalHybridSEP)
        XCTAssertEqual(
            repaired.changes.last,
            DeviceTreeChange(operation: "set-prop", path: "/product/unique-model", disposition: .updated)
        )
        XCTAssertEqual(try parseSyntheticDeviceTree(repaired.data)["product"]?["unique-model"], Data("D331pAP\0".utf8))
    }

    // MARK: - Synthetic DeviceTree helpers

    private var littleEndianOne: Data { littleEndianUInt32(1) }

    private func littleEndianUInt32(_ value: UInt32) -> Data {
        var little = value.littleEndian
        return withUnsafeBytes(of: &little) { Data($0) }
    }

    private func restoreEnvironment(_ key: String, value: String?) {
        if let value {
            setenv(key, value, 1)
        } else {
            unsetenv(key)
        }
    }

    private func makeSyntheticDeviceTree(
        root: [(String, Data)] = [],
        defaults: [(String, Data)],
        product: [(String, Data)],
        chosen: [(String, Data)]
    ) -> Data {
        func encodeProperty(name: String, value: Data) -> Data {
            var nameBytes = Data(name.utf8)
            precondition(nameBytes.count < 32)
            nameBytes.append(Data(repeating: 0, count: 32 - nameBytes.count))
            var out = nameBytes
            out.append(littleEndianUInt32(UInt32(value.count)))
            out.append(value)
            let padded = (value.count + 3) & ~3
            out.append(Data(repeating: 0, count: padded - value.count))
            return out
        }

        func encodeNode(name: String, properties: [(String, Data)], children: [Data]) -> Data {
            let allProps = [("name", Data((name + "\0").utf8))] + properties
            var out = Data()
            out.append(littleEndianUInt32(UInt32(allProps.count)))
            out.append(littleEndianUInt32(UInt32(children.count)))
            for (propName, propValue) in allProps {
                out.append(encodeProperty(name: propName, value: propValue))
            }
            for child in children {
                out.append(child)
            }
            return out
        }

        let children = [
            encodeNode(name: "defaults", properties: defaults, children: []),
            encodeNode(name: "product", properties: product, children: []),
            encodeNode(name: "chosen", properties: chosen, children: []),
        ]
        return encodeNode(name: "device-tree", properties: root, children: children)
    }

    private func parseSyntheticDeviceTree(_ data: Data) throws -> [String: [String: Data]] {
        func readU32(_ offset: Int) -> UInt32 {
            data.withUnsafeBytes { raw in
                UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: offset, as: UInt32.self))
            }
        }

        func readNode(at offset: Int) throws -> (name: String, props: [String: Data], children: [(String, [String: Data])], end: Int) {
            let propCount = Int(readU32(offset))
            let childCount = Int(readU32(offset + 4))
            var cursor = offset + 8
            var props: [String: Data] = [:]
            for _ in 0..<propCount {
                let rawName = data.subdata(in: cursor..<(cursor + 32))
                let nameEnd = rawName.firstIndex(of: 0) ?? rawName.endIndex
                let name = String(decoding: rawName[..<nameEnd], as: UTF8.self)
                let length = Int(readU32(cursor + 32) & ~UInt32(0x8000_0000))
                let valueStart = cursor + 36
                props[name] = data.subdata(in: valueStart..<(valueStart + length))
                cursor = valueStart + ((length + 3) & ~3)
            }
            var children: [(String, [String: Data])] = []
            for _ in 0..<childCount {
                let child = try readNode(at: cursor)
                children.append((child.name, child.props))
                cursor = child.end
            }
            let rawNodeName = props["name"] ?? Data()
            let nodeEnd = rawNodeName.firstIndex(of: 0) ?? rawNodeName.endIndex
            let nodeName = String(decoding: rawNodeName[..<nodeEnd], as: UTF8.self)
            return (nodeName, props, children, cursor)
        }

        let root = try readNode(at: 0)
        XCTAssertEqual(root.end, data.count)
        return Dictionary(uniqueKeysWithValues: root.children)
    }
}
