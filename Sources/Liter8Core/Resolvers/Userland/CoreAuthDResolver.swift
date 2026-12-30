import Foundation

/// Skips coreauthd's call to `-[... startController]` whose completion path
/// enters the SEP-backed DTO ratchet parser.
///
/// The original beta-4 offset came from a device crash report, but crash PCs
/// are not a generalized locator. Here we resolve the `startController`
/// selector through Objective-C metadata, identify its optimized message-send
/// stub, then require exactly one direct caller in executable code. The next
/// instruction must reload X0 from `[SP,#8]`, matching the crash backtrace's
/// recorded return address and guarding against a different call to the same
/// selector in a future build.
public struct CoreAuthDResolver: Sendable {
    public static let name = "coreauthd"

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let metadata = try ObjCMetadata(image: image)
        let stubs = try metadata.selectorStubs(named: "startController")
        let stub = try stubs.uniqueCandidate(
            "\(Self.name) selector stub",
            offsets: { $0.map(\.stubOffset) }
        )

        let callOffset = try metadata.layout.directCallers(toFileOffset: stub.stubOffset, window: 8)
            .filter { try image.readUInt32(at: $0 + 4) == 0xF940_07E0 } // LDR X0,[SP,#8]
            .uniqueCandidate(Self.name)
        return [
            PatchRecord(
                id: "coreauthd.dto-ratchet.start-controller",
                component: "coreauthd",
                offset: callOffset,
                original: try image.readUInt32(at: callOffset),
                replacement: ARM64.nop,
                summary: "Skip the SEP-dependent DTO ratchet controller startup",
                evidence: [
                    "unique startController selector and Objective-C selector reference",
                    "optimized objc_msgSend selector stub at \(stub.stubOffset.hex)",
                    "unique BL caller followed by LDR X0,[SP,#8] at crash return address",
                ]
            ),
        ]
    }
}
