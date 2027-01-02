import Foundation
import Img4tool

/// Creates a ticket-bearing IMG4 entirely in Swift.
///
/// The ticket is an IM4M obtained for the connected device. This operation
/// embeds it; it does not forge, alter, or re-sign Apple's manifest.
public enum IMG4Signing {
    public static func create(
        im4pData: Data,
        im4mData: Data,
        fourcc: String? = nil
    ) throws -> Data {
        let original = try IM4P(im4pData)
        let payload: IM4P
        if let fourcc {
            guard fourcc.utf8.count == 4 else {
                throw PatchfinderError.invalidFirmwareContainer(
                    "IMG4 fourcc must contain exactly four UTF-8 bytes"
                )
            }
            payload = try original.renamed(to: fourcc)
        } else {
            payload = original
        }
        let manifest = try IM4M(im4mData)
        let output = try IMG4(im4p: payload, im4m: manifest)

        // Parse the result before returning it. This catches a malformed vendor
        // encoding immediately, before a boot workflow sends it to a device.
        let verified = try IMG4(output.data)
        guard try verified.im4p().data == payload.data,
              try verified.im4m().data == manifest.data else {
            throw PatchfinderError.invalidFirmwareContainer(
                "IMG4 failed payload/manifest round-trip verification"
            )
        }
        return output.data
    }

    /// Read the IM4M back out of a ticket-bearing IMG4.
    ///
    /// Recovering the restore-bound APTicket from the device's own
    /// `sep-firmware.img4` used to run `img4tool -e -m`, which is an arm64-only
    /// bundled binary and so could not run on an Intel Mac. The vendored
    /// container code already parses this during `create`'s round-trip check.
    public static func extractManifest(from img4Data: Data) throws -> Data {
        // `im4m()` constructs an IM4M, so malformed manifest bytes throw there
        // rather than reaching a device.
        let manifest = try IMG4(img4Data).im4m().data
        guard !manifest.isEmpty else {
            throw PatchfinderError.invalidFirmwareContainer(
                "IMG4 contains no IM4M manifest"
            )
        }
        return manifest
    }

    /// The APNonce the embedded ticket was minted for.
    ///
    /// Apple's manifest carries it as a `BNCH` property inside the manifest
    /// body. `vendor/idevicerestore/src/img4.c` writes every property as a
    /// private-class high-tag-number wrapper around
    /// `SEQUENCE { IA5String <key>, <value> }`, so the shape to find is a
    /// constructed element whose children are exactly the IA5String "BNCH" and
    /// one primitive value. Only that shape is relied on, not a fixed tag
    /// number or nesting depth, so a differently wrapped but still conforming
    /// ticket is found, while one without `BNCH` fails instead of comparing
    /// against a guess.
    public static func manifestNonce(from img4Data: Data) throws -> Data {
        try nonce(inManifest: extractManifest(from: img4Data))
    }

    /// Decode the `assert-nonce` argument. Nothing is stripped or padded, and a
    /// sign or `0x` prefix is rejected: this string is compared byte for byte
    /// against the device's nonce, so a silently repaired value would report a
    /// match for a nonce the operator did not supply.
    public static func decodeNonceHex(_ text: String) throws -> Data {
        guard !text.isEmpty, text.count.isMultiple(of: 2) else {
            throw PatchfinderError.invalidFirmwareContainer(
                "nonce must be a non-empty, even-length hexadecimal string"
            )
        }
        let isHexDigits = text.allSatisfy { character in
            character.isASCII
                && (character.isNumber || ("a"..."f").contains(character)
                    || ("A"..."F").contains(character))
        }
        guard isHexDigits, let decoded = Data(hexadecimalString: text) else {
            throw PatchfinderError.invalidFirmwareContainer(
                "nonce must contain only hexadecimal digits"
            )
        }
        return decoded
    }

    /// Throw unless the ticket's `BNCH` is byte-for-byte `nonce`.
    ///
    /// The comparison is length-independent and branch-free per byte so it does
    /// not leak where two nonces first differ.
    public static func assertNonce(_ nonce: Data, in img4Data: Data) throws {
        let embedded = try manifestNonce(from: img4Data)
        var difference = UInt8(truncatingIfNeeded: embedded.count ^ nonce.count)
        for index in 0 ..< max(embedded.count, nonce.count) {
            let left = index < embedded.count ? embedded[embedded.startIndex + index] : 0
            let right = index < nonce.count ? nonce[nonce.startIndex + index] : 0
            difference |= left ^ right
        }
        guard difference == 0 else {
            // Never print either value: a nonce is device-specific material.
            throw PatchfinderError.invalidFirmwareContainer(
                "APTicket nonce does not match the device nonce"
            )
        }
    }

    private static let nonceKey = Array("BNCH".utf8)
    /// The manifest is a handful of nested SETs. Beyond this the input is not a
    /// ticket we understand, and recursing further only risks the stack.
    private static let maximumDepth = 12

    private struct Element {
        let tag: UInt8
        let value: Int
        let length: Int
        let size: Int
        var isConstructed: Bool { tag & 0x20 != 0 }
    }

    private static func nonce(inManifest manifest: Data) throws -> Data {
        let bytes = Array(manifest)
        var found: [Data] = []
        try scan(bytes, from: 0, to: bytes.count, depth: 0, into: &found)
        guard found.count == 1, let nonce = found.first else {
            if found.isEmpty {
                throw PatchfinderError.invalidFirmwareContainer(
                    "IMG4 manifest contains no BNCH (APNonce) property"
                )
            }
            throw PatchfinderError.invalidFirmwareContainer(
                "IMG4 manifest contains \(found.count) BNCH properties"
            )
        }
        return nonce
    }

    private static func scan(
        _ bytes: [UInt8],
        from lower: Int,
        to upper: Int,
        depth: Int,
        into found: inout [Data]
    ) throws {
        guard depth <= maximumDepth else {
            throw PatchfinderError.invalidFirmwareContainer(
                "IMG4 manifest nests deeper than \(maximumDepth) levels"
            )
        }
        for element in try elements(bytes, from: lower, to: upper) {
            guard element.isConstructed else { continue }
            let children = try elements(
                bytes, from: element.value, to: element.value + element.length
            )
            if children.count == 2,
               children[0].tag == 0x16,
               Array(bytes[children[0].value ..< children[0].value + children[0].length])
                    == nonceKey,
               !children[1].isConstructed,
               children[1].length > 0,
               children[1].length <= 64 {
                found.append(Data(
                    bytes[children[1].value ..< children[1].value + children[1].length]
                ))
            } else {
                try scan(
                    bytes, from: element.value, to: element.value + element.length,
                    depth: depth + 1, into: &found
                )
            }
        }
    }

    private static func elements(
        _ bytes: [UInt8],
        from lower: Int,
        to upper: Int
    ) throws -> [Element] {
        var result: [Element] = []
        var cursor = lower
        while cursor < upper {
            let element = try header(bytes, at: cursor, to: upper)
            result.append(element)
            cursor += element.size
        }
        return result
    }

    /// One tag/length/value header. `Img4tool`'s own DER reader is internal to
    /// that module, and the manifest's property wrappers use high-tag-number
    /// form that a fixed offset cannot skip, so the tag digits are walked here.
    private static func header(_ bytes: [UInt8], at offset: Int, to upper: Int) throws -> Element {
        var cursor = offset
        guard cursor < upper else { throw truncatedDer(offset) }
        let tag = bytes[cursor]
        cursor += 1
        if tag & 0x1F == 0x1F {
            // Base-128 tag number; a 32-bit fourcc needs at most five digits.
            var digits = 0
            while true {
                guard cursor < upper else { throw truncatedDer(offset) }
                let digit = bytes[cursor]
                cursor += 1
                digits += 1
                guard digits <= 5 else { throw truncatedDer(offset) }
                if digit & 0x80 == 0 { break }
            }
        }
        guard cursor < upper else { throw truncatedDer(offset) }
        let first = bytes[cursor]
        cursor += 1
        let length: Int
        if first < 0x80 {
            length = Int(first)
        } else if first == 0x80 {
            throw PatchfinderError.invalidFirmwareContainer(
                "IMG4 manifest uses indefinite-length DER at offset \(offset)"
            )
        } else {
            let count = Int(first & 0x7F)
            guard count <= 4, cursor + count <= upper else { throw truncatedDer(offset) }
            var value = 0
            for _ in 0 ..< count {
                value = (value << 8) | Int(bytes[cursor])
                cursor += 1
            }
            length = value
        }
        guard length >= 0, cursor + length <= upper else { throw truncatedDer(offset) }
        return Element(tag: tag, value: cursor, length: length, size: cursor + length - offset)
    }

    private static func truncatedDer(_ offset: Int) -> PatchfinderError {
        .invalidFirmwareContainer("IMG4 manifest is truncated at DER offset \(offset)")
    }
}
