import Foundation
import Testing
@testable import Liter8Core

@Suite("IMG4Signing")
struct IMG4SigningTests {
    @Test func wrapsAndRetagsIM4PWithTicket() throws {
        let im4p = Data([
            0x30, 0x17,
            0x16, 0x04, 0x49, 0x4d, 0x34, 0x50, // "IM4P"
            0x16, 0x04, 0x69, 0x62, 0x65, 0x63, // "ibec"
            0x16, 0x04, 0x74, 0x65, 0x73, 0x74, // "test"
            0x04, 0x03, 0x61, 0x62, 0x63,       // payload "abc"
        ])
        let im4m = Data([
            0x30, 0x09,
            0x16, 0x04, 0x49, 0x4d, 0x34, 0x4d, // "IM4M"
            0x02, 0x01, 0x00,
        ])

        let output = try IMG4Signing.create(
            im4pData: im4p,
            im4mData: im4m,
            fourcc: "rkrn"
        )

        #expect(output.starts(with: [0x30]))
        #expect(output.range(of: Data("IMG4".utf8)) != nil)
        #expect(output.range(of: Data("rkrn".utf8)) != nil)
        #expect(output.range(of: Data("IM4M".utf8)) != nil)
    }

    @Test func rejectsNonFourCCOverride() {
        #expect(throws: Error.self) {
            try IMG4Signing.create(
                im4pData: Data(),
                im4mData: Data(),
                fourcc: "kernel"
            )
        }
    }

    /// Recovering the ticket from a device's `sep-firmware.img4` replaces an
    /// `img4tool -e -m` call, so extraction has to return the same bytes that
    /// went in rather than a re-encoding of them.
    @Test func extractsTheSameManifestThatWasEmbedded() throws {
        let im4p = Data([
            0x30, 0x17,
            0x16, 0x04, 0x49, 0x4d, 0x34, 0x50,
            0x16, 0x04, 0x69, 0x62, 0x65, 0x63,
            0x16, 0x04, 0x74, 0x65, 0x73, 0x74,
            0x04, 0x03, 0x61, 0x62, 0x63,
        ])
        let im4m = Data([
            0x30, 0x09,
            0x16, 0x04, 0x49, 0x4d, 0x34, 0x4d,
            0x02, 0x01, 0x00,
        ])

        let container = try IMG4Signing.create(im4pData: im4p, im4mData: im4m)
        #expect(try IMG4Signing.extractManifest(from: container) == im4m)
    }

    @Test func refusesInputThatIsNotAnIMG4() {
        // An IM4M on its own is the mistake worth catching: it is what the
        // caller wants out, so it is the easy argument to pass in by accident.
        let im4m = Data([
            0x30, 0x09,
            0x16, 0x04, 0x49, 0x4d, 0x34, 0x4d,
            0x02, 0x01, 0x00,
        ])
        #expect(throws: Error.self) {
            try IMG4Signing.extractManifest(from: im4m)
        }
        #expect(throws: Error.self) {
            try IMG4Signing.extractManifest(from: Data([0x41, 0x42, 0x43]))
        }
        #expect(throws: Error.self) {
            try IMG4Signing.extractManifest(from: Data())
        }
    }
}

/// The nonce assertion is what stops a ticket minted for one APNonce from
/// being sent to a device presenting another, and the device only discovers
/// that after the whole boot chain has been uploaded. Every test below builds
/// its DER by hand: no Apple ticket is committed, and the point of the parser
/// is to read a layout nothing in this repository can round-trip.
@Suite("IMG4Signing nonce")
struct IMG4SigningNonceTests {
    private static let nonce = Data([
        0x9a, 0x1c, 0x00, 0x2e, 0x5f, 0x71, 0x44, 0xa0, 0x13, 0xd5,
        0x8b, 0x6c, 0xe0, 0x77, 0x21, 0xf9, 0x03, 0x58, 0xce, 0x64,
    ])

    @Test func readsTheNonceFromAPropertyShapedLikeTheManifestEncoder() throws {
        let container = try IMG4Signing.create(
            im4pData: im4p(),
            im4mData: manifest(nonce: Self.nonce)
        )
        #expect(try IMG4Signing.manifestNonce(from: container) == Self.nonce)
        #expect(throws: Never.self) {
            try IMG4Signing.assertNonce(Self.nonce, in: container)
        }
    }

    @Test func refusesATicketForAnotherNonce() throws {
        let container = try IMG4Signing.create(
            im4pData: im4p(),
            im4mData: manifest(nonce: Self.nonce)
        )
        var other = Self.nonce
        other[other.startIndex] ^= 0x01
        #expect(throws: Error.self) {
            try IMG4Signing.assertNonce(other, in: container)
        }
        // A prefix must not match either: the length check is part of the test.
        #expect(throws: Error.self) {
            try IMG4Signing.assertNonce(Self.nonce.prefix(19), in: container)
        }
    }

    @Test func refusesAManifestWithoutANonce() throws {
        let container = try IMG4Signing.create(
            im4pData: im4p(),
            im4mData: manifest(nonce: nil)
        )
        #expect(throws: Error.self) {
            try IMG4Signing.manifestNonce(from: container)
        }
    }

    /// Two BNCH properties cannot both be the answer, and picking the first
    /// would be the same guess the boot path must never make.
    @Test func refusesADuplicatedNonce() throws {
        let container = try IMG4Signing.create(
            im4pData: im4p(),
            im4mData: manifest(nonce: Self.nonce, duplicate: true)
        )
        #expect(throws: Error.self) {
            try IMG4Signing.manifestNonce(from: container)
        }
    }

    @Test func refusesTruncatedManifestAndTruncatedNonceArgument() throws {
        var broken = manifest(nonce: Self.nonce)
        broken.removeLast()
        if let container = try? IMG4Signing.create(im4pData: im4p(), im4mData: broken) {
            #expect(throws: Error.self) {
                try IMG4Signing.manifestNonce(from: container)
            }
        }
        // The IM4M header itself no longer parses once its length overruns.
        let container = try IMG4Signing.create(
            im4pData: im4p(),
            im4mData: manifest(nonce: Self.nonce)
        )
        var truncated = container
        truncated.removeLast(truncated.count / 2)
        #expect(throws: Error.self) {
            try IMG4Signing.manifestNonce(from: truncated)
        }
    }

    @Test func validatesTheNonceArgumentStrictly() throws {
        let hex = Self.nonce.hexadecimalString
        #expect(try IMG4Signing.decodeNonceHex(hex) == Self.nonce)
        #expect(try IMG4Signing.decodeNonceHex(hex.uppercased()) == Self.nonce)

        for rejected in ["", "abc", "0x9100", "+9100", "-9100", "9 1", "zz", "\(hex)0"] {
            #expect(throws: Error.self) {
                try IMG4Signing.decodeNonceHex(rejected)
            }
        }
    }

    @Test func verifiesAndRejectsNoncesOnRetaggedContainers() throws {
        let container = try IMG4Signing.create(
            im4pData: im4p(),
            im4mData: manifest(nonce: Self.nonce),
            fourcc: "rkrn"
        )
        #expect(container.range(of: Data("rkrn".utf8)) != nil)
        #expect(try IMG4Signing.manifestNonce(from: container) == Self.nonce)
        #expect(throws: Never.self) {
            try IMG4Signing.assertNonce(Self.nonce, in: container)
        }

        var other = Self.nonce
        other[other.startIndex] ^= 0x80
        #expect(throws: Error.self) {
            try IMG4Signing.assertNonce(other, in: container)
        }
    }

    private func im4p() -> Data {
        Data([
            0x30, 0x17,
            0x16, 0x04, 0x49, 0x4d, 0x34, 0x50, // "IM4P"
            0x16, 0x04, 0x69, 0x62, 0x65, 0x63, // "ibec"
            0x16, 0x04, 0x74, 0x65, 0x73, 0x74, // "test"
            0x04, 0x03, 0x61, 0x62, 0x63,       // payload
        ])
    }

    /// `IM4M ::= SEQUENCE { IA5String "IM4M", SET { SEQUENCE { IA5String "MANB",
    /// SET { <property> } } }, SET { }, OCTET STRING }`, with the property
    /// written the way `vendor/idevicerestore/src/img4.c` writes it: a
    /// private-class high-tag-number wrapper around
    /// `SEQUENCE { IA5String "BNCH", OCTET STRING <nonce> }`.
    private func manifest(nonce: Data?, duplicate: Bool = false) -> Data {
        var properties: [Data] = []
        properties.append(property(key: "BORD", value: der(tag: 0x02, value: Data([0x04]))))
        if let nonce {
            properties.append(property(key: "BNCH", value: der(tag: 0x04, value: nonce)))
        }
        if duplicate, let nonce {
            properties.append(property(key: "BNCH", value: der(tag: 0x04, value: nonce)))
        }
        let manb = sequence([ia5("MANB"), set(properties)])
        let body = sequence([ia5("IM4M"), set([manb]), set([]), der(tag: 0x04, value: Data([0x00]))])
        return body
    }

    private func property(key: String, value: Data) -> Data {
        let fourcc = Array(key.utf8).reduce(0) { ($0 << 8) | UInt32($1) }
        var digits: [UInt8] = []
        var remaining = fourcc
        repeat {
            digits.insert(UInt8(remaining & 0x7F), at: 0)
            remaining >>= 7
        } while remaining > 0
        for index in 0 ..< (digits.count - 1) {
            digits[index] |= 0x80
        }
        // The private wrapper carries its own length: Apple's tickets are valid
        // DER, so the element is tag, length, then the SEQUENCE. The vendored C
        // writer hardcodes a five-byte tag header and omits that length, which
        // is not a layout a parser can follow, so it is not copied here.
        let inner = sequence([ia5(key), value])
        return Data([0xFF] + digits) + lengthBytes(inner.count) + inner
    }

    private func ia5(_ string: String) -> Data {
        der(tag: 0x16, value: Data(string.utf8))
    }

    private func set(_ elements: [Data]) -> Data {
        der(tag: 0x31, value: elements.reduce(Data(), +))
    }

    private func sequence(_ elements: [Data]) -> Data {
        der(tag: 0x30, value: elements.reduce(Data(), +))
    }

    private func der(tag: UInt8, value: Data) -> Data {
        Data([tag]) + lengthBytes(value.count) + value
    }

    private func lengthBytes(_ count: Int) -> Data {
        if count < 0x80 {
            return Data([UInt8(count)])
        } else if count < 0x100 {
            return Data([0x81, UInt8(count)])
        } else {
            return Data([0x82, UInt8(count >> 8), UInt8(count & 0xFF)])
        }
    }
}
