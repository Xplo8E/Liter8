import Testing
@testable import Liter8Core

@Suite("JailbreakMode and JBRand")
struct JailbreakModeTests {
    @Test func jailbreakModeRawValuesAndCases() {
        #expect(JailbreakMode.allCases == [.rootless, .roothide])
        #expect(JailbreakMode(rawValue: "rootless") == .rootless)
        #expect(JailbreakMode(rawValue: "roothide") == .roothide)
        #expect(JailbreakMode.rootless.rawValue == "rootless")
        #expect(JailbreakMode.roothide.rawValue == "roothide")
        #expect(JailbreakMode.environmentKey == "LITER8_JB_MODE")

        #expect(JailbreakMode(rawValue: "") == nil)
        #expect(JailbreakMode(rawValue: "invalid") == nil)
        #expect(JailbreakMode(rawValue: "ROOTHIDE") == nil)
        #expect(JailbreakMode(rawValue: "rootless ") == nil)
    }

    @Test func jbrandChecksumMatchesUpperSevenBytesXOR() {
        #expect(JBRand.checksum(0) == 0)
        #expect(JBRand.checksum(0x0100_0000_0000_0000) == 0x01)
        #expect(JBRand.checksum(0x0100_0000_0000_00FF) == 0x01)
        // 0x12 ^ 0x34 ^ 0x56 ^ 0x78 ^ 0x9A ^ 0xBC ^ 0xDE == 0xF0
        #expect(JBRand.checksum(0x1234_5678_9ABC_DE00) == 0xF0)
        #expect(JBRand.checksum(0x1234_5678_9ABC_DEFF) == 0xF0)
    }

    @Test func jbrandIsValidEnforcesNonZeroAndChecksum() {
        #expect(JBRand.isValid(0) == false)
        #expect(JBRand.isValid(0x0000_0000_0000_0001) == false)
        #expect(JBRand.isValid(0x0101_0000_0000_0000) == true)
        #expect(JBRand.isValid(0x0100_0000_0000_0001) == true)
        #expect(JBRand.isValid(0x0000_0001_0000_0001) == true)
        #expect(JBRand.isValid(0x1234_5678_9ABC_DEF0) == true)
        #expect(JBRand.isValid(0x1234_5678_9ABC_DEF1) == false)
    }

    @Test func jbrandGenerateProducesValidNonZeroChecksummedValues() {
        var generated = Set<UInt64>()
        for _ in 0..<64 {
            let value = JBRand.generate()
            #expect(value != 0)
            #expect(JBRand.isValid(value))
            let name = JBRand.directoryName(for: value)
            #expect(JBRand.isValidDirectoryName(name))
            generated.insert(value)
        }
        #expect(generated.count > 1)
    }

    @Test func directoryNameFormatsZeroPaddedUppercaseHex() {
        #expect(JBRand.directoryName(for: 0x0000_0001_0000_0001) == ".jbroot-0000000100000001")
        #expect(JBRand.directoryName(for: 0x1234_5678_9ABC_DEF0) == ".jbroot-123456789ABCDEF0")
    }

    @Test func isValidDirectoryNameAcceptsValidAndRejectsInvalidInputs() {
        #expect(JBRand.isValidDirectoryName(".jbroot-123456789ABCDEF0") == true)
        #expect(JBRand.isValidDirectoryName(".jbroot-0101000000000000") == true)
        #expect(JBRand.isValidDirectoryName(".jbroot-0000000100000001") == true)
        #expect(JBRand.isValidDirectoryName(".jbroot-0100000000000001") == true)

        // Zero value is invalid even though checksum(0) == 0.
        #expect(JBRand.isValidDirectoryName(".jbroot-0000000000000000") == false)
        // Bad checksum.
        #expect(JBRand.isValidDirectoryName(".jbroot-123456789ABCDEF1") == false)
        // Lowercase hex must be rejected.
        #expect(JBRand.isValidDirectoryName(".jbroot-123456789abcdef0") == false)
        #expect(JBRand.isValidDirectoryName(".jbroot-123456789ABCDEf0") == false)
        // Wrong lengths.
        #expect(JBRand.isValidDirectoryName(".jbroot-") == false)
        #expect(JBRand.isValidDirectoryName(".jbroot-123456789ABCDEF") == false)
        #expect(JBRand.isValidDirectoryName(".jbroot-123456789ABCDEF00") == false)
        // Wrong prefix / non-hex characters.
        #expect(JBRand.isValidDirectoryName("jbroot-123456789ABCDEF0") == false)
        #expect(JBRand.isValidDirectoryName(".jbroot_123456789ABCDEF0") == false)
        #expect(JBRand.isValidDirectoryName(".jbroot-123456789ABCDEG0") == false)
        #expect(JBRand.isValidDirectoryName(".jbroot-+23456789ABCDEF0") == false)
        // Path traversal / full path / trailing slash / newline.
        #expect(JBRand.isValidDirectoryName("../.jbroot-123456789ABCDEF0") == false)
        #expect(JBRand.isValidDirectoryName("/private/var/containers/Bundle/Application/.jbroot-123456789ABCDEF0") == false)
        #expect(JBRand.isValidDirectoryName(".jbroot-123456789ABCDEF0/") == false)
        #expect(JBRand.isValidDirectoryName(".jbroot-123456789ABCDEF0\n") == false)
    }
}
