/// Jailbreak root filesystem layout selected for device provisioning and
/// userspace reboot workflows.
///
/// Defaults to ``rootless`` (`/var/jb`). ``roothide`` is an explicit opt-in
/// layout anchored inside a randomized, checksummed `.jbroot-<16HEX>` directory.
public enum JailbreakMode: String, Sendable, Equatable, CaseIterable {
    case rootless
    case roothide

    /// Environment variable forwarded from Swift CLI commands to the Python
    /// device orchestration scripts.
    public static let environmentKey = "LITER8_JB_MODE"
}

/// Helpers for RootHide `jbrand` identifiers and `.jbroot-<16-UPPERCASE-HEX>`
/// directory names.
///
/// Matches upstream `libroothide`'s 64-bit value format: a non-zero `UInt64`
/// whose least significant byte equals the XOR of its upper seven bytes.
public enum JBRand: Sendable {
    private static let directoryPrefix = Array(".jbroot-".utf8)
    private static let hexLength = 16
    private static let directoryNameLength = 24

    /// XOR of bytes 1..7 of `value` (bits 8..63), used as the expected low byte.
    public static func checksum(_ value: UInt64) -> UInt8 {
        var result: UInt8 = 0
        for shift in stride(from: 8, through: 56, by: 8) {
            result ^= UInt8(truncatingIfNeeded: value >> shift)
        }
        return result
    }

    /// Returns `true` iff `value` is non-zero and its low byte equals
    /// ``checksum(_:)``.
    public static func isValid(_ value: UInt64) -> Bool {
        value != 0 && UInt8(truncatingIfNeeded: value) == checksum(value)
    }

    /// Returns `true` iff `name` is an exact 24-byte `.jbroot-<16-UPPERCASE-HEX>`
    /// directory basename whose parsed `UInt64` passes ``isValid(_:)``.
    public static func isValidDirectoryName(_ name: String) -> Bool {
        let bytes = Array(name.utf8)
        guard bytes.count == directoryNameLength,
              bytes.starts(with: directoryPrefix) else {
            return false
        }

        var value: UInt64 = 0
        for byte in bytes[directoryPrefix.count...] {
            let nibble: UInt64
            switch byte {
            case UInt8(ascii: "0")...UInt8(ascii: "9"):
                nibble = UInt64(byte - UInt8(ascii: "0"))
            case UInt8(ascii: "A")...UInt8(ascii: "F"):
                nibble = UInt64(byte - UInt8(ascii: "A") + 10)
            default:
                return false
            }
            value = (value << 4) | nibble
        }
        return isValid(value)
    }

    /// Generates a cryptographically random, non-zero, valid checksummed `jbrand`.
    public static func generate() -> UInt64 {
        var rng = SystemRandomNumberGenerator()
        while true {
            let raw = rng.next()
            let candidate = (raw & ~UInt64(0xFF)) | UInt64(checksum(raw))
            if isValid(candidate) {
                return candidate
            }
        }
    }

    /// Formats `value` as `.jbroot-<16-UPPERCASE-HEX>`.
    public static func directoryName(for value: UInt64) -> String {
        let hex = String(value, radix: 16, uppercase: true)
        let padding = String(repeating: "0", count: max(0, hexLength - hex.count))
        return ".jbroot-\(padding)\(hex)"
    }
}
