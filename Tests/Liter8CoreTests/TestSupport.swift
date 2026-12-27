import Foundation
import XCTest
@testable import Liter8Core

/// Find the package root without assuming how deeply a test is grouped.
///
/// Resolver tests live beside their component, so counting parent directories
/// from `#filePath` would make harmless folder moves break the test suite.
func liter8PackageRoot(from filePath: String) -> URL {
    var candidate = URL(fileURLWithPath: filePath).deletingLastPathComponent()
    let fileManager = FileManager.default

    while candidate.path != "/" {
        if fileManager.fileExists(atPath: candidate.appendingPathComponent("Package.swift").path) {
            return candidate
        }
        candidate.deleteLastPathComponent()
    }

    preconditionFailure("could not locate Liter8 Package.swift from \(filePath)")
}

/// Locate private Apple binaries without baking the old monorepo layout into
/// public tests. Existing research checkouts keep working through the parent
/// directory default; standalone contributors can set LITER8_FIXTURE_ROOT.
func liter8PrivateFixtureRoot(from filePath: String) -> URL {
    if let configured = ProcessInfo.processInfo.environment["LITER8_FIXTURE_ROOT"],
       !configured.isEmpty {
        return URL(fileURLWithPath: configured).standardizedFileURL
    }
    return liter8PackageRoot(from: filePath).deletingLastPathComponent()
}

/// Resolve one private firmware input, or skip the calling test with `reason`.
///
/// Large Apple firmware files are local research inputs and are never committed
/// to the public package. Bind the result with `let` before any XCTAssert call:
/// an XCTSkip thrown inside an assertion autoclosure is reported as a failure.
func liter8PrivateFixture(
    _ relativePath: String,
    orSkip reason: String,
    file: StaticString = #filePath,
    line: UInt = #line
) throws -> URL {
    let url = liter8PrivateFixtureRoot(from: "\(file)").appendingPathComponent(relativePath)
    guard FileManager.default.fileExists(atPath: url.path) else {
        throw XCTSkip(reason, file: file, line: line)
    }
    return url
}

/// Expect `expression` to throw a `PatchfinderError` accepted by `matching`,
/// reporting any mismatch at the caller's line.
func assertThrows<T>(
    _ expression: @autoclosure () throws -> T,
    file: StaticString = #filePath,
    line: UInt = #line,
    matching: (PatchfinderError) -> Bool
) {
    XCTAssertThrowsError(try expression(), file: file, line: line) { error in
        guard let patchError = error as? PatchfinderError else {
            return XCTFail("unexpected error \(error)", file: file, line: line)
        }
        XCTAssertTrue(matching(patchError), "wrong error: \(patchError)", file: file, line: line)
    }
}

/// A synthetic Mach-O with an executable `__TEXT_EXEC` holding `words`, then
/// `trailer` outside every segment.
///
/// File offset and virtual address are deliberately different so an accidental
/// conflation of the two cannot pass.
///
/// A non-nil `dataWords` adds a non-executable `__DATA` directly after the code
/// in both file and VM. Contiguous on purpose: it lets a branch at the end of
/// the code reach the first word of the data segment, which is the case a
/// resolver must refuse to follow. An empty array still adds the segment.
func syntheticMachO(
    words: [UInt32], dataWords: [UInt32]? = nil, trailer: Data = Data()
) -> BinaryImage {
    let textFileOffset: UInt64 = 0x4000
    let textVMAddr: UInt64 = 0xFFFF_FFF0_0814_8000
    let codeBytes = UInt64(words.count * 4)

    func bytes<T: FixedWidthInteger>(_ value: T) -> Data {
        Data(withUnsafeBytes(of: value.littleEndian, Array.init))
    }
    func segment(_ name: String, codeOffset: UInt64, size: UInt64, prot: UInt32) -> Data {
        var command = bytes(UInt32(0x19))                      // LC_SEGMENT_64
        command.append(bytes(UInt32(72)))                      // cmdsize
        command.append(Data(name.utf8))
        command.append(Data(count: 16 - name.utf8.count))
        command.append(bytes(textVMAddr + codeOffset))         // vmaddr
        command.append(bytes(size))                            // vmsize
        command.append(bytes(textFileOffset + codeOffset))     // fileoff
        command.append(bytes(size))                            // filesize
        command.append(bytes(prot))                            // maxprot
        command.append(bytes(prot))                            // initprot
        command.append(bytes(UInt32(0)))                       // nsects
        command.append(bytes(UInt32(0)))                       // flags
        return command
    }

    var commands = segment("__TEXT_EXEC", codeOffset: 0, size: codeBytes, prot: 5) // r-x
    if let dataWords {
        commands.append(segment("__DATA", codeOffset: codeBytes,
                                size: UInt64(dataWords.count * 4), prot: 3))       // rw-
    }

    var data = Data(count: Int(textFileOffset))
    data.replaceSubrange(0..<4, with: bytes(UInt32(0xFEED_FACF)))
    data.replaceSubrange(16..<20, with: bytes(UInt32(dataWords == nil ? 1 : 2)))   // ncmds
    data.replaceSubrange(32..<(32 + commands.count), with: commands)
    for word in words + (dataWords ?? []) {
        data.append(bytes(word))
    }
    data.append(trailer)
    return BinaryImage(data: data)
}
