import Foundation

public struct BinaryImage: Sendable {
    public let data: Data

    public init(data: Data) {
        self.data = data
    }

    public init(contentsOf url: URL) throws {
        self.data = try Data(contentsOf: url, options: [.mappedIfSafe])
    }

    public var count: Int { data.count }

    public func bytes(at offset: UInt64, count: Int) throws -> Data {
        let start = try checkedStart(offset: offset, length: count)
        return data.subdata(in: start..<(start + count))
    }

    /// Access the backing bytes once across a tight scan loop instead of
    /// re-entering `Data.withUnsafeBytes` per word read.
    func withRawBuffer<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try data.withUnsafeBytes(body)
    }

    public func readUInt32(at offset: UInt64) throws -> UInt32 {
        let start = try checkedStart(offset: offset, length: MemoryLayout<UInt32>.size)

        // Resolver hot loops perform millions of word reads. Loading directly
        // from the immutable backing buffer avoids allocating a four-byte Data
        // value for every instruction while remaining safe for unaligned file
        // offsets such as packed Mach-O data.
        return data.withUnsafeBytes { raw in
            UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: start, as: UInt32.self))
        }
    }

    public func readUInt64(at offset: UInt64) throws -> UInt64 {
        let start = try checkedStart(offset: offset, length: MemoryLayout<UInt64>.size)

        // As above, read in place instead of manufacturing an eight-byte Data
        // object on every pointer or Mach-O field access.
        return data.withUnsafeBytes { raw in
            UInt64(littleEndian: raw.loadUnaligned(fromByteOffset: start, as: UInt64.self))
        }
    }

    /// Validate a file range before entering an unsafe buffer closure.
    /// Returning an `Int` only after the UInt64 arithmetic is proven in-bounds
    /// also prevents a hostile offset from overflowing during conversion.
    private func checkedStart(offset: UInt64, length: Int) throws -> Int {
        guard length >= 0,
              offset <= UInt64(data.count),
              UInt64(length) <= UInt64(data.count) - offset
        else {
            throw PatchfinderError.outOfBounds(offset: offset, length: length)
        }
        return Int(offset)
    }

    public func findAll(_ needle: Data) -> [UInt64] {
        guard !needle.isEmpty, needle.count <= data.count else { return [] }

        var matches: [UInt64] = []
        var cursor = data.startIndex
        let end = data.endIndex
        while cursor <= end - needle.count,
              let range = data.range(of: needle, options: [], in: cursor..<end)
        {
            matches.append(UInt64(range.lowerBound - data.startIndex))
            cursor = range.lowerBound + 1
        }
        return matches
    }

    func findAll(_ needle: Data, in fileRange: Range<UInt64>) -> [UInt64] {
        guard !needle.isEmpty, fileRange.lowerBound < fileRange.upperBound else { return [] }
        let upper = min(fileRange.upperBound, UInt64(data.count))
        guard upper > fileRange.lowerBound,
              upper - fileRange.lowerBound >= UInt64(needle.count)
        else { return [] }

        var matches: [UInt64] = []
        var cursor = data.startIndex + Int(fileRange.lowerBound)
        let end = data.startIndex + Int(upper)
        while cursor <= end - needle.count,
              let range = data.range(of: needle, options: [], in: cursor..<end)
        {
            matches.append(UInt64(range.lowerBound - data.startIndex))
            cursor = range.lowerBound + 1
        }
        return matches
    }

    func findAll(utf8 string: String, nulTerminated: Bool = false, in fileRange: Range<UInt64>) -> [UInt64] {
        var needle = Data(string.utf8)
        if nulTerminated { needle.append(0) }
        return findAll(needle, in: fileRange)
    }

    func firstOffset(of needle: Data, in fileRange: Range<UInt64>? = nil) -> UInt64? {
        guard !needle.isEmpty, needle.count <= data.count else { return nil }
        let lowerBound: UInt64
        let upperBound: UInt64
        if let fileRange {
            lowerBound = fileRange.lowerBound
            upperBound = min(fileRange.upperBound, UInt64(data.count))
        } else {
            lowerBound = 0
            upperBound = UInt64(data.count)
        }
        guard upperBound > lowerBound,
              upperBound - lowerBound >= UInt64(needle.count)
        else { return nil }
        let start = data.startIndex + Int(lowerBound)
        let end = data.startIndex + Int(upperBound)
        return data.range(of: needle, options: [], in: start..<end).map {
            UInt64($0.lowerBound - data.startIndex)
        }
    }

    func firstOffset(utf8 string: String, nulTerminated: Bool = false) -> UInt64? {
        var needle = Data(string.utf8)
        if nulTerminated { needle.append(0) }
        return firstOffset(of: needle)
    }

    func contains(utf8 string: String, nulTerminated: Bool = false) -> Bool {
        firstOffset(utf8: string, nulTerminated: nulTerminated) != nil
    }

    public func findAll(utf8 string: String, nulTerminated: Bool = false) -> [UInt64] {
        var needle = Data(string.utf8)
        if nulTerminated { needle.append(0) }
        return findAll(needle)
    }

    /// Return the byte after the NUL terminating the previous C string.
    /// If the phrase begins at file offset zero, zero is already the start.
    func containingCStringStart(beforeOrAt offset: UInt64) -> UInt64 {
        var cursor = Int(offset)
        while cursor > 0, data[cursor - 1] != 0 { cursor -= 1 }
        return UInt64(cursor)
    }
}
