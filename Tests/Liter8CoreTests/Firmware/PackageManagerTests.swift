import Testing
@testable import Liter8Core

@Suite("PackageManager")
struct PackageManagerTests {
    @Test func rawValuesCasesAndEnvironmentKey() {
        #expect(PackageManager.allCases == [.sileo, .irisin, .both])
        #expect(PackageManager(rawValue: "sileo") == .sileo)
        #expect(PackageManager(rawValue: "irisin") == .irisin)
        #expect(PackageManager(rawValue: "both") == .both)
        #expect(PackageManager.sileo.rawValue == "sileo")
        #expect(PackageManager.irisin.rawValue == "irisin")
        #expect(PackageManager.both.rawValue == "both")
        #expect(PackageManager.environmentKey == "LITER8_PKG_MANAGER")

        #expect(PackageManager(rawValue: "") == nil)
        #expect(PackageManager(rawValue: "invalid") == nil)
        #expect(PackageManager(rawValue: "IRISIN") == nil)
        #expect(PackageManager(rawValue: "sileo ") == nil)
        #expect(PackageManager(rawValue: "zebra") == nil)
    }

    @Test func inclusionPropertiesMatchEachVariant() {
        #expect(PackageManager.sileo.includesSileo == true)
        #expect(PackageManager.sileo.includesIrisin == false)

        #expect(PackageManager.irisin.includesSileo == false)
        #expect(PackageManager.irisin.includesIrisin == true)

        #expect(PackageManager.both.includesSileo == true)
        #expect(PackageManager.both.includesIrisin == true)
    }

    @Test func defaultForVersionAndHybridMode() {
        #expect(PackageManager.defaultFor(productVersion: "27.0", isHybridIOS27: false) == .irisin)
        #expect(PackageManager.defaultFor(productVersion: "27.2.1", isHybridIOS27: false) == .irisin)
        #expect(PackageManager.defaultFor(productVersion: "28.0", isHybridIOS27: false) == .irisin)
        #expect(PackageManager.defaultFor(productVersion: "27", isHybridIOS27: false) == .irisin)

        #expect(PackageManager.defaultFor(productVersion: "18.7.12", isHybridIOS27: false) == .sileo)
        #expect(PackageManager.defaultFor(productVersion: "18.7.12", isHybridIOS27: true) == .irisin)
        #expect(PackageManager.defaultFor(productVersion: "27.0", isHybridIOS27: true) == .irisin)
        #expect(PackageManager.defaultFor(productVersion: "26.9", isHybridIOS27: false) == .sileo)
    }

    @Test func defaultForMalformedVersionsFallsBackToSileoUnlessHybrid() {
        let malformed = [
            "",
            "invalid",
            ".27",
            "v27.0",
            "-27.0",
            "+27.0",
            "27a.0",
            " 27.0",
            "abc.def",
            "99999999999999999999999999.0",
        ]
        for version in malformed {
            #expect(PackageManager.defaultFor(productVersion: version, isHybridIOS27: false) == .sileo)
            #expect(PackageManager.defaultFor(productVersion: version, isHybridIOS27: true) == .irisin)
        }
    }
}
