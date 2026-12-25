import Foundation
import XCTest
@testable import Liter8Core

final class FirmwareProfileTests: XCTestCase {
    func testKnownKernelFingerprintsSelectTheirBuildProfiles() throws {
        for expected in KernelResolverProfileRegistry.profiles {
            // Real kernelcaches contain the XNU fingerprint among unrelated
            // binary data. Padding both sides catches accidental assumptions
            // that the fingerprint begins at offset zero.
            let data = Data([0xAA, 0xBB])
                + Data(expected.embeddedFingerprint.utf8)
                + Data([0x00, 0xCC])
            let detected = KernelResolverProfileRegistry.detect(in: BinaryImage(data: data))
            XCTAssertEqual(detected?.id, expected.id)
            XCTAssertEqual(detected?.builds, expected.builds)
        }
    }

    func testUnknownKernelIsNotAssignedAReviewedProfile() {
        let image = BinaryImage(data: Data("xnu-unknown/RELEASE_ARM64_T8030".utf8))
        XCTAssertNil(KernelResolverProfileRegistry.detect(in: image))
    }

    /// A build ID must resolve to at most one profile.
    ///
    /// `builds` exists because one XNU fingerprint can ship under several Apple
    /// build IDs, but the reverse must never happen: if two profiles claimed the
    /// same build ID, `covers(build:)` would silently return whichever was
    /// declared first and the ACM signature family could be picked from the
    /// wrong kernel.
    func testNoBuildIDIsClaimedByTwoProfiles() {
        let claimed = KernelResolverProfileRegistry.profiles.flatMap(\.builds)
        XCTAssertEqual(
            claimed.count, Set(claimed).count,
            "a build ID appears in more than one profile: \(claimed.sorted())"
        )
    }

    /// Fingerprints must stay unique, or `detect` silently answers nil.
    ///
    /// Two profiles sharing a fingerprint makes `matches.count == 1` false and
    /// every kernel plan loses its variant selection with no error. Builds that
    /// share an XNU version belong in one profile's `builds`, not in two.
    func testFingerprintsAreUniqueAcrossProfiles() {
        let fingerprints = KernelResolverProfileRegistry.profiles.map(\.embeddedFingerprint)
        XCTAssertEqual(fingerprints.count, Set(fingerprints).count)
    }

    /// 27.2 gets its own ACM family even though most shapes still match.
    ///
    /// Probing 24A435's signatures against 24B5084k matches 23 of 26, which is
    /// exactly the situation where sharing a variant looks harmless and then
    /// lets one build's shapes stand in for another's. The registry must keep
    /// them apart, and both must still resolve to a real recorded family.
    func testTwoSevenTwoUsesItsOwnACMFamily() throws {
        let release = try XCTUnwrap(
            KernelResolverProfileRegistry.profiles.first { $0.covers(build: "24A435") }
        )
        let twoSevenTwo = try XCTUnwrap(
            KernelResolverProfileRegistry.profiles.first { $0.covers(build: "24B5084k") }
        )
        let releaseVariant = try XCTUnwrap(
            release.variants(for: KernelCredentialManagerResolver.name)
        )
        let newVariant = try XCTUnwrap(
            twoSevenTwo.variants(for: KernelCredentialManagerResolver.name)
        )

        XCTAssertNotEqual(newVariant.signature, releaseVariant.signature)
        // The patch itself did not change, only where to apply it.
        XCTAssertEqual(newVariant.payload, releaseVariant.payload)
        XCTAssertNotNil(KernelCredentialManagerSignatures.variant(named: newVariant.signature))
    }

    /// Every registered ACM signature variant must name 26 methods, in one order.
    ///
    /// A family may record a method as absent, but never silently.
    ///
    /// The resolver scores bodies against the entries either side of them, so a
    /// family that dropped or reordered an entry would still resolve and would
    /// silently patch the wrong function. Twenty-six names is the class's method
    /// set; 18.7.12 has no `updateAnalytics`, so its 25 functions plus that one
    /// recorded absence have to account for the same set in the same order.
    func testEveryACMVariantDescribesTheSameTwentySixMethods() throws {
        let ids = KernelResolverProfileRegistry.profiles.compactMap {
            $0.variants(for: KernelCredentialManagerResolver.name)?.signature
        }
        XCTAssertFalse(ids.isEmpty)

        let reference = KernelCredentialManagerSignatures.release24A435V1.functions.map(\.name)
        XCTAssertEqual(reference.count, 26)
        for id in ids {
            let variant = try XCTUnwrap(KernelCredentialManagerSignatures.variant(named: id))
            let names = variant.functions.map(\.name)
            XCTAssertEqual(
                names.count + variant.absent.count,
                26,
                "\(id) must account for 26 methods"
            )
            XCTAssertTrue(
                Set(names).isDisjoint(with: Set(variant.absent)),
                "\(id) must not record a method both present and absent"
            )
            XCTAssertEqual(
                names,
                reference.filter { !variant.absent.contains($0) },
                "\(id) must keep the shared method order"
            )
        }
    }

    /// 24A437 is 24A435 rebuilt and 24A446 is 27.0.1 on the same XNU. All three
    /// must select the same reviewed profile.
    func testReleaseProfileCoversEveryShippedBuildID() throws {
        let release = try XCTUnwrap(
            KernelResolverProfileRegistry.profiles.first { $0.covers(build: "24A435") }
        )
        XCTAssertTrue(release.covers(build: "24A437"))
        XCTAssertTrue(release.covers(build: "24A446"))
        XCTAssertFalse(release.covers(build: "24A5390f"))
    }

    func testTFP0SupportCoversEveryIPhone11BuildFrom270On() {
        let resolverBuilds = KernelResolverProfileRegistry.profiles
            .filter { $0.variants(for: KernelTFP0Resolver.variantKey) != nil }
            .flatMap(\.builds)
            .sorted()
        XCTAssertEqual(resolverBuilds, [
            "22H390",
            "24A435", "24A437", "24A446",
            "24B119", "24B156", "24B5084k", "24B5089g", "24B5099f", "24B5110a",
            "24C101", "24C5037i", "24C69", "24D5036h",
        ])

        let enabledProfiles = DeviceWorkflowRegistry.profiles
            .filter { $0.bootPlan.supportsTFP0KernelTaskPort }
        XCTAssertTrue(enabledProfiles.allSatisfy {
            ($0.productType == "iPhone12,1" && $0.deviceClass == "n104ap")
                || ($0.build == "22H390"
                    && ($0.deviceClass == "d331pap" || $0.deviceClass == "d331ap"))
        })

        XCTAssertEqual(enabledProfiles.map(\.id).sorted(), [
            "iphone11,4-d331ap-22H390",
            "iphone11,6-d331pap-22H390",
            "iphone12,1-n104ap-24A435",
            "iphone12,1-n104ap-24A446",
            "iphone12,1-n104ap-24B119",
            "iphone12,1-n104ap-24B156",
            "iphone12,1-n104ap-24B5084k",
            "iphone12,1-n104ap-24B5089g",
            "iphone12,1-n104ap-24B5099f",
            "iphone12,1-n104ap-24B5110a",
            "iphone12,1-n104ap-24C5037i",
        ])
    }

    /// tfp0 gating is per exact device profile, not per kernel capability.
    ///
    /// 22H390's shared kernelcache has a resolver-verified tfp0 variant, so both
    /// d331 boards enable it (`d331pap` is reviewed after hardware runs; `d331ap`
    /// stays experimental). The 27.x Pro boards share an n104 kernel profile that
    /// does name tfp0, yet their flag must stay false: the runtime evidence is
    /// n104-only.
    func testTFP0GatingIsLimitedToResolverVerifiedBuilds() throws {
        let pap = try XCTUnwrap(DeviceWorkflowRegistry.profiles.first { $0.id == "iphone11,6-d331pap-22H390" })
        XCTAssertTrue(pap.bootPlan.supportsTFP0KernelTaskPort)
        XCTAssertEqual(pap.validationState, .reviewed)

        let ap = try XCTUnwrap(DeviceWorkflowRegistry.profiles.first { $0.id == "iphone11,4-d331ap-22H390" })
        XCTAssertTrue(ap.bootPlan.supportsTFP0KernelTaskPort)
        XCTAssertEqual(ap.validationState, .experimental)

        let kernel = try XCTUnwrap(
            KernelResolverProfileRegistry.profiles.first { $0.covers(build: "22H390") }
        )
        XCTAssertEqual(kernel.id, "ios18_7_12-22H390-d331")
        let variant = try XCTUnwrap(kernel.variants(for: KernelTFP0Resolver.variantKey))
        XCTAssertEqual(variant.signature, "ios18_7_12-22H390-tfp0-v1")
        XCTAssertEqual(variant.payload, "task-for-pid-zero-slide-v3")
        XCTAssertEqual(variant.support, .supported)

        // Every enabled profile must sit on a kernel profile that names tfp0.
        for profile in DeviceWorkflowRegistry.profiles
            where profile.bootPlan.supportsTFP0KernelTaskPort {
            let covering = try XCTUnwrap(
                KernelResolverProfileRegistry.profiles.first { $0.covers(build: profile.build) },
                "no kernel profile covers \(profile.id)"
            )
            XCTAssertNotNil(
                covering.variants(for: KernelTFP0Resolver.variantKey),
                "\(profile.id) enables tfp0 but \(covering.id) has no tfp0 variant"
            )
        }

        let pro27 = DeviceWorkflowRegistry.profiles.filter {
            $0.build != "22H390" && $0.deviceClass.hasPrefix("d4")
        }
        XCTAssertFalse(pro27.isEmpty)
        XCTAssertTrue(pro27.allSatisfy { !$0.bootPlan.supportsTFP0KernelTaskPort })
    }

    /// AssistiveTouch is the navigation aid for boards whose Home button is a
    /// haptic sensor behind the missing SEP. Only such boards set the flag,
    /// and every profile of such a board must set it: a d79ap entry without
    /// the flag ships a Setup that cannot be dismissed.
    func testAssistiveTouchCoversEveryHomeButtonLessBoardProfile() {
        let flagged = DeviceWorkflowRegistry.profiles.filter { $0.enableAssistiveTouch }
        XCTAssertTrue(flagged.allSatisfy { $0.deviceClass == "d79ap" })

        let d79apProfiles = DeviceWorkflowRegistry.profiles.filter { $0.deviceClass == "d79ap" }
        XCTAssertFalse(d79apProfiles.isEmpty)
        XCTAssertTrue(d79apProfiles.allSatisfy { $0.enableAssistiveTouch })
    }

    /// Two builds must never claim one XNU string: `detect` returns nil on a
    /// tie, which would silently disable every kernel resolver for both.
    func testKernelResolverFingerprintsAreUnique() {
        let fingerprints = KernelResolverProfileRegistry.profiles.map(\.embeddedFingerprint)
        XCTAssertEqual(
            fingerprints.count,
            Set(fingerprints).count,
            "duplicate embedded fingerprint: \(fingerprints.sorted())"
        )
    }

    func testEarlyBetasShareACMSignaturesAndPayload() throws {
        let beta2 = try XCTUnwrap(
            KernelResolverProfileRegistry.profiles.first { $0.covers(build: "24A5370h") }
        )
        let beta4 = try XCTUnwrap(
            KernelResolverProfileRegistry.profiles.first { $0.covers(build: "24A5390f") }
        )
        let beta2Variants = try XCTUnwrap(beta2.variants(for: KernelCredentialManagerResolver.name))
        let beta4Variants = try XCTUnwrap(beta4.variants(for: KernelCredentialManagerResolver.name))

        XCTAssertEqual(beta2Variants.signature, beta4Variants.signature)
        XCTAssertEqual(beta2Variants.payload, beta4Variants.payload)
        XCTAssertEqual(beta2Variants.support, .supported)
    }

    /// The release build must use its own ACM signature family.
    ///
    /// This started life asserting `pendingResearch`, which was the right
    /// guarantee while the release bodies were unreversed. Now that they are
    /// recorded, the guarantee that still matters is the same one stated
    /// differently: RC keeps a separate family and must never be served the
    /// early-beta shapes. iOS 27 RC enabled BTI for the kernelcache, so every
    /// one of these methods gained a landing pad that the beta descriptors do
    /// not describe.
    func testReleaseProfileUsesItsOwnACMSignatureFamily() throws {
        let release = try XCTUnwrap(
            KernelResolverProfileRegistry.profiles.first { $0.covers(build: "24A435") }
        )
        let beta4 = try XCTUnwrap(
            KernelResolverProfileRegistry.profiles.first { $0.covers(build: "24A5390f") }
        )
        let releaseVariants = try XCTUnwrap(
            release.variants(for: KernelCredentialManagerResolver.name)
        )
        let beta4Variants = try XCTUnwrap(beta4.variants(for: KernelCredentialManagerResolver.name))

        XCTAssertNotEqual(releaseVariants.signature, beta4Variants.signature)
        XCTAssertEqual(releaseVariants.signature, "ios27-24A435-acm-v1")
        XCTAssertEqual(releaseVariants.support, .supported)
    }

    func testACMSignatureFamiliesDescribeTheSameMethodsWithDifferentShapes() throws {
        let beta = try XCTUnwrap(
            KernelCredentialManagerSignatures.variant(named: "ios27-early-beta-acm-v1")
        )
        let release = try XCTUnwrap(
            KernelCredentialManagerSignatures.variant(named: "ios27-24A435-acm-v1")
        )

        XCTAssertEqual(beta.functions.count, 26)
        XCTAssertEqual(
            beta.functions.map(\.name),
            release.functions.map(\.name),
            "both families must cover the same methods, in the same order"
        )
        // Some individual prologues really are byte-identical between the two
        // builds, so requiring every descriptor to differ would be false. What
        // must hold is that the families are not interchangeable: at least one
        // method's recorded shape moved, which is why they cannot be merged.
        let differing = zip(beta.functions, release.functions).filter {
            $0.pattern.values != $1.pattern.values || $0.pattern.masks != $1.pattern.masks
        }
        XCTAssertFalse(
            differing.isEmpty,
            "the release family must be recovered from the release build, not aliased to the beta one"
        )
    }

    /// RC may become reviewed only after the exact-device restore and repeat
    /// boot acceptance sequence has passed. This pins that promotion so the
    /// CLI no longer demands the research-only --experimental opt-in.
    func testReleaseWorkflowIsReviewedAfterDeviceValidation() {
        let release = DeviceWorkflowRegistry.profiles.first { $0.build == "24A435" }
        let beta = DeviceWorkflowRegistry.profiles.first { $0.build == "24A5390f" }
        XCTAssertEqual(release?.validationState, .reviewed)
        XCTAssertEqual(release?.launchdCacheDaemonCount, 729)
        XCTAssertEqual(release?.setupControllerMethodCount, 66)
        XCTAssertEqual(beta?.validationState, .reviewed)
        XCTAssertEqual(beta?.launchdCacheDaemonCount, 731)
        XCTAssertEqual(beta?.setupControllerMethodCount, 65)
    }

    /// 27.0.1 became reviewed after its own erase restore, normal boot, repeat
    /// boot and finalization on hardware.
    ///
    /// Its launchd digest and Setup count match 24A435 because those two files
    /// are byte-identical across the builds. The service cache digest is what
    /// proves the images are nevertheless different, so it is pinned here: two
    /// entries agreeing on every oracle would be the signature of one having
    /// been copied from the other instead of measured.
    func testPointReleaseWorkflowIsReviewedAfterItsOwnDeviceRun() throws {
        let release = try XCTUnwrap(DeviceWorkflowRegistry.profiles.first { $0.build == "24A435" })
        let point = try XCTUnwrap(DeviceWorkflowRegistry.profiles.first { $0.build == "24A446" })
        XCTAssertEqual(point.validationState, .reviewed)
        XCTAssertEqual(point.productVersion, "27.0.1")
        XCTAssertEqual(point.launchdSHA256, release.launchdSHA256)
        XCTAssertEqual(point.setupControllerMethodCount, release.setupControllerMethodCount)
        XCTAssertNotEqual(point.launchdCacheSHA256, release.launchdCacheSHA256)
    }

    /// Every 27.2 seed, the release included, names its own ACM family.
    ///
    /// The early betas deliberately share one family, so this is not a global
    /// rule: it is the 27.2 rule, and it exists because these builds are
    /// shape-identical. `MaskedInstructionPattern` pre-masks its values at
    /// construction and does not retain the raw reference words, so two
    /// shape-identical families compare equal however differently they were
    /// recorded. The difference a shared family would hide is therefore not
    /// observable here, which is exactly why the separation has to be enforced
    /// by identity instead: each profile must point at a family of its own,
    /// registered under its own id.
    func testEveryTwoSevenTwoSeedNamesItsOwnACMFamily() throws {
        let builds = ["24B5084k", "24B5089g", "24B5099f", "24B5110a", "24B119"]
        var signatures: [String] = []

        for build in builds {
            let profile = try XCTUnwrap(
                KernelResolverProfileRegistry.profiles.first { $0.covers(build: build) },
                "no kernel profile covers \(build)"
            )
            let variants = try XCTUnwrap(
                profile.variants(for: KernelCredentialManagerResolver.name)
            )
            let family = try XCTUnwrap(
                KernelCredentialManagerSignatures.variant(named: variants.signature),
                "\(build) names an unregistered ACM family"
            )
            // Catches a profile pointed at another build's family, and a
            // `variant(named:)` case that returns the wrong one.
            XCTAssertEqual(family.id, variants.signature)
            XCTAssertEqual(variants.payload, "acm-return-success-v1")
            XCTAssertEqual(variants.support, .supported)
            signatures.append(variants.signature)
        }

        XCTAssertEqual(
            signatures.count, Set(signatures).count,
            "two 27.2 seeds share an ACM family: \(signatures)"
        )
    }

    /// The 27.2 release family must describe the same 26 methods as beta 4, and
    /// locate the same two of them positionally.
    ///
    /// The scored entries are ranked inside the interval their exact-matching
    /// neighbours establish, so their identity depends on their index in this
    /// list. A family that scored a different pair, or kept the pair but moved
    /// it, would still resolve and would silently patch another function.
    func testTwoSevenTwoReleaseScoresTheSameTwoMethodsAsBeta4() throws {
        let beta4 = try XCTUnwrap(
            KernelCredentialManagerSignatures.variant(named: "ios272b4-24B5110a-acm-v1")
        )
        let release = try XCTUnwrap(
            KernelCredentialManagerSignatures.variant(named: "ios272-24B119-acm-v1")
        )

        XCTAssertEqual(release.functions.map(\.name), beta4.functions.map(\.name))
        XCTAssertEqual(
            release.functions.filter(\.needsScoring).map(\.name),
            ["updateAnalytics", "unlockItem"]
        )
        XCTAssertEqual(
            release.functions.map(\.needsScoring),
            beta4.functions.map(\.needsScoring)
        )
        // Word counts are part of the shape: a shortened descriptor would
        // match more sites, and the scored entries are sized to span the
        // drifted tail that makes them ambiguous in the first place.
        XCTAssertEqual(
            release.functions.map { $0.pattern.values.count },
            beta4.functions.map { $0.pattern.values.count }
        )
    }

    /// 27.2 release became reviewed after its own erase restore and repeat boot.
    ///
    /// This test started life asserting `.experimental`, which was the right
    /// guarantee while the build had resolved and been measured but never
    /// booted. The guarantee that matters now is the same one stated forwards:
    /// the promotion happened, so the entry must keep carrying the oracles that
    /// were measured from this build rather than quietly inheriting beta 4's.
    ///
    /// Device run on 2026-10-31: erase restore, SSHRD provisioning, normal
    /// boot, repeat boot, finalization and setup-debugger. Repeat boot is the
    /// gate that took the longest to meet, and /var/mobile/jbboot.log carrying
    /// two appended `=== jbboot start ===` blocks is what closed it.
    ///
    /// The oracles are pinned against beta 4's as well. Two entries agreeing on
    /// every oracle would be the signature of one having been copied from the
    /// other instead of measured: these share the Setup count and differ on the
    /// daemon count and both digests.
    func testTwoSevenTwoReleaseWorkflowIsReviewedAfterItsOwnDeviceRun() throws {
        // By id, not by build: 24B119 also carries two experimental Pro
        // entries, and `first { $0.build == ... }` would depend on array order
        // to keep finding the iPhone 11 one.
        let release = try XCTUnwrap(
            DeviceWorkflowRegistry.profiles.first { $0.id == "iphone12,1-n104ap-24B119" }
        )
        let beta4 = try XCTUnwrap(
            DeviceWorkflowRegistry.profiles.first { $0.build == "24B5110a" }
        )

        XCTAssertEqual(release.validationState, .reviewed)
        XCTAssertEqual(release.productVersion, "27.2")
        XCTAssertEqual(release.deviceClass, "n104ap")
        XCTAssertEqual(release.launchdCacheDaemonCount, 732)
        XCTAssertEqual(release.setupControllerMethodCount, 64)

        XCTAssertEqual(release.setupControllerMethodCount, beta4.setupControllerMethodCount)
        XCTAssertNotEqual(release.launchdCacheDaemonCount, beta4.launchdCacheDaemonCount)
        XCTAssertNotEqual(release.launchdSHA256, beta4.launchdSHA256)
        XCTAssertNotEqual(release.launchdCacheSHA256, beta4.launchdCacheSHA256)
    }

    /// The 27.2 Pro entries must stay experimental and keep their own measured
    /// service-cache digest.
    ///
    /// They legitimately share `launchdSHA256`, the daemon count and the Setup
    /// count with the iPhone 11 entry, because /sbin/launchd is byte-identical
    /// across the boards and the other two were read from the Pro rootfs and
    /// came back equal. That makes the service-cache digest the only oracle
    /// that can show these were measured rather than copied from the reviewed
    /// n104 entry, so it is pinned as different here.
    func testTwoSevenTwoProEntriesAreExperimentalAndMeasuredSeparately() throws {
        let n104 = try XCTUnwrap(
            DeviceWorkflowRegistry.profiles.first { $0.id == "iphone12,1-n104ap-24B119" }
        )
        let pro = DeviceWorkflowRegistry.profiles.filter {
            $0.build == "24B119" && $0.deviceClass.hasPrefix("d4")
        }
        XCTAssertEqual(pro.map(\.id).sorted(), [
            "iphone12,3-d421ap-24B119",
            "iphone12,5-d431ap-24B119",
        ])

        for entry in pro {
            XCTAssertEqual(entry.validationState, .experimental)
            XCTAssertEqual(entry.productVersion, "27.2")
            XCTAssertEqual(entry.chipID, 0x8030)
            XCTAssertEqual(entry.launchdSHA256, n104.launchdSHA256)
            XCTAssertEqual(entry.launchdCacheDaemonCount, n104.launchdCacheDaemonCount)
            XCTAssertEqual(entry.setupControllerMethodCount, n104.setupControllerMethodCount)
            XCTAssertNotEqual(entry.launchdCacheSHA256, n104.launchdCacheSHA256)

            // No device has run these, so neither the n104 display workaround
            // nor the n104-only tfp0 runtime evidence may leak onto them.
            XCTAssertEqual(entry.bootPlan.normalIBSSAdditionalPlans, [])
            XCTAssertEqual(entry.bootPlan.restoreIBSSAdditionalPlans, [])
            XCTAssertFalse(entry.bootPlan.supportsTFP0KernelTaskPort)
        }
    }

    /// One XNU fingerprint covers the 24B119 boards and the d79ap point-release
    /// kernel, so one kernel profile has to name all four boards.
    ///
    /// Splitting would give two profiles the same fingerprint, and `detect`
    /// returns nil on a tie: every kernel plan would silently lose variant
    /// selection on both. The `builds` list must stay single-entry for the
    /// same reason `testNoBuildIDIsClaimedByTwoProfiles` exists.
    func testTwoSevenTwoKernelProfileCoversAllSupportedBoards() throws {
        let profile = try XCTUnwrap(
            KernelResolverProfileRegistry.profiles.first { $0.id == "ios272-24B119-n104ap" }
        )
        XCTAssertEqual(profile.boards.sorted(), ["d421ap", "d431ap", "d79ap", "n104ap"])
        // 24B156 (27.2.1) is this build's point release: same XNU string,
        // kernelcache byte-identical apart from UUID/version metadata, and
        // every kernel plan resolving to identical records, so it joins the
        // same profile's `builds` the way 24A446 joined 24A435's.
        XCTAssertEqual(profile.builds, ["24B119", "24B156"])

        let claiming = KernelResolverProfileRegistry.profiles.filter { $0.covers(build: "24B119") }
        XCTAssertEqual(claiming.map(\.id), [profile.id])

        let claimingPoint = KernelResolverProfileRegistry.profiles
            .filter { $0.covers(build: "24B156") }
        XCTAssertEqual(claimingPoint.map(\.id), [profile.id])
    }

    /// 27.3 beta 1 must name its own ACM family, for the same reason every
    /// 27.2 seed does: the shapes match the previous build and the raw words
    /// differ in the masked fields, so a shared family would work today while
    /// letting one build's addresses stand in for the other's.
    func testTwoSevenThreeBetaOneNamesItsOwnACMFamily() throws {
        let profile = try XCTUnwrap(
            KernelResolverProfileRegistry.profiles.first { $0.covers(build: "24C5037i") },
            "no kernel profile covers 27.3 beta 1"
        )
        let variants = try XCTUnwrap(
            profile.variants(for: KernelCredentialManagerResolver.name)
        )
        let family = try XCTUnwrap(
            KernelCredentialManagerSignatures.variant(named: variants.signature),
            "24C5037i names an unregistered ACM family"
        )
        XCTAssertEqual(family.id, variants.signature)
        XCTAssertEqual(variants.signature, "ios273b1-24C5037i-acm-v1")
        XCTAssertEqual(variants.payload, "acm-return-success-v1")
        XCTAssertEqual(variants.support, .supported)

        // The scored pair and the method order are load-bearing: the scored
        // entries are ranked inside the interval their neighbours establish,
        // so a family that moved or rescored them would silently patch
        // another function.
        let reference = try XCTUnwrap(
            KernelCredentialManagerSignatures.variant(named: "ios272-24B119-acm-v1")
        )
        XCTAssertEqual(family.functions.map(\.name), reference.functions.map(\.name))
        XCTAssertEqual(
            family.functions.filter(\.needsScoring).map(\.name),
            ["updateAnalytics", "unlockItem"]
        )
        XCTAssertEqual(family.functions.map(\.needsScoring), reference.functions.map(\.needsScoring))
        XCTAssertEqual(
            family.functions.map { $0.pattern.values.count },
            reference.functions.map { $0.pattern.values.count }
        )
    }

    /// The 27.3 beta 1 kernel profile covers all three boards under one
    /// fingerprint, measured from both shipped IPSWs.
    ///
    /// `kernelcache.release.iphone12b` (iPhone 11) and
    /// `kernelcache.release.iphone12` (11 Pro / Pro Max) are different
    /// artifacts embedding the same XNU string, so they cannot be separate
    /// profiles without making `detect` ambiguous.
    func testTwoSevenThreeBetaOneKernelProfileCoversAllThreeBoards() throws {
        let profile = try XCTUnwrap(
            KernelResolverProfileRegistry.profiles.first { $0.id == "ios273b1-24C5037i-n104ap" }
        )
        XCTAssertEqual(profile.boards.sorted(), ["d421ap", "d431ap", "n104ap"])
        XCTAssertEqual(profile.builds, ["24C5037i"])
        XCTAssertEqual(
            profile.embeddedFingerprint,
            "xnu-13432.60.57~17/RELEASE_ARM64_T8030"
        )

        let claiming = KernelResolverProfileRegistry.profiles.filter { $0.covers(build: "24C5037i") }
        XCTAssertEqual(claiming.map(\.id), [profile.id])
    }

    /// The 27.3 beta 1 device entries: n104 reviewed after its own device
    /// run, the Pro boards still experimental, all with measured oracles.
    ///
    /// Measured, not carried: the daemon count moved (737, against 732 on
    /// 24B119), the Setup count held at 64, `/sbin/launchd` is byte-identical
    /// across the boards so all three share its digest, and the two service
    /// caches differ from each other and from every other entry in the
    /// registry - which is what shows the volumes were measured separately
    /// rather than one entry copied and edited. The digests are pinned
    /// verbatim so a re-measurement that drifts fails loudly here instead of
    /// failing at provision time on the device.
    func testTwoSevenThreeDeviceEntriesAreMeasuredAndReviewedOnN104() throws {
        let n104 = try XCTUnwrap(
            DeviceWorkflowRegistry.profiles.first { $0.id == "iphone12,1-n104ap-24C5037i" }
        )
        XCTAssertEqual(n104.validationState, .reviewed)
        XCTAssertEqual(n104.productVersion, "27.3")
        XCTAssertEqual(n104.build, "24C5037i")
        XCTAssertEqual(n104.launchdSHA256,
                       "4e338d7aef1a1f77572dec5ef14eb64987080b1d22f5e0a580536cfd645bd078")
        XCTAssertEqual(n104.launchdCacheSHA256,
                       "0396c1683b660728c24b16ab599989d9a87b1ac4d12cd9273dfe1efcc7ac9e75")
        XCTAssertEqual(n104.launchdCacheDaemonCount, 737)
        XCTAssertEqual(n104.setupControllerMethodCount, 64)
        // n104 display behaviour carried from five device-run builds; tfp0
        // stays off until this build has runtime evidence of its own.
        XCTAssertEqual(n104.bootPlan.normalIBSSAdditionalPlans, [.skipDisplayInitialization])
        XCTAssertEqual(n104.bootPlan.restoreIBSSAdditionalPlans, [.skipDisplayInitialization])
        // On with runtime evidence: kernel task port, live slide via the
        // cave, kernel-map write/read round trip, and a patched byte read
        // back at slide+unslid. See docs/runs/IOS_273_24C5037i_TFP0.md.
        XCTAssertTrue(n104.bootPlan.supportsTFP0KernelTaskPort)

        let pro = DeviceWorkflowRegistry.profiles.filter {
            $0.build == "24C5037i" && $0.deviceClass.hasPrefix("d4")
        }
        XCTAssertEqual(pro.map(\.id).sorted(), [
            "iphone12,3-d421ap-24C5037i",
            "iphone12,5-d431ap-24C5037i",
        ])
        for entry in pro {
            XCTAssertEqual(entry.validationState, .experimental)
            XCTAssertEqual(entry.launchdSHA256, n104.launchdSHA256)
            XCTAssertEqual(entry.launchdCacheDaemonCount, n104.launchdCacheDaemonCount)
            XCTAssertEqual(entry.setupControllerMethodCount, n104.setupControllerMethodCount)
            XCTAssertNotEqual(entry.launchdCacheSHA256, n104.launchdCacheSHA256)
            XCTAssertEqual(entry.bootPlan.normalIBSSAdditionalPlans, [])
            XCTAssertEqual(entry.bootPlan.restoreIBSSAdditionalPlans, [])
            XCTAssertFalse(entry.bootPlan.supportsTFP0KernelTaskPort)
        }
        XCTAssertEqual(
            pro.map(\.launchdCacheSHA256),
            ["369991684c9173cfd3be3b3c27aea2f0214a60cc038591b92cddca06e88802fe",
             "369991684c9173cfd3be3b3c27aea2f0214a60cc038591b92cddca06e88802fe"]
        )

        // No service-cache digest may appear under two builds. Boards of one
        // build family may share a digest - d421 and d431 ship one OS volume
        // between them - but a digest that spans builds is the signature of
        // an entry copied instead of measured.
        let cachesPerBuild = Dictionary(grouping: DeviceWorkflowRegistry.profiles, by: \.build)
            .mapValues { Set($0.map(\.launchdCacheSHA256)) }
        let allCaches = Set(cachesPerBuild.values.flatMap { $0 })
        XCTAssertEqual(
            allCaches.count,
            cachesPerBuild.values.flatMap { $0 }.count,
            "a launchd.plist digest is shared across builds: \(cachesPerBuild)"
        )
    }

    /// The 24C69 kernel profile covers all three boards: both shipped
    /// kernelcaches (iphone12b and iphone12) embed the same XNU string, so
    /// they cannot be separate profiles without making `detect` ambiguous.
    func testTwoSevenThreeReleaseKernelProfileCoversAllThreeBoards() throws {
        let profile = try XCTUnwrap(
            KernelResolverProfileRegistry.profiles.first { $0.id == "ios273-24C69-n104ap" }
        )
        XCTAssertEqual(profile.boards.sorted(), ["d421ap", "d431ap", "n104ap"])
        XCTAssertEqual(profile.builds.sorted(), ["24C101", "24C69"])
        XCTAssertEqual(
            profile.embeddedFingerprint,
            "xnu-13432.62.1~10/RELEASE_ARM64_T8030"
        )

        let claiming = KernelResolverProfileRegistry.profiles.filter { $0.covers(build: "24C69") }
        XCTAssertEqual(claiming.map(\.id), [profile.id])
    }

    /// The 24C69 device entries, all experimental: oracles measured from
    /// each board family's own volume, no device run of any kind. launchd
    /// is byte-identical across the three boards, the Pro service cache
    /// differs from n104's (separate OS volume), and tfp0 stays off
    /// everywhere until a build has runtime evidence of its own.
    func testTwoSevenThreeReleaseDeviceEntriesAreExperimentalWithMeasuredOracles() throws {
        let n104 = try XCTUnwrap(
            DeviceWorkflowRegistry.profiles.first { $0.id == "iphone12,1-n104ap-24C69" }
        )
        XCTAssertEqual(n104.validationState, .experimental)
        XCTAssertEqual(n104.productVersion, "27.3")
        XCTAssertEqual(n104.launchdSHA256,
                       "d5505e1608e9551ddb09cf9efcf2a5a6a003daf60282bafe70400502d170934a")
        XCTAssertEqual(n104.launchdCacheSHA256,
                       "9a4df8911dc31978c94f261e8d9621c263e65f0d0d9510689a6be78af166ca54")
        XCTAssertEqual(n104.launchdCacheDaemonCount, 738)
        XCTAssertEqual(n104.setupControllerMethodCount, 64)
        XCTAssertFalse(n104.bootPlan.supportsTFP0KernelTaskPort)

        let pro = DeviceWorkflowRegistry.profiles.filter {
            $0.build == "24C69" && $0.deviceClass.hasPrefix("d4")
        }
        XCTAssertEqual(pro.map(\.id).sorted(), [
            "iphone12,3-d421ap-24C69",
            "iphone12,5-d431ap-24C69",
        ])
        for entry in pro {
            XCTAssertEqual(entry.validationState, .experimental)
            XCTAssertEqual(entry.launchdSHA256, n104.launchdSHA256)
            XCTAssertEqual(entry.launchdCacheDaemonCount, n104.launchdCacheDaemonCount)
            XCTAssertEqual(entry.setupControllerMethodCount, n104.setupControllerMethodCount)
            XCTAssertNotEqual(entry.launchdCacheSHA256, n104.launchdCacheSHA256)
            XCTAssertEqual(entry.bootPlan.normalIBSSAdditionalPlans, [])
            XCTAssertEqual(entry.bootPlan.restoreIBSSAdditionalPlans, [])
            XCTAssertFalse(entry.bootPlan.supportsTFP0KernelTaskPort)
        }
        XCTAssertEqual(
            Set(pro.map(\.launchdCacheSHA256)),
            ["a3d903ebba43975cb71d4a37e058d655d61d0895ce7cc99664970cb853598f74"]
        )
    }

    /// The 27.3.1 (24C101) entries: the 24C69 point release, joining its
    /// kernel profile and ACM family the way 24B156 joins 24B119's. The
    /// shipped kernelcache is byte-identical to 24C69's apart from UUID and
    /// build strings, so no new kernel entry; the device entries carry
    /// oracles measured from each board family's own volume, launchd shared
    /// with 24C69 and service caches new, all experimental, no device run.
    func testTwoSevenThreePointOneJoinsThe24C69Profile() throws {
        let kernel = try XCTUnwrap(
            KernelResolverProfileRegistry.profiles.first { $0.covers(build: "24C101") }
        )
        XCTAssertEqual(kernel.id, "ios273-24C69-n104ap")
        XCTAssertEqual(kernel.builds.sorted(), ["24C101", "24C69"])
        let variants = try XCTUnwrap(
            kernel.variants(for: KernelCredentialManagerResolver.name)
        )
        XCTAssertEqual(variants.signature, "ios273-24C69-acm-v1")
        let claiming = KernelResolverProfileRegistry.profiles.filter { $0.covers(build: "24C101") }
        XCTAssertEqual(claiming.map(\.id), [kernel.id])

        let n104 = try XCTUnwrap(
            DeviceWorkflowRegistry.profiles.first { $0.id == "iphone12,1-n104ap-24C101" }
        )
        XCTAssertEqual(n104.validationState, .experimental)
        XCTAssertEqual(n104.launchdSHA256,
                       "d5505e1608e9551ddb09cf9efcf2a5a6a003daf60282bafe70400502d170934a")
        XCTAssertEqual(n104.launchdCacheSHA256,
                       "c61441f98d264f596bdfce3cf569d9d6670f178dace4a05886b94954d71164a1")
        XCTAssertEqual(n104.launchdCacheDaemonCount, 738)
        XCTAssertEqual(n104.setupControllerMethodCount, 64)
        XCTAssertFalse(n104.bootPlan.supportsTFP0KernelTaskPort)

        let pro = DeviceWorkflowRegistry.profiles.filter {
            $0.build == "24C101" && $0.deviceClass.hasPrefix("d4")
        }
        XCTAssertEqual(pro.map(\.id).sorted(), [
            "iphone12,3-d421ap-24C101",
            "iphone12,5-d431ap-24C101",
        ])
        for entry in pro {
            XCTAssertEqual(entry.validationState, .experimental)
            XCTAssertEqual(entry.launchdSHA256, n104.launchdSHA256)
            XCTAssertNotEqual(entry.launchdCacheSHA256, n104.launchdCacheSHA256)
            XCTAssertEqual(entry.bootPlan.normalIBSSAdditionalPlans, [])
            XCTAssertFalse(entry.bootPlan.supportsTFP0KernelTaskPort)
        }
        XCTAssertEqual(
            Set(pro.map(\.launchdCacheSHA256)),
            ["f17cb95a7c453672299f5a87c42e7903d5929289edd13c410951ae50dee02d42"]
        )
    }

    /// The 27.4 beta 1 (24D5036h) entries: one kernel profile covering all
    /// three boards (both shipped kernelcaches embed the same XNU string),
    /// one n104 device entry and two Pro entries, all experimental, oracles
    /// measured from each board family's own rootfs, no device run of any
    /// kind. tfp0 stays off without runtime evidence even though the
    /// kernel-map signature resolves.
    func testTwoSevenFourBetaOneEntriesAreExperimentalWithMeasuredOracles() throws {
        let kernel = try XCTUnwrap(
            KernelResolverProfileRegistry.profiles.first { $0.covers(build: "24D5036h") }
        )
        XCTAssertEqual(kernel.id, "ios274b1-24D5036h-n104ap")
        XCTAssertEqual(kernel.boards.sorted(), ["d421ap", "d431ap", "n104ap"])
        XCTAssertEqual(
            kernel.embeddedFingerprint,
            "xnu-13432.80.42~40/RELEASE_ARM64_T8030"
        )
        let variants = try XCTUnwrap(
            kernel.variants(for: KernelCredentialManagerResolver.name)
        )
        XCTAssertEqual(variants.signature, "ios274b1-24D5036h-acm-v1")
        let claiming = KernelResolverProfileRegistry.profiles.filter { $0.covers(build: "24D5036h") }
        XCTAssertEqual(claiming.map(\.id), [kernel.id])

        let device = try XCTUnwrap(
            DeviceWorkflowRegistry.profiles.first { $0.id == "iphone12,1-n104ap-24D5036h" }
        )
        XCTAssertEqual(device.validationState, .experimental)
        XCTAssertEqual(device.launchdSHA256,
                       "4fafb8931dbbd35b8c7eab2bdf3d31ab6b6a4d992473893eecb626c9b8af2841")
        XCTAssertEqual(device.launchdCacheSHA256,
                       "3cbfd6e11071a45fdd60b5b97d2ab71fcd885fb6d4c1c3b6cfc7e5bca7c9d4da")
        XCTAssertEqual(device.launchdCacheDaemonCount, 739)
        XCTAssertEqual(device.setupControllerMethodCount, 64)
        XCTAssertEqual(device.bootPlan.normalIBSSAdditionalPlans, [.skipDisplayInitialization])
        XCTAssertFalse(device.bootPlan.supportsTFP0KernelTaskPort)

        let pro = DeviceWorkflowRegistry.profiles.filter {
            $0.build == "24D5036h" && $0.deviceClass.hasPrefix("d4")
        }
        XCTAssertEqual(pro.map(\.id).sorted(), [
            "iphone12,3-d421ap-24D5036h",
            "iphone12,5-d431ap-24D5036h",
        ])
        for entry in pro {
            XCTAssertEqual(entry.validationState, .experimental)
            XCTAssertEqual(entry.launchdSHA256, device.launchdSHA256)
            XCTAssertEqual(entry.launchdCacheDaemonCount, device.launchdCacheDaemonCount)
            XCTAssertEqual(entry.setupControllerMethodCount, device.setupControllerMethodCount)
            XCTAssertNotEqual(entry.launchdCacheSHA256, device.launchdCacheSHA256)
            XCTAssertEqual(entry.bootPlan.normalIBSSAdditionalPlans, [])
            XCTAssertEqual(entry.bootPlan.restoreIBSSAdditionalPlans, [])
            XCTAssertFalse(entry.bootPlan.supportsTFP0KernelTaskPort)
        }
        XCTAssertEqual(
            Set(pro.map(\.launchdCacheSHA256)),
            ["9bef781dbecba1658fc365690d8e05f20f3b3e1b9f611b20abdeded1796de092"]
        )
    }

    /// The 27.2.1 (24B156) entries: n104 reviewed after its full device run,
    /// the Pro boards still experimental, all sharing 24B119's kernel profile
    /// and ACM family the way 24A446 shares 24A435's. launchd equal
    /// (byte-identical file), service cache different.
    func testTwoSevenTwoPointOneEntriesAreMeasuredAndReviewedOnN104() throws {
        // Kernel profile: same profile and family as 24B119, no new entry.
        let kernel = try XCTUnwrap(
            KernelResolverProfileRegistry.profiles.first { $0.covers(build: "24B156") }
        )
        XCTAssertEqual(kernel.id, "ios272-24B119-n104ap")
        let variants = try XCTUnwrap(
            kernel.variants(for: KernelCredentialManagerResolver.name)
        )
        XCTAssertEqual(variants.signature, "ios272-24B119-acm-v1")
        XCTAssertEqual(variants.payload, "acm-return-success-v1")
        XCTAssertEqual(variants.support, .supported)

        let n104 = try XCTUnwrap(
            DeviceWorkflowRegistry.profiles.first { $0.id == "iphone12,1-n104ap-24B156" }
        )
        // Reviewed after the full device run: erase restore, SSHRD
        // provisioning, normal boot, repeat boot, finalize.
        XCTAssertEqual(n104.validationState, .reviewed)
        XCTAssertEqual(n104.productVersion, "27.2.1")
        XCTAssertEqual(n104.build, "24B156")
        XCTAssertEqual(n104.deviceClass, "n104ap")
        XCTAssertEqual(n104.launchdSHA256,
                       "0776cff26027264644dbf7a36049e8bc9c10fa296a787d1c62f174ccccaf40d3")
        XCTAssertEqual(n104.launchdCacheSHA256,
                       "a07c37e3ffa51167cc43c1212008a25cb650c964bafaf281a298e5c01d9f597d")
        XCTAssertEqual(n104.launchdCacheDaemonCount, 732)
        XCTAssertEqual(n104.setupControllerMethodCount, 64)
        // n104 display behaviour carried from the device-run builds on this
        // display hardware; tfp0 on by kernel identity to 24B119, whose
        // two-boot runtime evidence is recorded in docs/runs.
        XCTAssertEqual(n104.bootPlan.normalIBSSAdditionalPlans, [.skipDisplayInitialization])
        XCTAssertEqual(n104.bootPlan.restoreIBSSAdditionalPlans, [.skipDisplayInitialization])
        XCTAssertTrue(n104.bootPlan.supportsTFP0KernelTaskPort)

        // The oracles relate to 24B119's exactly as a point release should:
        // launchd equal (byte-identical file), service cache different
        // (different volume image).
        let previous = try XCTUnwrap(
            DeviceWorkflowRegistry.profiles.first { $0.id == "iphone12,1-n104ap-24B119" }
        )
        XCTAssertEqual(n104.launchdSHA256, previous.launchdSHA256)
        XCTAssertNotEqual(n104.launchdCacheSHA256, previous.launchdCacheSHA256)
    }

    /// The first A12 (T8020) kernel profile is selected by its own fingerprint
    /// and by nothing else.
    ///
    /// `detect` is a whole-string match, so a same-version string on a
    /// different SoC (T8103) must not select it: T8020 and T8103 kernels are
    /// different binaries with different resolvers. Conversely every 27.x
    /// kernel must keep selecting its own profile, because a fingerprint
    /// prefix collision here would move ACM/TFP0 variant selection onto a
    /// kernel that never had those shapes.
    func testA12KernelProfileIsSelectedByItsOwnFingerprintOnly() throws {
        let profile = try XCTUnwrap(
            KernelResolverProfileRegistry.profiles.first { $0.covers(build: "22H390") }
        )
        XCTAssertEqual(profile.id, "ios18_7_12-22H390-d331")
        XCTAssertEqual(profile.productVersion, "18.7.12")
        XCTAssertEqual(profile.boards.sorted(), ["d331ap", "d331pap"])
        XCTAssertEqual(profile.component, "kernelcache.release.iphone11")
        XCTAssertEqual(
            profile.embeddedFingerprint,
            "xnu-11417.140.69.706.66~1/RELEASE_ARM64_T8020"
        )
        // The credential-manager family and the PPL trust-cache variant are
        // recovered for this build and named here. tfp0 names the
        // resolver-verified 22H390 variant: no device runtime run yet.
        XCTAssertEqual(
            Set(profile.resolverVariants.keys),
            [
                KernelCredentialManagerResolver.name,
                KernelPPLTrustCacheResolver.name,
                KernelPPLRestrictedEntitlementsResolver.name,
                KernelMountSuidResolver.name,
                KernelExecSetuidResolver.name,
                KernelTFP0Resolver.variantKey,
            ]
        )
        let acm = try XCTUnwrap(profile.variants(for: KernelCredentialManagerResolver.name))
        XCTAssertEqual(acm.signature, "ios18_7_12-22H390-acm-v1")
        XCTAssertEqual(acm.payload, "acm-return-success-v1")
        XCTAssertEqual(acm.support, .supported)

        let tfp0 = try XCTUnwrap(profile.variants(for: KernelTFP0Resolver.variantKey))
        XCTAssertEqual(tfp0.signature, "ios18_7_12-22H390-tfp0-v1")
        XCTAssertEqual(tfp0.payload, "task-for-pid-zero-slide-v3")
        XCTAssertEqual(tfp0.support, .supported)

        let pplTrustCache = try XCTUnwrap(profile.variants(for: KernelPPLTrustCacheResolver.name))
        XCTAssertEqual(pplTrustCache.signature, "t8020-loaded-trust-cache-xnu11417-v1")
        XCTAssertEqual(pplTrustCache.payload, "loaded-trust-cache-true-v1")
        XCTAssertEqual(pplTrustCache.support, .supported)

        let pplRestricted = try XCTUnwrap(
            profile.variants(for: KernelPPLRestrictedEntitlementsResolver.name)
        )
        XCTAssertEqual(pplRestricted.signature, "t8020-pmap-cs-devmode-xnu11417-v1")
        XCTAssertEqual(pplRestricted.payload, "allow-restricted-entitlements-v1")
        XCTAssertEqual(pplRestricted.support, .supported)

        let mountSuid = try XCTUnwrap(
            profile.variants(for: KernelMountSuidResolver.name)
        )
        XCTAssertEqual(mountSuid.signature, KernelMountSuidResolver.supportedSignatureVariant)
        XCTAssertEqual(mountSuid.payload, KernelMountSuidResolver.supportedPayloadVariant)
        XCTAssertEqual(mountSuid.support, .supported)

        let execSetuid = try XCTUnwrap(
            profile.variants(for: KernelExecSetuidResolver.name)
        )
        XCTAssertEqual(execSetuid.signature, KernelExecSetuidResolver.supportedSignatureVariant)
        XCTAssertEqual(execSetuid.payload, KernelExecSetuidResolver.supportedPayloadVariant)
        XCTAssertEqual(execSetuid.support, .supported)

        // Selected by the fingerprint alone, surrounded by unrelated bytes as
        // in a real kernelcache.
        let matching = Data([0x00, 0x11])
            + Data(profile.embeddedFingerprint.utf8)
            + Data([0x22, 0x00])
        XCTAssertEqual(
            KernelResolverProfileRegistry.detect(in: BinaryImage(data: matching))?.id,
            profile.id
        )
        // Same XNU version, different SoC: a different kernel, so no profile.
        let otherSoC = BinaryImage(
            data: Data("xnu-11417.140.69.706.66~1/RELEASE_ARM64_T8103".utf8)
        )
        XCTAssertNil(KernelResolverProfileRegistry.detect(in: otherSoC))

        // Every iOS 27 xnu-13432 fingerprint still selects its own profile.
        // The registry carries at least the nine xnu-13432 profiles present
        // when this was written (twelve build IDs, since a point release joins
        // its base build's entry); the count is a floor, not a census, so a
        // later 27.x profile does not break this test for the wrong reason.
        let ios27 = KernelResolverProfileRegistry.profiles.filter {
            $0.embeddedFingerprint.hasPrefix("xnu-13432")
        }
        XCTAssertGreaterThanOrEqual(ios27.count, 9)
        for expected in ios27 {
            let detected = KernelResolverProfileRegistry.detect(
                in: BinaryImage(data: Data(expected.embeddedFingerprint.utf8))
            )
            XCTAssertEqual(detected?.id, expected.id)
            XCTAssertNotEqual(detected?.id, profile.id)
        }

        // One profile claims the build ID.
        XCTAssertEqual(
            KernelResolverProfileRegistry.profiles
                .filter { $0.covers(build: "22H390") }
                .map(\.id),
            [profile.id]
        )
    }

    /// 22H390 is one IPSW for three boards, all T8020. Each d331 entry claims
    /// exactly one of them.
    ///
    /// `supports` keys on productVersion + build + productType + (deviceClass,
    /// chipID, boardID), so the shared 0x8020 chip ID must not let the pap and
    /// ap rows - or the third d321ap board - answer for each other. An
    /// identity is built directly rather than parsed from a plist because the
    /// question here is the profile predicate, not manifest extraction.
    func testEachD331ProfileClaimsItsOwnBoardOnly() throws {
        let pap = try XCTUnwrap(DeviceWorkflowRegistry.profiles.first {
            $0.id == "iphone11,6-d331pap-22H390"
        })
        let ap = try XCTUnwrap(DeviceWorkflowRegistry.profiles.first {
            $0.id == "iphone11,4-d331ap-22H390"
        })
        XCTAssertEqual(pap.validationState, .reviewed)
        XCTAssertEqual(ap.validationState, .experimental)
        XCTAssertEqual(pap.boardID, 0x1A)
        XCTAssertEqual(ap.boardID, 0x0A)
        for entry in [pap, ap] {
            XCTAssertEqual(entry.chipID, 0x8020)
            XCTAssertEqual(entry.productVersion, "18.7.12")
            XCTAssertEqual(entry.build, "22H390")
            // One root filesystem serves all three boards, and the shared
            // tree is the one an unprofiled `fw prepare` produced.
            XCTAssertEqual(
                entry.extractedDirectoryName,
                "iPhone11,2,iPhone11,4,iPhone11,6_18.7.12_22H390_Restore"
            )
            XCTAssertEqual(entry.launchdCacheDaemonCount, 628)
            XCTAssertEqual(entry.setupControllerMethodCount, 58)
            // Measured on this build, not carried over: no n104 entry has
            // either digest.
            for other in DeviceWorkflowRegistry.profiles where other.build != "22H390" {
                XCTAssertNotEqual(entry.launchdSHA256, other.launchdSHA256)
                XCTAssertNotEqual(entry.launchdCacheSHA256, other.launchdCacheSHA256)
            }
        }

        // `productTypes` is driven by the parameter rather than fixed to the
        // IPSW's full three-phone list, so the `productTypes.contains(productType)`
        // half of `supports()` is actually exercised: with the full list every
        // row matches on product type alone and only deviceClass/boardID decide.
        func identity(board: String, chip: UInt64, boardID: UInt64, productType: String)
            -> IPSWIdentity {
            IPSWIdentity(
                productVersion: "18.7.12",
                build: "22H390",
                productTypes: [productType],
                buildIdentities: [
                    .init(deviceClass: board, chipID: chip, boardID: boardID)
                ]
            )
        }
        let papIdentity = identity(board: "d331pap", chip: 0x8020, boardID: 0x1A, productType: "iPhone11,6")
        let apIdentity = identity(board: "d331ap", chip: 0x8020, boardID: 0x0A, productType: "iPhone11,4")
        let xsIdentity = identity(board: "d321ap", chip: 0x8020, boardID: 0x0E, productType: "iPhone11,2")

        XCTAssertTrue(pap.supports(papIdentity))
        XCTAssertTrue(ap.supports(apIdentity))
        XCTAssertFalse(pap.supports(apIdentity))
        XCTAssertFalse(ap.supports(papIdentity))
        // The product-type half is load-bearing, not decorative: the same
        // supported board presented under its sibling's product type must be
        // refused, which a wrong `productType` on either row would break.
        XCTAssertFalse(pap.supports(
            identity(board: "d331pap", chip: 0x8020, boardID: 0x1A, productType: "iPhone11,4")
        ))
        XCTAssertFalse(ap.supports(
            identity(board: "d331ap", chip: 0x8020, boardID: 0x0A, productType: "iPhone11,6")
        ))
        // The third board in the same IPSW has no profile in this wave; the
        // other two must not adopt it on a chip-ID match alone.
        for entry in [pap, ap] {
            XCTAssertFalse(entry.supports(xsIdentity))
        }
        // A d331 identity cannot be claimed by any n104 entry, and the d331
        // rows are the only ones this build offers.
        for other in DeviceWorkflowRegistry.profiles where other.build != "22H390" {
            XCTAssertFalse(other.supports(papIdentity))
            XCTAssertFalse(other.supports(apIdentity))
        }
        XCTAssertEqual(
            DeviceWorkflowRegistry.profiles.filter { $0.build == "22H390" }.map(\.deviceClass).sorted(),
            ["d331ap", "d331pap"]
        )

        // The IPSW is multi-board: `d331pap` is reviewed and `d331ap` is
        // experimental, so `profile(for: whole)` without `--board` MUST still
        // return nil (never silently pick `d331pap`). Naming `--board d331pap`
        // resolves without `--experimental`; `--board d331ap` still requires
        // `--experimental`.
        let whole = IPSWIdentity(
            productVersion: "18.7.12",
            build: "22H390",
            productTypes: ["iPhone11,2", "iPhone11,4", "iPhone11,6"],
            buildIdentities: [papIdentity, apIdentity, xsIdentity].flatMap(\.buildIdentities)
        )
        XCTAssertEqual(DeviceWorkflowRegistry.matchingProfiles(for: whole).map(\.id), [pap.id])
        XCTAssertNil(DeviceWorkflowRegistry.profile(for: whole))
        XCTAssertNil(DeviceWorkflowRegistry.profile(for: whole, includeExperimental: true))
        XCTAssertEqual(
            DeviceWorkflowRegistry.profile(for: whole, board: "d331pap")?.id,
            pap.id
        )
        XCTAssertNil(DeviceWorkflowRegistry.profile(for: whole, board: "d331ap"))
        for board in ["d331pap", "d331ap"] {
            let offered = DeviceWorkflowRegistry.matchingProfiles(
                for: whole, includeExperimental: true, board: board
            )
            XCTAssertEqual(offered.count, 1)
            XCTAssertEqual(offered.first?.deviceClass, board)
        }
        XCTAssertTrue(
            DeviceWorkflowRegistry.matchingProfiles(
                for: whole, includeExperimental: true, board: "d321ap"
            ).isEmpty,
            "no profile registers the iPhone XS board yet"
        )
    }

    /// Every committed `kernel-restore` fixture agrees with the launch-constraint
    /// stub payload its build's profile selects.
    ///
    /// This is the guard for the regression the pad-safe stub can cause: a build
    /// whose entry is a bare `PACIBSP` gains
    /// `kernel.amfi.launch-constraints.landing`, which moves `.result` and
    /// `.return` four bytes later and shifts every subsequent record. A two-record
    /// fixture then goes stale without anyone noticing, because its binary is not
    /// on the reviewing host. The payload is therefore not a preference: it is a
    /// property the fixture and the profile table have to agree on, in both
    /// directions (`legacy` where the fixture has no pad, `padSafe` where it has
    /// one).
    func testCommittedKernelRestoreFixturesAgreeWithTheLaunchConstraintsPayload() throws {
        let root = liter8PackageRoot(from: #filePath).appendingPathComponent("fixtures")
        let manifests = try FileManager.default.subpathsOfDirectory(atPath: root.path)
            .filter { $0.hasPrefix("kernel-restore-") || $0.contains("/kernel-restore-") }
            .filter { $0.hasSuffix(".json") }
            .sorted()
        XCTAssertFalse(manifests.isEmpty, "no committed kernel-restore fixtures found")

        for relative in manifests {
            let data = try Data(contentsOf: root.appendingPathComponent(relative))
            let manifest = try XCTUnwrap(
                try JSONSerialization.jsonObject(with: data) as? [String: Any], relative
            )
            let target = try XCTUnwrap(manifest["target"] as? [String: Any], relative)
            let build = try XCTUnwrap(target["build"] as? String, relative)
            let profile = try XCTUnwrap(
                KernelResolverProfileRegistry.profiles.first { $0.covers(build: build) },
                "no kernel profile covers \(build) for \(relative)"
            )
            let patches = try XCTUnwrap(manifest["expectedPatches"] as? [[String: Any]], relative)
            let ids = patches.compactMap { $0["id"] as? String }
                .filter { $0.hasPrefix("kernel.amfi.launch-constraints.") }
            XCTAssertTrue(ids.contains("kernel.amfi.launch-constraints.result"), relative)

            // A fixture with no landing record was written by the two-word form,
            // so its profile must select `legacy`; one that carries the pad was
            // written by the default, so it must not select anything else.
            let carriesPad = ids.contains("kernel.amfi.launch-constraints.landing")
            let selected = profile
                .variants(for: KernelAMFIResolver.launchConstraintsVariantKey)?.payload
                ?? KernelAMFIResolver.LaunchConstraintsPayload.padSafe.rawValue
            XCTAssertEqual(
                selected,
                carriesPad
                    ? KernelAMFIResolver.LaunchConstraintsPayload.padSafe.rawValue
                    : KernelAMFIResolver.LaunchConstraintsPayload.legacy.rawValue,
                "\(relative) pins \(carriesPad ? "three" : "two") launch-constraint"
                    + " records but \(profile.id) selects \(selected)"
            )
        }
    }
}
