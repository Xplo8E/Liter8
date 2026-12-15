import Foundation
import Liter8Core

/// Answers "what still resolves on this build?" in one command.
///
/// Porting to a new firmware starts the same way every time: extract it, find
/// the components, run every plan, and read off which ones stopped resolving.
/// Doing that by hand means a shell loop around `resolve`, which is fragile for
/// a reason that has nothing to do with firmware: the per-plan record count
/// only comes back as JSON, so counting means a pipeline of `sed` and a JSON
/// parser, and one stray character in that quoting breaks the sweep rather than
/// reporting a resolver problem.
///
/// The information is already in the process. This prints it.
enum Survey {
    /// Components are matched by IM4P fourcc rather than filename.
    ///
    /// Filenames carry a device and a build (`iBSS.n104.RELEASE.im4p`,
    /// `kernelcache.release.iphone12b`) and move between releases; the
    /// container type does not. Matching on fourcc means this keeps working on
    /// a device whose components are named differently.
    private static let componentForFourCC = [
        "ibss": "iboot",
        "ibec": "iboot",
        "trxm": "txm",
        "krnl": "kernel",
    ]

    /// Plans needing a value that only the caller can supply. Running them with
    /// defaults would report a resolver failure that is really a missing
    /// argument, so they are reported as skipped instead.
    private static let requiresArgument = [
        "ibec-force-pinot-id": "--pinot-id",
    ]

    /// Plans whose target hardware is absent on some boards, and the driver
    /// string that decides it. Without this a board that simply does not have
    /// the hardware reports a resolver failure, which is indistinguishable
    /// from the signature having stopped matching on a board that does.
    ///
    /// `ibec-force-pinot-id` is the other Pinot plan and is not listed: it is
    /// already reported as needing `--pinot-id` above and never reaches this
    /// check. See `IBECPinotDriver` for the 24B119 measurement.
    private static let requiresDriver = [
        "ibec-ignore-pinot-failure": IBECPinotDriver.environmentVariable,
    ]

    private struct Candidate {
        let url: URL
        let fourcc: String
        /// Device class the filename names (`d331pap` in
        /// `DeviceTree.d331pap.im4p`), or nil for a component the archive
        /// shares between boards (`kernelcache.release.iphone11`).
        let board: String?
        let image: BinaryImage
    }

    /// The result of asking which image a plan runs against.
    private enum Lookup {
        case image(Candidate)
        /// No candidate for this fourcc at all; nothing to report.
        case absent
        /// Several boards ship this fourcc and no `--board` says which. Picking
        /// one by sorted filename is what reported d321ap rows for a
        /// three-device IPSW, so the row is withheld instead.
        case ambiguous(String)
    }

    private struct Row {
        let component: String
        let plan: String
        let count: Int?
        let note: String?
    }

    static func run(directory: URL, board: String? = nil) throws -> Int32 {
        let components = try discover(in: directory)
        guard !components.isEmpty else {
            throw PatchfinderError.invalidFixture(
                "no IM4P firmware components found under \(directory.path); "
                    + "run fw prepare on the IPSW first"
            )
        }
        let owners = manifestOwners(in: directory)

        print("surveying \(directory.path)")
        for candidate in components.values.joined()
            .sorted(by: { $0.url.lastPathComponent < $1.url.lastPathComponent }) {
            let name = candidate.url.lastPathComponent
            let labelled = labels(of: candidate, owners: owners)
            let scoped = labelled.isEmpty ? "" : "  [\(labelled.joined(separator: ", "))]"
            print("  \(candidate.fourcc)  \(name) (\(candidate.image.count) bytes)\(scoped)")
        }

        // The kernel identity decides how much of a port this is, so report it
        // before the table rather than leaving it to a separate command.
        if let kernel = components["krnl"]?.first {
            print("")
            reportKernelIdentity(kernel.image)
        }

        // Opt-in kernel plans (PPL, code-signing-invalid) run only when this
        // profile registers them; on a known profile without the opt-in their
        // "no candidate" is expected, not a porting failure. An unregistered
        // kernel still probes them.
        let kernelProfile = components["krnl"]?.first
            .flatMap { KernelResolverProfileRegistry.detect(in: $0.image) }

        var rows: [Row] = []
        for component in ["iboot", "txm", "kernel"] {
            guard let plans = resolverGroups[component] else { continue }
            for plan in plans.keys.sorted() {
                guard let resolver = resolverName(component: component, plan: plan) else { continue }
                if let argument = requiresArgument[plan] {
                    rows.append(Row(component: component, plan: plan, count: nil,
                                    note: "skipped, needs \(argument)"))
                    continue
                }
                if component == "kernel", let profile = kernelProfile,
                   KernelOptInResolvers.isUnused(resolver: resolver, by: profile) {
                    rows.append(Row(component: component, plan: plan, count: nil,
                                    note: "skipped, not used by \(profile.id)"))
                    continue
                }
                switch try artifact(for: component, plan: plan, board: board,
                                    in: components, owners: owners) {
                case .absent:
                    continue
                case .ambiguous(let note):
                    rows.append(Row(component: component, plan: plan, count: nil, note: note))
                    continue
                case .image(let candidate):
                    if let driver = requiresDriver[plan],
                       candidate.image.findAll(utf8: driver).isEmpty {
                        rows.append(Row(component: component, plan: plan, count: nil,
                                        note: "skipped, no \(driver) in this \(candidate.fourcc)"))
                        continue
                    }
                    do {
                        let records = try resolveRecords(
                            named: resolver,
                            in: candidate.image,
                            options: ResolverOptions()
                        )
                        rows.append(Row(component: component, plan: plan,
                                        count: records.count, note: nil))
                    } catch {
                        rows.append(Row(component: component, plan: plan, count: nil,
                                        note: reason(for: error)))
                    }
                }
            }
        }

        return report(rows)
    }

    /// Pick which boot-loader image a plan belongs to.
    ///
    /// iBSS and iBEC are separate components that happen to be byte-identical
    /// on some devices. Selecting by plan prefix keeps the result meaningful on
    /// a device where they diverge, and falls back so a directory holding only
    /// one of them still surveys every iBoot plan.
    ///
    /// Board-specific components are scoped, never chosen by filename order: a
    /// multi-device extraction tree holds one iBSS per board and the
    /// alphabetically first one is a different phone. The kernelcache is shared
    /// by every board in one IPSW, so it keeps the plain first-by-name
    /// selection.
    private static func artifact(
        for component: String,
        plan: String,
        board: String?,
        in components: [String: [Candidate]],
        owners: [String: Set<String>]
    ) throws -> Lookup {
        guard component == "iboot" else {
            let wanted = component == "txm" ? "trxm" : "krnl"
            return components[wanted]?.first.map(Lookup.image) ?? .absent
        }
        let preferred = plan.hasPrefix("ibec") ? "ibec" : "ibss"
        let fallback = preferred == "ibss" ? "ibec" : "ibss"
        for fourcc in [preferred, fallback] {
            guard let candidates = components[fourcc] else { continue }
            if let board {
                let scoped = candidates.filter { candidate in
                    labels(of: candidate, owners: owners).contains {
                        $0.caseInsensitiveCompare(board) == .orderedSame
                    }
                }
                guard let chosen = scoped.first else {
                    let available = Set(candidates.flatMap { labels(of: $0, owners: owners) })
                    throw PatchfinderError.invalidFixture(
                        "no \(fourcc) for board \(board) under this tree; "
                            + "boards with a \(fourcc): "
                            + available.sorted().joined(separator: ", ")
                    )
                }
                return .image(chosen)
            }
            // More than one *board's* image is present. Two containers that
            // serve the same board (RELEASE beside RESEARCH_RELEASE) are not
            // ambiguous: the sorted-name tie-break below still applies.
            let labelSets = Set(candidates.map {
                labels(of: $0, owners: owners).sorted().joined(separator: ",")
            })
            if labelSets.count > 1 {
                let available = Set(candidates.flatMap { labels(of: $0, owners: owners) })
                return .ambiguous(
                    "skipped, ambiguous (\(available.sorted().joined(separator: ", "))); "
                        + "needs --board"
                )
            }
            guard let chosen = candidates.first else { continue }
            return .image(chosen)
        }
        return .absent
    }

    /// Which board(s) a component belongs to.
    ///
    /// BuildManifest is authoritative because the filename suffix is the
    /// *component's* device, not the identity's device class: the 22H390
    /// iPhone11,6 (`d331pap`) erase identity uses `iBSS.d331p.RELEASE.im4p` and
    /// `DeviceTree.d331pap.im4p`. Reading that mapping is what lets
    /// `--board d331pap` select the right iBSS at all.
    ///
    /// A tree without a manifest (a hand-made directory, or one component
    /// copied out on its own) falls back to the filename suffix.
    private static func labels(
        of candidate: Candidate,
        owners: [String: Set<String>]
    ) -> [String] {
        if let declared = owners[candidate.url.lastPathComponent], !declared.isEmpty {
            return declared.sorted()
        }
        return candidate.board.map { [$0] } ?? []
    }

    /// filename → device classes the manifest lists for it.
    private static func manifestOwners(in directory: URL) -> [String: Set<String>] {
        let url = directory.appendingPathComponent("BuildManifest.plist")
        guard let data = try? Data(contentsOf: url),
              let propertyList = try? PropertyListSerialization
                  .propertyList(from: data, options: [], format: nil),
              let document = propertyList as? [String: Any],
              let identities = document["BuildIdentities"] as? [[String: Any]]
        else { return [:] }

        var owners: [String: Set<String>] = [:]
        for identity in identities {
            guard let info = identity["Info"] as? [String: Any],
                  let deviceClass = info["DeviceClass"] as? String,
                  let manifest = identity["Manifest"] as? [String: Any]
            else { continue }
            for entry in manifest.values {
                guard let entry = entry as? [String: Any],
                      let entryInfo = entry["Info"] as? [String: Any],
                      let path = entryInfo["Path"] as? String
                else { continue }
                owners[URL(fileURLWithPath: path).lastPathComponent, default: []
                ].insert(deviceClass)
            }
        }
        return owners
    }

    /// The device suffix a component filename carries.
    ///
    /// Extracted components are `<Component>.<Suffix>[.RELEASE].im4p`
    /// (`iBSS.d331p.RELEASE.im4p`, `DeviceTree.d331pap.im4p`). The suffix is not
    /// always the identity's device class, so this is only a fallback for a tree
    /// with no BuildManifest; a shared component
    /// (`kernelcache.release.iphone11`) names no device at all.
    private static func board(of url: URL) -> String? {
        let parts = url.lastPathComponent.split(separator: ".")
        guard parts.count >= 3, parts.last.map({ $0.lowercased() }) == "im4p" else {
            return nil
        }
        return String(parts[1])
    }

    /// Every candidate per fourcc, each sorted by filename.
    ///
    /// A RESEARCH_RELEASE build sits beside the RELEASE one and carries the
    /// same fourcc, so the per-fourcc order is what makes a tie-break between
    /// two same-board containers deterministic rather than filesystem-order
    /// dependent.
    private static func discover(in directory: URL) throws -> [String: [Candidate]] {
        let fileManager = FileManager.default
        guard let walker = fileManager.enumerator(
            at: directory,
            includingPropertiesForKeys: [.isRegularFileKey, .fileSizeKey],
            options: [.skipsHiddenFiles]
        ) else { return [:] }

        var found: [String: [Candidate]] = [:]
        for case let url as URL in walker {
            let values = try? url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
            guard values?.isRegularFile == true else { continue }
            // Skip the multi-GB disk images rather than reading them looking
            // for a container they cannot hold.
            if let size = values?.fileSize, size > 128 * 1024 * 1024 { continue }

            guard let artifact = try? FirmwareArtifact(contentsOf: url),
                  let fourcc = artifact.fourcc,
                  componentForFourCC[fourcc] != nil
            else { continue }

            found[fourcc, default: []].append(Candidate(
                url: url,
                fourcc: fourcc,
                board: board(of: url),
                image: BinaryImage(data: artifact.payload)
            ))
        }
        for fourcc in found.keys {
            found[fourcc]?.sort { $0.url.lastPathComponent < $1.url.lastPathComponent }
        }
        return found
    }

    private static func reportKernelIdentity(_ image: BinaryImage) {
        if let profile = KernelResolverProfileRegistry.detect(in: image) {
            print("kernel profile: \(profile.id)")
            print("  builds: \(profile.builds.joined(separator: ", "))")
            print("  fingerprint: \(profile.embeddedFingerprint)")
            return
        }
        print("kernel profile: unidentified")
        // Printing the fingerprint is the whole point of saying "unidentified":
        // it is the exact string a new KernelResolverProfile entry needs, and
        // hunting for it with strings(1) was a manual step for no reason.
        if let fingerprint = embeddedFingerprint(in: image) {
            print("  fingerprint: \(fingerprint)")
            print("  add a KernelResolverProfile with this fingerprint to enable")
            print("  build-specific resolver variants (credential-manager needs one)")
        } else {
            print("  no xnu fingerprint found; is this a kernelcache?")
        }
    }

    /// Recover the `xnu-…/RELEASE_ARM64_…` build string from the image.
    private static func embeddedFingerprint(in image: BinaryImage) -> String? {
        for start in image.findAll(utf8: "xnu-") {
            let end = min(Int(start) + 128, image.count)
            let bytes = image.data[Int(start)..<end]
            guard let text = String(data: bytes, encoding: .ascii) else { continue }
            guard let terminator = text.firstIndex(where: { $0 == "\0" }) else { continue }
            let candidate = String(text[text.startIndex..<terminator])
            if candidate.contains("/RELEASE_") || candidate.contains("/DEVELOPMENT_") {
                return candidate
            }
        }
        return nil
    }

    /// One line per failure, trimmed to stay readable in a table.
    private static func reason(for error: Error) -> String {
        let text = (error as? PatchfinderError).map(String.init(describing:))
            ?? error.localizedDescription
        let single = text.replacingOccurrences(of: "\n", with: " ")
        return single.count > 90 ? String(single.prefix(87)) + "..." : single
    }

    private static func report(_ rows: [Row]) -> Int32 {
        // Size the plan column to the widest plan actually present. Plan names
        // grow as plans are added, and a hardcoded width silently ragged the
        // table the first time one exceeded it.
        let planWidth = max(4, rows.map(\.plan.count).max() ?? 4)
        let header = "COMPONENT".padded(9) + " " + "PLAN".padded(planWidth) + " RESULT"
        let rule = String(repeating: "-", count: header.count)

        print("")
        print(header)
        print(rule)
        var total = 0
        var failed = 0
        var skipped = 0
        for row in rows {
            let result: String
            if let count = row.count {
                total += count
                result = String(count)
            } else {
                let note = row.note ?? "failed"
                if note.hasPrefix("skipped") { skipped += 1 } else { failed += 1 }
                result = note
            }
            print("\(row.component.padded(9)) \(row.plan.padded(planWidth)) \(result)")
        }
        print(rule)
        print("\(rows.count - failed - skipped) resolved, \(failed) failed, "
            + "\(skipped) skipped, \(total) records")
        return failed == 0 ? 0 : 1
    }
}

private extension String {
    func padded(_ width: Int) -> String {
        count >= width ? self : self + String(repeating: " ", count: width - count)
    }
}

extension Survey {
    /// Measure the pre-boot guards a `DeviceWorkflowProfile` needs and print
    /// one to paste.
    ///
    /// Separate from the resolver sweep because it is a different kind of
    /// work: it decrypts and mounts the root filesystem, takes minutes, and is
    /// run once per board rather than on every resolver change.
    static func measureGuards(directory: URL, python: String?) throws {
        let resources = try Liter8Resources.resolve()
        let script = resources.scriptsDirectory
            .appendingPathComponent("measure_guards.py")
        guard FileManager.default.fileExists(atPath: script.path) else {
            throw PatchfinderError.invalidFixture("missing script: \(script.path)")
        }
        let interpreter = try Liter8PythonRuntime.executable(
            explicit: python,
            resources: resources
        )
        let process = Process()
        process.executableURL = interpreter
        process.arguments = [script.path, directory.path]
        // The helper shells out to ipsw, aea and hdiutil, so it needs the
        // bundled tools on PATH exactly as the firmware workflow gives them.
        var environment = ProcessInfo.processInfo.environment
        environment["PATH"] = [
            interpreter.deletingLastPathComponent().path,
            resources.toolsDirectory.path,
            environment["PATH"] ?? "",
        ].joined(separator: ":")
        process.environment = environment
        // Swift buffers stdout, the child writes to the same fd unbuffered.
        // Without this the child's report appears above the survey table that
        // was printed before it.
        fflush(stdout)
        try InterruptibleProcess.run(process)
        guard process.terminationReason == .exit, process.terminationStatus == 0 else {
            throw PatchfinderError.invalidFixture(
                "measure_guards.py exited with status \(process.terminationStatus)"
            )
        }
    }
}
