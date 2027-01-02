import Darwin
import Foundation
import Liter8Core

/// Runs Liter8's bundled firmware workflow scripts under a Swift-owned entry point.
///
/// The Python scripts still contain valuable, device-tested orchestration for
/// copying firmware, signing IMG4s and modifying the restore ramdisk. Swift
/// marks the child environment with its own executable path; the tiny bridge
/// beside this executable then sends every binary patch request back to Swift.
/// Python therefore remains a workflow helper, not an offset resolver.
enum FirmwareScriptRunner {
    private static let scripts = [
        "boot": "device_boot.py",
        "boot-rd": "device_boot.py",
        "bootstrap": "device_provision.py",
        "capture-ticket": "capture_ticket.py",
        "finalize": "device_provision.py",
        "make-cfw": "make_cfw.py",
        "prepare-rootfs": "rootfs.py",
        "get-boot": "get_boot.py",
        "get-rd": "get_rd.py",
        "hybrid-provision": "device_hybrid_provision.py",
        "restore-cfw": "restore_cfw.py",
        "roothide": "device_roothide.py",
        "provision": "device_provision.py",
        "setup-shell": "device_provision.py",
        "setup-debugger": "device_provision.py",
        "unmount-rootfs": "rootfs.py",
        "userspace-reboot": "device_userspace_reboot.py",
        "verify-cfw": "verify_cfw.py",
    ]

    private static let jailbreakModeActions: Set<String> = [
        "bootstrap",
        "provision",
        "finalize",
        "hybrid-provision",
        "setup-shell",
        "setup-debugger",
        "userspace-reboot",
        "roothide",
    ]

    private static let packageManagerActions: Set<String> = [
        "bootstrap",
        "provision",
        "finalize",
        "hybrid-provision",
    ]

    static var actionNames: [String] { scripts.keys.sorted() }

    static func run(
        action: String,
        workDirectory: URL,
        python: String?,
        resourceDirectory: URL? = nil,
        ipswSource: URL? = nil,
        contextFile: URL? = nil,
        ticket: URL? = nil,
        sshrdPayload: URL? = nil,
        withSEP: Bool = false,
        jbMode: JailbreakMode = .rootless,
        pkgManager: PackageManager? = nil,
        workflowEnvironment: [String: String] = [:]
    ) throws {
        guard let scriptName = scripts[action] else {
            throw PatchfinderError.invalidFixture(
                "unknown firmware workflow action \(action); expected \(actionNames.joined(separator: ", "))"
            )
        }

        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(
            atPath: workDirectory.path,
            isDirectory: &isDirectory
        ), isDirectory.boolValue else {
            throw PatchfinderError.invalidFixture(
                "firmware work directory does not exist: \(workDirectory.path)"
            )
        }

        // Scripts are immutable application resources. Never load executable
        // code from an extracted IPSW or operator-selected output directory.
        let resources = try Liter8Resources.resolve(override: resourceDirectory)
        let script = resources.scriptsDirectory.appendingPathComponent(scriptName)
        guard FileManager.default.fileExists(atPath: script.path) else {
            throw PatchfinderError.invalidFixture(
                "firmware workflow script is missing: \(script.path)"
            )
        }

        let interpreter = try Liter8PythonRuntime.executable(
            explicit: python,
            resources: resources
        )
        let process = Process()
        process.executableURL = interpreter
        process.arguments = [script.path]

        process.currentDirectoryURL = workDirectory
        var environment = ProcessInfo.processInfo.environment
        // Python patch tables call back into this exact Liter8 executable for
        // binary patching, so the workflow never depends on PATH or a stale build.
        environment["LITER8_SELF"] = Liter8Resources.runningExecutable().resolvingSymlinksInPath().path
        environment["LITER8_RESOURCE_DIR"] = resources.base.path
        environment["LITER8_FW_ACTION"] = action
        environment["PATH"] = searchPath(
            interpreter: interpreter, resources: resources, inherited: environment["PATH"]
        )
        if let ipswSource {
            // The manifest above was validated from this exact tree. Override a
            // stale caller value so Python cannot quietly copy another IPSW via
            // its legacy IPSW_SRC escape hatch.
            environment["IPSW_SRC"] = ipswSource.path
        }
        if let contextFile {
            environment["LITER8_CONTEXT"] = contextFile.path
        }
        if let ticket {
            guard FileManager.default.fileExists(atPath: ticket.path) else {
                throw PatchfinderError.invalidFixture("AP ticket does not exist: \(ticket.path)")
            }
            environment["LITER8_AP_TICKET"] = ticket.path
        } else {
            // Scrub any inherited ticket path when this command runs without one.
            environment.removeValue(forKey: "LITER8_AP_TICKET")
        }
        if let sshrdPayload {
            guard FileManager.default.fileExists(atPath: sshrdPayload.path) else {
                throw PatchfinderError.invalidFixture(
                    "SSHRD payload does not exist: \(sshrdPayload.path)"
                )
            }
            environment["LITER8_SSHRD_PAYLOAD"] = sshrdPayload.path
        }
        // Scrub inherited fresh-ticket opt-in before applying workflowEnvironment so
        // only commands declaring --fresh-ticket can enable it.
        environment[FreshTicketOption.environmentKey] = "0"
        // Scrub inherited LITER8_TFP0 before merging workflowEnvironment; only
        // `fw get-boot` sets it from --tfp0 after this point.
        environment["LITER8_TFP0"] = "0"
        // Scrub inherited LITER8_HYBRID_IOS27 and hybrid-provision variables before
        // merging workflowEnvironment; only `fw get-boot --hybrid-ios27` and
        // `fw hybrid-provision` may set them.
        environment["LITER8_HYBRID_IOS27"] = "0"
        environment.removeValue(forKey: "LITER8_HYBRID_BUNDLE")
        environment.removeValue(forKey: "LITER8_HYBRID_ROLLBACK")
        environment.removeValue(forKey: "LITER8_HYBRID_SYNC_CRYPTEX")
        environment.removeValue(forKey: "LITER8_HYBRID_RUNTIME_DIR")
        // Device actions have a few transport-specific settings. Keep them in
        // the child environment so the generic Python helpers remain callable
        // from the same Swift-owned workflow boundary as artifact builders.
        for (name, value) in workflowEnvironment {
            environment[name] = value
        }
        if action != "get-boot" && action != "hybrid-provision" {
            environment["LITER8_HYBRID_IOS27"] = "0"
            environment.removeValue(forKey: "LITER8_HYBRID_BUNDLE")
            environment.removeValue(forKey: "LITER8_HYBRID_ROLLBACK")
            environment.removeValue(forKey: "LITER8_HYBRID_SYNC_CRYPTEX")
            environment.removeValue(forKey: "LITER8_HYBRID_RUNTIME_DIR")
        }
        // Always write LITER8_WITH_SEP ("1" or "0") after merging workflowEnvironment
        // so an inherited LITER8_WITH_SEP=1 can never silently switch normal boot
        // artifacts to --with-sep.
        environment["LITER8_WITH_SEP"] = withSEP ? "1" : "0"
        // Always scrub inherited LITER8_JB_MODE so an ancestor environment
        // variable can never promote a default rootless run to roothide, and
        // only forward it explicitly for actions in jailbreakModeActions.
        environment.removeValue(forKey: JailbreakMode.environmentKey)
        if jailbreakModeActions.contains(action) {
            environment[JailbreakMode.environmentKey] = jbMode.rawValue
        }
        // Always scrub inherited LITER8_PKG_MANAGER so an ancestor environment
        // variable cannot leak into unrelated stages or override the resolved
        // default; only forward it for actions in packageManagerActions.
        environment.removeValue(forKey: PackageManager.environmentKey)
        if packageManagerActions.contains(action) {
            environment[PackageManager.environmentKey] = (pkgManager ?? .sileo).rawValue
        }
        process.environment = environment

        // Inherit the terminal handles. Python progress and the records printed
        // by the Swift callback appear immediately instead of at process exit.
        process.standardInput = FileHandle.standardInput
        process.standardOutput = FileHandle.standardOutput
        process.standardError = FileHandle.standardError

        print("firmware workflow: \(action)")
        print("  work directory: \(workDirectory.path)")
        print("  resources: \(resources.base.path)")
        print("  python: \(interpreter.path)")
        print("  helper: \(scriptName)")
        fflush(stdout)

        // This is the path that reaches the device. Interrupting Liter8 has to
        // stop the helper and the restore tools it spawned, not leave them
        // streaming to a phone in DFU. See InterruptibleProcess.
        try runChecked(process, script: scriptName, foregroundTerminal: action == "get-rd")
    }

    /// Child PATH for a bundled script: the selected interpreter and the bundled
    /// helper tools win over unrelated host installations, while ordinary system
    /// directories remain available.
    static func searchPath(interpreter: URL, resources: Liter8Resources, inherited: String?) -> String {
        [
            interpreter.deletingLastPathComponent().path,
            resources.toolsDirectory.path,
            inherited ?? "",
        ].joined(separator: ":")
    }

    /// Run a configured script process and fail unless it exits with status 0.
    static func runChecked(_ process: Process, script: String, foregroundTerminal: Bool = false) throws {
        try InterruptibleProcess.run(process, foregroundTerminal: foregroundTerminal)
        guard process.terminationReason == .exit, process.terminationStatus == 0 else {
            throw PatchfinderError.invalidFixture(
                "\(script) exited with status \(process.terminationStatus)"
            )
        }
    }
}
