import ArgumentParser
import Foundation
import Liter8Core

// Each firmware action is its own command declaring only the options it accepts.
// That replaces the old pile of "--x is only valid for y" guards: an option that
// does not apply is now rejected by the parser and absent from that action's
// help, rather than accepted and then refused at runtime.

/// Options shared by every firmware action.
struct FirmwareCommonOptions: ParsableArguments {
    @Option(
        name: .customLong("work-dir"),
        help: ArgumentHelp(
            "Firmware work directory. Defaults to $WORK_DIR, then the current directory.",
            valueName: "directory"
        )
    )
    var workDirectory: String?

    @Option(
        name: .customLong("board"),
        help: ArgumentHelp(
            "Board to use when one IPSW supports several, for example d421ap or d431ap.",
            valueName: "device-class"
        )
    )
    var board: String?

    @Flag(
        name: .customLong("experimental"),
        help: "Opt in to a firmware workflow that still needs device validation."
    )
    var experimental = false

    /// Command line first, then `WORK_DIR` for shell automation, then the current
    /// directory as the zero-configuration interactive default.
    var workDirectoryURL: URL {
        let path = workDirectory
            ?? ProcessInfo.processInfo.environment["WORK_DIR"]
            ?? FileManager.default.currentDirectoryPath
        return URL(fileURLWithPath: path).standardizedFileURL
    }
}

/// Options accepted by every action that runs against an already-prepared work
/// directory, which is everything except `prepare`.
struct FirmwarePreparedOptions: ParsableArguments {
    @Option(
        name: .customLong("python"),
        help: ArgumentHelp("Python executable for the bundled workflow scripts.", valueName: "executable")
    )
    var python: String?

    @Option(
        name: .customLong("resource-dir"),
        help: ArgumentHelp("Liter8 resource directory.", valueName: "directory")
    )
    var resourceDirectory: String?

    var resourceDirectoryURL: URL? {
        resourceDirectory.map {
            URL(fileURLWithPath: $0, isDirectory: true).standardizedFileURL
        }
    }
}

/// `--serial`, for actions that bake a boot-argument literal into an artifact
/// or check that literal at boot time. Accepting it elsewhere would look like
/// it had an effect.
struct SerialConsoleOption: ParsableArguments {
    @Flag(
        name: .customLong("serial"),
        help: """
        Add serial=3 to the boot arguments of the artifact being built. Off by \
        default: it moves the kernel console to the UART and the device screen \
        stops showing the verbose boot log.
        """
    )
    var serialConsole = false

    /// Always written, never merely omitted. The child environment is seeded
    /// from this process's own, so an inherited `LITER8_SERIAL=1` would
    /// otherwise survive a run without the flag and bake `serial=3` into an
    /// artifact the caller did not ask for. Emitting "0" makes the flag the
    /// only thing that decides.
    var environment: [String: String] {
        [SerialConsole.environmentKey: serialConsole ? "1" : "0"]
    }
}

struct APDemotionOption: ParsableArguments {
    @Flag(
        name: .customLong("demote-ap"),
        help: """
        DOES NOT BOOT, kept for research only. Makes the device claim a demoted \
        application processor so libFDR skips its SEP-attested sik check and \
        baseband calibration can unseal. Measured on n104ap 24B5099f: panics in \
        early kernel init with an LLC PIO error before the OS version is even \
        published. Faking one term of a security state the driver stack reads as \
        a consistent set does not work. See docs/design/BASEBAND_AND_CELLULAR.md.
        """
    )
    var demoteAP = false

    /// Always written, never merely omitted, and it matters more here than for
    /// `--serial`. The child environment is seeded from this process's own and
    /// the resolvers run in a Liter8 process re-entered from Python, so an
    /// inherited `LITER8_DEMOTE_AP=1` would survive a plain `fw get-boot` and
    /// silently produce the artifact this flag documents as panicking in early
    /// kernel init. Emitting "0" makes the flag the only thing that decides.
    var environment: [String: String] {
        [APDemotion.environmentKey: demoteAP ? "1" : "0"]
    }
}

struct FreshTicketOption: ParsableArguments {
    static let environmentKey = "LITER8_FRESH_TICKET"

    @Flag(
        name: .customLong("fresh-ticket"),
        help: """
        Build unsigned intermediates in get-boot and mint a live TSS APTicket \
        for the device's APNonce at boot time, instead of signing up front \
        with a saved ticket. Offline saved-ticket signing remains the default.
        """
    )
    var freshTicket = false

    /// Always written, never merely omitted. The child environment is seeded
    /// from this process's own, so an inherited `LITER8_FRESH_TICKET=1` would
    /// otherwise switch a default saved-ticket run into live signing.
    var environment: [String: String] {
        [Self.environmentKey: freshTicket ? "1" : "0"]
    }
}

extension JailbreakMode: ExpressibleByArgument {}

/// `--jb-mode` selects the jailbreak root layout for device/bootstrap stages.
struct JailbreakModeOption: ParsableArguments {
    @Option(
        name: .customLong("jb-mode"),
        help: ArgumentHelp(
            "Jailbreak root layout: 'rootless' (/var/jb, default) or 'roothide' (randomized .jbroot-<16HEX>).",
            valueName: "rootless|roothide"
        )
    )
    var jbMode: JailbreakMode = .rootless
}

extension PackageManager: ExpressibleByArgument {}

/// `--pkg-manager` selects the package manager(s) installed for device
/// bootstrap, provision, finalize, and hybrid-provision stages.
struct PackageManagerOption: ParsableArguments {
    @Option(
        name: .customLong("pkg-manager"),
        help: ArgumentHelp(
            "Package manager to install: 'sileo', 'irisin', or 'both'. Defaults to 'irisin' on iOS 27 / hybrid iOS 27, and 'sileo' on iOS 18.",
            valueName: "sileo|irisin|both"
        )
    )
    var pkgManager: PackageManager?
}

/// Shared execution path for the prepared actions.
func runPreparedFirmwareAction(
    _ action: String,
    common: FirmwareCommonOptions,
    prepared: FirmwarePreparedOptions,
    ticket: URL? = nil,
    sshrdPayload: String? = nil,
    withSEP: Bool = false,
    jbMode: JailbreakMode = .rootless,
    pkgManager: PackageManager? = nil,
    environment: [String: String] = [:]
) throws {
    try FirmwareWorkflowRunner.runPreparedAction(
        action,
        workDirectory: common.workDirectoryURL,
        python: prepared.python,
        resourceDirectory: prepared.resourceDirectoryURL,
        ticket: ticket,
        sshrdPayload: sshrdPayload.map {
            URL(fileURLWithPath: $0).standardizedFileURL
        },
        includeExperimental: common.experimental,
        board: common.board,
        withSEP: withSEP,
        jbMode: jbMode,
        pkgManager: pkgManager,
        workflowEnvironment: environment
    )
}

/// Resolve the APTicket for the action that takes a pre-signed one by default.
///
/// That is `fw get-boot` (without `--fresh-ticket`): normal boot signs its
/// artifacts up front by default, while `fw get-boot --fresh-ticket` /
/// `fw boot --fresh-ticket` and `fw boot-rd` mint a ticket at boot time for
/// the nonce the device presents. Deliberately never names `fw restore-cfw`:
/// an erase restore is one way to obtain a ticket, not a prerequisite for any
/// action.
func resolveAPTicket(
    explicit: String?,
    action: String,
    workDirectory: URL
) throws -> URL {
    let candidate = explicit.map { URL(fileURLWithPath: $0).standardizedFileURL }
        ?? workDirectory.appendingPathComponent("apticket.im4m")
    guard FileManager.default.fileExists(atPath: candidate.path) else {
        let detail = explicit == nil
            ? "pass --ticket <apticket.im4m>, or place one at \(candidate.path)"
            : "no APTicket at \(candidate.path)"
        throw PatchfinderError.invalidFixture(
            "fw \(action) needs an APTicket: \(detail). An erase restore is "
                + "one way to obtain one, not a prerequisite"
        )
    }
    return candidate
}

struct Firmware: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "fw",
        abstract: "Firmware preparation and the device workflow.",
        discussion: """
        Runs in this order for a fresh device: prepare, make-cfw, restore-cfw, \
        get-rd, boot-rd, provision, get-boot, boot, finalize. `liter8 fw actions` \
        lists the action names a script can pass.
        """,
        subcommands: [
            Actions.self,
            Prepare.self,
            PrepareRootfs.self,
            UnmountRootfs.self,
            MakeCFW.self,
            CaptureTicket.self,
            GetRD.self,
            GetBoot.self,
            VerifyCFW.self,
            RestoreCFW.self,
            BootRD.self,
            Boot.self,
            Bootstrap.self,
            Provision.self,
            HybridProvision.self,
            Finalize.self,
            SetupShell.self,
            SetupDebugger.self,
            UserspaceReboot.self,
            RootHide.self,
        ]
    )

    struct Actions: ParsableCommand {
        static let configuration = CommandConfiguration(
            abstract: "List the firmware action names, one per line."
        )

        func run() throws {
            FirmwareWorkflowRunner.actionNames.forEach { print($0) }
        }
    }

    struct Prepare: ParsableCommand {
        static let configuration = CommandConfiguration(
            abstract: "Extract an IPSW into a work directory.",
            discussion: """
            Accepts only --file, --work-dir, --board and --experimental. The other \
            firmware options apply to an already-prepared work directory.
            """
        )

        @Option(
            name: .customLong("file"),
            help: ArgumentHelp("IPSW to prepare. Defaults to $IPSW_FILE.", valueName: "firmware.ipsw")
        )
        var file: String?

        @OptionGroup var common: FirmwareCommonOptions

        func run() throws {
            // An explicit option always wins. The environment fallback is useful
            // for scripts and CI without making an ambiguous directory scan part
            // of firmware selection.
            guard let file = file ?? ProcessInfo.processInfo.environment["IPSW_FILE"],
                  !file.isEmpty else {
                throw PatchfinderError.invalidFixture(
                    "fw prepare requires --file <firmware.ipsw> or IPSW_FILE"
                )
            }
            try FirmwareWorkflowRunner.run(
                file: URL(fileURLWithPath: file).standardizedFileURL,
                workDirectory: common.workDirectoryURL,
                includeExperimental: common.experimental,
                board: common.board
            )
        }
    }

    struct PrepareRootfs: ParsableCommand {
        static let configuration = CommandConfiguration(
            commandName: "prepare-rootfs",
            abstract: "Decrypt and mount the root filesystem image."
        )
        @OptionGroup var common: FirmwareCommonOptions
        @OptionGroup var prepared: FirmwarePreparedOptions

        func run() throws {
            try runPreparedFirmwareAction("prepare-rootfs", common: common, prepared: prepared)
        }
    }

    struct UnmountRootfs: ParsableCommand {
        static let configuration = CommandConfiguration(
            commandName: "unmount-rootfs",
            abstract: "Unmount the root filesystem image."
        )
        @OptionGroup var common: FirmwareCommonOptions
        @OptionGroup var prepared: FirmwarePreparedOptions

        func run() throws {
            try runPreparedFirmwareAction("unmount-rootfs", common: common, prepared: prepared)
        }
    }

    struct MakeCFW: ParsableCommand {
        static let configuration = CommandConfiguration(
            commandName: "make-cfw",
            abstract: "Patch the extracted firmware into a custom IPSW."
        )
        @OptionGroup var common: FirmwareCommonOptions
        @OptionGroup var prepared: FirmwarePreparedOptions
        @OptionGroup var serial: SerialConsoleOption

        func run() throws {
            try runPreparedFirmwareAction(
                "make-cfw", common: common, prepared: prepared,
                environment: serial.environment
            )
        }
    }

    struct CaptureTicket: ParsableCommand {
        static let configuration = CommandConfiguration(
            commandName: "capture-ticket",
            abstract: "Capture the device's APTicket during a restore."
        )
        @OptionGroup var common: FirmwareCommonOptions
        @OptionGroup var prepared: FirmwarePreparedOptions

        func run() throws {
            try runPreparedFirmwareAction("capture-ticket", common: common, prepared: prepared)
        }
    }

    struct GetRD: ParsableCommand {
        static let configuration = CommandConfiguration(
            commandName: "get-rd",
            abstract: "Build the patched, unsigned SSH ramdisk boot set.",
            discussion: """
            Produces patched IM4P intermediates and the boot manifest, never a \
            signed IMG4: a ticket is only valid for the APNonce the device \
            presents, so `boot-rd` mints one at boot time from that nonce.
            """
        )

        @Option(
            name: .customLong("sshrd-payload"),
            help: ArgumentHelp("SSH payload archive to place in the ramdisk.", valueName: "ssh.tar.gz")
        )
        var sshrdPayload: String?

        @OptionGroup var common: FirmwareCommonOptions
        @OptionGroup var prepared: FirmwarePreparedOptions
        @OptionGroup var serial: SerialConsoleOption

        func run() throws {
            try runPreparedFirmwareAction(
                "get-rd", common: common, prepared: prepared,
                sshrdPayload: sshrdPayload,
                environment: serial.environment
            )
        }
    }

    struct GetBoot: ParsableCommand {
        static let configuration = CommandConfiguration(
            commandName: "get-boot",
            abstract: "Build the normal-boot artifact set.",
            discussion: """
            Offline signing with a saved APTicket (`--ticket` or \
            `apticket.im4m` in the work directory) is the default. Pass \
            --fresh-ticket to build patched, unsigned intermediates instead so \
            `fw boot --fresh-ticket` can mint a live TSS ticket for the \
            device's APNonce at boot time; --fresh-ticket cannot be combined \
            with --ticket.
            """
        )

        @Option(
            name: .customLong("ticket"),
            help: ArgumentHelp(
                "APTicket to sign with. Defaults to apticket.im4m in the work directory.",
                valueName: "apticket.im4m"
            )
        )
        var ticket: String?

        @Flag(
            name: .customLong("tfp0"),
            help: """
            Add the task_for_pid(0) kernel patches for libkrw0-tfp0 on \
            profiles whose boot plan supports them (iPhone 11 on iOS 27, \
            iPhone XS Max/XS on 22H390). Refused on any other profile. \
            Off by default.
            """
        )
        var tfp0 = false

        @Flag(
            name: .customLong("with-sep"),
            help: """
            Keep hardware SEPOS active in normal boot using the handle-0 AKS \
            passthrough kernel plan (boot-sep, or boot-sep-tfp0 when combined \
            with --tfp0 on a tfp0-supported profile) and normal-sep DeviceTree \
            (omitting boot-ios-diagnostics). Off by default.
            """
        )
        var withSEP = false

        @Flag(
            name: .customLong("hybrid-ios27"),
            help: """
            EXPERIMENTAL: Build normal-boot artifacts using the boot-hybrid-sep \
            kernel plan (requires --experimental and --with-sep on a registered \
            hybrid boot profile; cannot be combined with --tfp0). Off by default.
            """
        )
        var hybridIOS27 = false

        @OptionGroup var common: FirmwareCommonOptions
        @OptionGroup var prepared: FirmwarePreparedOptions
        @OptionGroup var serial: SerialConsoleOption
        @OptionGroup var demotion: APDemotionOption
        @OptionGroup var freshTicket: FreshTicketOption

        func validate() throws {
            if hybridIOS27 {
                guard common.experimental else {
                    throw ValidationError("fw get-boot --hybrid-ios27 requires --experimental")
                }
                guard withSEP else {
                    throw ValidationError("fw get-boot --hybrid-ios27 requires --with-sep")
                }
                guard !tfp0 else {
                    throw ValidationError(
                        "fw get-boot --hybrid-ios27 cannot be combined with --tfp0"
                    )
                }
            }
        }

        func run() throws {
            let resolved: URL?
            if freshTicket.freshTicket {
                guard ticket == nil else {
                    throw PatchfinderError.invalidFixture(
                        "fw get-boot --fresh-ticket cannot be combined with --ticket"
                    )
                }
                resolved = nil
            } else {
                resolved = try resolveAPTicket(
                    explicit: ticket, action: "get-boot", workDirectory: common.workDirectoryURL
                )
            }
            // get-boot builds the normal-boot iBoot and DeviceTree, which is
            // where both halves of the demotion claim live.
            try runPreparedFirmwareAction(
                "get-boot", common: common, prepared: prepared,
                ticket: resolved,
                withSEP: withSEP,
                environment: serial.environment
                    .merging(demotion.environment) { _, new in new }
                    .merging(freshTicket.environment) { _, new in new }
                    .merging(["LITER8_TFP0": tfp0 ? "1" : "0"]) { _, new in new }
                    .merging(["LITER8_HYBRID_IOS27": hybridIOS27 ? "1" : "0"]) { _, new in new }
            )
        }
    }

    struct VerifyCFW: ParsableCommand {
        static let configuration = CommandConfiguration(
            commandName: "verify-cfw",
            abstract: "Re-verify the patched artifacts in the work directory."
        )
        @OptionGroup var common: FirmwareCommonOptions
        @OptionGroup var prepared: FirmwarePreparedOptions

        func run() throws {
            try runPreparedFirmwareAction("verify-cfw", common: common, prepared: prepared)
        }
    }

    struct RestoreCFW: ParsableCommand {
        static let configuration = CommandConfiguration(
            commandName: "restore-cfw",
            abstract: "Erase-restore the device with the custom IPSW."
        )

        @Option(
            name: .customLong("idevicerestore"),
            help: ArgumentHelp("idevicerestore executable to use.", valueName: "executable")
        )
        var idevicerestore: String?

        @OptionGroup var common: FirmwareCommonOptions
        @OptionGroup var prepared: FirmwarePreparedOptions

        func run() throws {
            var environment: [String: String] = [:]
            if let idevicerestore {
                environment["LITER8_IDEVICERESTORE"] = idevicerestore
            }
            try runPreparedFirmwareAction(
                "restore-cfw", common: common, prepared: prepared, environment: environment
            )
        }
    }

    struct BootRD: ParsableCommand {
        static let configuration = CommandConfiguration(
            commandName: "boot-rd",
            abstract: "Boot the SSH ramdisk over the tethered transport.",
            discussion: """
            Needs network access to Apple's TSS server: the APTicket is minted \
            for the APNonce the device presents in iBEC recovery, exactly like \
            `fw restore-cfw`, so there is no ticket argument and no cached \
            ticket is reused. `--serial` must match the flag `fw get-rd` built \
            the set with, because the boot set is checked against the context's \
            boot-argument literal before anything is sent.
            """
        )

        @Option(
            name: .customLong("irecovery"),
            help: ArgumentHelp("irecovery executable to use.", valueName: "executable")
        )
        var irecovery: String?

        @OptionGroup var common: FirmwareCommonOptions
        @OptionGroup var prepared: FirmwarePreparedOptions
        @OptionGroup var serial: SerialConsoleOption

        func run() throws {
            var environment = serial.environment
            if let irecovery { environment["LITER8_IRECOVERY"] = irecovery }
            try runPreparedFirmwareAction(
                "boot-rd", common: common, prepared: prepared, environment: environment
            )
        }
    }

    struct Boot: ParsableCommand {
        static let configuration = CommandConfiguration(
            abstract: "Boot the device normally with the patched firmware.",
            discussion: """
            Offline saved-ticket booting is the default, consuming the signed \
            set built by `fw get-boot`. Pass --fresh-ticket when booting an \
            unsigned set built by `fw get-boot --fresh-ticket`: needs network \
            access to Apple's TSS server to mint a live ticket for the \
            APNonce the device presents at boot time. With --fresh-ticket, \
            --serial must match the flag `fw get-boot --fresh-ticket` built \
            the set with; without --fresh-ticket, --serial is rejected.
            """
        )

        @Option(
            name: .customLong("irecovery"),
            help: ArgumentHelp("irecovery executable to use.", valueName: "executable")
        )
        var irecovery: String?

        @OptionGroup var common: FirmwareCommonOptions
        @OptionGroup var prepared: FirmwarePreparedOptions
        @OptionGroup var serial: SerialConsoleOption
        @OptionGroup var freshTicket: FreshTicketOption

        func run() throws {
            if serial.serialConsole && !freshTicket.freshTicket {
                throw PatchfinderError.invalidFixture(
                    "fw boot --serial is only valid with --fresh-ticket"
                )
            }
            var environment = serial.environment
                .merging(freshTicket.environment) { _, new in new }
            if let irecovery { environment["LITER8_IRECOVERY"] = irecovery }
            try runPreparedFirmwareAction(
                "boot", common: common, prepared: prepared, environment: environment
            )
        }
    }

    /// `--check` reports state without changing the device.
    struct CheckOnlyOption: ParsableArguments {
        @Flag(
            name: .customLong("check"),
            help: "Report what this stage would do, and change nothing."
        )
        var checkOnly = false

        var environment: [String: String] {
            checkOnly ? ["LITER8_CHECK_ONLY": "1"] : [:]
        }
    }

    struct Bootstrap: ParsableCommand {
        static let configuration = CommandConfiguration(
            abstract: "Extract the Procursus bootstrap."
        )
        @OptionGroup var common: FirmwareCommonOptions
        @OptionGroup var prepared: FirmwarePreparedOptions
        @OptionGroup var check: CheckOnlyOption
        @OptionGroup var jailbreakMode: JailbreakModeOption
        @OptionGroup var packageManager: PackageManagerOption

        func run() throws {
            try runPreparedFirmwareAction(
                "bootstrap", common: common, prepared: prepared,
                jbMode: jailbreakMode.jbMode,
                pkgManager: packageManager.pkgManager,
                environment: check.environment
            )
        }
    }

    struct Provision: ParsableCommand {
        static let configuration = CommandConfiguration(
            abstract: "Provision the mounted root filesystem from SSHRD."
        )

        @Option(
            name: .customLong("rootfs"),
            help: ArgumentHelp(
                "Mounted root filesystem to provision. Normally recorded by prepare-rootfs.",
                valueName: "directory"
            )
        )
        var rootfs: String?

        @Flag(
            name: .customLong("with-sep"),
            help: """
            Keep/restore stock ctkd so live hardware SEPOS and l8ctkd can serve \
            native SEP keys and SIK attestation on --with-sep boots. Off by default.
            """
        )
        var withSEP = false

        @OptionGroup var common: FirmwareCommonOptions
        @OptionGroup var prepared: FirmwarePreparedOptions
        @OptionGroup var check: CheckOnlyOption
        @OptionGroup var jailbreakMode: JailbreakModeOption
        @OptionGroup var packageManager: PackageManagerOption

        func run() throws {
            var environment = check.environment
            if let rootfs { environment["IPSW_ROOT"] = rootfs }
            try runPreparedFirmwareAction(
                "provision", common: common, prepared: prepared,
                withSEP: withSEP,
                jbMode: jailbreakMode.jbMode,
                pkgManager: packageManager.pkgManager,
                environment: environment
            )
        }
    }

    struct HybridProvision: ParsableCommand {
        static let configuration = CommandConfiguration(
            commandName: "hybrid-provision",
            abstract: "Verify or apply an experimental hybrid iOS 27 userland bundle in SSHRD."
        )

        @Option(
            name: .customLong("hybrid-bundle"),
            help: ArgumentHelp(
                "Directory containing hybrid-bundle.json produced by scripts/hybrid_rootfs.py prepare-bundle.",
                valueName: "directory"
            )
        )
        var hybridBundle: String?

        @Option(
            name: .customLong("runtime-dir"),
            help: ArgumentHelp(
                "Optional host payload or runtime-overlay directory to deploy alongside the hybrid bundle.",
                valueName: "directory"
            )
        )
        var runtimeDir: String?

        @Flag(
            name: .customLong("sync-cryptex"),
            help: "Force syncing staged Preboot Cryptexes to /mnt6/Cryptexes even if headers already match."
        )
        var syncCryptex = false

        @Flag(
            name: .customLong("rollback"),
            help: "Disarm both System and Data hybrid27 markers in SSHRD without modifying rootfs."
        )
        var rollback = false

        @OptionGroup var common: FirmwareCommonOptions
        @OptionGroup var prepared: FirmwarePreparedOptions
        @OptionGroup var check: CheckOnlyOption
        @OptionGroup var jailbreakMode: JailbreakModeOption
        @OptionGroup var packageManager: PackageManagerOption

        func validate() throws {
            if !common.experimental {
                throw ValidationError("fw hybrid-provision requires --experimental")
            }
            if !rollback && (hybridBundle == nil || hybridBundle!.isEmpty) {
                throw ValidationError("fw hybrid-provision requires --hybrid-bundle <dir> (or --rollback)")
            }
            if rollback && check.checkOnly {
                throw ValidationError("fw hybrid-provision --rollback cannot be combined with --check")
            }
            if rollback && (syncCryptex || (runtimeDir != nil && !runtimeDir!.isEmpty)) {
                throw ValidationError("fw hybrid-provision --rollback cannot be combined with --sync-cryptex or --runtime-dir")
            }
        }

        func run() throws {
            var environment = check.environment
            environment["LITER8_HYBRID_IOS27"] = "1"
            if let hybridBundle {
                environment["LITER8_HYBRID_BUNDLE"] = hybridBundle
            }
            if let runtimeDir, !runtimeDir.isEmpty {
                environment["LITER8_HYBRID_RUNTIME_DIR"] = runtimeDir
            }
            if syncCryptex {
                environment["LITER8_HYBRID_SYNC_CRYPTEX"] = "1"
            }
            if rollback {
                environment["LITER8_HYBRID_ROLLBACK"] = "1"
            }
            try runPreparedFirmwareAction(
                "hybrid-provision", common: common, prepared: prepared,
                jbMode: jailbreakMode.jbMode,
                pkgManager: packageManager.pkgManager,
                environment: environment
            )
        }
    }

    struct Finalize: ParsableCommand {
        static let configuration = CommandConfiguration(
            abstract: "Finish the bootstrap after the first normal boot."
        )

        @Flag(
            name: .customLong("with-sep"),
            help: """
            Verify live hardware SEPOS via l8sepbag, create/verify the persistent \
            SEPOS keybag, arm the live-SEP/activation/iCloud tweak markers, and \
            restart target daemons under lhook. Off by default.
            """
        )
        var withSEP = false

        @OptionGroup var common: FirmwareCommonOptions
        @OptionGroup var prepared: FirmwarePreparedOptions
        @OptionGroup var check: CheckOnlyOption
        @OptionGroup var jailbreakMode: JailbreakModeOption
        @OptionGroup var packageManager: PackageManagerOption

        func run() throws {
            try runPreparedFirmwareAction(
                "finalize", common: common, prepared: prepared,
                withSEP: withSEP,
                jbMode: jailbreakMode.jbMode,
                pkgManager: packageManager.pkgManager,
                environment: check.environment
            )
        }
    }

    struct SetupShell: ParsableCommand {
        static let configuration = CommandConfiguration(
            commandName: "setup-shell",
            abstract: "Make the device's SSH shell usable."
        )
        @OptionGroup var common: FirmwareCommonOptions
        @OptionGroup var prepared: FirmwarePreparedOptions
        @OptionGroup var check: CheckOnlyOption
        @OptionGroup var jailbreakMode: JailbreakModeOption

        func run() throws {
            try runPreparedFirmwareAction(
                "setup-shell", common: common, prepared: prepared,
                jbMode: jailbreakMode.jbMode,
                environment: check.environment
            )
        }
    }

    struct SetupDebugger: ParsableCommand {
        static let configuration = CommandConfiguration(
            commandName: "setup-debugger",
            abstract: "Install debugserver and the TrollStore helper.",
            discussion: """
            Optional, and not part of the jailbreak. The device needs internet, \
            because apt resolves the dependencies there. Use `breakpoint set -H` \
            once installed: software breakpoints are silently dropped on this \
            platform. See docs/design/DEBUGGING_PLATFORM_DAEMONS.md.
            """
        )
        @OptionGroup var common: FirmwareCommonOptions
        @OptionGroup var prepared: FirmwarePreparedOptions
        @OptionGroup var check: CheckOnlyOption
        @OptionGroup var jailbreakMode: JailbreakModeOption

        func run() throws {
            try runPreparedFirmwareAction(
                "setup-debugger", common: common, prepared: prepared,
                jbMode: jailbreakMode.jbMode,
                environment: check.environment
            )
        }
    }

    struct UserspaceReboot: ParsableCommand {
        static let configuration = CommandConfiguration(
            commandName: "userspace-reboot",
            abstract: "Semi-tethered userspace reboot over normal-boot SSH (hardware-unverified).",
            discussion: """
            Triggers an on-device userspace reboot (`l8reboot`) over normal-boot \
            SSH, keeping the patched kernel without the Mac or RP2350 \
            (hardware-unverified). A full reboot (power-off, battery drain, \
            panic, or DFU) drops the patched kernel and requires `fw boot` \
            from pwn DFU (stock cold-boot behavior is unverified).
            """
        )
        @OptionGroup var common: FirmwareCommonOptions
        @OptionGroup var prepared: FirmwarePreparedOptions
        @OptionGroup var check: CheckOnlyOption
        @OptionGroup var jailbreakMode: JailbreakModeOption

        func run() throws {
            try runPreparedFirmwareAction(
                "userspace-reboot", common: common, prepared: prepared,
                jbMode: jailbreakMode.jbMode,
                environment: check.environment
            )
        }
    }

    struct RootHide: ParsableCommand {
        static let configuration = CommandConfiguration(
            commandName: "roothide",
            abstract: "Inspect and manage an active RootHide installation over normal-boot SSH.",
            discussion: """
            Manages an active RootHide device over normal-boot SSH (refuses SSHRD). \
            Use `status` to inspect dual-container and leak state, `blacklist` to \
            manage per-app hiding and RootHideConfig.plist policy, `varclean` to \
            scan or clean stock-/var traces, and `rerandomize` to rotate \
            .jbroot-<16HEX> without DFU.
            """,
            subcommands: [
                Status.self,
                Blacklist.self,
                VarClean.self,
                Rerandomize.self,
            ]
        )

        struct Status: ParsableCommand {
            static let configuration = CommandConfiguration(
                abstract: "Report active RootHide root, AppGroup layout, hooks, blacklist mode, and leaks."
            )
            @OptionGroup var common: FirmwareCommonOptions
            @OptionGroup var prepared: FirmwarePreparedOptions

            func run() throws {
                try runPreparedFirmwareAction(
                    "roothide", common: common, prepared: prepared,
                    jbMode: .roothide,
                    environment: ["LITER8_ROOTHIDE_SUBCMD": "status"]
                )
            }
        }

        struct Blacklist: ParsableCommand {
            static let configuration = CommandConfiguration(
                abstract: "Manage RootHide blacklist entries and mode (list|add|remove|check|mode)."
            )
            @Argument(help: "Action: list, add, remove, check, or mode.")
            var action: String

            @Argument(help: "Bundle ID, .app name, path, or mode value (blacklist|whitelist|off).")
            var value: String?

            @OptionGroup var common: FirmwareCommonOptions
            @OptionGroup var prepared: FirmwarePreparedOptions

            func validate() throws {
                let valid = Set(["list", "add", "remove", "check", "mode"])
                guard valid.contains(action) else {
                    throw ValidationError(
                        "unsupported blacklist action '\(action)'; expected list, add, remove, check, or mode"
                    )
                }
                if action == "list", value != nil {
                    throw ValidationError("fw roothide blacklist list takes no value argument")
                }
                if Set(["add", "remove", "check"]).contains(action),
                   (value == nil || value!.isEmpty) {
                    throw ValidationError("fw roothide blacklist \(action) requires an entry argument")
                }
                if action == "mode", let mode = value,
                   !Set(["blacklist", "whitelist", "off"]).contains(mode) {
                    throw ValidationError(
                        "unsupported blacklist mode '\(mode)'; expected blacklist, whitelist, or off"
                    )
                }
            }

            func run() throws {
                var env = [
                    "LITER8_ROOTHIDE_SUBCMD": "blacklist",
                    "LITER8_ROOTHIDE_ARG1": action,
                ]
                if let value {
                    env["LITER8_ROOTHIDE_ARG2"] = value
                }
                try runPreparedFirmwareAction(
                    "roothide", common: common, prepared: prepared,
                    jbMode: .roothide,
                    environment: env
                )
            }
        }

        struct VarClean: ParsableCommand {
            static let configuration = CommandConfiguration(
                commandName: "varclean",
                abstract: "Scan (--check) or clean known jailbreak trace paths on /var."
            )
            @OptionGroup var common: FirmwareCommonOptions
            @OptionGroup var prepared: FirmwarePreparedOptions
            @OptionGroup var check: CheckOnlyOption

            func run() throws {
                var env = check.environment
                env["LITER8_ROOTHIDE_SUBCMD"] = "varclean"
                try runPreparedFirmwareAction(
                    "roothide", common: common, prepared: prepared,
                    jbMode: .roothide,
                    environment: env
                )
            }
        }

        struct Rerandomize: ParsableCommand {
            static let configuration = CommandConfiguration(
                abstract: "Rotate .jbroot-<16HEX> (primary + AppGroup) without DFU."
            )
            @Flag(
                name: .customLong("reboot"),
                help: "Trigger an on-device userspace reboot (l8reboot) immediately after rotating."
            )
            var reboot = false

            @OptionGroup var common: FirmwareCommonOptions
            @OptionGroup var prepared: FirmwarePreparedOptions
            @OptionGroup var check: CheckOnlyOption

            func validate() throws {
                if check.checkOnly && reboot {
                    throw ValidationError(
                        "fw roothide rerandomize --check cannot be combined with --reboot"
                    )
                }
            }

            func run() throws {
                var env = check.environment
                env["LITER8_ROOTHIDE_SUBCMD"] = "rerandomize"
                env["LITER8_ROOTHIDE_REBOOT"] = reboot ? "1" : "0"
                try runPreparedFirmwareAction(
                    "roothide", common: common, prepared: prepared,
                    jbMode: .roothide,
                    environment: env
                )
            }
        }
    }
}
