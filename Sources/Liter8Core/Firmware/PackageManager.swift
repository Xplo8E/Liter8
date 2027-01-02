/// Package manager selected for bootstrap, provision, finalize, and
/// hybrid-provision workflows.
///
/// Defaults to ``irisin`` on iOS 27 and hybrid iOS 27 workflows, and ``sileo``
/// on homogeneous iOS 18 workflows. ``both`` installs both Sileo and Irisin.
public enum PackageManager: String, Sendable, Equatable, CaseIterable {
    case sileo
    case irisin
    case both

    /// Environment variable forwarded from Swift CLI commands to the Python
    /// device orchestration scripts.
    public static let environmentKey = "LITER8_PKG_MANAGER"

    /// Default package manager for a firmware version and hybrid boot mode.
    ///
    /// Hybrid iOS 27 (`boot-hybrid-sep`) always defaults to ``irisin``.
    /// Otherwise, builds with major version `>= 27` default to ``irisin``,
    /// and older or unrecognized versions default to ``sileo``.
    public static func defaultFor(productVersion: String, isHybridIOS27: Bool) -> PackageManager {
        if isHybridIOS27 {
            return .irisin
        }
        let majorComponent = productVersion.prefix { $0 != "." }
        if !majorComponent.isEmpty,
           majorComponent.allSatisfy({ $0.isASCII && $0.isNumber }),
           let major = Int(majorComponent),
           major >= 27 {
            return .irisin
        }
        return .sileo
    }

    /// Whether this selection installs or configures Sileo.
    public var includesSileo: Bool {
        self == .sileo || self == .both
    }

    /// Whether this selection installs or configures Irisin.
    public var includesIrisin: Bool {
        self == .irisin || self == .both
    }
}
