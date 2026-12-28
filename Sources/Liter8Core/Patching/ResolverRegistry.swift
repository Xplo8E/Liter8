/// Maps a resolver name to its semantic resolver.
///
/// The CLI and fixture verification share this one switch, so a plan cannot be
/// available to one and unknown to the other. It holds no offsets: the
/// known-offset oracles stay in `FixtureManifest`.
package enum ResolverRegistry {
    /// Run the resolver called `name` with its default configuration.
    package static func resolve(named name: String, in image: BinaryImage) throws -> [PatchRecord] {
        switch name {
        case IBSSValidateResolver.name:
            return try IBSSValidateResolver().resolve(in: image)
        case IBSSNormalResolver.name:
            return try IBSSNormalResolver().resolve(in: image)
        case IBSSRestoreResolver.name:
            return try IBSSRestoreResolver().resolve(in: image)
        case IBECRestoreResolver.name:
            return try IBECRestoreResolver().resolve(in: image)
        case IBSSRamdiskResolver.name:
            return try IBSSRamdiskResolver().resolve(in: image)
        case RestoredExternalResolver.name:
            return try RestoredExternalResolver().resolve(in: image)
        case ASRSignatureResolver.name:
            return try ASRSignatureResolver().resolve(in: image)
        case TXMRestoreResolver.name:
            return try TXMRestoreResolver().resolve(in: image)
        case TXMBootResolver.name:
            return try TXMBootResolver().resolve(in: image)
        case TXMDebugMappingResolver.name:
            return try TXMDebugMappingResolver().resolve(in: image)
        case TXMBootDebugResolver.name:
            return try TXMBootDebugResolver().resolve(in: image)
        case TXMPermissiveFlagsResolver.name:
            return try TXMPermissiveFlagsResolver().resolve(in: image)
        case TXMBootPermissiveResolver.name:
            return try TXMBootPermissiveResolver().resolve(in: image)
        case CoreAuthDResolver.name:
            return try CoreAuthDResolver().resolve(in: image)
        case CTKDResolver.name:
            return try CTKDResolver().resolve(in: image)
        case MobileActivationDResolver.name:
            return try MobileActivationDResolver().resolve(in: image)
        case CommCenterDataActivationResolver.name:
            return try CommCenterDataActivationResolver().resolve(in: image)
        case IBSSSkipDisplayInitResolver.name:
            return try IBSSSkipDisplayInitResolver().resolve(in: image)
        case IBECPinotIgnoreFailureResolver.name:
            return try IBECPinotIgnoreFailureResolver().resolve(in: image)
        case KernelRestoreResolver.name:
            return try KernelRestoreResolver().resolve(in: image)
        case KernelPPLTrustCacheResolver.name:
            return try KernelPPLTrustCacheResolver().resolve(in: image)
        case KernelBootPolicyResolver.name:
            return try KernelBootPolicyResolver().resolve(in: image)
        case KernelAKSResolver.name:
            return try KernelAKSResolver().resolve(in: image)
        case KernelSEPSilenceResolver.name:
            return try KernelSEPSilenceResolver().resolve(in: image)
        case KernelSEPResolver.name:
            return try KernelSEPResolver().resolve(in: image)
        case KernelCredentialManagerResolver.name:
            return try KernelCredentialManagerResolver().resolve(in: image)
        case KernelSandboxResolver.name:
            return try KernelSandboxResolver().resolve(in: image)
        case KernelSandboxCompatibilityResolver.name:
            return try KernelSandboxCompatibilityResolver().resolve(in: image)
        case KernelPPLAllowInvalidResolver.name:
            return try KernelPPLAllowInvalidResolver().resolve(in: image)
        case KernelVMFaultCSBypassResolver.name:
            return try KernelVMFaultCSBypassResolver().resolve(in: image)
        case KernelVMMapProtectResolver.name:
            return try KernelVMMapProtectResolver().resolve(in: image)
        case KernelValeriaResolver.name:
            return try KernelValeriaResolver().resolve(in: image)
        case KernelExceptionPortResolver.name:
            return try KernelExceptionPortResolver().resolve(in: image)
        case KernelTFP0Resolver.variantKey:
            return try KernelTFP0Resolver().resolve(in: image)
        case KernelBootResolver.name:
            return try KernelBootResolver().resolve(in: image)
        case KernelBootCompatibilityResolver.name:
            return try KernelBootCompatibilityResolver().resolve(in: image)
        case KernelBootJITResolver.name:
            return try KernelBootJITResolver().resolve(in: image)
        case KernelBootTFP0Resolver.name:
            return try KernelBootTFP0Resolver().resolve(in: image)
        case KernelBootWithSEPResolver.name:
            return try KernelBootWithSEPResolver().resolve(in: image)
        case KernelBootWithSEPStartSkipResolver.name:
            return try KernelBootWithSEPStartSkipResolver().resolve(in: image)
        case KernelBootWithSEPEndpointWaitPollResolver.name:
            return try KernelBootWithSEPEndpointWaitPollResolver().resolve(in: image)
        case KernelBootWithSEPEndpointWaitPollDiscoveryNameTrapResolver.name:
            return try KernelBootWithSEPEndpointWaitPollDiscoveryNameTrapResolver().resolve(in: image)
        case KernelBootWithSEPEndpointWaitPollMailboxRoutingTrapsResolver.name:
            return try KernelBootWithSEPEndpointWaitPollMailboxRoutingTrapsResolver().resolve(in: image)
        case KernelBootJITWithAKSStartResolver.name:
            return try KernelBootJITWithAKSStartResolver().resolve(in: image)
        case KernelBootJITWithAKSStartSkipHelperResolver.name:
            return try KernelBootJITWithAKSStartSkipHelperResolver().resolve(in: image)
        case KernelBootJITWithAKSStartReturnTrapResolver.name:
            return try KernelBootJITWithAKSStartReturnTrapResolver().resolve(in: image)
        case KernelBootJITWithAKSStartEndpointWaitPollReturnTrapResolver.name:
            return try KernelBootJITWithAKSStartEndpointWaitPollReturnTrapResolver().resolve(in: image)
        case KernelBootJITWithAKSStartEndpointWaitEntryTrapResolver.name:
            return try KernelBootJITWithAKSStartEndpointWaitEntryTrapResolver().resolve(in: image)
        case KernelBootJITWithAKSStartEntryTrapResolver.name:
            return try KernelBootJITWithAKSStartEntryTrapResolver().resolve(in: image)
        case KernelBootJITWithAKSStartLockProbeResolver.name:
            return try KernelBootJITWithAKSStartLockProbeResolver().resolve(in: image)
        case KernelBootJITWithAKSStartLockOwnerProbeResolver.name:
            return try KernelBootJITWithAKSStartLockOwnerProbeResolver().resolve(in: image)
        case KernelBootJITWithAKSStartOwnerVsWorkerProbeResolver.name:
            return try KernelBootJITWithAKSStartOwnerVsWorkerProbeResolver().resolve(in: image)
        case KernelBootJITWithAKSStartOwnerVsProviderWorkerProbeResolver.name:
            return try KernelBootJITWithAKSStartOwnerVsProviderWorkerProbeResolver().resolve(in: image)
        case KernelBootJITWithAKSStartOwnerPIDProbeResolver.name:
            return try KernelBootJITWithAKSStartOwnerPIDProbeResolver().resolve(in: image)
        case KernelBootJITAKSReturnTrapControlResolver.name:
            return try KernelBootJITAKSReturnTrapControlResolver().resolve(in: image)
        case KernelDiagnosticResolver.name:
            return try KernelDiagnosticResolver().resolve(in: image)
        default:
            throw PatchfinderError.invalidFixture("unknown resolver \(name)")
        }
    }
}
