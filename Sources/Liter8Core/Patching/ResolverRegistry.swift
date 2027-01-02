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
        case IBSSBootArgsResolver.name:
            return try IBSSBootArgsResolver().resolve(in: image)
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
        case DyldSharedCacheA12VAMaskResolver.name:
            return try DyldSharedCacheA12VAMaskResolver().resolve(in: image)
        case DyldSharedCacheA12BasebandBootStrategyResolver.name:
            return try DyldSharedCacheA12BasebandBootStrategyResolver().resolve(in: image)
        case DyldSharedCacheA12TelephonyCapabilitiesResolver.name:
            return try DyldSharedCacheA12TelephonyCapabilitiesResolver().resolve(in: image)
        case DyldSharedCacheA12CameraCapsResolver.dataPlanName:
            return try DyldSharedCacheA12CameraCapsResolver().resolveData(in: image).records
        case DyldSharedCacheSplashBoardProtClassResolver.name:
            return try DyldSharedCacheSplashBoardProtClassResolver().resolve(in: image)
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
        case KernelHybridSandboxResolver.name:
            return try KernelHybridSandboxResolver().resolve(in: image)
        case KernelHybridSharedRegionResolver.name:
            return try KernelHybridSharedRegionResolver().resolve(in: image)
        case KernelHybridMachMsgResolver.name:
            return try KernelHybridMachMsgResolver().resolve(in: image)
        case KernelHybridMachPortGuardResolver.name:
            return try KernelHybridMachPortGuardResolver().resolve(in: image)
        case KernelHybridSysctlResolver.name:
            return try KernelHybridSysctlResolver().resolve(in: image)
        case KernelHybridAKSPassthroughResolver.name:
            return try KernelHybridAKSPassthroughResolver().resolve(in: image)
        case KernelHybridIOMFBResolver.name:
            return try KernelHybridIOMFBResolver().resolve(in: image)
        case KernelHybridCoreCaptureResolver.name:
            return try KernelHybridCoreCaptureResolver().resolve(in: image)
        case KernelHybridHIDEventResolver.name:
            return try KernelHybridHIDEventResolver().resolve(in: image)
        case KernelHybridIOGPUResolver.name:
            return try KernelHybridIOGPUResolver().resolve(in: image)
        case KernelHybridPosixSpawnResolver.name:
            return try KernelHybridPosixSpawnResolver().resolve(in: image)
        case KernelHybridSkywalkSchemaResolver.name:
            return try KernelHybridSkywalkSchemaResolver().resolve(in: image)
        case KernelHybridSkywalkMetadataResolver.name:
            return try KernelHybridSkywalkMetadataResolver().resolve(in: image)
        case KernelHybridSkywalkSysctlsResolver.name:
            return try KernelHybridSkywalkSysctlsResolver().resolve(in: image)
        case KernelHybridSkywalkPbufpoolResolver.name:
            return try KernelHybridSkywalkPbufpoolResolver().resolve(in: image)
        case KernelHybridPrivGrantResolver.name:
            return try KernelHybridPrivGrantResolver().resolve(in: image)
        case KernelHybridIOSurfaceResolver.name:
            return try KernelHybridIOSurfaceResolver().resolve(in: image)
        case KernelHybridIOSurfaceSharedResolver.name:
            return try KernelHybridIOSurfaceSharedResolver().resolve(in: image)
        case KernelHybridIOSurfaceTransactionResolver.name:
            return try KernelHybridIOSurfaceTransactionResolver().resolve(in: image)
        case KernelHybridBatteryPackResolver.name:
            return try KernelHybridBatteryPackResolver().resolve(in: image)
        case KernelHybridHapticsResolver.name:
            return try KernelHybridHapticsResolver().resolve(in: image)
        case KernelHybridWorkloopFlagResolver.name:
            return try KernelHybridWorkloopFlagResolver().resolve(in: image)
        case KernelHybridDevMotionResolver.name:
            return try KernelHybridDevMotionResolver().resolve(in: image)
        case KernelHybridWakeGestureResolver.name:
            return try KernelHybridWakeGestureResolver().resolve(in: image)
        case KernelHybridVMFlagsResolver.name:
            return try KernelHybridVMFlagsResolver().resolve(in: image)
        case KernelHybridGPURoleResolver.name:
            return try KernelHybridGPURoleResolver().resolve(in: image)
        case KernelHybridSandboxBuiltinProfileResolver.name:
            return try KernelHybridSandboxBuiltinProfileResolver().resolve(in: image)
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
        case KernelMountSuidResolver.name:
            return try KernelMountSuidResolver().resolve(in: image)
        case KernelExecSetuidResolver.name:
            return try KernelExecSetuidResolver().resolve(in: image)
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
        case KernelBootWithSEPTFP0Resolver.name:
            return try KernelBootWithSEPTFP0Resolver().resolve(in: image)
        case KernelBootHybridSEPResolver.name:
            return try KernelBootHybridSEPResolver().resolve(in: image)
        case KernelDiagnosticResolver.name:
            return try KernelDiagnosticResolver().resolve(in: image)
        default:
            throw PatchfinderError.invalidFixture("unknown resolver \(name)")
        }
    }
}
