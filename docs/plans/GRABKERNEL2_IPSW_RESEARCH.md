# libgrabkernel2 and `ipsw` kernelcache research

**Research date:** 2026-12-06. Claims are ordered from strongest direct-source evidence to items that remain unverified. URLs are linked beside each claim.

## High confidence: directly documented in project/upstream sources

### `libgrabkernel2`

- [The upstream project](https://github.com/alfiecg24/libgrabkernel2) is a library, not a user-facing CLI. Its README describes downloading the host iOS/macOS device's kernelcache, and optionally SPTM and TXM; it finds firmware URLs through AppleDB and says this approach accommodates beta iOS/macOS releases. The project also documents a compatibility shim for original `libgrabkernel`'s `grabkernel()` API. [README](https://github.com/alfiecg24/libgrabkernel2/blob/main/README.md)
- Documented Objective-C usage is `grab_kernelcache(path)` for the kernelcache and `grab_images(directory)` for the kernelcache plus SPTM/TXM. The extra firmware images are written as `sptm.im4p` and `txm.im4p`. The README's build instructions use `make`, with `TARGET=macos` for a macOS build and iOS as the default. [README](https://github.com/alfiecg24/libgrabkernel2/blob/main/README.md)
- The source shows download through an AppleDB-resolved firmware URL and extraction of the kernelcache path from the archive's `BuildManifest.plist`; this is firmware-download/extraction behavior, not dumping from a pwned/DFU device. [Implementation](https://github.com/alfiecg24/libgrabkernel2/blob/main/src/grabkernel.m)
- Source exports helpers that accept OS/build/model/board identifiers and output paths, plus the compatibility function `grabkernel(char *downloadPath, int isResearchKernel)`. The source explicitly comments that research-kernel grabbing is not supported by that shim. [Implementation](https://github.com/alfiecg24/libgrabkernel2/blob/main/src/grabkernel.m)
- The upstream README attributes the original `libgrabkernel` to tihmstar and credits dhinakg with reimplementing AppleDB API parsing in Objective-C. The repository is under GitHub account `alfiecg24`; that is the maintainer/owner indicated by the upstream project location. [Repository](https://github.com/alfiecg24/libgrabkernel2), [README](https://github.com/alfiecg24/libgrabkernel2/blob/main/README.md), [original libgrabkernel](https://github.com/tihmstar/libgrabkernel)
- **UNVERIFIED — exact supported device/SoC and iOS-version matrix.** The README's scope is host iOS/macOS and beta support, but it publishes no exhaustive device/SoC or minimum/maximum OS matrix. It is therefore not supported by these sources to claim specifically that A12/T8020 or every iOS release works. [README](https://github.com/alfiecg24/libgrabkernel2/blob/main/README.md)

### `blacktop/ipsw` commands and kernel operations

- To download the complete latest IPSW for XS Max, use `ipsw download ipsw --device iPhone11,6 --latest`; the upstream command reference documents the syntax and `--device`/`--latest` options. To fetch only the extracted kernelcache from an IPSW URL without downloading the whole IPSW, use `ipsw extract --kernel --remote "$URL"`; for a local IPSW use `ipsw extract --kernel "$IPSW"`. [Download IPSW CLI](https://blacktop.github.io/ipsw/docs/cli/ipsw/download/ipsw), [extract CLI](https://blacktop.github.io/ipsw/docs/cli/ipsw/extract), [kernel guide](https://blacktop.github.io/ipsw/docs/guides/kernel)
- The download command can also select the device and extract the kernelcache as part of a download: `ipsw download ipsw --device iPhone11,6 --latest --kernel`. A specific build can be selected with `--build <BUILD>` (or a version with `--version`). [Download IPSW CLI](https://blacktop.github.io/ipsw/docs/cli/ipsw/download/ipsw)
- `ipsw extract --kernel` returns an already-decompressed kernel Mach-O. `ipsw kernel dec <kernelcache>` is instead documented for decompressing a kernelcache IM4P pulled directly from the IPSW ZIP; it is not the ordinary extract-from-IPSW command. [Kernel guide](https://blacktop.github.io/ipsw/docs/guides/kernel), [`kernel dec` CLI](https://blacktop.github.io/ipsw/docs/cli/ipsw/kernel/dec)
- For IM4P payloads, the current documented command is `ipsw img4 im4p extract <IM4P>`. It can decompress a payload, print keybags with `--kbag`, decrypt using explicitly supplied `--iv`/`--key` or `--iv-key`, and attempt `--lookup` against TheAppleWiki with device/build metadata. That is distinct from `ipsw kernel dec`, which has no keybag/IV/key options. [IM4P extract CLI](https://blacktop.github.io/ipsw/docs/cli/ipsw/img4/im4p/extract)
- Therefore `ipsw kernel dec` alone is a decompression step, not a general offline decryptor for encrypted A12-era kernelcache IM4Ps. IM4P decryption requires the relevant key material (supplied or found by lookup); the docs do not establish that keys are available for every iOS 18 kernelcache. [Kernel guide](https://blacktop.github.io/ipsw/docs/guides/kernel), [IM4P extract CLI](https://blacktop.github.io/ipsw/docs/cli/ipsw/img4/im4p/extract)
- **Current stable release as of 2026-12-06:** `v3.1.758`. GitHub's releases page labels `v3.1.754` as prerelease, but its latest-release index did not expose subsequent releases at the time it was read. The `blacktop/ipsw` release feed linked from GitHub lists stable releases through `v3.1.758` (published Dec. 1), with a separate prerelease entry dated Dec. 2. [GitHub releases](https://github.com/blacktop/ipsw/releases), [GitHub-linked release feed](https://releasealert.dev/feeds/github/blacktop/ipsw?type=atom).
- **iOS 18 support:** `ipsw` supports reading firmware IPSWs and kernelcache extraction through these general-purpose commands, but no release note or test specifically confirming the iPhone11,6 iOS 18.7.12 kernelcache was located. The exact-build claim remains **UNVERIFIED** until the build's kernelcache is actually extracted and processed with the named release. [Upstream extract CLI](https://blacktop.github.io/ipsw/docs/cli/ipsw/extract), [release history](https://github.com/blacktop/ipsw/releases)

## High confidence: Apple release evidence plus device-specific IPSW index

- Apple's security releases list says iOS 18.7.12 was released on November 9, 2026, and lists it for iPhone XS, iPhone XS Max and iPhone XR. The device-specific `iPhone11,6` index identifies the corresponding firmware as **iOS 18.7.12, build 22H390**, with the IPSW filename `iPhone11,2,iPhone11,4,iPhone11,6_18.7.12_22H390_Restore.ipsw`. Thus, as of the research date, 18.7.12 (22H390) is the newest published XS Max firmware found. [Apple security releases](https://support.apple.com/en-us/100100), [Apple's 18.7.12 security notice](https://support.apple.com/en-us/149717), [iPhone11,6 IPSW listing](https://ipsw.me/iPhone11,6), [build-specific IPSW listing](https://ipsw.me/download/iPhone11,6/22H390/)
- The mirror/index is not itself Apple, but states that its firmware links point to Apple servers and that the release notes are supplied from Apple's update servers. Its device/build record provides the identifier and version/build association; Apple's notice independently supports availability for XS Max. [IPSW page](https://ipsw.me/download/iPhone11,6/22H390/), [Apple notice](https://support.apple.com/en-us/149717)

## UNVERIFIED: exact kernelcache version string for build 22H390

- **UNVERIFIED:** No kernelcache binary for build 22H390 was downloaded or inspected during this research. Consequently the exact `Darwin Kernel Version`, XNU version, and CPU identifier for the iPhone11,6 kernelcache are not asserted here.
- `ipsw kernel version <EXTRACTED_KERNELCACHE>` is the upstream command to read the Darwin/XNU/CPU metadata from the kernelcache. Apply it to the exact `iPhone11,6` kernelcache extracted from build 22H390 before recording a specific Darwin 24.x value. [Kernel CLI guide](https://blacktop.github.io/ipsw/docs/guides/kernel), [download listing for 22H390](https://ipsw.me/download/iPhone11,6/22H390/)

## Sources

- [alfiecg24/libgrabkernel2 README](https://github.com/alfiecg24/libgrabkernel2/blob/main/README.md)
- [alfiecg24/libgrabkernel2 implementation](https://github.com/alfiecg24/libgrabkernel2/blob/main/src/grabkernel.m)
- [tihmstar/libgrabkernel](https://github.com/tihmstar/libgrabkernel)
- [blacktop/ipsw releases](https://github.com/blacktop/ipsw/releases)
- [blacktop/ipsw download IPSW CLI](https://blacktop.github.io/ipsw/docs/cli/ipsw/download/ipsw)
- [blacktop/ipsw extract CLI](https://blacktop.github.io/ipsw/docs/cli/ipsw/extract)
- [blacktop/ipsw kernel guide](https://blacktop.github.io/ipsw/docs/guides/kernel)
- [blacktop/ipsw IM4P extract CLI](https://blacktop.github.io/ipsw/docs/cli/ipsw/img4/im4p/extract)
- [Apple security releases](https://support.apple.com/en-us/100100)
- [Apple iOS 18.7.12 security notice](https://support.apple.com/en-us/149717)
- [iPhone11,6 firmware listing](https://ipsw.me/iPhone11,6)
- [iPhone11,6 build 22H390 listing](https://ipsw.me/download/iPhone11,6/22H390/)
