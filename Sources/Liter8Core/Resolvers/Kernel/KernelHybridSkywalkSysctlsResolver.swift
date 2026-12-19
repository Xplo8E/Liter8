import Foundation

/// Aligns `22H390` Skywalk's shared global TCP sysctls snapshot (`g_sk_sysctls`,
/// exposed via `ska.system.sysctl.<proc>.<pid>` and
/// `nw_path_get_sysctls_region()`) with the `24B156` `libusrtcp.dylib` layout.
///
/// ## Observed `22H390` vs `24B156` Live & Binary Evidence
/// - Live diagnostics on `24B156` over `22H390` (`iPhone11,6` / `d331pap`) show
///   `en0` Wi-Fi, DNS, and HTTP/3 (`libquic.dylib`, which does NOT read
///   `nw_path_get_sysctls_region()`) working cleanly — allowing Discord login
///   (`discord.com/api/v9/*`, `alt-svc: h3=":443"`) and Weather HTTP/3 to
///   succeed — while userland TCP (`libusrtcp.dylib`) fails on **98.7%** of all
///   connection attempts (`skywalkctl netstat -s`: `ConnInit=13293`,
///   `ConnEst=167`, `EConnDrop=13101`, `KATO=13121`, `KADrop=13101`;
///   `geod=101/101`, `nsurlsessiond=742/743`, `trustd=44/46`, `maild=19/20`,
///   `cloudd=9/9`, `akd=2/2`).
/// - Live `idevicesyslog` shows `libusrtcp.dylib` firing
///   `nw_protocol_tcp_signal_error: tcp signal error: 60` (`ETIMEDOUT`)
///   **0.27–4.05 ms** (median ~3.4 ms) after `tcp_output flags=[S]`, ~25–30 ms
///   *before* the peer's `SYN-ACK` arrives to `state=CLOSED`.
/// - Disassembly of `24B156` `libusrtcp.dylib` (`_tcp_connect` `0x23e7e7d54`,
///   `_tcp_keepalive_reset` `0x23e7d4bb0`, `_tcp_timers` `0x23e7b23ec/400`)
///   confirms `_sysctls` is loaded once from `nw_path_get_sysctls_region()` and
///   read directly at fixed offsets: `keepinit` at `+0x0b8`, `keepidle` at
///   `+0x0bc`, `keepcnt` at `+0x0c0`, `keepintvl` at `+0x0c4`.
/// - Both `22H390` and `24B156` initialize `g_sk_sysctls[0x000]` to version `3`
///   without bumping it when fields were removed/inserted:
///   - `22H390` (`0xfffffff008196b38`, 86 fields `0x004..0x158`) stores
///     `ecn_initiate_out` (`0x05c`) and `ecn_negotiate_in` (`0x060`), placing
///     `win_scale_factor` (`3`) at **`+0x0b8`** and `keepinit` (`75000`) at
///     `+0x0bc`.
///   - `24B156` (`0xfffffff00a55f714`, 124 fields `0x004..0x1f0`) replaced those
///     two ECN fields with a single `ecn` (`1`) at `0x05c`, shifting
///     `0x064..0x0ec -> 0x060..0x0e8` (`-4`), dropped `microuptime_init`
///     (`0x0f0`), `now_init` (`0x0f4`), `do_rfc5961` (`0x0fc`), `do_better_lr`
///     (`0x110`), `aggressive_rcvwnd_inc` (`0x11c`), `ack_strategy` (`0x120`),
///     and `flow_control_response` (`0x124`), and added 47 new fields across
///     `0x05c`, `0x130..0x134`, and `0x144..0x1f0`.
/// - As a result, `24B156` `libusrtcp.dylib` read `22H390`'s
///   `win_scale_factor = 3` as `tcp_keepinit = 3 ms`, aborting every TCP
///   connection whose RTT exceeded ~3 ms (including Discord Gateway WebSocket
///   `wss://gateway.discord.gg`, which has no `alt-svc: h3`).
/// - Furthermore, `22H390` `tcp_init` dynamically writes `microuptime_init` and
///   `now_init` (`77580488`, `240879194`) via `stp w9, w8, [x10, #0xf0]`,
///   clobbering `24B156`'s `init_rtt_from_cache`/`autotunereorder`, `ecn`
///   handlers write `0x5c`/`0x60`, and four `sysctl` handlers mirror updates
///   into `g_sk_sysctls[oid_arg2]` using `22H390` offsets.
///
/// ## Semantic Resolution & Patch Strategy (Zero Hardcoded Offsets)
/// 1. Locate `"failed to allocate global sysctls region @%s:%d\0"`, resolve its
///    unique `ADRP+ADD` xref, and recover `g_sk_sysctls` global slot, size
///    slot, and `sk_sysctls_init` entry from the `mov w9, #0x4000; str; cbz; bl`
///    sequence (`g_sk_sysctls` is already `0x4000` bytes, easily holding
///    `24B156`'s `0x1f4`-byte snapshot).
/// 2. Inside `sk_sysctls_init`, verify version `3` and all 86 contiguous
///    `str w9, [x8, #0x004..0x158]` stores **and their exact `sysctl_oid` name
///    strings** (decoded from `struct sysctl_oid + 0x10`).
/// 3. In-place rewrite all 86 stores in `sk_sysctls_init`:
///    - `0x004..0x058`: unchanged (22 fields).
///    - 9 dropped `22H390` fields: `NOP`.
///    - 54 shifted fields (`0x064..0x154`): remapped to exact `24B156` offsets.
///    - Final field `0x158` (`link_heuristics_rto_min`): branch to a `118`-word
///      (`472`-byte) cave strictly inside `com.apple.kernel.__TEXT_EXEC,__text`
///      (`headSlackWords = 2560`, `tailReserveWords = 640`, disjoint from all
///      existing hybrid caves and tail `exec-handle-sugid`), which stores
///      `0x140`, initializes all 42 non-zero new `24B156` defaults (`ecn=1`,
///      `prr=1`, `prr_ssrb=1`, `rst_rlc_*`, `aqm_fc_cc=1`, `recv_bg_algo=2`,
///      `rbbr_*`, `throttle_be=1`, `throttle_best_effort=1`), and returns.
/// 4. Find all references to `g_sk_sysctls` inside
///    `com.apple.kernel.__TEXT_EXEC,__text` (require exact 11 sites):
///    - 4 direct dropped-field write sites (`stp [x*, #0xf0]` for
///      `microuptime_init`/`now_init`, 2x `str [x*, #0x5c]` for
///      `ecn_initiate_out`, 1x `str [x*, #0x60]` for `ecn_negotiate_in`): `NOP`.
///    - 4 dynamic `sysctl` mirror-write handlers (`cmp wOff, #0x15c; b.hi; ...;
///      str wVal, [xBase]`): branch to cave trampolines that check 4-byte
///      alignment, bounds-check `idx < 87`, translate through an 87-entry
///      `UInt8` remap table (`0xFF` = skip dropped fields and version `0x000`),
///      and write to the exact `24B156` slot.
///    - Remaining 3 sites (allocation store, `sk_sysctls_init` load, region
///      descriptor copy): verified and left untouched.
/// 5. Enforce uniform all-or-nothing clean vs already-patched state across all
///    190 records so mixed states and incompatible kernels fail closed.
public struct KernelHybridSkywalkSysctlsResolver: Sendable {
    public static let name = "kernel-hybrid-skywalk-sysctls"

    private static let allocAnchor = "failed to allocate global sysctls region @%s:%d"
    private static let nopWord: UInt32 = 0xD503_201F
    private static let retWord: UInt32 = 0xD65F_03C0
    private static let movW9_3: UInt32 = 0x5280_0069
    private static let strW9X8Zero: UInt32 = 0xB900_0109
    private static let movW9_0x4000: UInt32 = 0x5288_0009
    private static let maxOldByteOffset: UInt32 = 0x15C
    private static let oldFieldCount = 86 // 0x004..0x158
    private static let remapTableEntryCount = 87 // 0x000..0x158 inclusive

    /// Disjoint slot inside the longest zero run of `com.apple.kernel.__TEXT_EXEC,__text`
    /// past `KernelHybridBatteryPackResolver` (`headSlack = 2304`, 83 words -> ends `2386`)
    /// and before tail `KernelExecSetuidResolver` (`3279..3353`).
    static let headSlackWords: UInt64 = 2560
    static let tailReserveWords: UInt64 = 640

    private static let initCodeWords = 9
    private static var extraDefaultWords: Int { extraDefaults.count } // 42
    private static let remapTableWords = 22 // ceil(87 / 4)
    private static let tramp0Words = 12
    private static let trampValWords = 11
    static var shimWordCount: UInt64 {
        UInt64(initCodeWords + extraDefaultWords + remapTableWords + tramp0Words + trampValWords * 3)
    } // 118 words = 472 bytes

    /// Complete 86-entry `22H390` `sk_sysctls_init` layout (`0x004..0x158`)
    /// mapped to exact `24B156` snapshot offsets (`nil` = removed in `24B156`).
    static let fieldMap: [(oldOff: UInt32, newOff: UInt32?, name: String)] = [
        (0x004, 0x004, "bg_target_qdelay"),
        (0x008, 0x008, "bg_allowed_increase"),
        (0x00C, 0x00C, "bg_tether_shift"),
        (0x010, 0x010, "bg_ss_fltsz"),
        (0x014, 0x014, "use_newreno"),
        (0x018, 0x018, "cubic_tcp_friendliness"),
        (0x01C, 0x01C, "cubic_fast_convergence"),
        (0x020, 0x020, "cubic_use_minrtt"),
        (0x024, 0x024, "delayed_ack"),
        (0x028, 0x028, "recvbg"),
        (0x02C, 0x02C, "drop_synfin"),
        (0x030, 0x030, "slowlink_wsize"),
        (0x034, 0x034, "maxseg_unacked"),
        (0x038, 0x038, "rfc3465"),
        (0x03C, 0x03C, "rfc3465_lim2"),
        (0x040, 0x040, "recv_allowed_iaj"),
        (0x044, 0x044, "doautorcvbuf"),
        (0x048, 0x048, "autorcvbufmax"),
        (0x04C, 0x04C, "rcvsspktcnt"),
        (0x050, 0x050, "path_mtu_discovery"),
        (0x054, 0x054, "local_slowstart_flightsize"),
        (0x058, 0x058, "ecn_setup_percentage"),
        (0x05C, nil, "ecn_initiate_out"),
        (0x060, nil, "ecn_negotiate_in"),
        (0x064, 0x060, "packetchain"),
        (0x068, 0x064, "socket_unlocked_on_output"),
        (0x06C, 0x068, "min_iaj_win"),
        (0x070, 0x06C, "acc_iaj_react_limit"),
        (0x074, 0x070, "autosndbufinc"),
        (0x078, 0x074, "autosndbufmax"),
        (0x07C, 0x078, "rtt_recvbg"),
        (0x080, 0x07C, "recv_throttle_minwin"),
        (0x084, 0x080, "enable_tlp"),
        (0x088, 0x084, "sack"),
        (0x08C, 0x088, "sack_maxholes"),
        (0x090, 0x08C, "sack_globalmaxholes"),
        (0x094, 0x090, "mssdflt"),
        (0x098, 0x094, "v6mssdflt"),
        (0x09C, 0x098, "fastopen_backlog"),
        (0x0A0, 0x09C, "fastopen"),
        (0x0A4, 0x0A0, "minmss"),
        (0x0A8, 0x0A4, "icmp_may_rst"),
        (0x0AC, 0x0A8, "rtt_min"),
        (0x0B0, 0x0AC, "rexmt_slop"),
        (0x0B4, 0x0B0, "randomize_ports"),
        (0x0B8, 0x0B4, "win_scale_factor"),
        (0x0BC, 0x0B8, "keepinit"),
        (0x0C0, 0x0BC, "keepidle"),
        (0x0C4, 0x0C0, "keepintvl"),
        (0x0C8, 0x0C4, "keepcnt"),
        (0x0CC, 0x0C8, "msl"),
        (0x0D0, 0x0CC, "max_persist_timeout"),
        (0x0D4, 0x0D0, "always_keepalive"),
        (0x0D8, 0x0D4, "timer_fastmode_idlemax"),
        (0x0DC, 0x0D8, "broken_peer_syn_rexmit_thres"),
        (0x0E0, 0x0DC, "pmtud_blackhole_detection"),
        (0x0E4, 0x0E0, "pmtud_blackhole_mss"),
        (0x0E8, 0x0E4, "sendspace"),
        (0x0EC, 0x0E8, "recvspace"),
        (0x0F0, nil, "microuptime_init"),
        (0x0F4, nil, "now_init"),
        (0x0F8, 0x0EC, "challengeack_limit"),
        (0x0FC, nil, "do_rfc5961"),
        (0x100, 0x0F0, "init_rtt_from_cache"),
        (0x104, 0x0F4, "autotunereorder"),
        (0x108, 0x0F8, "do_ack_compression"),
        (0x10C, 0x0FC, "ack_compression_rate"),
        (0x110, nil, "do_better_lr"),
        (0x114, 0x100, "cubic_minor_fixes"),
        (0x118, 0x104, "cubic_rfc_compliant"),
        (0x11C, nil, "aggressive_rcvwnd_inc"),
        (0x120, nil, "ack_strategy"),
        (0x124, nil, "flow_control_response"),
        (0x128, 0x108, "randomize_timestamps"),
        (0x12C, 0x10C, "ledbat_plus_plus"),
        (0x130, 0x110, "use_ledbat"),
        (0x134, 0x114, "rledbat"),
        (0x138, 0x118, "use_min_curr_rtt"),
        (0x13C, 0x11C, "fin_timeout"),
        (0x140, 0x120, "accurate_ecn"),
        (0x144, 0x124, "tso"),
        (0x148, 0x128, "awdl_rtobase"),
        (0x14C, 0x12C, "rack"),
        (0x150, 0x138, "l4s"),
        (0x154, 0x13C, "link_heuristics_flags"),
        (0x158, 0x140, "link_heuristics_rto_min"),
    ]

    /// Non-zero default values measured directly from `24B156`
    /// `kernelcache.release.iphone12` `sk_sysctls_init` (`0xfffffff00a55f714`).
    /// The 5 zero-valued new fields (`0x150`, `0x154`, `0x15c`, `0x164`, `0x168`)
    /// stay zero in the zero-initialized `0x4000`-byte `g_sk_sysctls` region.
    static let extraDefaults: [(offset: UInt16, value: UInt16)] = [
        (0x05C, 1),    // ecn
        (0x130, 1),    // prr
        (0x134, 1),    // prr_ssrb
        (0x144, 1),    // rst_rlc_enable
        (0x148, 200),  // rst_rlc_bucket_ms
        (0x14C, 1),    // rst_rlc_use_ts
        (0x158, 75),   // rto_deadline_sojourn_factor
        (0x160, 1),    // aqm_fc_cc
        (0x16C, 2),    // recv_bg_algo (rLEDBAT)
        (0x170, 30),   // rbbr_rtt_probe_period
        (0x174, 10),   // rbbr_rtt_probe_rwnd_mss
        (0x178, 1000), // rbbr_rtt_probe_min_duration
        (0x17C, 2),    // rbbr_delay_thresh_mad_mult
        (0x180, 40),   // rbbr_target_delay_ms
        (0x184, 75),   // rbbr_probe_rwnd_init_gain
        (0x188, 125),  // rbbr_probe_rwnd_main_gain
        (0x18C, 30),   // rbbr_probe_rwnd_max_cycles
        (0x190, 1000), // rbbr_probe_cycle_duration
        (0x194, 90),   // rbbr_cruise_backoff
        (0x198, 2),    // rbbr_cruise_backoff_times
        (0x19C, 2),    // rbbr_min_rwnd_mss
        (0x1A0, 10),   // lqm_ul_bw_jump_factor
        (0x1A4, 1000), // lqm_ul_bw_jump_min_intvl_ms
        (0x1A8, 200),  // rbbr_startup_gain
        (0x1AC, 75),   // rbbr_drain_gain
        (0x1B0, 75),   // rbbr_drain_probe_rtt_gain
        (0x1B4, 40),   // rbbr_low_utilization_thresh
        (0x1B8, 3),    // rbbr_queue_detect_increases
        (0x1BC, 5),    // rbbr_queue_detect_noise_base_ms
        (0x1C0, 2),    // rbbr_queue_detect_noise_mad_mult
        (0x1C4, 30),   // rbbr_queue_detect_drop_pct
        (0x1C8, 50),   // rbbr_queue_detect_fraction_pct
        (0x1CC, 1),    // throttle_be
        (0x1D0, 1),    // rbbr_startup_cycle_rtts
        (0x1D4, 2),    // rbbr_cycle_rtts
        (0x1D8, 5),    // rbbr_round_min_ms
        (0x1DC, 5000), // rbbr_rtt_probe_max_duration
        (0x1E0, 2),    // rbbr_rtt_probe_plateau_rounds
        (0x1E4, 4),    // rbbr_rtt_probe_cycle_rtts
        (0x1E8, 8),    // rbbr_cruise_cycles
        (0x1EC, 110),  // rbbr_reprobe_gain
        (0x1F0, 1),    // throttle_best_effort
    ]

    private enum PatchState: Equatable {
        case clean
        case patched
    }

    private struct GlobalSysctlsContext {
        let initEntryOffset: UInt64
        let globalPtrVA: UInt64
        let globalSizeVA: UInt64
        let kernelTextRanges: [Range<UInt64>]
        let topTextBaseVA: UInt64
    }

    private struct InitStoreSite {
        let offset: UInt64
        let oldOff: UInt32
        let newOff: UInt32?
        let fieldName: String
        let state: PatchState
        let currentWord: UInt32
    }

    private struct DynamicHandlerSite {
        let movOffset: UInt64
        let doneOffset: UInt64
        let offReg: UInt32
        let baseReg: UInt32
        let valOrPtrReg: UInt32
        let loadFromPtr: Bool
        let cleanMovWord: UInt32
        let existingCave: UInt64?
    }

    private struct DirectWriteSite {
        let offset: UInt64
        let cleanWord: UInt32
        let state: PatchState
        let label: String
    }

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        guard Self.fieldMap.count == Self.oldFieldCount else {
            throw PatchfinderError.noCandidate("internal fieldMap count mismatch")
        }
        let layout = try MachOLayout(image: image)
        let ctx = try locateContext(in: image, layout: layout)
        let initStores = try resolveInitStores(ctx: ctx, in: image, layout: layout)
        let (dynamicHandlers, directWrites) = try classifyGlobalPtrReferences(ctx: ctx, in: image, layout: layout)

        let tailStore = initStores.last!
        guard tailStore.oldOff == 0x158, tailStore.newOff == 0x140 else {
            throw PatchfinderError.noCandidate("unexpected tail store offset in sk_sysctls_init")
        }

        // Recover existing cave (if patched) or reserve a verified clean cave.
        var existingCaves: Set<UInt64> = []
        if tailStore.state == .patched {
            guard let tailVA = layout.virtualAddress(forFileOffset: tailStore.offset),
                  let caveVA = ARM64.directBranchTarget(instruction: tailStore.currentWord, at: tailVA),
                  let caveFO = layout.fileOffset(forVirtualAddress: caveVA)
            else {
                throw PatchfinderError.noCandidate("sk_sysctls_init patched tail branch is invalid")
            }
            existingCaves.insert(caveFO)
        }
        for (index, handler) in dynamicHandlers.enumerated() {
            if let handlerCave = handler.existingCave {
                let expectedTrampWord = Self.trampolineOffsetWords(forIndex: index)
                guard handlerCave >= expectedTrampWord * 4 else {
                    throw PatchfinderError.noCandidate("invalid dynamic sysctl handler cave")
                }
                existingCaves.insert(handlerCave - expectedTrampWord * 4)
            }
        }

        var states = Set<PatchState>()
        for store in initStores where store.newOff != store.oldOff {
            states.insert(store.state)
        }
        for write in directWrites { states.insert(write.state) }
        for handler in dynamicHandlers {
            states.insert(handler.existingCave != nil ? .patched : .clean)
        }
        guard states.count == 1, let state = states.first else {
            throw PatchfinderError.noCandidate("mixed Skywalk sysctls patch state detected")
        }

        let allBranchOffsets = [tailStore.offset]
            + dynamicHandlers.map(\.movOffset)
            + dynamicHandlers.map(\.doneOffset)
        let cave: UInt64
        if state == .patched {
            guard existingCaves.count == 1, let foundCave = existingCaves.first else {
                throw PatchfinderError.noCandidate("inconsistent patched Skywalk sysctls cave targets")
            }
            let caveByteLen = UInt64(Self.actualShimWordCount()) * 4
            guard ctx.kernelTextRanges.contains(where: {
                $0.lowerBound <= foundCave && foundCave + caveByteLen <= $0.upperBound
            }) else {
                throw PatchfinderError.noCandidate(
                    "Skywalk sysctls cave \(foundCave.hex) is outside com.apple.kernel.__TEXT_EXEC,__text"
                )
            }
            cave = foundCave
        } else {
            cave = try resolvePaddingCave(
                branchSites: allBranchOffsets,
                in: image,
                layout: layout,
                kernelTextRanges: ctx.kernelTextRanges
            )
        }

        let shimWords = try buildShimWords(
            cave: cave,
            handlers: dynamicHandlers,
            layout: layout
        )
        if state == .patched {
            for (idx, expected) in shimWords.enumerated() {
                let actual = try image.readUInt32(at: cave + UInt64(idx * 4))
                guard actual == expected else {
                    throw PatchfinderError.noCandidate(
                        "Skywalk sysctls already-applied cave mismatch at word \(idx): \(actual.hex) != \(expected.hex)"
                    )
                }
            }
        }

        var records: [PatchRecord] = []
        records.reserveCapacity(initStores.count + directWrites.count + dynamicHandlers.count + shimWords.count)

        // 1. In-place store remaps and dropped-field NOPs in sk_sysctls_init.
        for store in initStores {
            if store.oldOff == 0x158 {
                let branchWord = try encodeBranch(
                    from: store.offset,
                    to: cave,
                    layout: layout,
                    label: "sk_sysctls_init tail to 24B156 extra-defaults cave"
                )
                records.append(PatchRecord(
                    id: "kernel.hybrid-skywalk-sysctls.init.tail-branch",
                    component: "kernelcache",
                    offset: store.offset,
                    original: Self.encodeStrW9X8(byteOffset: store.oldOff),
                    replacement: branchWord,
                    summary: "Branch sk_sysctls_init tail to store 0x140 (link_heuristics_rto_min) and populate 24B156 defaults",
                    evidence: [
                        "field=\(store.fieldName)",
                        "oldOff=\(UInt64(store.oldOff).hex) newOff=0x140",
                        "cave=\(cave.hex) in com.apple.kernel.__TEXT_EXEC,__text",
                    ]
                ))
            } else if let newOff = store.newOff, newOff != store.oldOff {
                records.append(PatchRecord(
                    id: "kernel.hybrid-skywalk-sysctls.init.\(store.fieldName)",
                    component: "kernelcache",
                    offset: store.offset,
                    original: Self.encodeStrW9X8(byteOffset: store.oldOff),
                    replacement: Self.encodeStrW9X8(byteOffset: newOff),
                    summary: "Shift sk_sysctls_init field \(store.fieldName) from +\(UInt64(store.oldOff).hex) to +\(UInt64(newOff).hex) for 24B156 libusrtcp",
                    evidence: [
                        "22H390 oid verified as \(store.fieldName)",
                        "24B156 libusrtcp reads keepinit at +0xb8 (was win_scale_factor=3 ms)",
                    ]
                ))
            } else if store.newOff == nil {
                records.append(PatchRecord(
                    id: "kernel.hybrid-skywalk-sysctls.init.drop.\(store.fieldName)",
                    component: "kernelcache",
                    offset: store.offset,
                    original: Self.encodeStrW9X8(byteOffset: store.oldOff),
                    replacement: Self.nopWord,
                    summary: "NOP removed 22H390 field \(store.fieldName) store at +\(UInt64(store.oldOff).hex) in sk_sysctls_init",
                    evidence: [
                        "22H390 oid verified as \(store.fieldName)",
                        "Field removed from 24B156 global TCP sysctls snapshot",
                    ]
                ))
            }
        }

        // 2. Direct dropped-field mirror writes (microuptime_init/now_init + ecn).
        for write in directWrites {
            records.append(PatchRecord(
                id: "kernel.hybrid-skywalk-sysctls.direct.\(write.label)",
                component: "kernelcache",
                offset: write.offset,
                original: write.cleanWord,
                replacement: Self.nopWord,
                summary: "NOP direct 22H390 \(write.label) write into global TCP sysctls snapshot",
                evidence: [
                    "Prevents dynamic 22H390 write from clobbering shifted 24B156 field",
                ]
            ))
        }

        // 3. Dynamic sysctl mirror-write handlers -> cave offset remappers.
        for (index, handler) in dynamicHandlers.enumerated() {
            let trampFO = cave + Self.trampolineOffsetWords(forIndex: index) * 4
            let branchWord = try encodeBranch(
                from: handler.movOffset,
                to: trampFO,
                layout: layout,
                label: "dynamic sysctl handler #\(index) to remap trampoline"
            )
            records.append(PatchRecord(
                id: "kernel.hybrid-skywalk-sysctls.handler-\(index).branch",
                component: "kernelcache",
                offset: handler.movOffset,
                original: handler.cleanMovWord,
                replacement: branchWord,
                summary: "Route dynamic sysctl mirror handler #\(index) through 22H390->24B156 offset remap trampoline",
                evidence: [
                    "offReg=w\(handler.offReg) baseReg=x\(handler.baseReg) loadFromPtr=\(handler.loadFromPtr)",
                    "done=\(handler.doneOffset.hex)",
                ]
            ))
        }

        // 4. Cave words (init loop + 24B156 defaults + 87-byte remap table + 4 trampolines).
        for (idx, word) in shimWords.enumerated() {
            records.append(PatchRecord(
                id: "kernel.hybrid-skywalk-sysctls.cave.\(idx)",
                component: "kernelcache",
                offset: cave + UInt64(idx * 4),
                original: 0,
                replacement: word,
                summary: "Write hybrid Skywalk TCP sysctls cave word \(idx)",
                evidence: [
                    "Cave inside com.apple.kernel.__TEXT_EXEC,__text (headSlack=\(Self.headSlackWords), tailReserve=\(Self.tailReserveWords))",
                ]
            ))
        }

        // Guard uniqueness across all emitted offsets.
        var seen = Set<UInt64>()
        for rec in records {
            guard seen.insert(rec.offset).inserted else {
                throw PatchfinderError.overlappingPatches(offset: rec.offset)
            }
        }
        return records
    }

    // MARK: - 1. Anchor discovery

    private func locateContext(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> GlobalSysctlsContext {
        let kernelTextRanges = try findComAppleKernelTextRanges(in: image)
        guard !kernelTextRanges.isEmpty else {
            throw PatchfinderError.missingAnchor("com.apple.kernel.__TEXT_EXEC,__text")
        }
        let topTextBaseVA = try findTopTextBaseVA(in: image)

        let needle = Data(Self.allocAnchor.utf8) + Data([0])
        var stringOffsets: [UInt64] = []
        var searchStart = image.data.startIndex
        while let range = image.data.range(of: needle, in: searchStart..<image.data.endIndex) {
            let fo = UInt64(range.lowerBound - image.data.startIndex)
            if layout.virtualAddress(forFileOffset: fo) != nil {
                stringOffsets.append(fo)
            }
            searchStart = range.lowerBound + 1
        }
        guard stringOffsets.count == 1, let strFO = stringOffsets.first else {
            throw stringOffsets.isEmpty
                ? PatchfinderError.missingAnchor(Self.allocAnchor)
                : PatchfinderError.ambiguousCandidate("\(Self.name).alloc-string", offsets: stringOffsets)
        }

        let refs = try findRelaxedAdrpAddRefs(
            toFileOffset: strFO,
            in: image,
            layout: layout,
            ranges: kernelTextRanges
        )
        guard refs.count == 1, let refFO = refs.first else {
            throw refs.isEmpty
                ? PatchfinderError.missingAnchor("ADRP+ADD xref to \(Self.allocAnchor)")
                : PatchfinderError.ambiguousCandidate("\(Self.name).alloc-xref", offsets: refs)
        }

        // Scan backward up to 0xA0 bytes for:
        //   adrp xP, g_sk_sysctls@page
        //   str  x0, [xP, #slot]
        //   adrp xS, g_sk_sysctls_size@page
        //   mov  w9, #0x4000
        //   str  w9, [xS, #sizeSlot]
        //   cbz  x0, <fail>
        //   bl   sk_sysctls_init
        let scanStart = refFO >= 0xA0 ? refFO - 0xA0 : 0
        var matches: [(initFO: UInt64, ptrVA: UInt64, sizeVA: UInt64)] = []
        var cursor = (scanStart + 3) & ~UInt64(3)
        while cursor + 28 <= refFO {
            let w0 = try image.readUInt32(at: cursor)
            let w1 = try image.readUInt32(at: cursor + 4)
            let w2 = try image.readUInt32(at: cursor + 8)
            let w3 = try image.readUInt32(at: cursor + 12)
            let w4 = try image.readUInt32(at: cursor + 16)
            let w5 = try image.readUInt32(at: cursor + 20)
            let w6 = try image.readUInt32(at: cursor + 24)
            if (w0 & 0x9F00_0000) == 0x9000_0000,
               (w1 & 0xFFC0_001F) == 0xF900_0000, // str x0, [xP, #imm]
               (w2 & 0x9F00_0000) == 0x9000_0000,
               w3 == Self.movW9_0x4000,
               (w4 & 0xFFC0_001F) == 0xB900_0009, // str w9, [xS, #imm]
               (w5 & 0xFF00_001F) == 0xB400_0000, // cbz x0, ...
               let pc0 = layout.virtualAddress(forFileOffset: cursor),
               let pc2 = layout.virtualAddress(forFileOffset: cursor + 8),
               let pc6 = layout.virtualAddress(forFileOffset: cursor + 24),
               let initVA = ARM64.branchLinkTarget(instruction: w6, at: pc6),
               let initFO = layout.fileOffset(forVirtualAddress: initVA)
            {
                let pReg = w0 & 0x1F
                let sReg = w2 & 0x1F
                if ((w1 >> 5) & 0x1F) == pReg && ((w4 >> 5) & 0x1F) == sReg {
                    let ptrVA = ARM64.adrpTarget(instruction: w0, at: pc0) &+ UInt64((w1 >> 10) & 0xFFF) * 8
                    let sizeVA = ARM64.adrpTarget(instruction: w2, at: pc2) &+ UInt64((w4 >> 10) & 0xFFF) * 4
                    matches.append((initFO, ptrVA, sizeVA))
                }
            }
            cursor += 4
        }

        guard matches.count == 1, let match = matches.first else {
            throw matches.isEmpty
                ? PatchfinderError.missingAnchor("g_sk_sysctls allocation sequence")
                : PatchfinderError.ambiguousCandidate("\(Self.name).alloc-seq", offsets: matches.map(\.initFO))
        }

        return GlobalSysctlsContext(
            initEntryOffset: match.initFO,
            globalPtrVA: match.ptrVA,
            globalSizeVA: match.sizeVA,
            kernelTextRanges: kernelTextRanges,
            topTextBaseVA: topTextBaseVA
        )
    }

    // MARK: - 2. Parse and verify sk_sysctls_init (86 fields)

    private func resolveInitStores(
        ctx: GlobalSysctlsContext,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> [InitStoreSite] {
        let start = ctx.initEntryOffset
        guard start + 40 <= UInt64(image.count) else {
            throw PatchfinderError.invalidFixture("sk_sysctls_init truncated")
        }
        // Verify version 3 store sequence: `mov w9, #3; str w9, [x8]`.
        var versionOffset: UInt64?
        for step in stride(from: UInt64(0), through: 40, by: 4) {
            if try image.readUInt32(at: start + step) == Self.movW9_3,
               try image.readUInt32(at: start + step + 4) == Self.strW9X8Zero
            {
                versionOffset = start + step + 4
                break
            }
        }
        guard let vOff = versionOffset else {
            throw PatchfinderError.missingAnchor("sk_sysctls_init version=3 header")
        }

        var cursor = vOff + 4
        let limit = min(start + 0x800, UInt64(image.count))
        var regs: [UInt32: UInt64] = [:]
        var lastOidVA: UInt64?
        var stores: [InitStoreSite] = []

        while cursor + 4 <= limit {
            let word = try image.readUInt32(at: cursor)
            if word == Self.retWord {
                break
            }
            if (word & 0x9F00_0000) == 0x9000_0000,
               let pc = layout.virtualAddress(forFileOffset: cursor)
            {
                regs[word & 0x1F] = ARM64.adrpTarget(instruction: word, at: pc)
            } else if (word & 0xFFC0_0000) == 0x9100_0000 {
                let rd = word & 0x1F
                let rn = (word >> 5) & 0x1F
                if let base = regs[rn] {
                    regs[rd] = base &+ ARM64.addImmediate(instruction: word)
                }
            } else if (word & 0xFFC0_001F) == 0xF940_0009, ((word >> 10) & 0xFFF) == 3 {
                // `ldr x9, [xN, #0x18]` (oid_arg1 inside struct sysctl_oid shifted -0x18)
                let rn = (word >> 5) & 0x1F
                if let base = regs[rn] {
                    lastOidVA = base &+ 0x18
                }
            } else if stores.count < Self.oldFieldCount {
                let spec = Self.fieldMap[stores.count]
                let expectedClean = Self.encodeStrW9X8(byteOffset: spec.oldOff)
                let isTail = (spec.oldOff == 0x158)
                let expectedPatched: UInt32?
                if isTail {
                    expectedPatched = nil
                } else if let newOff = spec.newOff {
                    expectedPatched = Self.encodeStrW9X8(byteOffset: newOff)
                } else {
                    expectedPatched = Self.nopWord
                }

                let matchedState: PatchState?
                if word == expectedClean {
                    matchedState = .clean
                } else if isTail,
                          let pc = layout.virtualAddress(forFileOffset: cursor),
                          ARM64.directBranchTarget(instruction: word, at: pc) != nil
                {
                    matchedState = .patched
                } else if let ep = expectedPatched, word == ep {
                    matchedState = .patched
                } else {
                    matchedState = nil
                }

                if let matchedState {
                    guard let oidVA = lastOidVA else {
                        throw PatchfinderError.noCandidate(
                            "missing sysctl_oid base before sk_sysctls_init store \(stores.count) at \(cursor.hex)"
                        )
                    }
                    let oidName = try readOidName(
                        oidBaseVA: oidVA,
                        topTextBaseVA: ctx.topTextBaseVA,
                        in: image,
                        layout: layout
                    )
                    guard oidName == spec.name else {
                        throw PatchfinderError.noCandidate(
                            "sk_sysctls_init[\(stores.count)] oid mismatch at +\(UInt64(spec.oldOff).hex): expected '\(spec.name)', got '\(oidName)'"
                        )
                    }
                    stores.append(InitStoreSite(
                        offset: cursor,
                        oldOff: spec.oldOff,
                        newOff: spec.newOff,
                        fieldName: spec.name,
                        state: matchedState,
                        currentWord: word
                    ))
                    if isTail && matchedState == .patched {
                        // Patched tail replaces `str; ret` branch target; stop here.
                        break
                    }
                }
            }
            cursor += 4
        }

        guard stores.count == Self.oldFieldCount else {
            throw PatchfinderError.noCandidate(
                "expected \(Self.oldFieldCount) verified sk_sysctls_init stores, found \(stores.count)"
            )
        }
        return stores
    }

    private func readOidName(
        oidBaseVA: UInt64,
        topTextBaseVA: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> String {
        guard let oidFO = layout.fileOffset(forVirtualAddress: oidBaseVA),
              oidFO + 0x18 <= UInt64(image.count)
        else {
            throw PatchfinderError.invalidFixture("sysctl_oid base \(oidBaseVA.hex) out of bounds")
        }
        let rawNamePtr = try image.readUInt64(at: oidFO + 0x10)
        let nameVA: UInt64
        if (rawNamePtr >> 48) == 0xFFFF {
            nameVA = rawNamePtr
        } else {
            nameVA = topTextBaseVA &+ (rawNamePtr & 0x3FFF_FFFF)
        }
        guard let nameFO = layout.fileOffset(forVirtualAddress: nameVA),
              nameFO < UInt64(image.count)
        else {
            throw PatchfinderError.invalidFixture("sysctl_oid name ptr \(nameVA.hex) out of bounds")
        }
        let startIdx = image.data.startIndex + Int(nameFO)
        let maxEnd = min(image.data.endIndex, startIdx + 128)
        guard let nul = image.data[startIdx..<maxEnd].firstIndex(of: 0),
              let name = String(bytes: image.data[startIdx..<nul], encoding: .ascii),
              !name.isEmpty
        else {
            throw PatchfinderError.invalidFixture("sysctl_oid name at \(nameFO.hex) is invalid")
        }
        return name
    }

    // MARK: - 3. Classify all g_sk_sysctls references

    private func classifyGlobalPtrReferences(
        ctx: GlobalSysctlsContext,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> ([DynamicHandlerSite], [DirectWriteSite]) {
        let targetPage = ctx.globalPtrVA & ~UInt64(0xFFF)
        let targetSlot = (ctx.globalPtrVA & 0xFFF) >> 3
        let targetLow12 = ctx.globalPtrVA & 0xFFF
        guard (targetLow12 & 7) == 0 else {
            throw PatchfinderError.invalidFixture("g_sk_sysctls slot is not 8-byte aligned")
        }

        var refs: [(adrpFO: UInt64, reg: UInt32, isStore: Bool)] = []
        for range in ctx.kernelTextRanges {
            guard range.upperBound >= range.lowerBound + 8 else { continue }
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            let last = range.upperBound - 8
            while cursor <= last {
                let w0 = try image.readUInt32(at: cursor)
                if (w0 & 0x9F00_0000) == 0x9000_0000,
                   let pc0 = layout.virtualAddress(forFileOffset: cursor),
                   ARM64.adrpTarget(instruction: w0, at: pc0) == targetPage
                {
                    let rd = w0 & 0x1F
                    let w1 = try image.readUInt32(at: cursor + 4)
                    let ldrBase: UInt32 = 0xF940_0000 | (UInt32(targetSlot) << 10) | (rd << 5)
                    let strBase: UInt32 = 0xF900_0000 | (UInt32(targetSlot) << 10) | (rd << 5)
                    if (w1 & 0xFFFF_FFE0) == ldrBase {
                        refs.append((cursor, w1 & 0x1F, false))
                    } else if (w1 & 0xFFFF_FFE0) == strBase {
                        refs.append((cursor, w1 & 0x1F, true))
                    }
                }
                cursor += 4
            }
        }

        guard refs.count == 11 else {
            throw PatchfinderError.noCandidate(
                "expected exact 11 references to g_sk_sysctls (\(ctx.globalPtrVA.hex)), found \(refs.count)"
            )
        }

        var allocCount = 0
        var initLoadCount = 0
        var regionCopyCount = 0
        var dynamicHandlers: [DynamicHandlerSite] = []
        var directWrites: [DirectWriteSite] = []

        for ref in refs {
            if ref.isStore {
                allocCount += 1
                continue
            }
            if ref.adrpFO == ctx.initEntryOffset {
                initLoadCount += 1
                continue
            }

            if let handler = try matchDynamicHandler(afterRef: ref.adrpFO, baseReg: ref.reg, in: image, layout: layout) {
                dynamicHandlers.append(handler)
            } else if let direct = try matchDirectDroppedWrite(afterRef: ref.adrpFO, baseReg: ref.reg, in: image) {
                directWrites.append(direct)
            } else if try isRegionDescriptorCopy(afterRef: ref.adrpFO, baseReg: ref.reg, in: image) {
                regionCopyCount += 1
            } else {
                throw PatchfinderError.noCandidate(
                    "unrecognized g_sk_sysctls reference at \(ref.adrpFO.hex)"
                )
            }
        }

        guard allocCount == 1,
              initLoadCount == 1,
              regionCopyCount == 1,
              dynamicHandlers.count == 4,
              directWrites.count == 4
        else {
            throw PatchfinderError.noCandidate(
                "unexpected g_sk_sysctls reference breakdown: alloc=\(allocCount) init=\(initLoadCount) region=\(regionCopyCount) handlers=\(dynamicHandlers.count) direct=\(directWrites.count)"
            )
        }

        dynamicHandlers.sort { $0.movOffset < $1.movOffset }
        directWrites.sort { $0.offset < $1.offset }
        return (dynamicHandlers, directWrites)
    }

    private func matchDynamicHandler(
        afterRef refFO: UInt64,
        baseReg: UInt32,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> DynamicHandlerSite? {
        guard refFO >= 8, refFO + 0x3C <= UInt64(image.count) else { return nil }
        // Preceded by `cmp wOff, #0x15c; b.hi <done>`.
        let cmpWord = try image.readUInt32(at: refFO - 8)
        let bhiWord = try image.readUInt32(at: refFO - 4)
        // SUBS WZR, Wn, #0x15c -> 0x7105_701F | (rn << 5)
        guard (cmpWord & 0xFFFF_FC1F) == 0x7105_701F,
              (bhiWord & 0xFF00_001F) == 0x5400_0008
        else {
            return nil
        }
        let offReg = (cmpWord >> 5) & 0x1F
        guard offReg < 31 else { return nil }

        // Locate `mov wS0, wOff` within `refFO + 0x14..0x24`, OR an already-patched `b tramp`.
        for step in stride(from: UInt64(0x18), through: 0x28, by: 4) {
            let movFO = refFO + step
            guard movFO + 0x18 <= UInt64(image.count) else { break }
            let w0 = try image.readUInt32(at: movFO)
            let w1 = try image.readUInt32(at: movFO + 4)
            let w2 = try image.readUInt32(at: movFO + 8)
            let w3 = try image.readUInt32(at: movFO + 12)
            let w4 = try image.readUInt32(at: movFO + 16)
            let w5 = try image.readUInt32(at: movFO + 20)

            // Confirm `add xBase, xBase, xS0; and xS0, xBase, #3; cbnz xS0, done`.
            guard (w1 & 0xFFE0_FC00) == 0x8B00_0000,
                  ((w1 >> 5) & 0x1F) == baseReg,
                  (w1 & 0x1F) == baseReg,
                  (w2 & 0xFFFF_FC00) == 0x9240_0400,
                  ((w2 >> 5) & 0x1F) == baseReg,
                  (w3 & 0xFF00_0000) == 0xB500_0000
            else {
                continue
            }
            let s0 = (w1 >> 16) & 0x1F
            guard s0 == (w2 & 0x1F), s0 == (w3 & 0x1F) else { continue }
            let cleanMovWord: UInt32 = 0x2A00_03E0 | (offReg << 16) | s0
            let existingCave: UInt64?
            if w0 == cleanMovWord {
                existingCave = nil
            } else if let movVA = layout.virtualAddress(forFileOffset: movFO),
                      let targetVA = ARM64.directBranchTarget(instruction: w0, at: movVA),
                      let targetFO = layout.fileOffset(forVirtualAddress: targetVA)
            {
                existingCave = targetFO
            } else {
                continue
            }

            // Variant A (`sub_fffffff008197220`): `ldr wS0, [xPtr]; str wS0, [xBase]`.
            if (w4 & 0xFFFF_FC1F) == (0xB940_0000 | s0),
               w5 == (0xB900_0000 | (baseReg << 5) | s0)
            {
                let ptrReg = (w4 >> 5) & 0x1F
                return DynamicHandlerSite(
                    movOffset: movFO,
                    doneOffset: movFO + 24,
                    offReg: offReg,
                    baseReg: baseReg,
                    valOrPtrReg: ptrReg,
                    loadFromPtr: true,
                    cleanMovWord: cleanMovWord,
                    existingCave: existingCave
                )
            }

            // Variant B (`0x082031b8`, `0x0820328c`, `0x0820bc20`):
            //   optional `mov w0, #0`; `str wVal, [xBase]; b <done>`.
            // When `mov w0, #0` preceded the store, require and target the
            // `mov w0, #0` instruction immediately before `<done>` so both
            // remapped and skipped writes return success (`0`).
            if (w4 == 0x5280_0000 && (w5 & 0xFFFF_FFE0) == (0xB900_0000 | (baseReg << 5))),
               let bVA = layout.virtualAddress(forFileOffset: movFO + 24),
               let doneVA = ARM64.directBranchTarget(instruction: try image.readUInt32(at: movFO + 24), at: bVA),
               let doneFO = layout.fileOffset(forVirtualAddress: doneVA),
               doneFO >= 4,
               try image.readUInt32(at: doneFO - 4) == 0x5280_0000
            {
                return DynamicHandlerSite(
                    movOffset: movFO,
                    doneOffset: doneFO - 4,
                    offReg: offReg,
                    baseReg: baseReg,
                    valOrPtrReg: w5 & 0x1F,
                    loadFromPtr: false,
                    cleanMovWord: cleanMovWord,
                    existingCave: existingCave
                )
            }
            if (w4 & 0xFFFF_FFE0) == (0xB900_0000 | (baseReg << 5)),
               let bVA = layout.virtualAddress(forFileOffset: movFO + 20),
               let doneVA = ARM64.directBranchTarget(instruction: w5, at: bVA),
               let doneFO = layout.fileOffset(forVirtualAddress: doneVA)
            {
                return DynamicHandlerSite(
                    movOffset: movFO,
                    doneOffset: doneFO,
                    offReg: offReg,
                    baseReg: baseReg,
                    valOrPtrReg: w4 & 0x1F,
                    loadFromPtr: false,
                    cleanMovWord: cleanMovWord,
                    existingCave: existingCave
                )
            }
        }
        return nil
    }

    private func matchDirectDroppedWrite(
        afterRef refFO: UInt64,
        baseReg: UInt32,
        in image: BinaryImage
    ) throws -> DirectWriteSite? {
        guard refFO + 0x28 <= UInt64(image.count) else { return nil }
        // `stp w9, w8, [xBase, #0xf0]` (`microuptime_init`, `now_init`)
        let stpF0: UInt32 = 0x291E_2009 | (baseReg << 5)
        // `str w8, [xBase, #0x5c]` (`ecn_initiate_out`)
        let str5C: UInt32 = 0xB900_5C08 | (baseReg << 5)
        // `str w8, [xBase, #0x60]` (`ecn_negotiate_in`)
        let str60: UInt32 = 0xB900_6008 | (baseReg << 5)

        // Scan forward for the matching store (or NOP guarded by preceding `cbz xBase`).
        for step in stride(from: UInt64(0x10), through: 0x24, by: 4) {
            let off = refFO + step
            let w = try image.readUInt32(at: off)
            if w == stpF0 {
                return DirectWriteSite(offset: off, cleanWord: w, state: .clean, label: "tcp-init-time-f0")
            } else if w == str5C {
                return DirectWriteSite(offset: off, cleanWord: w, state: .clean, label: "ecn-out-\(off.hex)")
            } else if w == str60 {
                return DirectWriteSite(offset: off, cleanWord: w, state: .clean, label: "ecn-in-\(off.hex)")
            } else if w == Self.nopWord {
                // Distinguish already-patched site by nearby `cbz xBase, ...` and context.
                let prev = try image.readUInt32(at: off - 4)
                if (prev & 0xFF00_001F) == (0xB400_0000 | baseReg) {
                    if step == 0x1C && baseReg == 10 {
                        return DirectWriteSite(offset: off, cleanWord: stpF0, state: .patched, label: "tcp-init-time-f0")
                    }
                    let next = try image.readUInt32(at: off + 4)
                    if (next & 0xFC00_0000) == 0x1400_0000 {
                        // Distinguish `str5C` vs `str60` via the preceding global write offset.
                        let is60 = try checkPrecedingEcnInboundStore(before: refFO, in: image)
                        let clean = is60 ? str60 : str5C
                        let lbl = is60 ? "ecn-in-\(off.hex)" : "ecn-out-\(off.hex)"
                        return DirectWriteSite(offset: off, cleanWord: clean, state: .patched, label: lbl)
                    }
                    return DirectWriteSite(offset: off, cleanWord: str5C, state: .patched, label: "ecn-out-\(off.hex)")
                }
            }
        }
        return nil
    }

    private func checkPrecedingEcnInboundStore(before refFO: UInt64, in image: BinaryImage) throws -> Bool {
        // `0x081f2808` stores `tcp_ecn_inbound` right before loading `g_sk_sysctls` for `+0x60`.
        // `0x081f2668` and `0x081f27e4` precede `+0x5c`.
        guard refFO >= 4 else { return false }
        let prev = try image.readUInt32(at: refFO - 4)
        // `str w8, [x9, #0x1a8]` -> `0xB901_A928`
        return (prev & 0xFFFF_FC1F) == 0xB901_A808
    }

    private func isRegionDescriptorCopy(
        afterRef refFO: UInt64,
        baseReg: UInt32,
        in image: BinaryImage
    ) throws -> Bool {
        guard refFO + 0x20 <= UInt64(image.count) else { return false }
        // `str xBase, [x19, #0x178]` (copies g_sk_sysctls into ska.system.sysctl descriptor)
        for step in stride(from: UInt64(8), through: 0x1C, by: 4) {
            let w = try image.readUInt32(at: refFO + step)
            if (w & 0xFFFF_FC1F) == (0xF900_BC00 | baseReg) {
                return true
            }
        }
        return false
    }

    // MARK: - 4. Cave allocation & code generation

    private func resolvePaddingCave(
        branchSites: [UInt64],
        in image: BinaryImage,
        layout: MachOLayout,
        kernelTextRanges: [Range<UInt64>]
    ) throws -> UInt64 {
        let minWords = Self.headSlackWords + Self.shimWordCount + Self.tailReserveWords
        var candidates: [(offset: UInt64, words: UInt64)] = []
        for range in kernelTextRanges {
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            while cursor + minWords * 4 <= range.upperBound {
                if try image.readUInt32(at: cursor) != 0 {
                    cursor += 4
                    continue
                }
                let runStart = cursor
                while cursor + 4 <= range.upperBound, try image.readUInt32(at: cursor) == 0 {
                    cursor += 4
                }
                let words = (cursor - runStart) / 4
                if words >= minWords {
                    candidates.append((runStart, words))
                }
            }
        }
        candidates.sort { $0.words > $1.words }

        let maxReach: Int64 = 128 * 1024 * 1024
        for candidate in candidates {
            let cave = candidate.offset + Self.headSlackWords * 4
            guard let caveVA = layout.virtualAddress(forFileOffset: cave) else { continue }
            let reachable = branchSites.allSatisfy { site in
                guard let siteVA = layout.virtualAddress(forFileOffset: site) else { return false }
                let delta = Int64(bitPattern: caveVA &- siteVA)
                return delta > -maxReach && delta < maxReach
            }
            if reachable {
                return cave
            }
        }
        throw PatchfinderError.noCandidate(
            "no reachable unclaimed cave in com.apple.kernel.__TEXT_EXEC,__text (need \(minWords) words)"
        )
    }

    private static func actualShimWordCount() -> Int {
        initCodeWords + extraDefaults.count + remapTableWords + tramp0Words + trampValWords * 3
    }

    private static func trampolineOffsetWords(forIndex index: Int) -> UInt64 {
        let base = UInt64(initCodeWords + extraDefaults.count + remapTableWords)
        if index == 0 { return base }
        return base + UInt64(tramp0Words + (index - 1) * trampValWords)
    }

    private func buildShimWords(
        cave: UInt64,
        handlers: [DynamicHandlerSite],
        layout: MachOLayout
    ) throws -> [UInt32] {
        guard handlers.count == 4 else {
            throw PatchfinderError.noCandidate("expected 4 dynamic sysctl handlers")
        }
        var words: [UInt32] = []
        words.reserveCapacity(Self.actualShimWordCount())

        // [0..8] init_extra_24b156 (9 words)
        let defaultsWordIdx = Self.initCodeWords
        let defaultsByteDelta = (defaultsWordIdx - 1) * 4
        words.append(Self.encodeStrW9X8(byteOffset: 0x140))                           // [0] str w9, [x8, #0x140]
        words.append(try Self.encodeADR(rd: 10, byteDelta: defaultsByteDelta))        // [1] adr x10, L_defaults
        words.append(Self.encodeAddImm64(rd: 11, rn: 10, imm: UInt32(Self.extraDefaults.count * 4))) // [2] add x11, x10, #(N*4)
        words.append(0x7840_2549)                                                     // [3] L_loop: ldrh w9, [x10], #2
        words.append(0x7840_254C)                                                     // [4] ldrh w12, [x10], #2
        words.append(0xB829_690C)                                                     // [5] str w12, [x8, x9]
        words.append(0xEB0B_015F)                                                     // [6] cmp x10, x11
        words.append(Self.encodeBranchCond(cond: 3, wordDelta: -4))                   // [7] b.lo L_loop
        words.append(Self.retWord)                                                    // [8] ret

        // [9..9+N-1] Packed (UInt16 off24, UInt16 val24) entries
        for entry in Self.extraDefaults {
            words.append(UInt32(entry.offset) | (UInt32(entry.value) << 16))
        }

        // Remap table: 87 bytes (22H390 word index -> 24B156 word index, 0xFF = drop) + 1 pad byte.
        let remapWordIdx = words.count
        var table = [UInt8](repeating: 0xFF, count: Self.remapTableWords * 4)
        for spec in Self.fieldMap {
            let oldIdx = Int(spec.oldOff >> 2)
            if let newOff = spec.newOff {
                table[oldIdx] = UInt8(newOff >> 2)
            }
        }
        for i in stride(from: 0, to: table.count, by: 4) {
            let packed = UInt32(table[i])
                | (UInt32(table[i + 1]) << 8)
                | (UInt32(table[i + 2]) << 16)
                | (UInt32(table[i + 3]) << 24)
            words.append(packed)
        }

        // 4 dynamic handler trampolines.
        for (index, h) in handlers.enumerated() {
            let startIdx = words.count
            precondition(UInt64(startIdx) == Self.trampolineOffsetWords(forIndex: index))
            let s0: UInt32 = h.loadFromPtr ? 9 : 10
            let s1: UInt32 = h.loadFromPtr ? 10 : 11
            guard ![h.offReg, h.baseReg, h.valOrPtrReg].contains(s0),
                  ![h.offReg, h.baseReg, h.valOrPtrReg].contains(s1)
            else {
                throw PatchfinderError.noCandidate("dynamic sysctl handler #\(index) register collides with scratch x\(s0)/x\(s1)")
            }
            let doneIdx = startIdx + (h.loadFromPtr ? Self.tramp0Words - 1 : Self.trampValWords - 1)
            let adrIdx = startIdx + 5
            let adrDelta = (remapWordIdx - adrIdx) * 4

            words.append(0x7200_041F | (h.offReg << 5))                               // tst wOff, #3
            words.append(Self.encodeBranchCond(cond: 1, wordDelta: doneIdx - (startIdx + 1))) // b.ne L_done
            words.append(0x5302_7C00 | (h.offReg << 5) | s0)                          // lsr wS0, wOff, #2
            words.append(0x7100_001F | (UInt32(Self.remapTableEntryCount) << 10) | (s0 << 5)) // cmp wS0, #87
            words.append(Self.encodeBranchCond(cond: 2, wordDelta: doneIdx - (startIdx + 4))) // b.hs L_done
            words.append(try Self.encodeADR(rd: s1, byteDelta: adrDelta))             // adr xS1, L_remap
            words.append(0x3860_6800 | (s0 << 16) | (s1 << 5) | s0)                   // ldrb wS0, [xS1, xS0]
            words.append(0x7103_FC1F | (s0 << 5))                                     // cmp wS0, #0xff
            words.append(Self.encodeBranchCond(cond: 0, wordDelta: doneIdx - (startIdx + 8))) // b.eq L_done
            if h.loadFromPtr {
                words.append(0xB940_0000 | (h.valOrPtrReg << 5) | s1)                 // ldr wS1, [xPtr]
                words.append(0xB820_7800 | (s0 << 16) | (h.baseReg << 5) | s1)        // str wS1, [xBase, xS0, lsl #2]
            } else {
                words.append(0xB820_7800 | (s0 << 16) | (h.baseReg << 5) | h.valOrPtrReg) // str wVal, [xBase, xS0, lsl #2]
            }
            let bDoneFO = cave + UInt64(doneIdx * 4)
            words.append(try encodeBranch(
                from: bDoneFO,
                to: h.doneOffset,
                layout: layout,
                label: "tramp\(index) back to handler done"
            ))
        }

        return words
    }

    // MARK: - 5. Mach-O & ARM64 helpers

    private func findComAppleKernelTextRanges(in image: BinaryImage) throws -> [Range<UInt64>] {
        let headerSize: UInt64 = 32
        guard UInt64(image.count) >= headerSize else { return [] }
        let ncmds = try image.readUInt32(at: 16)
        var off = headerSize
        var kernelMachOOff: UInt64?
        for _ in 0..<ncmds {
            guard off + 8 <= UInt64(image.count) else { break }
            let cmd = try image.readUInt32(at: off)
            let cmdsize = UInt64(try image.readUInt32(at: off + 4))
            guard cmdsize >= 8, off + cmdsize <= UInt64(image.count) else { break }
            if cmd == 0x8000_0035, cmdsize >= 28 {
                let fileoff = try image.readUInt64(at: off + 16)
                let strOff = UInt64(try image.readUInt32(at: off + 24))
                if strOff < cmdsize {
                    let sStart = image.data.startIndex + Int(off + strOff)
                    let sEnd = image.data.startIndex + Int(off + cmdsize)
                    if let nul = image.data[sStart..<sEnd].firstIndex(of: 0),
                       String(bytes: image.data[sStart..<nul], encoding: .ascii) == "com.apple.kernel"
                    {
                        kernelMachOOff = fileoff
                        break
                    }
                }
            }
            off += cmdsize
        }
        guard let kOff = kernelMachOOff, kOff + headerSize <= UInt64(image.count) else { return [] }
        let kNcmds = try image.readUInt32(at: kOff + 16)
        var lcOff = kOff + headerSize
        var ranges: [Range<UInt64>] = []
        for _ in 0..<kNcmds {
            guard lcOff + 8 <= UInt64(image.count) else { break }
            let cmd = try image.readUInt32(at: lcOff)
            let cmdsize = UInt64(try image.readUInt32(at: lcOff + 4))
            guard cmdsize >= 8, lcOff + cmdsize <= UInt64(image.count) else { break }
            if cmd == 0x19, cmdsize >= 72 {
                let segName = readFixedCString(in: image, at: lcOff + 8, maxLen: 16)
                if segName == "__TEXT_EXEC" {
                    let nsects = try image.readUInt32(at: lcOff + 64)
                    var sectOff = lcOff + 72
                    for _ in 0..<nsects {
                        guard sectOff + 80 <= lcOff + cmdsize else { break }
                        let sectName = readFixedCString(in: image, at: sectOff, maxLen: 16)
                        if sectName == "__text" {
                            let size = try image.readUInt64(at: sectOff + 40)
                            let fileoff = UInt64(try image.readUInt32(at: sectOff + 48))
                            if size > 0, fileoff + size <= UInt64(image.count) {
                                ranges.append(fileoff..<(fileoff + size))
                            }
                        }
                        sectOff += 80
                    }
                }
            }
            lcOff += cmdsize
        }
        return ranges
    }

    private func findTopTextBaseVA(in image: BinaryImage) throws -> UInt64 {
        let ncmds = try image.readUInt32(at: 16)
        var off: UInt64 = 32
        for _ in 0..<ncmds {
            let cmd = try image.readUInt32(at: off)
            let cmdsize = UInt64(try image.readUInt32(at: off + 4))
            if cmd == 0x19, cmdsize >= 72 {
                if readFixedCString(in: image, at: off + 8, maxLen: 16) == "__TEXT" {
                    return try image.readUInt64(at: off + 24)
                }
            }
            off += cmdsize
        }
        throw PatchfinderError.missingAnchor("top-level __TEXT segment vmaddr")
    }

    private func readFixedCString(in image: BinaryImage, at offset: UInt64, maxLen: Int) -> String {
        let start = image.data.startIndex + Int(offset)
        let end = min(image.data.endIndex, start + maxLen)
        let slice = image.data[start..<end]
        let nul = slice.firstIndex(of: 0) ?? end
        return String(bytes: slice[start..<nul], encoding: .ascii) ?? ""
    }

    private func findRelaxedAdrpAddRefs(
        toFileOffset targetFO: UInt64,
        in image: BinaryImage,
        layout: MachOLayout,
        ranges: [Range<UInt64>]
    ) throws -> [UInt64] {
        guard let targetVA = layout.virtualAddress(forFileOffset: targetFO) else { return [] }
        let targetPage = targetVA & ~UInt64(0xFFF)
        let targetLow12 = targetVA & 0xFFF
        var hits: [UInt64] = []
        for range in ranges {
            guard range.upperBound >= range.lowerBound + 20 else { continue }
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            let last = range.upperBound - 20
            while cursor <= last {
                let w = try image.readUInt32(at: cursor)
                if (w & 0x9F00_0000) == 0x9000_0000,
                   let pc = layout.virtualAddress(forFileOffset: cursor),
                   ARM64.adrpTarget(instruction: w, at: pc) == targetPage
                {
                    let rd = w & 0x1F
                    for step in stride(from: UInt64(4), through: 16, by: 4) {
                        let w2 = try image.readUInt32(at: cursor + step)
                        if (w2 & 0xFFC0_03E0) == (0x9100_0000 | (rd << 5)),
                           ARM64.addImmediate(instruction: w2) == targetLow12
                        {
                            hits.append(cursor)
                            break
                        }
                    }
                }
                cursor += 4
            }
        }
        return hits
    }

    private func encodeBranch(
        from sourceFO: UInt64,
        to targetFO: UInt64,
        layout: MachOLayout,
        label: String
    ) throws -> UInt32 {
        guard let srcVA = layout.virtualAddress(forFileOffset: sourceFO),
              let dstVA = layout.virtualAddress(forFileOffset: targetFO),
              let word = ARM64.encodeDirectBranch(link: false, instructionOffset: srcVA, target: dstVA)
        else {
            throw PatchfinderError.noCandidate("unreachable branch for \(label)")
        }
        return word
    }

    private static func encodeStrW9X8(byteOffset: UInt32) -> UInt32 {
        precondition((byteOffset & 3) == 0 && byteOffset < 0x4000)
        return 0xB900_0109 | ((byteOffset >> 2) << 10)
    }

    private static func encodeAddImm64(rd: UInt32, rn: UInt32, imm: UInt32) -> UInt32 {
        precondition(imm < 0x1000)
        return 0x9100_0000 | (imm << 10) | (rn << 5) | rd
    }

    private static func encodeADR(rd: UInt32, byteDelta: Int) throws -> UInt32 {
        guard byteDelta >= -(1 << 20), byteDelta < (1 << 20) else {
            throw PatchfinderError.noCandidate("ADR displacement \(byteDelta) out of range")
        }
        let u = UInt32(bitPattern: Int32(byteDelta)) & 0x1F_FFFF
        let immlo = u & 0x3
        let immhi = (u >> 2) & 0x7_FFFF
        return 0x1000_0000 | (immlo << 29) | (immhi << 5) | rd
    }

    private static func encodeBranchCond(cond: UInt32, wordDelta: Int) -> UInt32 {
        precondition(wordDelta >= -(1 << 18) && wordDelta < (1 << 18))
        let imm19 = UInt32(bitPattern: Int32(wordDelta)) & 0x7_FFFF
        return 0x5400_0000 | (imm19 << 5) | (cond & 0xF)
    }
}
