# iPhone XS Max / iPhone XS device runbook — iOS 18.7.12 `22H390`

**OPERATOR ONLY. No agent runs any step in this document.** Every command below
reaches a phone, erases it, or both. The repository's agent execution boundary
(`AGENTS.md`) forbids an agent from running `fw restore-cfw`, `fw boot`,
`fw boot-rd`, `fw bootstrap`, `fw provision`, `fw finalize`, `fw setup-*`,
`idevicerestore` or any USB transport without explicit operator direction for
the exact device, build, work directory, action and expected data loss.

This is a **runbook, not a run record**. No d331 device run exists yet, so
nothing here is claimed as observed. `docs/runs/IOS_27_BETA4_IPHONE11.md` is the
form a completed record takes.

Target: `iPhone11,6` (`d331pap`, board `0x1A`) or `iPhone11,4` (`d331ap`, board
`0x0A`), chip `0x8020` (T8020 / A12), both `.experimental` in
`DeviceWorkflowRegistry`.

## Preconditions

- macOS 14+, Swift 6, `make setup` complete; `liter8 preflight` clean
  (host tools: `7zz`, `idevicerestore`, `irecovery`, `usbliter8ctl`, `ipsw`,
  `aea`, `ldid`, `hdiutil`).
- `iPhone11,2,iPhone11,4,iPhone11,6_18.7.12_22H390_Restore.ipsw`
  (8,848,398,345 B) present locally.
- A **pwned DFU** device on the tethered transport for `restore-cfw`,
  `boot-rd` and `boot`.
- An open signing window (`g.apple.com` reachable) for the erase restore: the
  APTicket comes from that restore.
- **One work directory per board.** `prepare_cfw` refuses a CFW built for
  another profile id, so `d331pap` and `d331ap` never share `<work>`. The
  extraction tree may be shared (one directory name, one marker), the CFW may
  not.

`--experimental` is required on every step: both d331 profiles are
`experimental`, which by itself refuses a device action without the flag.

## The 16 steps

Wall-clock figures are estimates from the n104 runs on comparable hardware and
from the measured input sizes. They are not measurements of this build.

| # | command | needs | irreversible? | wall clock |
| --- | --- | --- | --- | --- |
| 1 | `liter8 preflight` | — | no | <1 min |
| 2 | `liter8 fw prepare --file <ipsw> --work-dir <work> --board d331pap --experimental` | 17 GB free; no network, no sudo | no (idempotent: verifies, then exits when `.extract-complete` is present) | 15–40 min |
| 3 | `liter8 fw make-cfw --work-dir <work> --board d331pap --experimental [--serial]` | ~10 GB extra; mounts the restore ramdisk via `hdiutil` (no sudo) | no | 10–25 min |
| 4 | `liter8 fw verify-cfw --work-dir <work> --board d331pap --experimental` | — | no | 1–5 min |
| 5 | `liter8 fw restore-cfw --work-dir <work> --board d331pap --experimental [--idevicerestore <path>]` | **network** (loopback TSS proxy → `https://gs.apple.com/TSS/controller?action=2`); pwned DFU; produces `apticket.im4m` | **YES — ERASE. Wipes the phone.** Do not detach the cable: `InterruptibleProcess` kills a stray `idevicerestore` on interrupt, and an aborted restore must not continue unattended | 15–30 min |
| 6 | `liter8 fw capture-ticket --work-dir <work> --board d331pap --experimental` | the restore debug log | no | <1 min |
| 7 | `liter8 fw get-rd --work-dir <work> --board d331pap --experimental [--sshrd-payload <ssh.tar.gz>] [--serial]` | no APTicket and no network: it publishes patched, unsigned containers and `fw boot-rd` mints the ticket | no (replaces `<work>/Ramdisk` atomically, keeps `.Ramdisk.previous`) | 5–15 min |
| 8 | `liter8 fw boot-rd --work-dir <work> --board d331pap --experimental [--irecovery <path>]` | `usbliter8ctl` + `irecovery` on PATH; pwned DFU; **network** (loopback TSS proxy → `https://gs.apple.com/TSS/controller?action=2`) for the ticket it mints for the nonce the device presents, and a second ticket when iBEC presents a new nonce; consumes `liter8-boot.json` mode `restore` | no, but **this is the first point a wrong artifact reaches the phone** | 5–15 min |
| 9 | `liter8 fw bootstrap --work-dir <work> --board d331pap --experimental --check` (report only), then the same command **without** `--check` to install | live SSHRD | no, but the mutating form writes the 103 MB Procursus rootless bootstrap into `/var/jb` (`/mnt2/jb` from SSHRD): 6529 entries, 1151 symlinks, 8 setuid binaries, **files only** — `prep_bootstrap.sh` still needs a booted device (step 15) | 5–15 min |
| 10 | `liter8 fw prepare-rootfs --work-dir <work> --board d331pap --experimental` | **~8.3 GB free**; `ipsw` + `aea`; network only if the local AEA key table lacks 22H390; mounts the image and writes `<work>/rootfs/rootfs.json` | no | **20–45 min** |
| 11 | `liter8 fw provision --work-dir <work> --board d331pap --experimental [--rootfs <dir>] [--with-sep]` | live SSHRD **and** the rootfs mounted by step 10; enforces the four measured guards (launchd `e2323c09…`, cache `e1a88838…`, 628 daemons, 58 Setup controllers) | no (per-daemon verification, `--check`) | 15–30 min |
| 12 | `liter8 fw unmount-rootfs --work-dir <work> --board d331pap --experimental` | — | no | <1 min |
| 13 | `liter8 fw get-boot --work-dir <work> --board d331pap --experimental [--serial] [--with-sep] [--tfp0]` | APTicket; no network | no (publishes `Ramdisk` atomically) | 5–15 min |
| 14 | `liter8 fw boot --work-dir <work> --board d331pap --experimental [--irecovery <path>]` | pwned DFU; `liter8-boot.json` mode `normal` | no, but a bad boot plan can cost another DFU cycle | 5–15 min + ~5 min before calling a black screen a failure |
| 15 | `liter8 fw finalize --work-dir <work> --board d331pap --experimental --check` (report only), then the same command **without** `--check` to finish | booted, SSH reachable (refuses SSHRD) | no, but the mutating form runs `prep_bootstrap.sh`, the shell and app registration once; `uicache -a` is guarded to that one run and must never become a per-boot repair | 5–15 min |
| 16 | optional: `liter8 fw setup-shell …`, `liter8 fw setup-debugger …` | booted, SSH | no | 2–5 min each |

### Sequence hazard

The documented order is `prepare → make-cfw → restore-cfw → get-rd → boot-rd →
provision → get-boot → boot → finalize`, but **steps 10–12 run from SSHRD, i.e.
between 9 and 13.** Running `get-boot` (13) before `unmount-rootfs` (12) leaves
the rootfs mounted while the normal-boot set is published, and running
`provision` (11) without a live SSH ramdisk patches nothing and reports success
for an unchanged phone. Keep the numbered order; it is the only order that
keeps each step's precondition true.

### Refused / not applicable on this build

- `--demote-ap` → documented as non-booting research. Leave unset; it is
  written as an explicit `"0"` to the child environment so an inherited
  `LITER8_DEMOTE_AP=1` cannot enable it.
- `--serial` moves the kernel console to UART and blanks the on-screen verbose
  log. Both n104 reference runs used it; the on-screen path is unverified here.
- Step 13 previously could not compose at all (SEP/valeria unresolved). It now
  does: `kernel-boot-jit` resolves 137 records on this kernelcache, and
  `fixtures/22H390/{d331pap,d331ap}/kernel-boot-jit-*.json` pins them.

### tfp0 on 22H390 (resolver verified, hardware boot unverified)

Both d331 boards share the same 22H390 kernelcache and the same kernel profile
`ios18_7_12-22H390-d331`. That profile registers `kernel-tfp0` with signature
`ios18_7_12-22H390-tfp0-v1` and payload `task-for-pid-zero-slide-v3`.
Both device profiles (`iphone11,6-d331pap-22H390` and
`iphone11,4-d331ap-22H390`) set `supportsTFP0KernelTaskPort: true`, so
`fw get-boot --tfp0` passes the fail-closed runner gate and selects
`boot-tfp0` (or `boot-sep-tfp0` when `--with-sep` is also passed).

Every location is rediscovered semantically from the supplied kernelcache; the
offsets below are observed evidence for this exact 22H390 input
(`kernelcache.release.iphone11.bin`, 58,114,048 bytes, SHA-256
`181893658858bf8a66d2bc60a54da70eb9f7324b1ddbd07295e178b0d9674782`), not runtime
constants. The five resolved records (`kernel/tfp0` fixture, 5 records):

| Patch | File offset | Original | Replacement |
| --- | ---: | --- | --- |
| `kernel.tfp0.task-conversion` | `0xe9a31c` | `3f0100eb` (CMP X9,X0) | `ff031feb` (CMP XZR,XZR) |
| `kernel.tfp0.pid-zero` | `0x132c768` | `370c0034` (CBZ W23) | `1f2003d5` (NOP) |
| `kernel.tfp0.kernel-map` | `0xe9c454` | `41010054` (B.NE +0x28) | `0a000014` (B +0x28) |
| `kernel.tfp0.dyld-info-cave` | `0xe45878` | 56 zero bytes | 14-word scoped slide shim |
| `kernel.tfp0.dyld-info-slide-scoped` | `0xedb0a8` | `88fe41f9` (LDR X8,[X20,#0x3f8]) | `f4a9fd17` (B to cave) |

`kernel_task` is recovered from the unique ADRP/LDR pair at the task-conversion
site, `vm_kernel_slide` from the unique `KernelCache slide: 0x%016lx\n` log
argument, and the 14-word cave from the zero-filled executable padding after
the unique xnu-11417 predecessor tail and the Valeria reservation. The cave
checks that the padding is zero, file-backed and executable, that no direct
branch targets it, and that re-resolution is idempotent against an already
applied shim.

The combined plan `boot-sep-tfp0` resolves 202 records on this kernelcache:
the `boot-sep` plan (197 records, including `kernel-mount-suid` and the SEP /
AKS passthrough records) plus the 5 tfp0 records. `boot-tfp0` resolves 142
records. `boot-jit` remains 137 and does not include tfp0.

Resolver verification performed on the host (no device):

```text
.build/release/liter8 resolve kernel tfp0 <kernelcache>          exit 0, 5 records
.build/release/liter8 resolve kernel boot-sep-tfp0 <kernelcache> exit 0, 202 records
```

Hardware runtime is **unverified**. No d331 device has booted with the 22H390
tfp0 patches; see UNVERIFIED item 7.

## UNVERIFIED on hardware

Each item below is a design inference or a resolver result that no d331 device
has exercised. Each carries the smallest test that would discriminate.

1. **The SEP shim on A12.** `kernel-sep` and `kernel-sep-silence` were derived
   on xnu-11417 and pin 29 / 7 records, but no A12 device has booted with the
   shim active. Two operations are **measured absent** on this kernel
   (`AppleSEPManager::_didTimeout`, the PRNG-reseed gate), which is why the
   counts are lower than n104's.
   *Smallest test:* boot normally with the shim enabled and read whether the
   SEP watchdog panics inside the first five minutes; then repeat the boot
   without the shim and compare. A panic only in the first case means the shim,
   not the boot chain.
2. **The valeria `tbz #0` predicate against a live user client.**
   `_state=0x48` is derived here by two independent decodes, but the predicate
   has never been evaluated by a real `IOUSBDeviceInterface` client.
   *Smallest test:* with the phone booted, either over USB (a host-side
   `libusb` open of the device interface) or over the tether, confirm a user
   client can open the interface and that the class-command callback fires once;
   a missing callback with the patch applied points at the predicate.
3. **`preservesIM4PCompression: false`.** This is an inference from the shared
   T8030/T8020 iBoot family, not a measurement on d331. n104 boots uncompressed;
   the j171aap iBoot rejects it.
   *Smallest test:* if the chain is rejected outright at iBSS/iBEC, rebuild the
   boot set with the flag flipped (`make-cfw`/`get-boot` honour the profile) and
   retry once. A boot that only works compressed means this value is wrong for
   d331 and belongs in the profile.
4. **The launchd `--reclaim-metadata` variant.** iOS 18.7.12's `/sbin/launchd`
   leaves 16 bytes of slack, so the load-command append uses the metadata
   reclaim shape. It is exercised only against a synthetic Mach-O in
   `Tests/launchd-patch-tests.py`. This is the top device risk of the port: the
   wrong shape on this binary does not boot.
   *Smallest test:* run `Tests/launchd-patch-tests.py` with
   `L18_LAUNCHD` pointed at this build's real `/sbin/launchd` (extracted, not
   the phone), then provision and confirm SSH comes up on the first boot. A
   launchd that does not load is the failure to watch for, and recovery is a
   re-provision from SSHRD.
5. **The Summit display-init path.** Both boot plans are empty because neither
   display plan has a target in iBoot 11881.140.96. The panel may stay dark even
   on a fully successful boot; the n104 runs record the same USB-absent window
   before a black screen can be called a failure.
   *Smallest test:* wait ~5 minutes after `boot` before judging, then check
   reachability over USB/SSH. A dark panel with working SSH is a display
   handoff issue, not a boot failure; a dark panel without SSH is a boot
   failure.
6. **The `boot-jit` plan carries no code-signing relaxation on this build.**
   It is `boot-public` (131 records) plus `kernel-mount-suid` (3 records),
   `kernel.exception-port.behavior-enforcement` (1 record) and the two
   PPL-restricted-entitlement records, for 137 records;
   `kernel.amfi.launch-constraints.landing` and
   `kernel.ppl.loaded-trust-cache-result` also reach this plan, through
   `kernel/restore`, which `boot-public` already composes. No 11417 variant
   registers `kernel-codesign-invalid`, so the plan contains no
   `ppl-allow-invalid`, `vm-fault-cs-bypass` or `vm-map-protect` record. A
   resolver that emits records is not evidence that runtime patching works:
   the first tweak that rewrites a signed page is expected to kill its process
   with `CODESIGNING / Invalid page`.
   *Smallest test:* after `finalize`, hook one instruction with
   `MSHookFunction` in a trivial process and observe whether it survives. A
   kill with that message confirms the gap; survival means the 22H390 kernel
   does not enforce that page on this path, so the coverage claim may say so.

7. **22H390 tfp0 runtime.** The five patches above were discovered from the
   22H390 kernelcache and compose without overlap, but `task_for_pid(0)`,
   the kernel_task-scoped slide shim, `TASK_DYLD_INFO` for normal tasks,
   MobileKeyBag, and repeat boot have never run on a d331 device with them.
   The iOS 27 runs found that an unscoped `TASK_DYLD_INFO` slide patch broke
   every task's dyld info and wedged AppleKeyStore; this build keeps the
   kernel_task-scoped cave, but that scoping is likewise unproven on A12.
   *Smallest test:* boot normally with `--with-sep --tfp0`, then run a local
   probe that calls `task_for_pid(0)`, queries `TASK_DYLD_INFO` for self,
   launchd and the kernel task, and checks `MKBGetDeviceLockState`. A working
   port plus real dyld info for self and launchd plus a responsive Settings
   app is the evidence needed before this build is called tfp0-capable.

## After a run

Record what actually happened in a new `docs/runs/` file in the form of
`IOS_27_BETA4_IPHONE11.md`: every command with its timing, what the phone did,
and an **Observed** note wherever the result differs from this runbook. Promote
`validationState` from `.experimental` to `.reviewed` only after an erase
restore, SSHRD provisioning, a normal boot, a repeat boot and finalization have
all passed on the exact board — and update the four guards only if they were
re-measured on that build's own root filesystem.
