# iPhone XS Max (iPhone11,4) — Phase 0 hardware recon runbook

**Operator-only document.** No agent may execute any step in this runbook.
Every command here touches hardware; per `AGENTS.md` the operator explicitly
directs each step (device, build, work directory, action, expected data
loss). Phase 0 is read-only for the phone: DFU and the pwn leave no
persistent change; a failed pwn leaves the phone in normal DFU, and a reboot
exits DFU entirely.

Goal: validate the `rp2040-stability` usbliter8 build against the XS Max
(A12/T8020) and capture the 3-consecutive-success bar plus iBoot-chain
recon. Companion evidence: [IPHONE11_4_22H390_PHASE_A.md](IPHONE11_4_22H390_PHASE_A.md).

## 1. Preconditions

Hardware and software:

- RP2350 board (Waveshare RP2350 USB-A, Waveshare RP2350 Zero, Pimoroni
  TINY2350, or Raspberry Pi Pico 2), flashed with the image for that board
  (table below)
- Lightning-to-USB-A cable wired to the board's PIO USB pins (GPIO12 = D+,
  GPIO13 = D- by default). Do NOT use USB-C cables. On the Waveshare RP2350
  USB-A, the R13 resistor may need removal for host mode (upstream-documented).
- Global iPhone XS Max (`iPhone11,6`, `d331pap`, CPID `0x8020`, BDID `0x1A`,
  the operator's device — confirmed live), iOS 18.7.12 (22H390). The China
  `iPhone11,4` variant is a port target too but is not part of this runbook's
  hardware run.
- Mac with `irecovery` (`/opt/homebrew/bin/irecovery`). `picotool` is optional — the BOOTSEL mass-storage method (below) needs no host tool.

Verify host tools (expected output shown):

```bash
irecovery --version          # e.g. "irecovery X.Y.Z" — must print a version
```

Firmware image (built from the `rp2040-stability` branch,
`~/Documents/code/usbliter8/build/usbliter8.uf2`):

```text
SHA-256 58db32d34de9fc8f93f77a44f4d99c2edfc57a5b89327a7fbdc3ca7c30d6fc1f
```

Record this hash check before flashing:

```bash
shasum -a 256 ~/Documents/code/usbliter8/build/usbliter8.uf2
```

If the hash differs, STOP and re-verify the branch
(`git -C ~/Documents/code/usbliter8 status`, branch `rp2040-stability`)
before proceeding.

Operator consent line (fill in and keep with the run log):
"I, the operator, direct a Phase 0 recon on iPhone11,6 (d331pap), build
22H390: RP2350 transport pwn to Pwned DFU and read-only iBoot queries.
Expected data loss: none (DFU/pwn is volatile; the phone's storage and OS
are untouched)."

Known risk (hardware-behavior UNVERIFIED until this runbook executes): the
RP2350 is upstream's supported, tested transport, but this specific XS Max
+ cable + board combination is unproven until the bar below is met. The
builds carry the board-agnostic stability fixes (sequence-tagged FIFO
results, IRQ-locked race loop, transient-identify retry with bus resets)
from the `rp2040-stability` branch, commit `c69e8a6`.

Firmware images (pick the row matching your board):

| Board | File (`~/Documents/code/usbliter8/artifacts/`) | SHA-256 |
| --- | --- | --- |
| Waveshare RP2350 USB-A | `usbliter8.waveshare_rp2350_usb_a.uf2` | `afacb135d8047fe5909d45526ba4f9d295a6542bfae2b16d0e080d23a474d3dc` |
| Waveshare RP2350 Zero | `usbliter8.waveshare_rp2350_zero.uf2` | `50828a5deec07fd788bb6d33bd165bb1cf338b0ca3516b4daf15769907ef8cd9` |
| Pimoroni TINY2350 | `usbliter8.pimoroni_tiny2350.uf2` | `823451c3a87bc156ef79342b3be704abbf6d370ffc93e6fb5899f1db667b478e` |
| Raspberry Pi Pico 2 | `usbliter8.pico2.uf2` | `90a49d9d8c2ed71ea02e049da11fbc388ec976962d753175d3c17778895bebef` |

Record this hash check before flashing (replace `<board>` with your row):

```bash
shasum -a 256 ~/Documents/code/usbliter8/artifacts/usbliter8.<board>.uf2
```

If the hash differs, STOP and re-verify the branch
(`git -C ~/Documents/code/usbliter8 status`, branch `rp2040-stability`,
commit `c69e8a6`) before proceeding.

## 2. Flash the RP2350 board

Primary — UF2 mass storage (no host tool needed): hold BOOTSEL, plug the
board in, a volume named "RPI-RP2" (or similar) appears; copy the firmware
for your board onto it:

```bash
cp ~/Documents/code/usbliter8/artifacts/usbliter8.<board>.uf2 /Volumes/RPI-RP2/
```

The board unmounts and reboots automatically when the copy completes.

Optional — picotool (if you have it installed): `picotool reboot -f -u` (if
already running, to BOOTSEL) then `picotool load -f <uf2>`.

Failure paths to record: picotool reports "No accessible RP2040/RP2350 devices" —
re-seat the cable, check BOOTSEL; flash verify mismatch — do not proceed,
record the picotool output verbatim.

## 3. Enter DFU on the XS Max and connect it to the RP2350

DFU entry (phone connected to the Mac so you can observe it), Face ID
procedure:

1. Press and quickly release Volume Up.
2. Press and quickly release Volume Down.
3. Press and hold the Side button; keep holding through the Apple logo until
   the screen goes black (~10 s), then keep holding ~4 more seconds.
4. Release. The screen stays black. If an iTunes/computer cable logo appears
   you are in Recovery mode, not DFU — restart the phone and retry.
   Do NOT enter DFU by breaking LLB (upstream explicitly warns this does not
   work with this exploit).

Sanity check from the Mac (phone still on the Mac): `irecovery -q` should
print the DFU-mode serial, `CPID: 8020`, and `BDID: 0x0A` (no `PWND:` yet).
Expected exit 0.

Then unplug the phone from the Mac and plug it into the RP2350's PIO USB
wiring. After boot (~2 s) the board LED shows the idle state (see section 4)
and the exploit runs automatically within seconds of the phone appearing.

## 4. Read the RP2350 virtual COM log

The board enumerates as a USB CDC serial device:

```bash
ls /dev/tty.usbmodem*        # e.g. /dev/tty.usbmodemXXXXXX1
screen /dev/tty.usbmodemXXXXXX1 115200
```

Expected log content (from `exploit.c`/`main.c`): bus reset and identify
lines, CPID decode (`CPID: 8020`), the exploit progress, then either
"success, rebooting in 5 seconds" (pwnd serial now contains ` PWND:[`) or
"fatal failure, rebooting in 3 seconds". Exit `screen` with `Ctrl-A k`.

LED meanings (RGB boards, from `led.c`): blinking orange = booting (~2 s);
steady orange = idle; blue = exploit in progress; **green = success**;
**red = failure**. Single-color boards: slow blink = booting, breathing =
idle, rapid blink = in progress, steady = success, off = failure.

Failure paths to record: LED red with "fatal failure" in the log — record
the full log verbatim; no serial device appears — record `ls /dev/tty.usbmodem*`
output and the LED state; the board hung — replug its power, record that.

After success or failure the board reboots itself (5 s / 3 s). Re-plug its
power or press its BOOTSEL/reset to run another attempt.

## 5. Pwned-DFU queries from the Mac

After a green/serial-success run, unplug the phone from the RP2350 and
replug it into the Mac, then:

```bash
irecovery -q
irecovery --info
irecovery -v        # iBoot/iBSS version and mode queries as supported
```

Expected for a pwned phone:

- `irecovery -q` exit 0; the serial line contains `PWND:` and `CPID: 0x8020`;
  `BDID: 0x1A` and `MODEL: d331pap` are reported for the operator's
  iPhone11,6 (attempt 1 already confirmed exactly this, 2026-12-06).
- The iBoot/iBSS versions reported should be the 22H390 chain
  (iBoot family `iBoot-11881.140.96.700.4` per the Phase A manifest
  evidence). Record exactly what is printed; differences from the
  A13/iOS 27 chain are the recon payload of this phase.

If the serial has no `PWND:` marker: the pwn did not persist (or the exploit
did not run) — record output and re-attempt. This is a failed attempt for the
bar below.

## 6. The 3-consecutive-success bar

The sequence (DFU entry -> RP2350 pwn -> `PWND:[usbliter8]` confirmed via
`irecovery -q`) must succeed 3 times in a row. Any failure resets the count
to 0. After each attempt, reboot the phone out of DFU (Volume Up, Volume
Down, hold Side until the Apple logo) before starting the next.

Results log (fill in verbatim):

| Attempt # | Date/time | LED state | Serial log excerpt | irecovery serial line | Pass/fail |
| --- | --- | --- | --- | --- | --- |
| 1 | | | | | |
| 2 | | | | | |
| 3 | | | | | |

Stop condition: 3 consecutive passes. If the bar cannot be reached, the port
holds at Phase 0 (hard requirement, no fallback transport).

## 7. Recording

Create `docs/runs/IPHONE11_4_PHASE0_RECON.md` (or extend this note) with:
the consent line, the .uf2 SHA-256, the tool versions, each attempt's log
excerpt and `irecovery -q` output verbatim, the iBoot-chain observations, and
the pass/fail verdict for the bar. These observations feed the Phase B
decisions marked "decide from hardware evidence" in the Phase A doc.

## 8. Safety and abort

- Bail out any time: unplug the phone, then force-restart it (Volume Up,
  Volume Down, hold Side until the Apple logo).
- A failed or abandoned pwn leaves the phone in normal DFU; rebooting exits
  it. Nothing in Phase 0 writes to the phone.
- Agents must never run these steps; `fw restore-cfw`, `fw boot*`,
  USB transports and device provisioning remain operator-directed only.
- If the phone behaves unexpectedly (hot, unrecognized, boot loops), stop,
  record state, and consult before continuing.
