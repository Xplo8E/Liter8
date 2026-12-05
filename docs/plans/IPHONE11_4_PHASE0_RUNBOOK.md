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

- RP2040 board (e.g. Raspberry Pi Pico) flashed with the image below
- Lightning-to-USB-A cable wired to the RP2040 PIO USB pins
  (GPIO12 = D+, GPIO13 = D- by default). Do NOT use USB-C cables.
- China iPhone XS Max (`iPhone11,4`, `d331ap`, CPID `0x8020`, BDID `0x0A`),
  iOS 18.7.12 (22H390)
- Mac with `irecovery` (`/opt/homebrew/bin/irecovery`) and `picotool`
  (`~/Documents/code/usbliter8/build/picotool`)

Verify host tools (expected output shown):

```bash
irecovery --version          # e.g. "irecovery X.Y.Z" — must print a version
~/Documents/code/usbliter8/build/picotool version   # picotool version line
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
"I, the operator, direct a Phase 0 recon on iPhone11,4 (d331ap), build
22H390: RP2040 pwn to Pwned DFU and read-only iBoot queries. Expected data
loss: none (DFU/pwn is volatile; the phone's storage and OS are untouched)."

Known risk (from prior research, hardware-behavior UNVERIFIED): upstream
documents RP2040 as unstable and A13 as nonfunctional on RP2040; the local
`rp2040-stability` branch (sequence-tagged FIFO results, IRQ-locked race
loop, transient-identify retry with bus resets, up to 5 attempts) is built
to address exactly this. This runbook is what verifies it.

## 2. Flash the RP2040

Option A — picotool (hold BOOTSEL while plugging the board in):

```bash
~/Documents/code/usbliter8/build/picotool reboot -f -u   # if already running, to BOOTSEL
~/Documents/code/usbliter8/build/picotool load -f ~/Documents/code/usbliter8/build/usbliter8.uf2
```

Expected: "Loading into Flash: [================] 100%" and
"Device rebooted successfully" style output.

Option B — UF2 mass storage: hold BOOTSEL, plug the board in, a volume named
"RPI-RP2" (or similar) appears; drag `usbliter8.uf2` onto it. The board
unmounts and reboots automatically when the copy completes.

Failure paths to record: picotool reports "No accessible RP2040 devices" —
re-seat the cable, check BOOTSEL; flash verify mismatch — do not proceed,
record the picotool output verbatim.

## 3. Enter DFU on the XS Max and connect it to the RP2040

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

Then unplug the phone from the Mac and plug it into the RP2040's PIO USB
wiring. After boot (~2 s) the board LED shows steady orange (RGB boards) or
breathing (single-color) = idle, ready to exploit. The exploit runs
automatically within seconds of the phone appearing.

## 4. Read the RP2040 virtual COM log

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

After a green/serial-success run, unplug the phone from the RP2040 and
replug it into the Mac, then:

```bash
irecovery -q
irecovery --info
irecovery -v        # iBoot/iBSS version and mode queries as supported
```

Expected for a pwned phone:

- `irecovery -q` exit 0; the serial line contains `PWND:[usbliter8]` and
  `CPID: 8020`; `BDID: 0x0A` is reported for iPhone11,4.
- The iBoot/iBSS versions reported should be the 22H390 chain
  (iBoot family `iBoot-11881.140.96.700.4` per the Phase A manifest
  evidence). Record exactly what is printed; differences from the
  A13/iOS 27 chain are the recon payload of this phase.

If the serial has no `PWND:` marker: the pwn did not persist (or the exploit
did not run) — record output and re-attempt. This is a failed attempt for the
bar below.

## 6. The 3-consecutive-success bar

The sequence (DFU entry -> RP2040 pwn -> `PWND:[usbliter8]` confirmed via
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
