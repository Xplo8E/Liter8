# 24C101 n104ap SEP research probe source

This directory tracks the Python source used for the private `.ios2731/sep-research/`
experiments. The original 17 `.py` files are byte-for-byte snapshots of the
ignored sources; `fresh_sepi_sepfw_writer_probe.py` is a new tracked probe
that points to those same private inputs. The actual firmware, tickets,
signed boot sets, device identifiers, and raw Serialis logs remain private.
The outcomes and hashes are in
[the AKS run note](../../docs/runs/SEP_24C101_START_SKIP.md) and
[the current state](../../docs/runs/SEP_24C101_CURRENT_STATE.md).

The original snapshot scripts use their `.ios2731/sep-research/` directory
layout to locate private inputs and place generated output. Copy a selected
snapshot back to the corresponding ignored path before using it. The new
`fresh_sepi_sepfw_writer_probe.py` explicitly binds its private paths and
can run from this tracked location. These are exact-build research artifacts,
not generic Liter8 workflow scripts or a validated SEP fix. In particular,
`--boot` sends commands to the phone; host preflight and a device run are
different evidence levels.

## Fresh-ticket and iBoot lineage

| Source under `xs-fork-sep-lineage-24C101/` | Recorded result or limitation |
| --- | --- |
| `fresh_sep_ticket_probe.py` | Device boot with fresh `rsep` ticket only; no SEPOS alive or `0xfd`. Runtime Preboot `sepi` was not refreshed. |
| `full_chain_normal_sep_probe.py` | Fresh post-iBEC chain and corrected DeviceTree; iBEC rejected the DeviceTree before kernel start. |
| `pre_ibec_fresh_original_dt_probe.py` | Fresh pre-iBEC chain booted the kernel; `seputil` could not find `sep-firmware.img4` in the new ticket-hash Preboot directory. |
| `fresh_sepi_generic_probe.py` | Generic `firmware` upload of `sepi` did not preload it; the same Preboot lookup failed. |
| `fresh_sepi_ibec_path_probe.py` | Host-only iBEC path experiment; its `--boot` branch is disabled. |
| `fresh_sepi_rsep_preload_probe.py` | One-BL recovery redirect with `sepi` sent as `rsepfirmware`; no preload property observed. The redirect passes a recovery property name where the callee expects an on-disk file path. |
| `fresh_sepi_property_branch_probe.py` | Terminal branch discriminator; no positive `sepfw-loaded` branch observed. Inherits the flawed one-BL redirect. |
| `fresh_sepi_property_setter_probe.py` | Terminal setter discriminator; setter not reached. Inherits the flawed one-BL redirect. |
| `fresh_sepi_property_global_probe.py` | Terminal pointer/size discriminator; positive branch not reached. Inherits the flawed one-BL redirect. |
| `fresh_sepi_preload_gate_probe.py` | Host-only gate override idea; `--boot` is disabled because forcing the property without a descriptor is unsafe. |
| `fresh_rsep_carrier_preload_probe.py` | Fresh `rsep` carrier and one-BL redirect still took the Preboot failure path. The redirect's input ABI is wrong; stock `rsep` exports `uStuff`, not `SEPFW`. |
| `fresh_sepi_sepfw_writer_probe.py` | A guarded recovery upload branch calls the real `SEPFW` writer with the parsed `sepi` and its five stack arguments. Fresh-ticket A22 caught a pre-ACK ROM panic header; its nonterminal variant hit Booter's send-failure panic; a one-instruction error-branch variant captured ROM status `0xe5`. The saved-ticket comparison with the same carrier reached IMG4 ACK, then later failed to initialize SEP without alive or `0xfd`. |
| `saved_nonce_tss_compare.py` | Host-only Apple TSS request using the saved ticket's AP/SEP nonce pair. The reissued ticket keeps those nonces, 47 image entries, and certificate chain, while `srvc`, `srvn`, and signature differ. Private ticket and comparison report remain under `.ios2731`. |
| `reissued_saved_nonce_sepfw_probe.py` | The host-verified 19-member set was booted once with the reissued saved-nonce ticket and genuine writer carrier. The live nonces differed from the ticket; Booter timed out before ROM IMG4 ACK, without a decoded ROM panic or alive/`0xfd`. The verified control was restored. Different live state across boots prevents attributing the outcome to one ticket field. |
| `sepfw_descriptor_mode_probe.py` and `sepfw_descriptor_mode_hook.S` | One saved-ticket boot printed the real iBEC `SEPFW` five-word tuple (`0x6aaaad` byte count, matching the uploaded IMG4) and trapped after the kernel assembled opcode 6 with mode byte `0x00`. The trap was before send, so it cannot locate the separate post-ACK stall. The verified control boot reached userspace afterward. [Run record](../../docs/runs/SEP_24C101_START_SKIP.md#direct-saved-carrier-sepfw-descriptor-and-opcode-6-mode-capture). |
| `chosen_manifest_readback.c` | Approved normal-boot SSH read-only lookup of live `IODeviceTree:/chosen/boot-manifest-hash`. The 48-byte value matched lockdown `BootManifestHash` and SHA-384 of the saved IM4M, so the live property was not zero in this control boot. The exact temporary device file was removed. This does not read SEP's type-2 record. [Run record](../../docs/runs/SEP_24C101_START_SKIP.md#normal-boot-ioregistry-query-limit-and-lockdown-manifest-readback). |

The one-BL scripts are retained to show what was actually tested and why the
negative results do not disprove the stock on-disk `sepi` preload route.
They must not be reused as a candidate fix. The earlier claim that the
one-BL redirect failed because `X27` was unset was wrong: the callee sets
`X27` itself at exact iBEC raw `0xcbab0`. The actual static ABI error is
passing a recovery property name to a file-backed loader. A separate stock
`rsepfirmware` handler publishes a 0x28-byte
`uStuff` descriptor, while iBoot publishes `SEPFW` from separate globals and
the kernel looks up both names separately. Aliasing the two would also cross
distinct allocation lifetimes and signed FourCC digests.

## Kernel mailbox and timer lineage

| Source under `sep-live-boundary-24C101/` | Recorded result or limitation |
| --- | --- |
| `build_manager_rx_telemetry.py` | Serial logger panicked in interrupt-disabled context before the IMG4 ACK. |
| `post-ack-probe/build.py` | A24 first-read return trap; no trap after ACK before `seputil` panic. |
| `timeout-mmio-probe/build.py` | A25 guarded timer snapshot; host-preflighted, not booted. |
| `timeout-mmio-probe/v2/build.py` | A25v2 all-guard-path terminal snapshot; device-tested. Valid V4, no pending outbox bits and zero read-lock word at the ten-second hook. |
| `timeout-mmio-probe/v2/package.py` | Packages A25v2 into an isolated 19-member IMG4 set from private inputs; device boot recorded in the run note. |
| `rom-handoff-register-probe/build.py` | A27 reuses A25v2's terminal timer guard and reads the ROM handoff MMIO `+0x44/+0x4c` through its verified V4 map. Device test found both zero ten seconds after ACK; one snapshot cannot prove the ROM PC. |
| `rom-handoff-register-probe/boot.py` | Checks exact target pwnDFU identity, both manifests, kernel hash, and pinned Serialis session. It clones the diagnostic into the active host `Ramdisk` path for `fw boot` and restores the verified host control directory in `finally`; the later device control boot is separate. |
| `rom-early-wait-register-probe/build.py` | A28 retains A27's V4 class guard and terminal trap and maps the candidate AP `0x3d2bc000` page. Device test bus-errored on its first `+0x4` read, so neither wait predicate was measured. Do not reuse this alias without new access evidence. |
| `rom-early-wait-register-probe/boot.py` | Exact-target and 19-member manifest guarded one-shot A28 runner; preserved the host control set and recorded the Serialis start offset. It did not perform the later device control boot. |

`cave_probe.py` is an earlier host-only exploratory helper. No device claim is
attached to it.

The A25v2 snapshot is one instant. It weakens a persistent AP outbox backlog
or lock hold as the explanation for the missing message, but does not prove
that SEPOS never executed or identify why it did not answer.

## Direct SSHRD `sepi` experiment

[`sshrd-direct-sepi/`](sshrd-direct-sepi/README.md) holds the guarded host
preparation and one-shot run for loading a live-nonce `sepi` through the
signed `seputil --load` program in the 24C101 restore ramdisk. It was
device-tested: the remote shell reached the load line, then the restore
kernel reported a `SEP ROM boot panic` before alive or `0xfd`. The original normal-boot
silence remains a separate, unproved cause. The unchanged SEP-less
control boot was restored afterward.
The tracked panic decoder now identifies ROM status `0xe5` and a Cebu B1
platform/config gate. The branch-level evidence, corrected restore-kernel
call targets, and limits are in that directory's research note.

## Normal-root fresh `sepi` experiment

[`normal-ram-sepi/`](normal-ram-sepi/README.md) tracks two fresh-ticket
normal-root manual loads through stock `seputil` selector 6. The first
confirmed the skip-auto-load DeviceTree branch and caught raw
`0x00ff00ff` with the A22 terminal receive trap. The second omitted the
secondary ramdisk and reversed A22/A23; it produced a full SEP ROM panic
that decodes to the same `0xe5` and ROM stack as the restore SSHRD run.
The exact W23 platform/config subcheck and the cause of the earlier
saved-ticket automatic boot's missing alive/`0xfd` remain unproved.
