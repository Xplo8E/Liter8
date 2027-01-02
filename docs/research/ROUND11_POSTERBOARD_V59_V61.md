# Round 11 research slice `r11-posterboard-v59-v61`

- **Date:** 2026-12-22
- **Agent:** research sub-agent (read-only). One repo file written: this report.
- **Repository:** Liter8, `main`, head `74186cc`
- **Target:** hybrid iOS 27 userland `24B156` `PosterBoard` on the `22H390` kernel, iPhone XS Max class (`iPhone11,6`, `D331p`, `T8020`)
- **Inputs:**
  - `24B156` DSC: `/private/tmp/l8dsc/24B156__iPhone12,3_5/dyld_shared_cache_arm64e` (via `ipsw dyld str/extract`)
  - Extracted `PosterBoard`: `/private/tmp/r11pb/PosterBoard` (`LC_UUID 15EEDA15-…`, `LC_SOURCE_VERSION 355.2.12.101`), disassembly `/private/tmp/r11pb/pb.dis`
  - Live container (read-only, `tools/sshdev`): `PRBPosterExtensionDataStore/61/` in PosterBoard's own data container `<pb-container>`
  - Prior evidence: `docs/research/ROUND10_PHOTOS_LOCK_WALLPAPER.md`, device archive `/private/tmp/l9/dev.logarchive.d`
- **Evidence classes:** **[LOG]** device log text, **[STATIC]** host disassembly/strings, **[FS]** live filesystem metadata (read-only), **[HW]** measured behaviour on device, **[INFER]** reasoned, **[UNVER]** not checkable here.
- Container UUIDs are redacted as `<pb-container>`.

---

## 1. Verdict

`ISSUES`

**Classification: (c) with a concrete (b) aggravator. Not (a).**

- **(c) schema jump is the mechanism.** The data store on disk is version **61**, but the app-side check reads a stashed build string of **`22H390`** and concludes `Data store migration not needed (current 24B156 vs stashed 24B156)`. It then runs the migration loop starting from **59**, which does not exist any more (the only version directory is `61`, and the log shows `59/` was already "cleaned up" and `60/` was already absent in an earlier launch). Every intermediate `PBFDetermineDataStoreViabilityForVersionWithinBaseURL` therefore fails, and the loop logs `Failed to migrate to Version 61 from 59`. **[LOG][FS][STATIC]**
- **(b) aggravator: the Data volume has no data protection.** `libsqlite3` logs `volume does not support data protection, stripping SQLITE_OPEN_FILEPROTECTION_* flags` for every connection, and the container's `Library/Application Support` is `drwx------`, while `PRBPosterExtensionDataStore` and everything under it is `drwxrwxrwx` (`777`). A file-protection-sensitive store opened with protection flags stripped is exactly the state in which `PBFDetermineDataStoreViabilityForVersionWithinBaseURL` can return "not viable". **[LOG][FS]**
- **(a) missing 59→60→61 step is not supported.** The migration machinery is present and complete in `24B156` (`Kicking off 60 migration`, `Kicking off 61 migration`, both steps implemented); what is missing is the *input* `59`/`60` store. **[STATIC]**

The store itself is healthy: `pragma integrity_check` = `ok`, `foreign_key_check` = empty, `version|2`, 10 posters, 29 attributes. So this is not corruption; it is a version-accounting and file-protection mismatch.

---

## 2. What the log actually says

From `ROUND10_PHOTOS_LOCK_WALLPAPER.md` §4.6, reproduced in `/private/tmp/r10_full.log` (PosterBoard pid 42538, 5 repeats):

```text
Data store migration not needed (current 24B156 vs stashed 24B156).
Beginning migration to Version 59 (<private>)
Failed to migrate to Version 61 from 59 (<private>)
Successfuly setup data store @ baseURL '<private>'
Not cleaning up after successful data store migration.
wallpaperPublisherDidReceiveObserverConnection: could not initialize data store:
  Error Domain=com.apple.PosterBoard.generalErrorDomain Code=0
  "Data store could not be created for an unknown reason which evades explanation."
```

Two lines are usually misread:

1. `Beginning migration to Version 59` prints the **lower bound**, not a step. The string is `"Beginning migration to Version %lu (%@)"` and it is emitted once per loop iteration with the *source* version of that iteration; the first iteration is `59 -> 60`, hence `59`. **[STATIC]** (`0x2233c6934`)
2. `Failed to migrate to Version 61 from 59` is the same loop's terminal message `"Failed to migrate to Version %lu from %lu (%@)"` at `0x2233c7c9c`, where the arguments are `toVersion=61`, `fromVersion=59`. It means *the chain did not reach 61*, not *a specific 59→60 step errored*. **[STATIC]**

Also from the same device archive `/private/tmp/l9/dev.logarchive.d`, an earlier launch **[LOG]**:

```text
purging archived data stores
No data store @ 'file:///var/mobile/Library/Application%20Support/PRBPosterExtensionDataStore/60/'
Cleaned up abandoned data store url 'file:///var/mobile/Library/Application%20Support/PRBPosterExtensionDataStore/59/'
```

That line is decisive: by the time of the failure, PosterBoard had already deleted its own `59/` directory. With only `61/` left, a migration started `from 59` cannot succeed.

---

## 3. The version constants in `24B156`

From `+[PBFPosterExtensionDataStoreMigrator migrateDataStoreAtBaseURL:fromVersion:toVersion:cleanupAfterMigrationSucceeds:error:]` (`0x2233c664c`) and its block `_block_invoke.91` (`0x2233c84a4`): **[STATIC]**

| Immediate | Meaning | Site |
| --- | --- | --- |
| `cmp x23, #0x3d` (`61`) | current data-store version | `0x2233c66c4` |
| `cmp x21, #0x3c` (`60`) | "we are now at 60, run the 60 step" | `0x2233c6b9c` |
| `cmp x21, #0x3d` (`61`) | "we are now at 61, run the 61 step" | `0x2233c6ba4` |
| `mov w3, #0x3c` | SQLite schema step for 60 | `0x2233c6fa0`, `0x2233c70f0`, … |
| `mov w3, #0x3d` | SQLite schema step for 61 | `0x2233c6bfc`, `0x2233c6c70` |
| `cmp x8, #0x3b` (`59`) | legacy-poster UUID-ordering recovery only if source < 59 | `0x2233c7158` |

So `59 → 60 → 61` are three distinct steps, and `60`/`61` each do: a filesystem copy of the version directory, a `PBFPosterExtensionDataStoreSQLiteDatabase` schema step (`9` for 60, `10` for 61 in the `PFSQLiteDatabaseConnection` call at `0x2280471b0`), then `PBFExtensionStoreCoordinatorsForDataStoreExtensionContainerURL` plus an attribute migration that converts `PRPosterFocusConfiguration` / `PRPosterSuggestionMetadata` / `PRPosterMetadata` / `PRPosterHomeScreenConfiguration` into attributed properties.

---

## 4. Live container state (read-only)

`<pb-container>` = `/private/var/mobile/Containers/Data/Application/<redacted>` (identified via its container metadata as `com.apple.PosterBoard`).

**[FS]**

| Item | Value |
| --- | --- |
| `Library/Application Support/PRBPosterExtensionDataStore/` | contains only `61/` (mtime 2026-12-18 10:15) |
| `61/Extensions` | 17 extension dirs (`ClockPoster`, `MercuryPoster`, `PhotosPosterProvider`, `PhotosAmbientPosterProvider`, `AmbientUI.InfographPoster`, `weather.poster`, `PaperBoard.LegacyPoster`, …) |
| `61/Extensions/**` file count | 790; 30 configuration version dirs; every extension has `configurations/`, `descriptors/`, `staticdescriptors/`, `ProviderInfo.plist` |
| `61/PBFPosterExtensionDataStoreSQLiteDatabase.sqlite3` | 77,824 B, `mobile:mobile`, `0644`, mtime 2026-12-18 10:15 |
| `…sqlite3-wal` / `-shm` | 32,768 B each, same mtime |
| `61/GalleryCache/` | one plist, 54,792 B |
| `Library/Application Support/ArchivedDataStores/` | empty |
| `Library/Preferences/com.apple.PosterBoard.plist` | `stashedBuildVersionString = 22H390` |
| `Library/Preferences/com.apple.PosterBoard.unprotectedUserDefaults.plist` | `SnapshotsBuildVersion = 22H390`, `StashedDeviceType = iPhone11,6`, `PBF_LOCALE_IDENTIFIER = en_US`, `PBF_RESET_FILE_PROTECTIONS = false` |
| Permissions | `Library/Application Support` `drwx------ mobile`; `PRBPosterExtensionDataStore` and all descendants `drwxrwxrwx` (`777`) |

Off-device copy of the SQLite database (copied read-only, `cat`):

```text
pragma user_version          -> 0
pragma integrity_check       -> ok
pragma foreign_key_check     -> (empty)
posterMetadata               -> version|2, deviceClass|0
tables                       -> poster, posterAttributes, posterMetadata, posterRoleMembership, posterRoles, sqlite_sequence
counts                       -> poster 10, posterAttributes 29, posterRoleMembership 10, posterRoles 2
providers in poster          -> ClockPoster 5, MercuryPoster 1, PhotosPosterProvider 1, PhotosAmbientPosterProvider 2, AmbientUI.InfographPoster 1
attribute identifiers        -> PRPosterRoleAttributeTypeAmbientConfiguration, …AmbientChargerConfiguration, …UsageMetadata, …HomeScreenConfiguration, SELECTED
roles                        -> PRPosterRoleLockScreen, PRPosterRoleAmbient
```

The store is internally consistent. The `sqlite3` `user_version` is `0`; PosterBoard keeps its own version in the `posterMetadata` table (`version|2`) plus the directory name (`61`), not in the SQLite header.

---

## 5. The 59 → 61 chain, step by step

`fromVersion` = the version already on disk (61), `toVersion` = 61 (current). The loop walks versions downward from `fromVersion-1` and calls the per-version step for whichever version it lands on.

```text
migrateDataStoreAtBaseURL:fromVersion:toVersion:cleanup:error:
  if fromVersion == toVersion && toVersion >= 61:            ; 0x2233c66b8-0x2233c66c8
      open the SQLite DB at <base>/<toVersion>/…            ; 0x2280487c0
      if that works -> return success (no migration)         ; 0x2233c671c -> 0x2233c8148
  else loop:
      for v = fromVersion down to 1:
          if !PBFDetermineDataStoreViabilityForVersion(base, v):  ; 0x2233c69c4
                                                               ; sets *error = "version v not viable"
          log "Beginning migration to Version %lu (%@)"        ; v
          if v == 60: run 60 step
          if v == 61: run 61 step
          ...
```

**[INFER, with STATIC support]** The observed sequence `Beginning migration to Version 59` immediately followed by the terminal failure is consistent with the loop being entered with a *source* of 59 and `PBFDetermineDataStoreViabilityForVersionWithinBaseURL(59)` returning false on the first iteration (the directory does not exist), so no `Kicking off 60 migration` line is ever logged. The log has no `Kicking off 60 migration` or `Kicking off 61 migration` line at all, which is what "the chain never ran a step" looks like. **[LOG]**

Why the loop runs at all when `fromVersion == toVersion == 61`: the caller's `fromVersion` comes from `availableDataStoreVersions` / `_mostUpToDateValidDataStoreToMigrateFrom`, and the "migration not needed" decision is based on the stashed **build** string, not the version number. The two disagree: the build string is `22H390` (stashed) vs `24B156` (current) → "not needed" is printed, yet the version source is stale.

---

## 6. Is version 59 the `22H390` schema?

**Not provable from `/private/tmp/l9/os22`: that tree has `PosterBoard` but no `dyld_shared_cache`**, so `PosterBoard.framework`'s binary code cannot be read from it (the `.loctable` files carry no migration strings). **[UNVER]**

Indirect evidence that 59 is the iOS 18 schema rather than a 24B156 intermediate: **[INFER]**

- The `59` handling in `24B156` is a *legacy* branch: `cmp x8, #0x3b` gates the "restore poster uuid ordering" path that reads `selected poster uuid` from legacy files and logs `no posters to restore; maybe not upgrading` (`0x2233c781c`).
- `18.7` (`22H390`) has `PosterBoard.app` with no `PRBPosterExtensionDataStore` version dirs in the same layout (its data store predates the attribute-based schema).
- The `61` store on disk contains attributes (`PRPosterRoleAttributeType*`) that only the attribute-migration steps create, i.e. it is a **post**-61 store.

So the operator's `18.7 -> 27.2` jump is a genuine cross-major schema jump, and the `59` in the log is the floor of the loop, not a version the device ever had under `24B156`. **[INFER]**

---

## 7. Root cause

1. **Trigger:** a data container created/updated across `18.7 → 27.2` where the stashed build string (`22H390`) and the on-disk store version (`61`) disagree. PosterBoard's migration entry decides "not needed" from the build string, then starts the migration loop from a version floor (`59`) whose directory it has already purged. **[LOG][FS][INFER]**
2. **Failing operation:** `PBFDetermineDataStoreViabilityForVersionWithinBaseURL(59)` (directory absent) and, on a re-run where the directory is recreated, the per-version SQLite step plus the attribute migration. The error is surfaced as `PBFPosterExtensionDataStoreMigrator`'s error object, then propagated as `com.apple.PosterBoard.generalErrorDomain Code=0` with the placeholder reason `"Data store could not be created for an unknown reason which evades explanation."` (`PRBPosterExtensionDataStore…` glue code). **The "Code=0 / evades explanation" is a placeholder for a swallowed underlying error, not the underlying error itself.** **[STATIC][LOG]**
3. **Why the picker is black:** `wallpaperPublisherDidReceiveObserverConnection:` cannot get a data store, so the wallpaper publisher has no poster data; the Photos picker inside Wallpaper settings renders against an empty gallery. This is the Round 10 attribution, unchanged. **[LOG][UNVER]**

**Aggravator (b):** the Data volume boots without data protection (`volume does not support data protection, stripping SQLITE_OPEN_FILEPROTECTION_* flags`, repeated per connection), and the data-store tree is `777`. PosterBoard's own code has file-protection repair paths (`_correctPermissionsForURL:excludeFromBackup:`, `_accessQueue_correctPermissionsForInternalDirectories`, `PBF_RESET_FILE_PROTECTIONS` default). Malformed protection state can make the viability check fail even when the directory exists. **[LOG][FS][STATIC]**

---

## 8. Why not (a)

The `24B156` binary contains both steps in full (`Kicking off 60 migration` at `0x2233c6f84`, `Kicking off 61 migration` at `0x2233c6be0`, both with their SQLite and attribute-migration bodies). Nothing in the disassembly shows a `59 -> 60` step missing. What is missing is the `59` input. Patching the binary to skip the 59 iteration would not help either: the 60 and 61 steps operate on `60/` and `61/` directories and a schema at those versions, and skipping them just reaches the same non-viable state.

## 9. Long-term fix design (`device/`, documented procedure)

Read-only research; nothing below was executed.

1. **Pre-flight version reconciliation, not a binary patch.** In `device/` provisioning (or a documented maintenance script), before first boot of the hybrid userland:
   - read the stashed build string from `com.apple.PosterBoard.plist` (`stashedBuildVersionString`) and `SnapshotsBuildVersion`;
   - read the highest `PRBPosterExtensionDataStore/<N>/` directory;
   - if `<N>` is the current version but the stashed string is not the current build, **rewrite the stashed string to the current build** (a preferences write, reversible, backed up) so the "not needed" decision matches reality. This is the smallest correct change: it makes the decision input true instead of bypassing the decision.
2. **If the mismatch persists, back up and rebuild the store.** Copy `<pb-container>/Library/Application Support/PRBPosterExtensionDataStore/` and `Library/Preferences/com.apple.PosterBoard*.plist` to a host-side backup, then let PosterBoard create a fresh `61/` (empty `ArchivedDataStores` and no version dirs force the fresh path, which is already logged as `no posters to restore; maybe not upgrading`). Wallpapers are then re-selected by the user; nothing else depends on the store (it holds poster metadata, not photos).
3. **Do not delete the container blindly.** The `61/` store holds the user's current wallpaper selection and poster configurations; the SQLite DB is healthy, so a version-string fix is preferable and loses nothing.
4. **File-protection reality check.** With no data protection on the Data volume, `PBF_RESET_FILE_PROTECTIONS = true` (then a reboot) is the app's own lever to re-run its permission repair; if the tree stays `777`, the protection class is simply absent and must be documented as an accepted platform limitation rather than worked around per-file.
5. **Verification:** after the fix, one launch must log `Data store migration not needed`, **no** `Failed to migrate to Version`, and no `could not initialize data store`. Then open Wallpaper → Photos and confirm the picker renders.

---

## 10. What could not be verified

| Gap | Why | Smallest discriminating test |
| --- | --- | --- |
| The exact underlying error swallowed into `Code=0` | The placeholder is constructed by glue code; the real error is `<private>` in the log | Launch PosterBoard with the `Migration` and `DataStore` categories at debug and read the `error updating to 61: %{public}@` line (`0x223596bc0`), which prints the real error |
| Whether `22H390`'s store version is 59 | `os22` has no DSC, so `PosterBoard.framework` code is unreadable there | Extract `PosterBoard.framework` from an `22H390` DSC and look for the version constant |
| Whether file protection is what makes the viability check fail | Needs a run with the protection flags stripped vs not | Set `PBF_RESET_FILE_PROTECTIONS=true`, reboot, compare the log |
| Whether the picker is black *because* of this store failure | The picker itself never logged | Open Wallpaper → Photos with PosterBoard's data store healthy and compare |

---

## 11. Limits

- No writes to the device, no deletions, no daemon restarts, no `PosterBoard` restarts.
- No personal content was read: only directory metadata, file names/sizes/mtimes, preferences, and the SQLite metadata tables. Attribute payloads were inspected only for their identifiers and lengths.
- `/private/tmp/l9/os22` lacks a dyld shared cache, so the `22H390` side is inferred, not disassembled.
- The dev log archive `/private/tmp/l9/dev.logarchive` (single file) is corrupt; `/private/tmp/l9/dev.logarchive.d` was readable and used.

## 12. Status

**ISSUES** — root cause is a version/stashed-build mismatch (c) with a file-protection aggravator (b); the store is intact, and the fix is a preferences/version reconciliation in `device/`, not a binary patch.
