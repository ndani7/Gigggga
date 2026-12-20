# Gecko profile diagnostic codes

Profile failures now log a stable bracket tag next to the original message.
The summary line (`[profile] …: FAILED [GE-…]`) contains the unique codes for
every primary and rollback error. The UI status shows the same summary.
The code is diagnostic: it never replaces the detailed message.

| Code | Meaning / where to look |
|---|---|
| `GE-TCC-001` | TCC capture failed: tccd snapshot unavailable, bad/empty image, quick-check failed, or capture transaction failed. Check the preceding `tcc: tccd snapshot ...` line. |
| `GE-TCC-002` | Captured `tcc.json` was not written, is missing/corrupt, or has invalid/duplicate rows. |
| `GE-TCC-003` | Destructive TCC reset/delete failed (`rc_tcc_exec_sql` returned a SQLite or session error). |
| `GE-TCC-004` | TCC rows were still visible after reset/identity activation. |
| `GE-TCC-005` | TCC restore was incomplete or its SQL/VFS restore path failed. |
| `GE-TCC-006` | TCC state changed after restore/identity activation (exact verification failed). |
| `GE-FP-001` | Install-fingerprint fresh timestamps could not all be stamped during reset. Optional MCM metadata timestamps are non-binding. |
| `GE-FP-002` | Install-fingerprint timestamps could not be replayed during restore. Optional MCM metadata timestamps are non-binding. |
| `GE-FP-003` | Capture/archive of install fingerprint or `iTunesMetadata.plist` failed. |
| `GE-KC-001` | Keychain DB/WAL/SHM could not be made accessible through VFS. |
| `GE-KC-002` | Keychain capture failed or captured zero credential rows. Confirm the target is logged in before saving. |
| `GE-KC-003` | Keychain archive was not written or `keychain.json` is missing/corrupt. |
| `GE-KC-004` | Keychain schema could not be fingerprinted or synchronization-state capture failed. |
| `GE-KC-005` | Keychain sweep failed and was rolled back. |
| `GE-KC-006` | Keychain restore did not preserve the exact archived rows. |
| `GE-KC-007` | Keychain service was unavailable after restore. |
| `GE-APN-001` | APN token capture/archive failed. |
| `GE-APN-002` | APN token sweep failed. |
| `GE-APN-003` | APN token restore UUID readback did not verify. |
| `GE-CNT-001` | Target container capture/discovery was incomplete or no container was found. |
| `GE-CNT-002` | Target container reset left/recreated payload. |
| `GE-CNT-003` | Target container restore write failed or was incomplete. |
| `GE-SYS-001` | Shared system-state capture failed or archive is unreadable/incomplete. |
| `GE-SYS-002` | Shared system-state deletion failed. |
| `GE-SYS-003` | Shared system state remained/reappeared after reset or identity activation. Daemon churn from cookied/usernoted/etc. is explicitly classified and ignored. |
| `GE-SYS-004` | Shared system-state restore failed or was incomplete. |
| `GE-CKY-001` | Safari/cookie capture failed or `cookies.json` was not archived/malformed. |
| `GE-CKY-002` | Cookie deletion failed. |
| `GE-CKY-003` | Cookie state reappeared/changed after reset or identity activation. |
| `GE-CKY-004` | Cookie restore failed or archive is corrupt/unreadable. |
| `GE-TGT-001` | Target app relaunched during capture/reset/restore. Stay on Gecko while the operation runs. |
| `GE-TGT-002` | Target app would not stay terminated. Close it or reboot and retry. |
| `GE-MG-001` | MobileGestalt spoof/restore write or runtime cache invalidation failed. |
| `GE-IDFV-001` | IDFV/IDFA archive, rotation or restore failed. |
| `GE-ID-001` | Stored identity/scope archive is invalid, empty, or could not be reopened/applied. |
| `GE-SCOPE-001` | Installed app/signed scope changed or cannot be enumerated; save a fresh profile for the currently installed app version. |
| `GE-SCOPE-002` | Keychain access groups could not be resolved. |
| `GE-LD-001` | Launchd identity reload is quarantined/requires a reboot, or a protected daemon could not be invalidated. Reboot before retrying. |
| `GE-RB-001` | Automatic rollback failed or could not be verified. Keep the recovery archive path from the log. |
| `GE-FS-001` | Profile directory creation or storage preflight failed (check free space). |
| `GE-MAN-001` | Archive manifest could not be created or written. |
| `GE-PROFILE-999` | Uncategorised error; the full raw message is still printed. |

## What the latest exported log means

The `Gecko-logs-20261220-135559.log` run is **Gecko r7**, on iPhone 11
(iPhone12,1) / iOS 18.1. The engine chain and capture succeeded. Three
independent post-capture verification errors caused rollback:

1. `GE-TCC-003`: the primary TCC reset tried to delete from a nonexistent
   `clientversions` table, so `sqlite3_exec` returned `rc=1` after the access
   rows had already been deleted. The build here deletes only `access` in the
   tccd primary path.
2. `GE-FP-001` / `GE-FP-002`: twelve (then six) MCM-owned metadata-plist
   timestamps cannot be changed with `setattrlist` from the app. These are
   optional fingerprint cosmetics and no longer count as fatal failures.
3. `GE-SYS-003`: seven cache entries recreated in system-owned Safari/WebKit
   containers after the restart batch were counted as residual target state.
   They are now logged as `cookied` churn and ignored; the explicit reset pass
   already verified those containers empty before the daemon restart.

## What the 14:14:23 exported log means (Gecko r8)

This run confirmed the r8 fixes: Home launch brought up Kernel, Sandbox and
VFS; capture verified; TCC DELETE returned `PASS` with 4 rows archived;
fingerprint rotation reported `71` stamped and `0` failed; and the final
system reset check passed with daemon churn ignored. The only failure was
`GE-TCC-004`, and it was a false negative in the final verification:

- Immediately after the reset batch, `tccd` had been replaced by a freshly
  spawned process (pid 553). The final snapshot tried to attach RemoteCall to
  that new process while its threads were still settling, failed with
  status `-4` (session init failed), and quarantined the exception port.
- The VFS fallback then received EPERM for the protected TCC path. Since the
  actual DELETE had already returned rc 0 before the restart, the TCC rows
  were already removed: the error string “TCC state reappeared” was
  misleading.

The fix proves TCC emptiness immediately after the successful DELETE on the
settled original tccd, records that proof, and deliberately skips the unsafe
post-restart RemoteCall verification. A real non-empty post-delete snapshot
still fails with `GE-TCC-004`.

The respring at the end was requested after the verified rollback so the
phone could return to the restored original state; it was not a kernel panic.
