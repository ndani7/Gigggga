# gecko remote API — HTTP endpoint reference

Base URL: `http://<phone-ip>:8765`
Auth: every route except `/health` requires the header `X-Gecko-Token: <token>` (configured in `RemoteAPIServer.token`).
All responses JSON unless noted. File routes return raw bytes.

---

## Liveness

### `GET /health`
No token. → `{"ok":true,"who":"gecko-remote","uptime_s":<int>}`

---

## State

### `GET /status`
→
```json
{
  "ready": <bool>,            // DarkSword primitive armed
  "kernel_base": "0x..." ,    // null if not ready
  "kernel_slide": "0x...",    // null if not ready
  "op_count": <int>,          // cumulative primitive ops this boot
  "op_budget_guard": 45000,   // informational (R30 removed enforcement)
  "one_tap_running": <bool>,
  "one_tap_runs": <int>,      // completions this app process
  "saved_kernprocoff": "0xaae500" | null,
  "has_kernelcache_file": <bool>,
  "uptime_s": <int>,          // app process
  "system_uptime_s": <int>,   // device
  "ip": "<phone-ip>",
  "port": 8765
}
```

### `GET /logs?after=N`
Incremental app-wide log. `after` = index of last line you have.
→ `{"total":M,"returned":K,"lines":[...]}`

### `GET /capturelog?after=N`
One-tap transcript buffer (partial while running, full after completion; cleared on next run).
Same shape as `/logs`.

---

## Actions (kernel work — respect the crash protocol)

### `POST /action/onetap`
Runs the full one-tap flow: arms DarkSword if needed (see protocol notes), starts camera session, reference surface, IOReg sweep, camring. Auto primitive teardown on completion (R30). 409 if one is already running.
Body: none.

### `POST /action/proclist`
Body: `{"query":"mediaserverd"}` or `{}` for all.
Arms if needed, runs one proclist walk, logs to `/logs`, frees result.
→ `{"accepted":true,"action":"proclist","query":"..."}`

### `POST /action/procctl`
Process Traversal Control (le_next 0x0 vs historical 0x8). Output → `/logs`.

### `POST /action/hostprobe`
Host visibility probe (pure host-API; safe at any op count). Output → `/logs`.

### `POST /action/teardown`
Nuke-style primitive teardown (VFS invalidate, ICMPv6 pivot disarm, handles closed). Result → `/logs`.

---

## Settings

### `POST /settings/prochead`
Seed/clear the allproc head offset (proclist entry override).
Body: `{"value":"0xfffffff00a65fca8"}` (static VA or plain offset; stored as offset, survives slides) or `{"clear":true}`

### `POST /settings/kernprocoff`
Seed/clear the kernproc global offset.
Body: `{"value":"0xaae500"}` or `{"clear":true}`

### `POST /settings/anchor`
Force the plane-walk anchor (R32). With the anchor set to a CamIn service, the anchor-side sweep starts AT it.
Body: `{"value":"0x..."}` or `{"clear":true}` (auto-anchor restored)

### `POST /settings/download`
Kernelcache download + XPF offset resolve (kernproc, allproc attempt, rootvnode, procsize). Saves `gecko.kernprocoff`. Progress/result → `/logs`. Needs network.

### `POST /settings/clear`
Deletes kernelcache files + `gecko.kernprocoff` key.

---

## Dynamic modules (JS via JavaScriptCore)

### `POST /module/run`
Body: `{"src":"<javascript>","arm":true,"teardown":true}` (both default true).
One-shot: arm → evaluate → teardown → console captured.
→ `{"accepted":true,"id":N}`

### `GET /module/status?id=N`
→ `{"running":bool,"result":{"ok":bool,"error":...,"duration_s":int,"ops_after":int,"console":"..."}}` (last 8 kept; omit `id` for all)

**Bridge functions available in modules:**
| Function | Signature | Notes |
|---|---|---|
| `log(s)` / `console.log(...)` | — | emits a console line |
| `kread64(a)` / `kread32` / `kread16` / `kread8` | hexStr→hexStr/int | plain reads |
| `kreadptr(a)` | hexStr→hexStr | PAC-stripping read (object fields) |
| `ksmrptr(a)` | hexStr→hexStr | SMR-decoded read (ipc tables) |
| `kwrite64(a,v)` / `kwrite32` | hexStr,hexStr→bool | |
| `readStr(a,max)` | hexStr,int→string | cstring read |
| `readHex(a,len)` | hexStr,int→hex | ≤4KB |
| `hexdump(a,len)` | hexStr,int→string | ≤512B |
| `writeFile(name,a,len)` | str,hexStr,int→int | dumps kernel mem → Documents, ≤1MB, ≤4KB chunks enforced by caller |
| `kbase()` / `kslide()` / `ready()` / `ops()` | →hexStr/bool/int | |
| `proclist(q)` | str→JSON array | pid/uid/kaddr/name |
| `sleepMs(ms)` | | ≤10s |

**Prelude helpers:** `A(base,off)` = BigInt add; `K(a)` = kread64 as BigInt; `hex(x)`.
**All 64-bit values cross the bridge as hex strings** (JS Number loses precision ≥2^53; use BigInt).
**Rules (crash ledger A–Q):** deref only validated/derived pointers; 4KB-max chunks for writes; one reader at a time; no pointer-chase loops during camera churn; re-derive all heap constants per boot.

---

## Files (Documents dir)

### `GET /files`
→ `{"count":N,"files":[{"name":"...","size":N},...]}`

### `GET /file?name=X&off=N&len=M`
Raw octet-stream download (name is base name, no `/` or `..`; optional range; 4MB cap).

### `POST /files/clear`
Body: `{"prefix":"PS_"}` or `{}` for all. Deletes matching files on device.

---

## Driver (remote_runner.py client)

```bash
cd Gecko
python tools/remote_runner.py <command>
```
Commands: `wait [timeout]` · `status` · `logs [after_n]` · `capture [after_n]` ·
`onetap` · `proclist [query]` · `procctl` · `hostprobe` · `teardown` ·
`download` · `clear` · `seed 0x..` · `unseed` · `prochead 0x..` · `unprochead` ·
`anchor 0x..|clear` · `module <file.js> [--no-arm|--no-teardown] [timeout]` ·
`files` · `pull <prefix>` (→ `captured/`) · `rmfiles [prefix]`

Every command appends to `automated_tests.md`. Module runs capture partial
console on connection loss.

---

## Operational protocol (hard-won, ledger-backed)

- **Arm order**: arm DarkSword with camera OFF; turn camera ON after. (Arming under live camera = panic E.)
- **One reader at a time**: no concurrent kernel-read streams (panic P).
- **Chase once at quiescence**; poll only fixed-address content at speed (panic I/Q).
- **Per-boot constants**: re-derive SVC/our_proc/our_task every boot (panic J).
- **4KB write chunks**; ~8 bytes/op read cost; >1MB single JS dumps = panic C/D.
- **Crash type**: report "unconfirmed" unless operator confirms or uptime proves.

## VFS (hybrid: native reads after sbx escape, kernel vfs fallback — same chain as Nuke)

All token-protected. The sandbox is NOT honored from entitlements alone (fakesigned) — full access requires the proven app-action chain:

### `POST /vfs/open`
Runs the Nuke/profile path: DarkSword arm → `sbx_escape` (patch sandbox ext set to `com.apple.app-sandbox.read-write` on `/`) → `vfs_init` (kernel name-cache VFS). Async; poll:
### `GET /vfs/state` → `{"ds":bool,"sbx":bool,"vfs":bool,"lease":bool,"environment":bool}`
### `POST /vfs/close` — `teardownAppAction` (restores inodes, releases extensions, disarms primitive)
### `POST /vfs/access?path=&writable=1` — `vfs_make_accessible` for installd-owned paths (needs vfs ready)

### `GET /vfs/whoami` — bundle/data container paths of this app
### `GET /vfs/stat?path=` — stat (works everywhere, even before open)
### `GET /vfs/list?path=&cap=` — readdir: native first, kernel `vfs_listdir` fallback (`source` says which)
### `GET /vfs/read?path=&off=&len=` — raw bytes; native first, kernel `vfs_read` fallback (4MB cap)
### `GET /vfs/readstr?path=&max=` — UTF-8 text (native only; use /vfs/read for foreign)
### `GET /vfs/plist?path=` — parse plist → JSON; kernel-vfs fallback for sandbox-foreign files
### `GET /vfs/find?path=&name=&depth=&max=&budget=` — bounded recursive search, hybrid readdir

### `POST /vfs/mv?from=&to=` — in-place rename (native, post-escape; atomic same-volume)
### `POST /vfs/write?path=` — body bytes written verbatim to path (native, post-escape)
### `POST /vfs/kill?pid=` — SIGKILL (same-uid processes only; used to kick containermanagerd into rescan)
### `POST /vfs/launchdkill` — body `{"targets":[{"pid":N,"kaddr":"0x..","name":"daemon"}]}` (≤16)
The Nuke's privileged kill: one launchd RemoteCall session per boot; launchd SIGKILLs its own
protected daemons (identity verified against the kernel proc address at call time). Requires
armed primitive (`/vfs/open`) and an unused launchd session (quarantined after first use).

## Keychain (read explorer + guarded raw SQL; needs POST /vfs/open for the kernel-vfs fallback)

The live `keychain-2.db` (+WAL+SHM) is opened read-only through the same VFS slot reservation
ProfileEngine uses, so fresh rows still living in the WAL are visible. Item payloads stay
encrypted — class keys never leave the SEP; the explorer decodes structure, not secrets.

- `GET /keychain/status` — db/wal/shm sizes, row counts per table (genp/inet/cert/keys), quick_check
- `GET /keychain/schema` — sqlite_master dump (tables + CREATE statements)
- `GET /keychain/query?table=genp&where=agrp LIKE '%reddit%'&limit=100&offset=0` — rows as JSON (blobs → {len,b64,truncated})
- `GET /keychain/row?table=genp&rowid=N` — full row; every blob auto-decoded (plist → JSON, else ascii/hex)
- `GET /keychain/blob?table=genp&rowid=N&col=v_Data` — raw blob bytes (octet-stream)
- `GET /keychain/decode?hex=<hex>` — decode any pasted blob (plist/ascii/hex + truncation)
- `GET /keychain/keybag?file=system.kb` — TLV walk of the keybag (u16/u32 framings, tags, 16-byte records as UUIDs). Structure only — wrapped keys are inert without the SEP.
- `POST /keychain/sql` — body `{"sql":"...","rw":false}` — escape hatch. Read-only open by default; `rw:true` re-prepares VFS for write. Rows capped at 1000; `changes` reported for writes.

### `POST /vfs/write?path=&append=1` — append mode for chunked uploads (body appended; file created if absent).
Request receive cap raised to 64MB (was 1MB). Used for pushing `Documents/kernelcache` on new devices
where libgrabkernel2 fails (OTA assets are `.aea`-encrypted; the dylib only reads plain zips).

### `POST /settings/download` with body `{"url":"http://<workstation>:<port>/<file>"}`
Version-independent bootstrap (`dlkerncache_url`): pulls a RAW kernelcache artifact
(decompressed MH_FILESET image or IM4P) straight to `Documents/kernelcache` and runs
the on-device XPF offset resolve. Use this whenever the no-body legacy path fails —
modern builds' OTAs are `.aea`-encrypted and libgrabkernel2 only reads plain zips.
Workstation helper: `python tools/provision_kernelcache.py --host <ip> --device iPhone14,7 --build 22H20`
(appledb lookup → fullrestore range-extract or AEA-decrypt via blacktop/ipsw → serves + triggers).

### /settings/download (no body) — now tiered, version-independent:
1. cached `Documents/kernelcache` → XPF resolve (offline)
2. appledb fullrestore (.ipsw plain zip) for the RUNNING device+build, fetched via the
   dylib's zip-capable path — avoids the .aea OTA dead end entirely
3. legacy OTA grab (works on old builds; modern .aea fails with the zip error —
   expected and only reached if tier 2 found no fullrestore)
`{"url":...}` body still forces the direct-artifact fetch. One-time workstation
helper for OTA-only builds: tools/provision_kernelcache.py.

### `POST /action/nuke` — body `{"app":"<target label>", "attest":false}`
Runs the exact UI nuke pipeline through ContentView's lease path (notification bridge).
`attest:true` = the App Attest variant. Progress → /logs; phase timings →
`GET /file?name=gecko_nuke_reboot_trace.txt`. One launchd session per boot still applies.

### `GET /action/nuke/status` — structured nuke verdict
Parses `gecko_nuke_reboot_trace.txt` and returns:
- `state`: `"idle"` | `"running"` | `"completed"`
- `verdict`: `"SUCCESS"` | `"SUCCESS_WITH_ERRORS"` | `"FAILED"` (completed only)
- `sysOK`, `errors`: boolean + count
- `metrics`: app, keychain_deleted, containers_matched, containers_rotated, idfv, gestalt_runtime, tcc_deleted, tcc_ok, teardown_clean, duration_s, error_details[]
- `current_phase`: last BEGIN phase name (running only)

### `POST /action/respring` — GPU overload respring (no primitive needed)
Loads the WebKit compositing-bomb HTML (same as the UI's respring button) into a
full-screen WKWebView. The extreme CSS transforms crash backboardd's GPU pipeline,
forcing iOS to restart SpringBoard. Works regardless of launchd session state —
no kernel primitive, no RemoteCall, no sandbox escape. ~5-10s.
