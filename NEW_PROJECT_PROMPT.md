# zapret-advisor v2 — C# Rewrite Project Brief

## What this app is

A Windows desktop tool that:
1. **Monitors network flows** per process (ETW + IP Helper API — no tshark, no external capture tools)
2. **Analyzes** captured metrics against a set of diagnostic rules
3. **Suggests config changes** for winws2 (a DPI-bypass tool running in LUA mode v0.9.5)
4. **Manages the winws2 process** — start/stop/restart with a config file
5. **Logs sessions** to SQLite (session outcome, suggestions applied, metric deltas)
6. **Generates a diagnostic prompt** button — assembles current flows + config into a text the user can paste into any AI chat

No Claude API integration in this version. The AI button just copies text to clipboard.

---

## Technology stack

- **Language:** C# 12 / .NET 8
- **GUI:** WPF (Windows Presentation Foundation)
- **Build:** `dotnet publish -r win-x64 --self-contained -p:PublishSingleFile=true`
  Output: single `zapret-advisor.exe`, ~25MB, no installer, no .NET runtime required on target machine
- **Database:** SQLite via `Microsoft.Data.Sqlite`
- **Network monitoring:** ETW (Event Tracing for Windows) + IP Helper API (P/Invoke)
- **No external processes** for monitoring (no tshark, no wsh, no powershell calls)

---

## Network monitoring — implementation

### Primary: IP Helper API (always-on, zero privileges beyond Admin)

P/Invoke `GetExtendedTcpTable` and `GetExtendedUdpTable` with `TCP_TABLE_OWNER_PID_ALL` /
`UDP_TABLE_OWNER_PID` flags. Poll every 1-2 seconds. Gives:
- All active TCP/UDP endpoints
- Remote IP + port
- Local port
- Owning PID → resolve to process name via `Process.GetProcessById`
- TCP state (ESTABLISHED, TIME_WAIT, etc.)

Derive per-flow metrics by diffing consecutive snapshots:
- `retransmit_rate` — from `dwRetransmitCount` (TCP_ROW_OWNER_PID_ALL extended)
- `rst_pct` — connections that moved to TIME_WAIT/CLOSED unexpectedly
- `udp_loss_rate` — no built-in counter; use ETW for this

### Secondary: ETW for UDP loss and fine-grained packet events

Subscribe to `Microsoft-Windows-NDIS-PacketCapture` or `Microsoft-Windows-Kernel-Network` provider.
Use `Microsoft.Diagnostics.Tracing.TraceEvent` NuGet package (Microsoft.Diagnostics.Tracing.Runtime).

ETW events of interest:
- `KNetEvt_RecvMsg` / `KNetEvt_SendMsg` — UDP send/receive per socket
- Dropped packet events from NDIS

Combine with IP Helper table data to build `FlowMetrics` per (process, ip, port, proto).

### FlowMetrics model (C# record)

```csharp
public record FlowMetrics(
    string Profile,        // "discord" | "r6s" | "steam" | "unknown"
    string Proto,          // "tcp" | "udp"
    string PortPattern,    // "relay(19323)" | "dynamic(1024-65535)" | "443"
    int    Port,
    float  UdpLossPct,     // 0-100
    float  RstPct,         // 0-100
    float  RetxPct,        // 0-100
    string Process,
    int    FlowCount
);
```

---

## winws2 process management

- Start: `Process.Start(winws2Path, $"@{configPath}")` with `cwd = Path.GetDirectoryName(winws2Path)`
- WinDivert.dll, WinDivert64.sys, cygwin1.dll must be **in the same directory as winws2.exe**
- Stream stdout → log panel (async readline loop)
- Detect unexpected exit via `process.Exited` event → show exit code in UI
- UAC: embed manifest with `requestedExecutionLevel level="requireAdministrator"` — Windows prompts at launch

**Exit codes that mean config error (show prominent warning):**
- Code 1 — invalid parameter (forbidden param used)
- Code 87 — ERROR_INVALID_PARAMETER (same cause)

---

## winws .conf format (LUA mode v0.9.5)

Blocks are separated by `--new`. Each block:

```
--filter-udp=<ports>          # OR --filter-tcp=<ports>  — never both in same block
--payload=<type>              # optional
--out-range=<spec>            # e.g. -n5, a, -d10
--in-range=<spec>             # optional
--lua-desync=<function>       # see below
--new
```

### Valid `--lua-desync` functions
- `fake:blob=<blobname>` — send fake packet with payload from blob file
- `multisplit` — split outgoing stream
- `hostfakesplit:host=<hostname>` — fake split with host substitution

### Valid `--out-range` / `--in-range` prefixes
`n` (packet#), `d` (data packet#), `s` (seq), `p` (pos), `a` (always), `x` (never)
Example: `--out-range=-n5` = first 5 outgoing packets

### Valid `--payload` types
`stun`, `discord_ip_discovery`, `quic_initial`, `wireguard_initiation`,
`http_req`, `tls_client_hello`, `dtls_client_hello`, `dns_query`, `bt_handshake`

### FORBIDDEN params — cause exit code 1 or 87, NEVER emit these
```
--dpi-desync            --dpi-desync-repeats      --desync-ttl
--ipset-ip              --dpi-desync-autottl      --dpi-desync-fake-sniext
--dpi-desync-seqovl
```
Forbidden `--lua-desync` functions: `disorder`, `split`, `ipfrag`

### Block ordering rules (enforce when writing)
1. Specific port blocks BEFORE broad blocks (sort by port span ascending)
2. `--payload` filtered blocks BEFORE same-port blocks without `--payload`
3. TCP hostlist blocks BEFORE TCP no-hostlist blocks for same port
4. 3-block TCP chain must stay together: `fake:blob` → `multisplit` → `hostfakesplit`
5. All UDP blocks conventionally before TCP blocks

---

## ConfigParser requirements

Parse `.conf` text into `List<ConfigBlock>`:

```csharp
public record ConfigBlock(
    int Index,
    string FilterType,      // "tcp" | "udp"
    string PortsRaw,        // original string "19294-19344"
    int PortLo,
    int PortHi,
    string? Payload,
    List<OutRangeSpec> OutRange,
    List<OutRangeSpec> InRange,
    string? LuaDesync,
    string? BlobName,       // extracted from "fake:blob=NAME"
    string RawText          // original block text for round-trip
);

public record OutRangeSpec(
    char Prefix,            // n | d | s | p | a | x
    int? Value,
    bool Inverted,          // true when raw starts with "-"
    string Raw              // original string e.g. "-n5"
);
```

**Parser guarantee:** `serialize(parse(text)) == text` — preserve original formatting for unchanged blocks.

**Analysis helpers:**
- `DetectPortOverlap(blocks)` → pairs of block indices that overlap on same protocol
- `DetectIncompleteTcpChains(blocks)` → indices of fake:blob blocks missing multisplit/hostfakesplit
- `DetectSmallNRange(blocks, threshold=50)` → blocks with `-nN` where N < threshold

---

## 7 Diagnostic rules (Suggester)

All rules take `FlowMetrics + List<ConfigBlock>` and return `List<Suggestion>`.
Rules run only when config is in LUA mode (any block has `--lua-desync`).
Sort suggestions by `Confidence` descending before presenting.

### Suggestion model

```csharp
public record Suggestion(
    string Rule,             // rule identifier
    string FlowDesc,         // human-readable e.g. "discord udp:relay(19323) 91% loss"
    string RootCause,
    string FixPreview,       // valid winws block text (may contain --new for multiple blocks)
    string Action,           // "add_block" | "modify_block" | "remove_block" | "suppress"
    int?   AfterBlockIndex,
    int?   BlockIndex,
    float  Confidence        // 0-1
);
```

---

### Rule 1 — out_range_too_small
**Trigger:** `UdpLossPct > 30` AND existing block for this port has `--out-range=-nN` where `N < 50`
**Root cause:** Fake covers only handshake; Opus/stream packets after N-th are unprotected
**Fix:** Add companion block for same port range with `--out-range=a`
**Confidence:** `0.65 + lossPct/200` (clamped to 1.0)

### Rule 2 — missing_port_range
**Trigger:** `UdpLossPct > 50` AND no `--filter-udp` block covers this port
**Root cause:** WFP intercepts but no desync rule matches
**Fix:** Two new blocks — handshake (`--out-range=-n5`) + stream (`--out-range=a`)
**Confidence:** `0.60 + lossPct/200`

### Rule 3 — discord_relay_out_of_range
**Trigger:** `Profile == "discord"` AND port is relay type AND port outside `19294-19344` and `50000-50100`
**Root cause:** Discord dynamically assigns relay ports outside configured ranges
**Fix:** Add specific block for this relay port (borrow blob from existing discord block)
**Confidence:** `0.80` (fixed)

### Rule 4 — tcp_retransmit_no_rst
**Trigger:** `Proto == "tcp"` AND `RetxPct > 25` AND `RstPct < 5`
**Root cause:** Incomplete 3-block TCP chain (fake→multisplit→hostfakesplit)
**Fix:** Add missing chain link(s) after last existing TCP block for this port
**Confidence:** `0.55 + retxPct/200`

### Rule 5 — payload_too_specific
**Trigger:** `UdpLossPct > 60` AND existing block has `--payload=discord_ip_discovery`
**Root cause:** Payload filter matches only handshake packet; stream has different signature
**Fix:** Add companion block WITHOUT `--payload` + `--out-range=a` for same port range
**Confidence:** `0.65 + lossPct/200`

### Rule 6 — unknown_profile_high_loss
**Trigger:** `Profile == "unknown"` AND (`UdpLossPct > 70` OR `RetxPct > 40`)
**Root cause:** No block covers dynamic ports for unrecognised process
**Fix:** Add broad `--filter-udp=1024-65535` block with `--out-range=a` AFTER specific service blocks
**Confidence:** `0.45 + max(lossPct, retxPct)/400`

### Rule 7 — netbios_false_positive
**Trigger:** `Port == 138` AND `Process` contains "system" (case-insensitive)
**Action:** `suppress` — local NetBIOS broadcast, not ТСПУ-related. Confidence: `1.0`, no fix.

---

## Blob files (available in zapret2/bin/fake/)

Key blobs to use by default:
- Discord UDP: `discord-ip-discovery-without-port`
- General UDP/QUIC: `quic_initial_www_google_com`
- TCP TLS: `tls_clienthello_www_google_com`
- STUN: `stun`
- WireGuard: `wireguard_initiation`

---

## Profile detection

Map process name + port to a known profile:

| Profile | Process names | UDP ports | TCP ports |
|---|---|---|---|
| discord | Discord.exe | 19294-19344, 50000-50100, 3478-3481 | 443, 80 |
| r6s | RainbowSix.exe, upc.exe | 10000-10099 | 443 |
| steam | steam.exe, steamwebhelper.exe | 27005, 27015-27030 | 443 |

Relay port detection: UDP ports in `{16331} ∪ [30000,30010] ∪ [19280,19400] ∪ [3478,3481]`

---

## Session history (SQLite schema)

```sql
CREATE TABLE sessions (
    id          INTEGER PRIMARY KEY,
    started_at  TEXT NOT NULL,
    ended_at    TEXT,
    profile     TEXT,
    outcome     TEXT,   -- 'good' | 'degraded' | 'broken' | 'unknown'
    config_hash TEXT
);

CREATE TABLE suggestions (
    id          INTEGER PRIMARY KEY,
    session_id  INTEGER REFERENCES sessions(id),
    rule        TEXT,
    flow_desc   TEXT,
    root_cause  TEXT,
    fix_preview TEXT,
    action      TEXT,
    confidence  REAL,
    applied     INTEGER DEFAULT 0,  -- bool
    outcome     TEXT    -- 'improved' | 'unchanged' | 'degraded' | 'not_measured'
);

CREATE TABLE flow_snapshots (
    id          INTEGER PRIMARY KEY,
    session_id  INTEGER REFERENCES sessions(id),
    captured_at TEXT,
    profile     TEXT,
    proto       TEXT,
    port        INTEGER,
    udp_loss    REAL,
    rst_pct     REAL,
    retx_pct    REAL,
    process     TEXT
);
```

---

## Diagnostic prompt button

When clicked, assembles and copies to clipboard:

```
winws version: <version from log>

## Problem flows
| Profile | Port pattern | Loss | RST% | Retx% | Process |
...

## Current config
<config text>

## VALID BLOCK FORMAT — LUA MODE ONLY
<reference block format>

## STRICTLY FORBIDDEN
<list of forbidden params>

## Task
Identify root cause and propose config changes using ONLY the valid block format.
Output the full updated config. Do not use any forbidden parameter.
```

---

## Key lessons from the Python version — apply to C# rewrite

1. **LUA mode guard is critical:** Before running any diagnostic rule, verify the config
   uses `--lua-desync`. If it does, ALL suggestions must use LUA-format params only.
   Never emit `--dpi-desync`, `--dpi-desync-repeats` etc. in LUA mode — instant exit code 1.

2. **Validate every generated block** before showing to user:
   - No forbidden params
   - No `--filter-tcp` and `--filter-udp` in same block
   - Payload value is in the valid list
   - lua-desync function is not in the forbidden list

3. **Round-trip config parsing:** Preserve original block text (`RawText`) so unchanged
   blocks are written back verbatim. Only reformat blocks that were modified.

4. **Block ordering matters:** winws processes blocks top-to-bottom; specific port rules
   must come before broad rules (e.g. `19294-19344` before `1024-65535`).

5. **Admin elevation:** Use exe manifest (`requireAdministrator`) — cleaner than
   programmatic ShellExecute runas relaunch.

6. **Suppress rule 7 (NetBIOS) must fire before other rules** — avoids suggesting
   config changes for local broadcast traffic that is never ТСПУ-related.

7. **Confidence formula:** `base + severity * count_scale` where
   `count_scale = min(1.0, 0.7 + 0.3 * min(1.0, flowCount / 5.0))`.
   More observed flows → higher confidence in the diagnosis.

8. **Dedup suggestions:** Keep highest confidence per (Rule, FixPreview) key before
   presenting to user — same rule may fire for multiple overlapping flows.

---

## What NOT to build (scope)

- No Claude API calls (prompt button copies to clipboard only)
- No auto-apply of suggestions without user confirmation
- No tshark or external capture processes
- No WSH / PowerShell / batch subprocess calls for monitoring
