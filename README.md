# grott-minx — Growatt inverter monitor (TCP proxy → MQTT)

Transparent TCP proxy that sits between a Growatt datalogger (ShineLink-X in this
setup; ShineWiFi/ShineLAN sticks speak the same protocol)
and `server.growatt.com`. All traffic is relayed byte-for-byte in both directions while
inverter and smart-meter records are decoded on the fly and published as JSON to an MQTT
broker (e.g. for Home Assistant) — no cloud polling, no official API, near-realtime data.

Designed for local resilience and for keeping the cloud's hands off your hardware:

- **Metrics survive cloud outages.** If the Growatt server is unreachable (internet
  down, cloud maintenance), the proxy acknowledges the datalogger itself and MQTT
  keeps receiving data — offline fallback is on by default, and `noforward` runs the
  whole thing 100% cloud-free.
- **Security-minded.** `blockcmd` drops remote register read/write commands, so the
  inverter and datalogger cannot be reconfigured from the outside while monitoring
  continues untouched; CRC-failing records are relayed but never published, and
  credentials/serials stay out of the repository.
- **Built to survive.** Non-blocking relay with per-connection buffering, TCP
  keepalive, MQTT auto-reconnection, and a supervised service with automatic respawn
  and a port health check.

```mermaid
flowchart TB
    accTitle: grott-minx architecture
    accDescr: The inverter reaches the ShineLink-X over RF. On the local network the proxy relays the datalogger traffic to the Growatt cloud and publishes decoded data to MQTT and Home Assistant.

    subgraph plant["☀️ Solar plant"]
        direction LR
        SM["🔌 Eastron SDM230"]
        INV["⚡ MIN 6000TL-XH<br/>+ APX battery"]
        SM -- "Modbus" --> INV
    end

    subgraph lan["🏠 LAN"]
        DL["📡 ShineLink-X"]
        P["🛡️ grott-minx :5279<br/>relay · decode · local ACK"]
        subgraph home["🏡 Home automation"]
            direction LR
            M[("📨 MQTT broker")]
            HA{{"Home Assistant"}}
            M --> HA
        end
    end

    subgraph internet["🌐 Internet"]
        G(["☁️ server.growatt.com"])
    end

    plant -- "RF" --> DL
    DL <==>|"records ⇄ ACKs"| P
    P ==>|"decoded JSON"| home
    P <==>|"passthrough ⇄<br/>ACKs · commands"| G

    classDef device fill:#1f6feb,stroke:#58a6ff,color:#fff,stroke-width:1px
    classDef proxy fill:#238636,stroke:#3fb950,color:#fff,stroke-width:2px
    classDef cloudn fill:#8957e5,stroke:#a371f7,color:#fff
    classDef homen fill:#e3650d,stroke:#f0883e,color:#fff
    class INV,SM,DL device
    class P proxy
    class G cloudn
    class M,HA homen
    style plant fill:transparent,stroke:#58a6ff,stroke-dasharray:4 4
    style lan fill:transparent,stroke:#8b949e
    style home fill:transparent,stroke:#f0883e,stroke-dasharray:4 4
    style internet fill:transparent,stroke:#a371f7,stroke-dasharray:4 4
    %% Link order: 0 SM-INV, 1 M-HA, 2 plant-DL, 3 DL-P, 4 P-home, 5 P-G
    linkStyle 0,2 stroke:#58a6ff,stroke-width:2px
    linkStyle 3 stroke:#3fb950,stroke-width:3px
    linkStyle 1,4 stroke:#f0883e,stroke-width:3px
    linkStyle 5 stroke:#a371f7,stroke-width:3px
```

## Credits & scope

Based on [johanmeijer/grott](https://github.com/johanmeijer/grott) — all credit for the
original protocol reverse-engineering and record layouts goes to that project. This
repository is a heavily trimmed and hardened rewrite targeting one specific setup,
listed below with the exact firmware versions it is tested against — if you run this
same combination, everything here should work out of the box:

| Component | Model | Tested firmware / software |
|---|---|---|
| Inverter | Growatt MIN 6000TL-XH | `AL1.0` / `ALBA180701` / `ZABA-0023` |
| Battery | Growatt APX V1 | General controller BMS: monitoring `ZECA-11`, control `VDAA-11` — battery modules: BMS `QABA-11`, control `WAAA-11` |
| Datalogger | ShineLink-X | RF stick `7.4.1.4` — ShineLink-X `7.0.2.5` |
| Smart meter | Eastron SDM230 (Modbus RS485 to the inverter) | Reported through the datalogger as record types `20`/`1b` |

> [!NOTE]
> The smart meter is wired to the **inverter** over Modbus (RS485); the inverter/
> datalogger then reports its readings as generic smart-meter records (`20`/`1b`).
> Because this proxy decodes those records — not the meter itself — **any
> Growatt-compatible meter should work the same way**; the SDM230 is simply the
> one this setup is tested with.

Generic multi-inverter support, other operating modes and the unused record layouts
from upstream were deliberately removed. The two layouts kept (`T06NNNNXMIN` and
`T06NN20`) come straight from the original project's `grottconf.py`. If your hardware
differs, adapting this fork should in theory be a one-file change: copy the matching
layout dictionary from upstream into `set_reclayouts()` in `grott.py`.

> [!WARNING]
> Newer ShineWiFi firmware versions replace the XOR obfuscation with **AES-CBC
> encryption** of the record payload. The proxy approach in this repository is still
> feasible with those sticks, but it gets more involved: the AES layer (key/IV
> handling and decryption) must be implemented on top of the record framing. This is
> not covered here as-is — the ShineLink-X used in this setup still speaks the
> XOR-masked protocol described below.

## Design

The proxy is a single-threaded, non-blocking `select()` loop (`grottproxy.py`):

- **Passthrough is decoupled from parsing.** Every byte received is forwarded to the
  other side unconditionally; record decoding happens on an independent per-connection
  buffer. A record the parser cannot understand never disrupts the datalogger↔Growatt
  session.
- **Non-blocking sockets with per-socket send queues.** A slow or dead peer cannot
  stall the relay; stuck connections are dropped when their outbound queue exceeds
  `maxpending`.
- **TCP stream reassembly.** Records fragmented across TCP segments (or coalesced into
  one) are reassembled using the length field of the 8-byte record header.
- **TCP keepalive** on both legs detects half-open connections (NAT timeouts, power
  loss) instead of holding dead sockets forever.
- **Crash containment.** Record processing runs inside a guard; a malformed record is
  logged and skipped, the relay keeps running.

MQTT publishing (`grottdata.py`) uses a single persistent `paho-mqtt` client running in
a background daemon thread with automatic reconnection and exponential backoff. While
the broker is unreachable, `publish()` fails fast (bounded by `publishtimeout`) and the
proxy keeps relaying — an MQTT outage never blocks inverter traffic.

Session and record lifecycle, including the optional and degraded modes:

```mermaid
sequenceDiagram
    accTitle: grott-minx session and record lifecycle
    accDescr: Session setup with optional clock sync, live records relayed to the cloud and published to MQTT, local acknowledgements while the cloud is down, and remote commands dropped by blockcmd.

    autonumber
    box rgba(31,111,235,0.12) 🏠 LAN
        participant DL as 📡 ShineLink-X
        participant PX as 🛡️ grott-minx
        participant MQ as 📨 MQTT broker
    end
    box rgba(137,87,229,0.12) 🌐 Internet
        participant GW as ☁️ Growatt cloud
    end

    critical Session setup
        DL->>PX: Announce 03 (serials)
        PX->>GW: Cloud connection opened, announce relayed
        GW-->>PX: ACK
        PX-->>DL: ACK relayed
    option Growatt unreachable (offline fallback)
        PX-->>DL: Local ACK, cloud retried later
    end

    opt timesync = True
        PX->>DL: Clock set (type 18, register 31)
        DL->>PX: Type 18 response
        Note over PX,GW: ⛔ Withheld: the cloud never sent that command
    end

    loop Live data: inverter 04, smart meter 20 / 1b
        DL->>PX: Record (XOR-masked, CRC16)
        alt Growatt reachable
            PX->>GW: Relayed byte-for-byte
            GW-->>PX: ACK
            PX-->>DL: ACK relayed
        else Offline fallback or noforward
            rect rgba(35,134,54,0.15)
                PX-->>DL: Local ACK crafted by the proxy
            end
        end
        PX->>MQ: Decoded JSON → 🏡 Home Assistant
    end

    opt blockcmd = True
        GW->>PX: Remote register command (05/06/10/18/19)
        Note over DL,PX: ⛔ Dropped: never reaches the datalogger
    end
```

### Protocol notes

- Record header: 8 bytes — `seq(2) | protocol(2) | length(2) | deviceno(1) | rectype(1)`.
  Total record size is `length + 8` (protocols `05`/`06`, CRC16-Modbus suffix) or
  `length + 6` (protocols `00`/`02`).
- The decoder accepts a zero protocol high byte and a declared length of 2 to
  4096 bytes, including the device and record type. It uses the same checks
  when searching for the next header after unexpected bytes. It keeps up to
  seven trailing bytes for a header split across TCP reads. In transparent
  mode the proxy still forwards all bytes immediately.
- Protocol `05`/`06` payloads are XOR-obfuscated with the rolling mask `"Growatt"`
  (header excluded).
- Protocol `05`/`06` records carry a CRC16-Modbus trailer: records failing the check
  are still relayed to Growatt but skipped for decoding/publishing.
- Field offsets per record layout are defined in `grott.py` (`set_reclayouts()`):
  `T06NNNNXMIN` for MIN-series inverters and `T06NN20` for smart meters. Both layouts
  are taken from [johanmeijer/grott](https://github.com/johanmeijer/grott)
  (`grottconf.py`), which ships layouts for many more inverter models.
- Published `values` are raw register integers; scaling factors (`divide`) are part of
  the layout definitions.

### Record types

The record type is the last header byte (`rectype`). Meanings were
reverse-engineered by the upstream [grott](https://github.com/johanmeijer/grott)
project (see its `grottserver.py`); this is how each type is handled here:

| Type | Direction | Meaning | Handling by this proxy |
|---|---|---|---|
| `03` | logger → cloud | Announce/registration at session start: carries datalogger and inverter serials | Relayed; ACKed locally in local/fallback modes |
| `04` | logger → cloud | **Live inverter data** (the main metrics payload) | Relayed, decoded and published to MQTT |
| `50` | logger → cloud | Buffered (historical) inverter data, sent after connectivity gaps | Relayed; published only if `sendbuf = True` |
| `20` / `1b` | logger → cloud | Smart meter data records | Relayed, decoded and published to MQTT |
| `16` | logger → cloud | Ping / keepalive | Relayed; in local/fallback modes echoed back verbatim |
| `29` | logger → cloud | Auxiliary record for which the real server sends **no response** | Relayed; never ACKed in local modes |
| `05` | cloud → inverter | **Read inverter holding register** | Dropped by `blockcmd` |
| `06` | cloud → inverter | **Write inverter holding register** (remote configuration) | Dropped by `blockcmd` |
| `10` | cloud → inverter | **Multi-register write** (bulk configuration) | Dropped by `blockcmd` |
| `18` | cloud → logger | **Write datalogger register** — e.g. reg `31`/`0x1f` clock sync, reg `17`/`0x11` server IP, upload interval | Dropped by `blockcmd` |
| `19` | cloud → logger | **Read datalogger register** | Dropped by `blockcmd` |

Notes:

- Responses to `05/06/10/18/19` commands travel logger → cloud with the same record
  type. `blockcmd` only filters the cloud → logger direction, so responses are never
  affected — and a dropped command simply never gets one.
- With `blockcmd = True` the server's periodic clock sync (a type `18` write to
  register 31) is blocked too, so the datalogger clock may drift. This is irrelevant
  with `time = server` (records are timestamped at arrival). The upstream project
  whitelists that specific write; this fork deliberately keeps the filter simple and
  strict.

## Repository layout

| File | Responsibility |
|---|---|
| `grott.py` | Configuration (`GrottConf`, record layouts), logging setup, entry point |
| `grottproxy.py` | Non-blocking TCP relay + record framing |
| `grottdata.py` | Record decryption/decoding, MQTT publisher (persistent client) |
| `grott.ini` | Runtime configuration (see below) |
| `pyproject.toml` / `uv.lock` | Project + pinned dependencies (managed with [uv](https://docs.astral.sh/uv/)) |

## Requirements

- Linux (the code is intentionally Linux-only: `SIGPIPE`, `TCP_KEEPIDLE/INTVL/CNT`)
- Python ≥ 3.14 — deployed on CPython 3.14 **free-threaded** (`.python-version` = `3.14t`)
- `paho-mqtt` ≥ 1.6 (pinned to 2.x in `uv.lock`; both callback APIs supported)

## Quick start

```sh
uv sync                     # creates .venv from uv.lock (installs 3.14t if missing)
cp grott.ini.example grott.ini   # then fill in Growatt/MQTT settings
uv run grott.py             # runs in foreground, reads ./grott.ini
```

Point the datalogger at the proxy host, port `5279` (via the Growatt local config
portal or `ShinePhone` → datalogger settings). The proxy forwards to the real Growatt
server configured in `[Growatt]`.

## Configuration (`grott.ini`)

| Section / key | Default | Purpose |
|---|---|---|
| `[Generic] loglevel` | `INFO` | Root log level (`DEBUG` enables hex dumps) |
| `[Generic] minrecl` | `100` | Minimum record size (bytes) worth decoding |
| `[Generic] time` | `server` | `server`: timestamp records at arrival time |
| `[Generic] sendbuf` | `False` | Publish buffered (type `50`) records to MQTT |
| `[Generic] includeall` | `True` | Include fields marked `incl: no` in layouts |
| `[Generic] blockcmd` | `False` | Drop remote register commands (types `05/06/10/18/19`) server → datalogger |
| `[Growatt] ip / port` | `server.growatt.com / 5279` | Upstream Growatt server (hostname or IP) |
| `[Growatt] noforward` | `False` | Local-only mode: never contact Growatt, the proxy ACKs records itself |
| `[Growatt] fallback` | `True` | Serve the datalogger locally while Growatt is unreachable (MQTT keeps flowing) |
| `[Growatt] fallbackretry` | `300` | Seconds between attempts to restore the Growatt connection |
| `[Growatt] timesync` | `False` | Set the datalogger clock to host time after each announce (type `18`, register 31) |
| `[Proxy] buffersize` | `4096` | `recv()` chunk size |
| `[Proxy] selecttimeout` | `1.0` | Max `select()` blocking time (s) |
| `[Proxy] connecttimeout` | `10.0` | Connect timeout towards Growatt (s) |
| `[Proxy] maxpending / maxparsebuf` | `1 MiB` | Outbound queue / parse buffer caps |
| `[Proxy] backlog` | `200` | Listen backlog |
| `[Proxy] tcpkeepidle / tcpkeepintvl / tcpkeepcnt` | `60 / 10 / 3` | TCP keepalive tuning |
| `[Proxy] statsinterval` | `3600` | Seconds between [stats lines](#log-output) in the log (`0` disables them) |
| `[MQTT] ip / port / topic / user / password` | — | Broker connection and topic |
| `[MQTT] retain / nomqtt` | `False` | Retain flag / disable publishing |
| `[MQTT] keepalive` | `60` | MQTT keepalive (s) |
| `[MQTT] publishtimeout` | `2.0` | Max wait per publish before dropping (s) |
| `[MQTT] reconnectmindelay / reconnectmaxdelay` | `1 / 30` | Reconnect backoff bounds (s) |

Protocol-structural values (header offsets, XOR mask, CRC, record layouts) are code,
not configuration.

### Command blocking and local-only mode

- **`[Generic] blockcmd = True`** keeps cloud monitoring but prevents remote
  reconfiguration: register read/write records (types `05`, `06`, `10`, `18`, `19`,
  see [Record types](#record-types)) sent by the Growatt server towards the
  datalogger are dropped, while ACKs and data records flow normally. In this mode
  the server→datalogger direction is forwarded per validated record; if that stream
  ever becomes unparseable it falls back to raw forwarding (fail open, availability
  first).
- **`[Growatt] noforward = True`** runs fully offline: the proxy never contacts
  Growatt and acknowledges every CRC-valid record itself (pings are echoed back,
  everything else gets the standard short ACK), so the datalogger keeps streaming
  while data goes to MQTT only. Trade-offs: no cloud/ShinePhone monitoring and the
  datalogger clock is never re-synced by the server (records are timestamped at
  arrival with `time = server`).
- **Offline fallback (`[Growatt] fallback = True`, default):** if the Growatt server
  is unreachable (internet outage, cloud downtime), incoming datalogger connections
  are automatically served in the same local-ACK mode, so **MQTT keeps receiving
  data during the outage**. Every `fallbackretry` seconds the fallback session is
  recycled to re-attempt the cloud connection (the datalogger reconnects within
  seconds and unacknowledged records are retried). Trade-off: records acknowledged
  locally during an outage are considered delivered by the datalogger and will not
  be backfilled to the Growatt cloud. Set `fallback = False` to restore the strict
  behaviour (refuse connections, datalogger buffers for the cloud, no local data
  during outages).
- **`[Growatt] timesync = True`** sets the datalogger clock to the proxy host's time
  right after each session announce, exactly like the real server does (a type `18`
  write of register 31). Useful when the datalogger RTC battery is dead, and the only
  clock source in `noforward`/fallback modes. The datalogger's response to this
  injected command (and its undeclared encrypted trailer) is withheld from the
  Growatt server — the cloud never sent the command, so it never sees the answer.
- **`[Proxy] idletimeout = 300`** recycles the session when the Growatt-side socket
  has delivered no data for that many seconds (0 disables it). Guards against zombie
  sessions that stay TCP-ESTABLISHED while the cloud has silently dropped its side:
  the datalogger keeps pinging (its cloud LED stays on) but nothing flows either way.
  In healthy operation the server answers within seconds, so 5 minutes of silence on
  the live session is always abnormal. The datalogger re-announces automatically after
  the recycle. A session the datalogger has already replaced with a newer connection
  goes quiet as expected: it is closed the same way but logged as stale, not as a fault
  (see [Log output](#log-output)).

### Published payload

```json
{
  "device": "MIN1234567",
  "time": "2026-08-14T12:34:56",
  "buffered": "no",
  "values": { "pvstatus": 1, "pvpowerin": 12345, "pv1voltage": 2381, "...": 0 }
}
```

## Log output

At the default `INFO` level the log is written for humans: routine events are `INFO`,
and every `WARNING` deserves a look.

- **One line per session** when it ends: datalogger address, session age, why it
  ended and what each side sent (bytes, and seconds since the last one), which shows
  which side went silent first:

  ```text
  INFO: Session ('192.168.1.20', 49181) closed after 277s (stale, datalogger reconnected as ('192.168.1.20', 49182); [Errno 104] Connection reset by peer): datalogger sent 1290 B (last 234s ago), server sent 186 B (last 233s ago)
  WARNING: Session ('192.168.1.20', 49233) closed after 93s (datalogger error: [Errno 110] Operation timed out): datalogger sent 40 B (last 90s ago), server sent nothing
  ```

- **Stale sessions are not faults.** The datalogger routinely opens a new connection
  without closing the previous one (the ShineLink-X here also reboots itself once a
  day), and the old one dies minutes later from a reset, a keepalive timeout or the
  idle watchdog. When a newer session from the same datalogger IP exists, that end is
  logged at `INFO` as `stale` and counted as `superseded`; errors on the live session
  stay `WARNING`.
- **Periodic stats line** every `[Proxy] statsinterval` seconds (counters reset each
  time):

  ```text
  INFO: Stats last 3600s: sessions=1 superseded=1 resets=0 idle_recycles=0 fallbacks=0 records=693 mqtt=503 mqtt_dropped=0 blocked=0
  ```

  | Field | Meaning |
  |---|---|
  | `sessions` | Datalogger connections accepted |
  | `superseded` | Stale sessions closed after the datalogger reconnected (expected) |
  | `resets` | Unexpected connection errors, either side |
  | `idle_recycles` | Live sessions recycled by the idle watchdog (`idletimeout`) |
  | `fallbacks` | Connections served locally because Growatt was unreachable |
  | `records` | Valid records longer than `minrecl` handed to the decoder |
  | `mqtt` / `mqtt_dropped` | Messages published / dropped (broker down, queue full) |
  | `blocked` | Remote commands dropped by `blockcmd` |

- **MQTT outages** log a single warning when publishing starts failing; the reconnect
  line then reports how many messages were dropped in between.
- **Unanswered clock syncs** (`timesync`): when a session ends without the datalogger
  answering the clock set, or after sending data without ever announcing, a
  `setup trace` line lists the records just before the clock set and the first ones
  after it (who sent what, when), plus any bytes left unparsed:

  ```text
  INFO: Session ('192.168.1.20', 49159) setup trace (clock sync unanswered): +0.0s dl 16/40B, +0.0s cloud 19/44B, +0.0s cloud 16/40B, +0.2s dl 19/47B, +0.4s dl 03/220B | +0.4s proxy 18/63B; unparsed: dl 20 B (0053000602500104)
  ```

- **Stops are logged** as `Grott stopped by SIGTERM`, so a restart in the log is never
  unexplained.
- **CRC mismatches** name the record type, length and origin; such records are still
  relayed but never published.

## Deployment

### OpenRC (Alpine / Gentoo) — as deployed here

This setup runs on **Alpine Linux**, whose init system is OpenRC. Production runs as
an OpenRC service (`/etc/init.d/grott`) supervised by `supervise-daemon` —
ready-to-use templates are in [`deploy/`](deploy/) (`grott.openrc`,
`grott.logrotate`):

- `command=<repo>/.venv/bin/python grott.py`, `directory=<repo>`
- **Respawn**: automatic restart 5 s after a crash
- **Health check**: every 60 s the supervisor verifies the listen port is still open
  (`netstat`, port read from `grott.ini`, fallback `5279`) and restarts the process if
  not — covers hangs, not just crashes
- stdout/stderr → `/var/log/grott.log`, rotated by logrotate
  (`copytruncate`, 10 MB × 5, `/etc/logrotate.d/grott`)
- **Clean stop**: on SIGTERM (`rc-service grott stop|restart`, host shutdown) every
  connection and the MQTT session are closed before the process exits

```sh
rc-service grott start|stop|restart|status
rc-update add grott default        # start on boot
tail -f /var/log/grott.log
```

No cron-based restarts are needed: supervision covers crashes and the health check
covers hangs.

### systemd (Debian, Ubuntu, Raspberry Pi OS, …)

OpenRC is not available (in practice) on systemd-based distros. Use the unit template
in [`deploy/grott.service`](deploy/grott.service) instead: `Restart=always` +
`RestartSec=5` gives the same crash-respawn behaviour, and stdout/stderr go to the
journal (`journalctl -u grott`), so no logrotate config is needed. The OpenRC port
health check has no built-in systemd equivalent; replicate it with a systemd timer
that probes the port and restarts the unit, or rely on the relay's own hang
protections (non-blocking I/O + TCP keepalive).

## Home Assistant integration

[`examples/growatt.yaml.example`](examples/growatt.yaml.example) provides a ready-made
set of MQTT sensor definitions covering the inverter, the APX battery (BDC/BMS
entities) and the Eastron SDM230 smart meter, mapping the raw `values` payload to
scaled Home Assistant entities.

1. Copy it to your Home Assistant configuration as `mqtt_sensors/growatt.yaml`.
2. Replace the `<INVERTER_SERIAL>` and `<DATALOGGER_SERIAL>` placeholders with your
   serials (visible as the `device` field of the published MQTT payload).
3. Include the folder from `configuration.yaml`:

   ```yaml
   mqtt:
     sensor: !include_dir_merge_list mqtt_sensors
   ```

Most sensors use `expire_after: 120`, so entities become `unavailable` when the
inverter stops reporting (e.g. overnight).

## Development

```sh
uv run ruff check *.py tests/         # lint (version pinned in uv.lock; rules in pyproject.toml)
uv run pylint *.py                    # pylint (pinned; config in pyproject.toml)
uv run python tests/test_smoke.py     # end-to-end smoke test (fake datalogger, Growatt server and MQTT broker)
uv lock --upgrade-package paho-mqtt && uv sync && uv export --no-dev --no-hashes -o requirements.txt
```

CI (GitHub Actions) runs ruff, pylint and the smoke test on every push/PR.

Note: `grott.py` starts the proxy at import time — never import it from tests; drive
`Proxy`/`procdata` directly with a stub `conf` object (see `grottproxy.Proxy.__init__`
for the attributes it expects).
