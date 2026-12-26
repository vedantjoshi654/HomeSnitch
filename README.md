# HomeSnitch

**HomeSnitch** is a single-binary local network guardian and privacy firewall for **Linux**, **Windows**, and **Android**. It combines passive device discovery, kernel/OS-level packet enforcement (`eBPF/TC` on Linux, dynamic `WFP + Npcap` on Windows), a compact-trie local DNS sinkhole, behavioral anomaly detection, an embedded mobile-first React PWA, and an optional standalone no-root Android companion app (`VpnService`).

---

## Problem Statement

Modern home and small-office networks are full of opaque, chatty devices—smart TVs, IP cameras, smart plugs, printers, phones, and laptops—operating behind a black-box router:

1. **Zero Visibility:** Standard consumer and ISP routers do not tell you which device is uploading gigabytes at 3:00 AM, scanning other devices on your Wi-Fi, or phoning home to unknown ASNs/countries.
2. **Locked ISP Routers:** Many ISP-provided routers lock down DNS settings or prevent installing custom firmware like OpenWrt.
3. **DNS & Telemetry Bypasses:** Apps and IoT devices increasingly ignore DHCP DNS by hardcoding public resolvers (`8.8.8.8`, `1.1.1.1`) or using encrypted DNS-over-HTTPS (DoH) / DNS-over-TLS (DoT) and CNAME cloaking.
4. **All-or-Nothing Controls:** Breaking an app with a strict blocklist usually leaves users disabling ad-blocking altogether instead of temporarily bypassing and inspecting which domain broke.
5. **Roaming Blindness:** Leaving home Wi-Fi drops LAN protection completely unless your phone also carries an independent, low-battery local DNS firewall.

---

## Our Solution

HomeSnitch solves this with a **zero-CGO, single-binary daemon** for Linux and Windows plus a **standalone-capable Android app**:

- **Passive Fingerprinting & Auto-Classification:** Listens to ARP, DHCP (Options 12/55/60), mDNS (`PTR`/`SRV`/`TXT`), and SSDP without active port-scanning floods, grouping devices into **Class A (Family)**, **Class B (Media)**, **Class C (Smart Home / IoT)**, and **Class D (Unknown / Guest)** with randomized-MAC merge suggestions.
- **Fast Kernel / OS Datapath:**
  - **Linux:** Attaches CO-RE `clsact` **eBPF/TC** ingress & egress classifiers (`BPF_MAP_TYPE_LRU_HASH`, `PERCPU_ARRAY`, `RINGBUF`) to count flows, drop WAN/all traffic per device, and detect lateral LAN probes & port-53/853/443 DoH bypasses in real time.
  - **Windows:** Uses a crash-safe dynamic **Windows Filtering Platform (`fwpuclnt.dll`)** session combined with optional **Npcap (`wpcap.dll`)** and IP Helper (`iphlpapi.dll`) APIs.
- **Compact-Trie DNS Sinkhole (`miekg/dns`):** Compiles 250k+ StevenBlack/OISD rules into a pointer-free CSR arena suffix trie (~9.66 MB heap delta, < 1 ms cached latency), supports UDP/DoT/DoH upstreams, strips CNAME-cloaked trackers, blocks browser DoH canary (`use-application-dns.net`), and protects undiscovered clients from query #1.
- **"Something Broke?" 15-Minute Bypass:** One tap temporarily pauses filtering for a device while logging the exact blocked domains so you can **Always Allow** the single domain that fixed the app.
- **Plain-English Anomaly & Privacy Engine:** Turns raw metrics into clear alerts (7-day upload spikes, new-country IoT connections, 10-second lateral scans with auto-quarantine playbooks, periodic beaconing CV, and Shannon-entropy DGA detection) plus a **7-Day Household Privacy Receipt**.
- **Standalone + Paired Android Companion:** Works **100% standalone** on any Android 7.0+ phone via a DNS-only `VpnService` (`10.255.255.1/32` so regular TCP/UDP stays at native speed) with DoH upstreams, CNAME-cloaking guard, per-app split-tunnel exclusions, and a local Wi-Fi mDNS/SSDP scanner—and pairs via QR code for automatic **LAN → Tailscale** failover control of your home network.

---

## Architecture

```mermaid
flowchart LR
    LAN["LAN Devices (ARP / DHCP / mDNS / SSDP)"] --> DISC["Passive Discovery & OUI Classifier"]
    LAN --> DP["Kernel Datapath (Linux eBPF TC / Windows WFP+Npcap)"]
    LAN --> DNS["Local DNS Sinkhole (CSR Trie + DoH/DoT + CNAME Guard)"]

    DP -->|"5s Flow Deltas + Ringbuf"| CORE["Enrichment (GeoIP/ASN/Domain) & Anomaly Engine"]
    DNS -->|"Logs + DoH Alerts"| CORE
    DISC --> DB["SQLite (WAL Mode)"]
    CORE --> DB
    CORE -->|"5s WebSocket Ticks & Alerts"| API["REST + WebSocket + Embedded React PWA"]
    API <-->|"LAN / Tailscale QR Failover"| AND["Android App (Compose + Standalone VpnService)"]
```

---

## Key Features

- **Cross-Platform Native Enforcement:** `CGO_ENABLED=0` static binaries for `linux/amd64`, `linux/arm64`, and `windows/amd64`, plus native Android APK (`minSdk 24`, `targetSdk 34`).
- **Fail-Safe Networking First:** Startup/shutdown TC filter cleanup (`--cleanup-only` for systemd `ExecStopPost`), dynamic Windows WFP sessions (`FWPM_SESSION_FLAG_DYNAMIC`), and opt-in selective ARP interception that restores 5 corrective ARP packets on exit.
- **Policy & Sleep Mode Engine:** Class defaults, per-device overrides, midnight-crossing Sleep Mode schedules, auto-quarantine playbooks, and SHA-256 signed JSON config export/import bundles.
- **Embedded React PWA:** Served directly from the Go binary (`//go:embed`) with live 5-second WebSocket throughput sparklines, device detail pages, alerts queue, weekly receipt, and QR pairing.
- **Optional Telegram Alerts:** Bounded async webhook delivery with 60s rate-limiting (bypassed by `critical` alerts) and HTTP 429 retry-after backoff.

---

## Monorepo Layout

```text
homesnitch/
├── bpf/               # eBPF C datapath (firewall.c, common.h, CO-RE headers)
├── cmd/homesnitch/    # Single-binary daemon entrypoint & CLI tests
├── deploy/            # systemd unit (homesnitch.service)
├── docs/              # Verification transcripts & unverified gate logs
├── internal/
│   ├── anomaly/       # 7-day baseline, upload spike, lateral scan, beaconing, DGA
│   ├── api/           # chi REST/WS router, auth/CSRF/Bearer, embedded PWA
│   ├── config/        # CLI flags, HOMESNITCH_* env, JSON/YAML, iface detection
│   ├── daemon/        # Subsystem wiring, 5s flush, E2E & 10k soak tests
│   ├── discovery/     # AF_PACKET / Npcap / mDNS / SSDP / DHCP / MAC matcher
│   ├── dns/           # CSR trie, O(1) LRU cache, DoH/DoT, CNAME cloak, lists
│   ├── ebpf/          # bpf2go bindings, Linux TC manager, Windows WFP+Npcap
│   ├── enrich/        # MaxMind .mmdb GeoIP/ASN + IP->domain LRU + templates
│   ├── intercept/     # Opt-in selective ARP interception with 5-pkt restore
│   ├── notify/        # Rate-limited Telegram webhook & WS broadcast
│   ├── policy/        # Schedule evaluator, playbooks, signed JSON bundles
│   └── storage/       # modernc.org/sqlite WAL store, hourly rollup, 30d pruner
├── web/               # React + TypeScript + Vite + Tailwind PWA
└── android/           # Kotlin + Jetpack Compose + no-root VpnService app
```

---

## Quick Start

### 1. Linux Host

```bash
make env-check       # kernel >= 5.8, BTF, clang/bpftool/go/node
make vmlinux         # dump bpf/vmlinux.h from running kernel BTF
make generate        # bpf2go -> internal/ebpf/firewall_bpf*.go
make build           # web/dist + CGO_ENABLED=0 static binary -> bin/homesnitch
sudo ./bin/homesnitch --iface eth0 --data-dir /var/lib/homesnitch
```

Non-root development mode:

```bash
./bin/homesnitch --dns-addr 127.0.0.1:5353 --http-addr 127.0.0.1:8080 --data-dir ./data
```

### 2. Windows Host

```powershell
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin\homesnitch.exe .\cmd\homesnitch
.\bin\homesnitch.exe --dns-addr :53 --http-addr :8080 --data-dir .\data
```

Auto-detects the default-route interface via `iphlpapi.dll` and uses dynamic WFP (`fwpuclnt.dll`) + optional Npcap (`wpcap.dll`) + `SendARP` + mDNS/SSDP discovery.

### 3. Android Companion (`android/`)

```powershell
cd android
.\gradlew.bat test assembleDebug --no-daemon
```

Copy `android/app/build/outputs/apk/debug/HomeSnitch-1.0.0-debug.apk` to your smartphone:
- **Standalone Mode:** Open **Shield → No-Root DNS Firewall** → tap **Sync Rules** to filter ads/trackers/malware across all apps over Wi-Fi and cellular.
- **Paired Mode:** Open HomeSnitch Web UI → **Settings → Android Companion QR Pairing** and scan the QR code from the **Pair** tab.

---

## CLI Reference

| Flag | Default | Notes |
| --- | --- | --- |
| `--iface` | auto (default route) | LAN interface for capture and TC / WFP |
| `--data-dir` | `./data` | SQLite DB, list cache, GeoIP, exports |
| `--http-addr` | `:8080` | REST + WebSocket + embedded PWA |
| `--dns-addr` | `:53` | DNS sinkhole (`:5353` for non-root dev) |
| `--upstream-dns` | `1.1.1.1:53,9.9.9.9:53` | `tls://host:853` (DoT), `https://...` (DoH) |
| `--enable-arp-intercept` | `false` | Opt-in; requires per-device toggle + IP forwarding |
| `--telegram-token`, `--telegram-chat-id` | empty | Optional rate-limited alert webhook |
| `--cleanup-only` | `false` | Remove stale HomeSnitch TC filters and exit |
| `--no-ebpf` | `false` | Disable kernel enforcement (dev mode) |
| `--no-list-fetch` | `false` | Use cached/built-in blocklists only |

All flags accept `HOMESNITCH_*` environment variables (e.g., `HOMESNITCH_DNS_ADDR=:5353`) or `--config <file.json|yaml>`.

---

## Deployment (Linux systemd)

`deploy/homesnitch.service` runs the daemon with least-privilege capabilities (`CAP_BPF CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE`) and sets `ExecStopPost=/usr/local/bin/homesnitch --cleanup-only` so even a `SIGKILL`/OOM leaves zero lingering TC filters.

---

## Verification Status

See [`docs/VERIFICATION.md`](docs/VERIFICATION.md) for full test transcripts (`go test -count=1 ./...`, `go vet ./...`, `CGO_ENABLED=0` cross-builds, 10k-query daemon soak, live Windows binary smoke test, frontend `format.test.ts` + `vite build`, and Android `.\gradlew.bat test assembleDebug`), along with Linux-kernel and physical-hardware gates explicitly marked **UNVERIFIED** on the Windows build host.
