<div align="center">

# HomeSnitch

### Local Network Guardian & Zero-Root Privacy Firewall for Linux, Windows & Android

Passive device discovery · Kernel eBPF/TC & Windows WFP enforcement · Compact-trie DNS sinkhole · Behavioral anomaly engine · Standalone Android `VpnService`

[![Linux eBPF](https://img.shields.io/badge/Linux-eBPF%2FTC%205.8%2B-emerald?style=for-the-badge&logo=linux&logoColor=white)](#-quick-start)
[![Windows WFP](https://img.shields.io/badge/Windows-WFP%20%2B%20Npcap-06b6d4?style=for-the-badge&logo=windows&logoColor=white)](#-quick-start)
[![Android 7+](https://img.shields.io/badge/Android-7.0%2B%20No--Root%20VPN-3ddc84?style=for-the-badge&logo=android&logoColor=black)](#-quick-start)
[![Go Static](https://img.shields.io/badge/Go-CGO__ENABLED%3D0-00ADD8?style=for-the-badge&logo=go&logoColor=white)](#-architecture)
[![Releases](https://img.shields.io/github/v/release/vedantjoshi654/HomeSnitch?style=for-the-badge&color=f59e0b&label=Download)](https://github.com/vedantjoshi654/HomeSnitch/releases/latest)

</div>

---

## Download Ready-to-Run Builds

Grab pre-built binaries and the signed Android APK directly from [**GitHub Releases**](https://github.com/vedantjoshi654/HomeSnitch/releases/latest):

| Platform | Artifact | Notes |
| --- | --- | --- |
| **Android (7.0+)** | `HomeSnitch-1.0.0-debug.apk` | Standalone no-root DNS firewall + LAN/Tailscale QR remote |
| **Windows (x64)** | `homesnitch-windows-amd64.exe` | Single static binary (`WFP + Npcap + IP Helper + Embedded PWA`) |
| **Linux (x64 / ARM64)** | `homesnitch-linux-amd64` / `arm64` | Single static binary (`clsact eBPF/TC + AF_PACKET + Embedded PWA`) |

---

## Why HomeSnitch?

| The Problem | Our Solution |
| --- | --- |
| **Opaque LAN & IoT chatter:** Consumer routers don't show which smart TV or camera is uploading at 3 AM or scanning your Wi-Fi. | **Passive Fingerprinting:** Inspects ARP, DHCP (Options 12/55/60), mDNS, and SSDP to auto-classify devices into **Class A/B/C/D** with plain-English alerts. |
| **Locked ISP routers:** Many ISP gateways lock DNS settings and block custom firmware. | **Host-Level Enforcement:** Runs on any Linux/Windows box with `clsact` eBPF/TC or dynamic Windows WFP, plus opt-in selective ARP redirection. |
| **Hardcoded DNS & DoH/DoT bypasses:** Devices ignore DHCP DNS (`8.8.8.8`, port 853, DoH, CNAME cloaking). | **Kernel + DNS Guard:** Flags external port 53/853/443 DoH bypasses in the datapath, blocks `use-application-dns.net`, and strips CNAME-cloaked trackers. |
| **All-or-nothing adblocking:** Strict lists break apps until you turn off filtering completely. | **15-Min "Something Broke?" Bypass:** Temporarily pauses filtering for one device and highlights the exact unblocked domains for 1-tap allowlisting. |
| **Unprotected roaming:** Leaving home Wi-Fi drops your LAN firewall. | **Standalone Android Shield:** No-root DNS-only `VpnService` (`10.255.255.1/32`) filters ads/trackers on cellular & public Wi-Fi at native speed. |

---

## Key Capabilities

<table>
<tr>
<td width="50%" valign="top">

### Kernel & OS Enforcement
- **Linux eBPF/TC (`clsact`):** Bidirectional `policy_map`, per-CPU `stats_map`, kernel `doh_ip_map`, and ring-buffer lateral-scan events.
- **Windows WFP + Npcap:** Crash-safe `FWPM_SESSION_FLAG_DYNAMIC` filtering with `wpcap.dll` L2 capture & `iphlpapi.dll` fallback.
- **Fail-Safe Networking:** `--cleanup-only` (`ExecStopPost`), dynamic WFP teardown, and 5-packet ARP restore on exit.

</td>
<td width="50%" valign="top">

### High-Speed DNS Sinkhole
- **Compact CSR Arena Trie:** 250k+ StevenBlack/OISD rules in ~9.66 MB heap delta with < 1 ms cached lookup latency.
- **Encrypted Upstreams:** UDP, DNS-over-TLS (`tls://`), and RFC 8484 DNS-over-HTTPS (`https://`).
- **Undiscovered Client Guard:** Protects localhost and new devices from query #1 before ARP/DHCP completes.

</td>
</tr>
<tr>
<td width="50%" valign="top">

### Behavioral & Anomaly Engine
- **7-Day Rolling Baseline:** Detects upload spikes, new-country IoT traffic, periodic C2 beaconing (CV), and high-entropy DGA domains.
- **Auto-Quarantine Playbooks:** Locks down Class C/D devices on 10-second lateral port scans.
- **Sleep Mode & Weekly Receipt:** Midnight-crossing schedules, SHA-256 config bundles, and 7-day privacy hygiene scores.

</td>
<td width="50%" valign="top">

### Embedded PWA & Android App
- **Single-Binary React PWA:** Live 5s WebSocket throughput sparklines, device controls, alerts, and QR pairing served via `//go:embed`.
- **Android Companion (Compose):** Works **100% standalone** (DoH, OISD/StevenBlack sync, per-app split-tunneling, Wi-Fi mDNS/SSDP scanner) or pairs via **LAN → Tailscale** failover.

</td>
</tr>
</table>

---

## Architecture

```mermaid
flowchart LR
    LAN["LAN Devices (ARP / DHCP / mDNS / SSDP)"] --> DISC["Passive Discovery & OUI Classifier"]
    LAN --> DP["Datapath (Linux eBPF TC / Windows WFP+Npcap)"]
    LAN --> DNS["DNS Sinkhole (CSR Trie + DoH/DoT + CNAME Guard)"]

    DP -->|"5s Flow Deltas + Ringbuf"| CORE["GeoIP/ASN Enrichment & Anomaly Engine"]
    DNS -->|"Logs + DoH Alerts"| CORE
    DISC --> DB["SQLite (WAL Mode)"]
    CORE --> DB
    CORE -->|"5s WebSocket Ticks & Alerts"| API["REST + WS + Embedded React PWA"]
    API <-->|"LAN / Tailscale QR Failover"| AND["Android App (Compose + Standalone VpnService)"]
```

---

## Quick Start

### Linux Host
```bash
make env-check       # Verify kernel >= 5.8, BTF, clang, bpftool, Go, Node
make vmlinux         # Dump bpf/vmlinux.h from running kernel BTF
make generate        # Compile eBPF C via bpf2go
make build           # Build React PWA + CGO_ENABLED=0 static binary -> bin/homesnitch
sudo ./bin/homesnitch --iface eth0 --data-dir /var/lib/homesnitch
```
> **Non-root dev mode:** `./bin/homesnitch --dns-addr 127.0.0.1:5353 --http-addr 127.0.0.1:8080 --data-dir ./data`

### Windows Host
```powershell
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin\homesnitch.exe .\cmd\homesnitch
.\bin\homesnitch.exe --dns-addr :53 --http-addr :8080 --data-dir .\data
```

### Android Companion (`android/`)
```powershell
cd android
.\gradlew.bat test assembleDebug --no-daemon
```
Install `HomeSnitch-1.0.0-debug.apk` on Android 7.0+:
- **Standalone:** Open **Shield → No-Root DNS Firewall** → tap **Sync Rules**.
- **Paired:** Open HomeSnitch Web UI → **Settings → Android Companion QR Pairing** and scan from the **Pair** tab.

---

<details>
<summary><strong>CLI Reference, Environment Variables & systemd Deployment</strong></summary>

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

All flags accept `HOMESNITCH_*` environment variables or `--config <file.json|yaml>`.

`deploy/homesnitch.service` runs with least-privilege capabilities (`CAP_BPF CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE`) and sets `ExecStopPost=/usr/local/bin/homesnitch --cleanup-only`.

</details>

<details>
<summary><strong>Monorepo Structure</strong></summary>

```text
homesnitch/
├── .github/workflows/ # Automated GitHub Release (APK + binaries) & GHCR Package builds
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

</details>

---

## Verification

Full command outputs (`go test -count=1 ./...` across all 13 testable packages, Windows & Linux `go vet ./...`, `CGO_ENABLED=0` cross-builds, 10k-query daemon soak, live Windows binary smoke test, frontend `format.test.ts` + `vite build`, and Android `.\gradlew.bat test assembleDebug` 8/8 tests) along with unverified Linux-kernel and hardware gates are documented in [`docs/VERIFICATION.md`](docs/VERIFICATION.md).
