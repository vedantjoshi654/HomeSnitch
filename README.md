# HomeSnitch

HomeSnitch is a single-binary Linux local-network guardian: passive LAN discovery, an
eBPF/TC kernel datapath, a per-device DNS sinkhole, anomaly detection, and a
mobile-first React PWA embedded into the daemon. An optional Kotlin companion app
adds remote control and a no-root, DNS-only `VpnService` shield.

> Status: implementation in progress. See "Verification status" below for what has
> actually been executed on the build host.

## Quick start (Linux build host)

```bash
make env-check       # kernel >= 5.8, BTF, clang/bpftool/go/node
make vmlinux         # dump bpf/vmlinux.h from the running kernel's BTF
make generate        # bpf2go -> internal/ebpf/firewall_bpf*.go
make build           # web/dist + CGO_ENABLED=0 static binary -> bin/homesnitch
sudo ./bin/homesnitch --iface eth0 --data-dir /var/lib/homesnitch
```

Open `http://<host>:8080`, create the admin PIN/password, then point devices (or the
router DHCP DNS setting) at the host's LAN IP. Development without root:

```bash
./bin/homesnitch --dns-addr 127.0.0.1:5353 --http-addr 127.0.0.1:8080 --data-dir ./data
```

## CLI

| Flag | Default | Notes |
| --- | --- | --- |
| `--iface` | auto (default route) | LAN interface for capture and TC |
| `--data-dir` | `./data` | SQLite DB, list cache, GeoIP, exports |
| `--http-addr` | `:8080` | REST + WebSocket + embedded PWA |
| `--dns-addr` | `:53` | DNS sinkhole (override to `:5353` without root) |
| `--upstream-dns` | `1.1.1.1:53,9.9.9.9:53` | `tls://host:853` enables DoT |
| `--enable-arp-intercept` | `false` | opt-in; also requires per-device toggle and `ip_forward=1` |
| `--telegram-token`, `--telegram-chat-id` | empty | optional alert webhook |
| `--cleanup-only` | `false` | remove stale HomeSnitch TC filters and exit (systemd `ExecStopPost`) |
| `--no-ebpf` | `false` | run discovery/DNS/API without kernel datapath (dev) |
| `--no-list-fetch` | `false` | use cached blocklists only |

All flags accept `HOMESNITCH_*` environment fallbacks (for example
`HOMESNITCH_DNS_ADDR=:5353`). A JSON/YAML file can be supplied with `--config`.

## Deployment

`deploy/homesnitch.service` runs the daemon with the minimum capabilities
(`CAP_BPF CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE`) and uses
`ExecStopPost=... --cleanup-only` so a `SIGKILL`/OOM never leaves TC filters behind.
ARP interception is off unless explicitly enabled.

## Verification status

_Updated as phases complete. See `docs/VERIFICATION.md` for command transcripts and
unverified gates (this repository is authored on a Windows host without a Linux
kernel, WSL distribution, clang/BPF toolchain, or physical Android device)._
