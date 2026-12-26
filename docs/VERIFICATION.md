# HomeSnitch verification log

This file records only commands that were actually run and their observed outcomes.
Anything not run on suitable hardware is listed as **UNVERIFIED** rather than passed.

Build host used for all entries unless noted: Windows 11, Go 1.27.5 (installed under
`%TEMP%\opencode\tools\go`), Node v22.14.0, npm 10.9.2, JDK 21, Android SDK
platforms 24–34; LLVM/clang 23.1.7 was installed for BPF compilation. No Linux
kernel, no WSL distribution, no systemd, no Android device/emulator.

## Phase 0 — Bootstrap

- `scripts/env-check.sh` was written but **UNVERIFIED** (requires Linux host with kernel
  >= 5.8, BTF, clang, bpftool, Go, Node).
- Go 1.27.5, Node 22.14.0, npm 10.9.2, Java 21, git and Android SDK were confirmed
  present on the Windows host. `make`, `clang`, `bpftool`, and WSL were absent at
  Phase 0 time (clang 23.1.7 installed later via `winget install LLVM.LLVM`).
- Commit `7bc324b`, annotated tag `checkpoint-phase-0`.

## Phase 1 — Storage and discovery

- `go test ./internal/storage/... ./internal/discovery/... ./internal/config/...`
  → `ok storage`, `ok discovery`, `config [no test files]`.
- `go build ./cmd/homesnitch` → exit 0.
- Live 30-second AF_PACKET LAN capture: **UNVERIFIED** (Linux only).
- Commit `1298c68`, annotated tag `checkpoint-phase-1`.

## Phase 2 — eBPF/TC datapath

- `bpf/vmlinux.h` fetched from `cloudflare/ebpf_exporter` (`include/x86/vmlinux.h`,
  3,250,378 bytes, CO-RE BTF dump) so BPF objects can be compiled away from a Linux
  kernel; `make vmlinux` on a Linux host is the canonical path.
- `bpf/include/bpf/{bpf_helpers.h,bpf_helper_defs.h,bpf_endian.h}` vendored from
  `cilium/ebpf@v0.22.0/examples/headers`.
- `bpf2go` was built from `cilium/ebpf@v0.22.0` sources with the `!windows` build tag
  stripped in a scratch copy (upstream excludes Windows). Command:
  `bpf2go -cc clang -cflags "-O2 -g -Wall -Werror" -target bpfel,bpfeb firewall ../../bpf/firewall.c -- -I../../bpf -I../../bpf/headers -I../../bpf/include`
  using clang 23.1.7 → exit 0, producing `firewall_bpfel.{go,o}` and
  `firewall_bpfeb.{go,o}` (20,936 / 21,640 byte ELF objects with `tc`, `.maps`,
  `license` sections; `llvm-objdump -h` confirmed).
- `go test ./internal/ebpf/...` → `ok` (parses the embedded ELF, checks map types,
  sizes, program types `SchedCLS`, and Go struct sizes 12/24/8 bytes).
- `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./internal/ebpf` and the full daemon
  build for linux/amd64 and linux/arm64 → exit 0 (static binaries, no cgo).
- `go test ./internal/daemon/...` → `ok` (daemon starts on loopback with `--no-ebpf`
  semantics, SQLite created, context cancel returns cleanly within 5 s).
- Windows binary smoke (`homesnitch --data-dir <tmp> --http-addr 127.0.0.1:18080`):
  started, logged `eBPF datapath unavailable ... running without kernel enforcement`
  and `passive capture unavailable on this platform`, created `homesnitch.db` +
  WAL, then was terminated by the harness.
- Kernel load/attach, TC filter blocking, `Checkpoint`/`TC_ACT_SHOT`, ring-buffer
  events, and stale-filter cleanup on a real veth/Linux kernel: **UNVERIFIED**
  (requires Linux with CAP_BPF/CAP_NET_ADMIN; no Linux host available).
- Commit `3f3afbc`, annotated tag `checkpoint-phase-2` (the first draft logged a
  pre-amend hash; `3f3afbc` is the tagged commit).

## Phase 3 — DNS sinkhole, enrichment, policy

- `go test ./...` → `ok` for daemon, discovery, dns, ebpf, enrich, policy, storage
  (`config`, `model`, `cmd` have no test files); `go vet ./...` clean.
- DNS resolver on real loopback UDP/TCP sockets with local test upstreams: sinkhole
  A/AAAA replies (never forwarded), NXDOMAIN pass-through, TTL cache with TTL rewrite,
  UDP→TCP retry when the upstream answers TC=1, per-device allow/block overrides,
  time-boxed bypass (`action:"bypassed"`, manual blocks still win), manual quarantine
  and schedule quarantine via `EffectiveFlags` callback, batched DNS log rows flushed
  on shutdown (0 dropped), daemon-level end-to-end test (telemetry sinkholed from the
  built-in seeds, allowed domain answered by upstream, DoH hostname alert persisted
  with 1-hour de-duplication, schedule quarantine applied to DNS and datapath flags).
- Blocklist manager tested against `httptest` sources: fetch + validate + atomic cache
  replace, HTTP 502 / empty-list failures keep the previous cache, offline reload with
  downloads disabled, garbage HTML rejected.
- Live fetch gate (`go test -tags livefetch -run TestLiveFetchRealLists ./internal/dns`,
  2026-12-25): downloaded StevenBlack unified → 91,955 ads rules and OISD big wildcard
  → 195,761 tracking rules in 1m2s; total 287,742 rules including 26 built-in telemetry
  seeds; an offline manager reloaded the cache with the same 287,742 rules. The first
  attempt failed because the 30 s HTTP timeout cut OISD off; the timeout was raised to
  2 minutes (lists refresh in the background and keep the old cache on failure).
- Policy tests: weekday windows (bit 0 = Monday), overnight windows crossing midnight,
  `start == end` 24-hour windows, `effective = manual | schedule`, class and device
  targets, playbook auto-quarantine of a laterally-scanning device only when the class
  playbook is enabled, and signed bundle export → verify → import into a fresh store
  (overrides keyed by primary MAC, canonical SHA-256 over sorted JSON; tampered,
  bad-schema and malformed bundles rejected without side effects).
- Enrichment tests use MaxMind's public `GeoIP2-City-Test.mmdb` and
  `GeoLite2-ASN-Test.mmdb` (stored under `internal/enrich/testdata/`): ISO country and
  ASN organization lookups, private/loopback → `LAN`/`Local network`, missing and
  corrupt databases degrade to warnings; the daemon enriches traffic records through
  the same reader and leaves unknown public IPs empty so storage records its
  `Unresolved (Add GeoLite2 .mmdb)` marker.
- `bpf/firewall.c` now emits the external-DNS event for dport 53 **or** 853 (DoT);
  ELF objects were regenerated with clang 23.1.7 + bpf2go and
  `go test ./internal/ebpf/...` passes. DoH hostname detection covers a built-in list
  of well-known DoH/DoT endpoints and raises the same de-duplicated `external_dns`
  alert.
- Static `GOOS=linux CGO_ENABLED=0` builds: amd64 18,923,680 bytes, arm64 17,957,024
  bytes (`-trimpath -ldflags "-s -w -X main.version=0.3.0-phase3"`), exit 0.
- Real-router DNS traffic, port-853 blocking/event delivery on a live kernel, and
  operator-supplied production GeoLite2 databases: **UNVERIFIED** (no Linux router or
  licensed `.mmdb` files on the build host; loopback sockets and MaxMind test databases
  were used instead).
- Commit `a5c1842` (Phase 3 code commit; this documentation follow-up carries the hash), annotated tag `checkpoint-phase-3`.

## Phases 4–7 — API, PWA, Windows Engine, Anomaly/Notify/ARP, Soak & Android

Commands below were executed directly on the Windows 11 build host (Go 1.27.5,
LLVM/clang 23.1.7, Node v22.14.0, JDK 21, Gradle 8.7, Android SDK API 34) after the
final edits to `internal/`, `cmd/`, `web/`, and `android/`:

- **Full Go Test Suite (`go test -count=1 ./...`):**
  Passed with exit code `0` across all **13** packages with test files (`internal/model`
  has no test files):
  - `cmd/homesnitch` (`2.786s`): CLI `--cleanup-only` execution (`TestRunCleanupOnlyExplicitIface`)
    and validation/unknown-flag error paths (`TestRunValidationErrors`).
  - `internal/anomaly` (`0.122s`): 7-day rolling baseline (mean/stddev/MAD),
    upload spike (`> max(mean+3*stddev, 25 MB)`), Class C new-country alert, 10-second
    lateral scan aggregator + auto-quarantine, periodic beaconing CV (`< 0.08`) vs
    random jitter, and Shannon-entropy DNS DGA/tunneling detection.
  - `internal/api` (`19.590s`): embedded PWA asset serving (`TestEmbeddedPWAIsServed`),
    auth gates (`428` uninitialized, `401` unauthenticated, `403` CSRF, rate limiting),
    `/api/v1/*` compatibility aliases, QR pairing payload generation, and signed JSON
    config bundle tamper rejection.
  - `internal/config` (`0.235s`): JSON/YAML/`HOMESNITCH_*` env/CLI precedence
    (`TestParsePrecedenceJSONYAMLAndEnv`), UDP/DoT/DoH upstream parsing (`TestUpstreamsParsing`),
    subdir validation (`TestValidateAndEnsureDataDir`), and Windows `iphlpapi.dll` interface
    detection (`TestWindowsInterfaceDetection`).
  - `internal/daemon` (`11.394s`): closed-loop discovery → Class C → lateral scan
    playbook auto-quarantine → REST restore & 15-min bypass (`TestDaemonClosedLoopDiscoveryLateralScanPlaybookAndRecovery`),
    10,000-query DNS + SQLite traffic soak (`TestDaemon10kDNSAndTrafficSoakUnder80MB`:
    `2.561s`, `256.142 µs` avg/query, `5.57 MB` live heap, `0` errors), repeated startup/shutdown
    goroutine check (`TestDaemonNoGoroutineLeakOnRepeatedRestart`), and `/api/v1/tokens` +
    `/api/v1/android/sync` + `/api/v1/ws` `traffic_tick` test (`TestDaemonAPIv1TokenWSAndAndroidSync`).
  - `internal/discovery` (`0.232s`): ARP, DHCP (Options 12/55/60), mDNS (`PTR`/`SRV`/`TXT`
    `fn=`/`ty=`/`md=`), SSDP parsers, OUI vendor lookup, Policy Class A/B/C/D rules,
    and randomized-MAC merge scoring.
  - `internal/dns` (`19.029s`): pointer-free CSR compact suffix trie (250k rules built
    in `9.66 MB` heap delta / `2.28 MB` arena; 10k live UDP cached queries averaged
    `596.803 µs`), O(1) LRU cache, RFC 8484 DoH upstream, CNAME-cloaking check, Firefox
    `use-application-dns.net` canary, undiscovered-client default sinkhole protection
    (`TestServerBlocksListedDomainsForUndiscoveredClientIP`), and 15-min bypass.
  - `internal/ebpf` (`0.361s`): CO-RE ELF validation for regenerated `firewall.c`
    (bidirectional `policy_map`, per-CPU `stats_map`, `doh_ip_map`) + Windows WFP
    struct ABI (`TestWindowsWFPStructABI`), Npcap packet accounting (`TestWindowsPacketAccountingAndEvents`),
    and lifecycle (`TestWindowsManagerOpenCloseLifecycle`).
  - `internal/enrich` (`0.178s`): MaxMind test `.mmdb` GeoIP/ASN lookups, missing-DB
    fallback, O(1) `IPDomainCache` LRU/TTL expiry (`TestIPDomainCacheLRUAndExpiration`),
    and plain-English templates (`TestPlainDeviceSummaryIncludesDomainHint`).
  - `internal/intercept` (`0.239s`): opt-in ARP pre-flight checks and guaranteed
    5-packet gateway/target ARP restoration on stop (`TestARPPreFlightAnd5PacketRestore`).
  - `internal/notify` (`1.339s`): bounded Telegram delivery queue with per-key 60s
    rate limiting, `critical` alert bypass, and HTTP 429 retry-after backoff.
  - `internal/policy` (`0.112s`): schedule window evaluation (midnight wrap & weekday
    masks), effective flag bitmask computation, and canonical bundle signatures.
  - `internal/storage` (`0.525s`): SQLite WAL initialization, schema migrations,
    hourly traffic rollup, and 30-day retention pruner (`TestRollupAnd30DayRetentionPruner`).
- **Live Windows Static Binary Smoke Test (`homesnitch.exe --iface loopback --http-addr 127.0.0.1:18480 --dns-addr 127.0.0.1:15353 --no-list-fetch`):**
  Passed (`exit 0`): `/api/v1/health` (`ok=true`), `/api/v1/auth/status` (`setup_required=true`,
  `authenticated=false`), `/api/v1/auth/setup` + CSRF `/api/v1/tokens` pairing payload
  (`lan_url=http://192.168.29.192:18480`), live UDP DNS sinkhole queries to `app-measurement.com`
  and `doubleclick.net` returned `0.0.0.0` (`runtime`/`/api/v1/settings` `dns_stats`:
  `total_queries=2`, `blocked=2`), and created `homesnitch.db`.
- **Static Analysis (`go vet`):**
  Passed with exit code `0` for both host Windows (`go vet ./...`) and target Linux
  (`GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet ./...`).
- **Static Cross-Builds (`CGO_ENABLED=0 -trimpath -ldflags="-s -w" ./cmd/homesnitch`):**
  All 3 targets built with exit code `0`:
  - `windows/amd64`: `20,541,952` bytes
  - `linux/amd64`: `21,668,000` bytes
  - `linux/arm64`: `20,578,464` bytes
- **Frontend PWA (`cd web`):**
  - Unit tests (`tests/format.test.ts` compiled via `tsc` + executed under Node v22.14.0):
    `all assertions passed` (`exit 0`).
  - Typecheck & production bundle (`npm run typecheck && npm run build`): Passed (`exit 0`,
    `vite build` transformed 2,260 modules into `dist/index.html` `1.11 kB`,
    `dist/assets/index-GmyNb_rN.css` `32.46 kB`, `dist/assets/index-umdqtI2J.js` `735.76 kB`).
- **Native Android App (`cd android && .\gradlew.bat test assembleDebug --no-daemon`):**
  `BUILD SUCCESSFUL in 2m 10s` (exit code `0`):
  - `ApiClientFailoverAndSerializationTest`: `2/2` passed (`automaticFailoverAndFullApiRoundTrips`
    over local loopback `ServerSocket` servers verifying LAN 503 → Tailscale 200 failover,
    Bearer auth, JSON decoding, PATCH/POST policy/bypass/sync payloads; and
    `concurrentBlocklistReadsDuringAtomicSwapAreSafe`).
  - `DnsPacketParserTest`: `3/3` passed (`parseAndSynthesizeBlockedIPv4ResponseWithValidChecksums`,
    `extractCnameTargetsAndRoundTripForwardedResponse`, `parseAndSynthesizeIPv6AndNxdomain`).
  - `BlocklistAndFailoverTest`: `3/3` passed (`suffixTrieOverridesAndBypassWorkDeterministically`,
    `parsesHostsAndAdblockLinesSafely`, `qrPayloadAndLanTailscaleCandidateOrdering`).
  - Debug APK: `android/app/build/outputs/apk/debug/app-debug.apk`.

### Unverified Gates (Require Linux Kernel / Physical Hardware / gcc)

- **`go test -race ./...`:** **UNVERIFIED** on this Windows host (no `gcc` / C compiler
  on PATH for Go's race detector).
- **Linux Kernel Datapath & Systemd Soak:** **UNVERIFIED** — live `clsact` TC attach,
  `tc filter show` inspection, `TC_ACT_SHOT` packet drop verification on a Linux `veth`
  pair, `SIGKILL` + `systemd` `--cleanup-only` restart, and live Linux `AF_PACKET` /
  ARP redirection require a Linux kernel `>= 5.8` with BTF and root/`CAP_BPF`.
- **Android Device / Emulator Execution:** **UNVERIFIED** — installing `app-debug.apk`
  on physical Android hardware/emulator, scanning QR codes with device camera,
  toggling LAN device policy live over Wi-Fi/Tailscale, and exercising TUN
  `LocalDnsVpnService` + `AndroidLanScanner` against real Wi-Fi traffic require an
  Android device or running emulator image.
