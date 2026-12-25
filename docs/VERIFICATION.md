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
- Commit `4a25a1e`, annotated tag `checkpoint-phase-2`.
