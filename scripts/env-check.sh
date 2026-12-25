#!/usr/bin/env bash
# Phase 0 environment verification for HomeSnitch build hosts.
set -u
fail=0

section() { printf '\n== %s ==\n' "$1"; }

section "Kernel"
if [ "$(uname -s)" != "Linux" ]; then
  echo "FAIL: Linux host required (got $(uname -s))"
  fail=1
else
  krel="$(uname -r)"
  echo "kernel: $krel"
  kver="${krel%%-*}"
  IFS=. read -r major minor _ <<<"$kver"
  if [ "${major:-0}" -gt 5 ] || { [ "${major:-0}" -eq 5 ] && [ "${minor:-0}" -ge 8 ]; }; then
    echo "PASS: kernel >= 5.8"
  else
    echo "FAIL: kernel 5.8+ required for BPF ring buffers"
    fail=1
  fi
fi

section "BTF"
if [ -r /sys/kernel/btf/vmlinux ]; then
  echo "PASS: /sys/kernel/btf/vmlinux present"
else
  echo "FAIL: /sys/kernel/btf/vmlinux missing (CONFIG_DEBUG_INFO_BTF=y required)"
  fail=1
fi

section "Toolchain"
for cmd in clang bpftool go node npm make; do
  if command -v "$cmd" >/dev/null 2>&1; then
    printf '%-8s %s\n' "$cmd" "$(command -v "$cmd")"
  else
    echo "MISSING: $cmd"
    fail=1
  fi
done

if command -v clang >/dev/null 2>&1; then
  clang --version | head -n 1
  if ! clang --print-targets 2>/dev/null | grep -q 'bpf'; then
    echo "FAIL: clang lacks the BPF target"
    fail=1
  fi
fi
if command -v bpftool >/dev/null 2>&1; then bpftool --version; fi
if command -v go >/dev/null 2>&1; then
  go version
  gover="$(go env GOVERSION | sed -E 's/^go([0-9]+)\.([0-9]+).*/\1 \2/')"
  IFS=' ' read -r gomaj gomin <<<"$gover"
  if [ "${gomaj:-0}" -lt 1 ] || { [ "${gomaj:-0}" -eq 1 ] && [ "${gomin:-0}" -lt 23 ]; }; then
    echo "FAIL: Go 1.23+ required"
    fail=1
  fi
fi
if command -v node >/dev/null 2>&1; then
  echo "node $(node --version)"
  nodemaj="$(node --version | sed -E 's/^v([0-9]+).*/\1/')"
  if [ "${nodemaj:-0}" -lt 20 ]; then echo "FAIL: Node.js 20+ required"; fail=1; fi
fi

section "libbpf headers"
if printf '#include <bpf/bpf_helpers.h>\n#include <bpf/bpf_endian.h>\n' | clang -x c -fsyntax-only -target bpf - 2>/dev/null; then
  echo "PASS: bpf_helpers.h and bpf_endian.h found"
else
  echo "MISSING: libbpf-dev headers (install libbpf-dev / libbpf-devel)"
  fail=1
fi

section "Result"
if [ "$fail" -eq 0 ]; then
  echo "env-check: PASS"
  exit 0
fi
echo "env-check: FAIL"
exit 1
