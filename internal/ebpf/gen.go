// Package ebpf loads and attaches HomeSnitch's TC classifier, syncs per-IP
// policy flags, drains flow counters, and decodes ring-buffer security events.
package ebpf

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror" -target bpfel,bpfeb firewall ../../bpf/firewall.c -- -I../../bpf -I../../bpf/headers -I../../bpf/include
