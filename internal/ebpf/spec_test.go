package ebpf

import (
	"testing"
	"unsafe"

	"github.com/cilium/ebpf"
)

// TestEmbeddedSpecIsWellFormed parses the bpf2go-generated ELF on any host. It
// does not load the programs into a kernel (that gate requires Linux).
func TestEmbeddedSpecIsWellFormed(t *testing.T) {
	spec, err := loadFirewall()
	if err != nil {
		t.Fatalf("loadFirewall: %v", err)
	}
	traffic, ok := spec.Maps["traffic_map"]
	if !ok {
		t.Fatal("traffic_map missing")
	}
	if traffic.Type != ebpf.LRUHash || traffic.MaxEntries != 65536 {
		t.Fatalf("traffic_map type=%v max=%d", traffic.Type, traffic.MaxEntries)
	}
	if traffic.KeySize != 12 || traffic.ValueSize != 24 {
		t.Fatalf("traffic_map key/value sizes = %d/%d, want 12/24", traffic.KeySize, traffic.ValueSize)
	}
	policy, ok := spec.Maps["policy_map"]
	if !ok || policy.Type != ebpf.Hash || policy.MaxEntries != 4096 || policy.KeySize != 4 || policy.ValueSize != 8 {
		t.Fatalf("policy_map = %+v", policy)
	}
	cfg, ok := spec.Maps["config_map"]
	if !ok || cfg.Type != ebpf.Array || cfg.MaxEntries != 4 || cfg.KeySize != 4 || cfg.ValueSize != 4 {
		t.Fatalf("config_map = %+v", cfg)
	}
	statsMap, ok := spec.Maps["stats_map"]
	if !ok || statsMap.Type != ebpf.PerCPUArray || statsMap.MaxEntries != 8 || statsMap.KeySize != 4 || statsMap.ValueSize != 8 {
		t.Fatalf("stats_map = %+v", statsMap)
	}
	dohMap, ok := spec.Maps["doh_ip_map"]
	if !ok || dohMap.Type != ebpf.Hash || dohMap.MaxEntries != 256 || dohMap.KeySize != 4 || dohMap.ValueSize != 1 {
		t.Fatalf("doh_ip_map = %+v", dohMap)
	}
	events, ok := spec.Maps["events"]
	if !ok || events.Type != ebpf.RingBuf || events.MaxEntries != 256*1024 || events.KeySize != 0 {
		t.Fatalf("events map = %+v", events)
	}
	for _, name := range []string{"tc_ingress", "tc_egress"} {
		prog, ok := spec.Programs[name]
		if !ok {
			t.Fatalf("program %s missing", name)
		}
		if prog.Type != ebpf.SchedCLS {
			t.Fatalf("program %s type = %v, want SchedCLS", name, prog.Type)
		}
		if prog.SectionName != "tc" {
			t.Fatalf("program %s section = %q", name, prog.SectionName)
		}
		if prog.Instructions == nil || len(prog.Instructions) == 0 {
			t.Fatalf("program %s has no instructions", name)
		}
	}
	if size := unsafe.Sizeof(firewallFlowKey{}); size != 12 {
		t.Fatalf("Go flow key size = %d", size)
	}
	if size := unsafe.Sizeof(firewallFlowStats{}); size != 24 {
		t.Fatalf("Go flow stats size = %d", size)
	}
	if size := unsafe.Sizeof(firewallDevicePolicy{}); size != 8 {
		t.Fatalf("Go device policy size = %d", size)
	}
}
