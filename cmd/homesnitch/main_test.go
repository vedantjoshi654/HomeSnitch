package main

import (
	"strings"
	"testing"
)

func TestRunCleanupOnlyExplicitIface(t *testing.T) {
	if err := run([]string{"--cleanup-only", "--iface", "loopback"}); err != nil {
		t.Fatalf("cleanup-only on loopback failed: %v", err)
	}
}

func TestRunValidationErrors(t *testing.T) {
	if err := run([]string{"--iface", "loopback", "--data-dir", ""}); err == nil || !strings.Contains(err.Error(), "data-dir") {
		t.Fatalf("expected data-dir validation error, got %v", err)
	}
	if err := run([]string{"--iface", "loopback", "--upstream-dns", ""}); err == nil || !strings.Contains(err.Error(), "upstream-dns") {
		t.Fatalf("expected upstream-dns validation error, got %v", err)
	}
	if err := run([]string{"--definitely-invalid-flag"}); err == nil {
		t.Fatal("expected flag parse error")
	}
}
