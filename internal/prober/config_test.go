package prober_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/agentnameservice/agent-trust-discovery/internal/prober"
)

func TestLoadConfig_ShippedYAML(t *testing.T) {
	s, err := prober.LoadConfig("../../config/prober.yaml")
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if s.TargetURL != "http://localhost:8080" {
		t.Errorf("TargetURL = %q", s.TargetURL)
	}
	if s.TLEventsDir != "fixtures/tl-events" {
		t.Errorf("TLEventsDir = %q", s.TLEventsDir)
	}
	if s.Cadence != 0 {
		t.Errorf("Cadence = %v, want 0 (single pass)", s.Cadence)
	}
	if s.Timeout != 5*time.Second {
		t.Errorf("Timeout = %v, want 5s", s.Timeout)
	}
	if s.AIMID != "did:web:demo-prober.local" {
		t.Errorf("AIMID = %q", s.AIMID)
	}
	if s.DNSAIDResolver != "" || len(s.DNSAIDSVCBKeys) != 0 {
		t.Errorf("dnsaid must ship off: resolver=%q keys=%v", s.DNSAIDResolver, s.DNSAIDSVCBKeys)
	}
}

func TestLoadConfig_DNSAID(t *testing.T) {
	write := func(body string) string {
		p := filepath.Join(t.TempDir(), "c.yaml")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	s, err := prober.LoadConfig(write("dnsaid:\n  resolver: 127.0.0.1:53\n  svcbKeys: { proto: 65481, desc-ref-digest: 65483 }\n"))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if s.DNSAIDResolver != "127.0.0.1:53" || s.DNSAIDSVCBKeys[65481] != "proto" || s.DNSAIDSVCBKeys[65483] != "desc-ref-digest" {
		t.Errorf("got resolver=%q keys=%v", s.DNSAIDResolver, s.DNSAIDSVCBKeys)
	}

	bad := map[string]string{
		"unknown key name":      "dnsaid:\n  resolver: 127.0.0.1:53\n  svcbKeys: { cap: 65400 }\n",
		"standard key number":   "dnsaid:\n  resolver: 127.0.0.1:53\n  svcbKeys: { proto: 1 }\n",
		"reserved 65535":        "dnsaid:\n  resolver: 127.0.0.1:53\n  svcbKeys: { proto: 65535 }\n",
		"one number two names":  "dnsaid:\n  resolver: 127.0.0.1:53\n  svcbKeys: { proto: 65481, title: 65481 }\n",
		"keys without resolver": "dnsaid:\n  svcbKeys: { proto: 65481 }\n",
		"resolver without port": "dnsaid:\n  resolver: 127.0.0.1\n",
	}
	for name, body := range bad {
		if _, err := prober.LoadConfig(write(body)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestLoadConfig_Errors(t *testing.T) {
	if _, err := prober.LoadConfig(filepath.Join(t.TempDir(), "nope.yaml")); err == nil {
		t.Error("expected error for a missing file")
	}
	p := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(p, []byte("probe:\n  timeout: not-a-duration\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := prober.LoadConfig(p); err == nil {
		t.Error("expected error for an invalid timeout duration")
	}
}
