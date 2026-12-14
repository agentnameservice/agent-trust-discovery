package prober_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/agentnameservice/agent-trust-discovery/internal/prober"
	"github.com/agentnameservice/agent-trust-discovery/internal/scoring/signals"
	"github.com/agentnameservice/agent-trust-discovery/internal/tlevent"
)

type mockDNSAID struct {
	lookups map[string]prober.DNSAIDLookup
	err     error
	asked   *[]string
}

func (m mockDNSAID) DNSAID(_ context.Context, owner string) (prober.DNSAIDLookup, error) {
	if m.asked != nil {
		*m.asked = append(*m.asked, owner)
	}
	if m.err != nil {
		return prober.DNSAIDLookup{}, m.err
	}
	return m.lookups[owner], nil
}

func runWithDNSAID(t *testing.T, cert prober.CertResult, d prober.DNSAIDProbe, e tlevent.Event) map[string]map[string]any {
	t.Helper()
	url, last := recordingServer(t, http.StatusOK)
	p := prober.New(prober.Config{BaseURL: url, DNSAID: d}, mockProbe{cert: cert}, nil)
	if _, err := p.RunOnce(context.Background(), []tlevent.Event{e}); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	return decodeObs(t, *last)
}

// The prober's dnsaid value must be one the signal accepts: the HTTP JSON is
// the only coupling between them, so this is the contract test.
func mustValidate(t *testing.T, o map[string]any) {
	t.Helper()
	b, err := json.Marshal(o["value"])
	if err != nil {
		t.Fatal(err)
	}
	if err := (signals.DNSAID{}).Validate(b); err != nil {
		t.Fatalf("dnsaid value rejected by the signal: %v; value=%s", err, b)
	}
}

func TestDNSAID_NotConfiguredEmitsNothing(t *testing.T) {
	obs := runWithDNSAID(t, prober.CertResult{Type: "DV"}, nil, sampleEvent())
	if _, ok := obs["dnsaid"]; ok {
		t.Error("dnsaid emitted with no DNSAIDProbe configured")
	}
}

// No record is the normal case. It must produce no observation, not a
// score-0 one: the signal is absence-aware and a 0 would divide integrity.
func TestDNSAID_NoRecordEmitsNothing(t *testing.T) {
	obs := runWithDNSAID(t, prober.CertResult{Type: "DV"}, mockDNSAID{}, sampleEvent())
	if _, ok := obs["dnsaid"]; ok {
		t.Error("dnsaid emitted for an owner with no DNS-AID record")
	}
	if _, ok := obs["certtype"]; !ok {
		t.Error("other signals must still be emitted")
	}
}

func TestDNSAID_LookupErrorEmitsNothing(t *testing.T) {
	obs := runWithDNSAID(t, prober.CertResult{Type: "DV"}, mockDNSAID{err: errors.New("i/o timeout")}, sampleEvent())
	if _, ok := obs["dnsaid"]; ok {
		t.Error("dnsaid emitted for a failed lookup")
	}
}

func TestDNSAID_QueriesNormalizedFlatOwner(t *testing.T) {
	var asked []string
	e := sampleEvent()
	e.Agent.Host = "Booking.Example.COM."
	runWithDNSAID(t, prober.CertResult{}, mockDNSAID{asked: &asked}, e)
	if len(asked) != 1 || asked[0] != "booking.example.com" {
		t.Errorf("queried %v, want [booking.example.com]", asked)
	}
}

func TestDNSAID_EmitsRecordsAndTLSAVerdict(t *testing.T) {
	cert := prober.CertResult{Fingerprint: "SHA256:AB12", Type: "DV", SPKISHA256: "cd34"}
	cases := []struct {
		name   string
		lookup prober.DNSAIDLookup
		want   string
	}{
		{"insecure: tlsa not checked", prober.DNSAIDLookup{DNSSEC: "insecure"}, "not_checked"},
		{"secure, no tlsa", prober.DNSAIDLookup{DNSSEC: "secure", TLSAChecked: true, TLSAPort: 443}, "absent"},
		{"spki match", prober.DNSAIDLookup{DNSSEC: "secure", TLSAChecked: true, TLSAPort: 443,
			TLSA: []prober.TLSARecord{{Usage: 3, Selector: 1, MatchingType: 1, Data: "cd34"}}}, "match"},
		{"full-cert match", prober.DNSAIDLookup{DNSSEC: "secure", TLSAChecked: true, TLSAPort: 443,
			TLSA: []prober.TLSARecord{{Usage: 3, Selector: 0, MatchingType: 1, Data: "ab12"}}}, "match"},
		{"mismatch", prober.DNSAIDLookup{DNSSEC: "secure", TLSAChecked: true, TLSAPort: 443,
			TLSA: []prober.TLSARecord{{Usage: 3, Selector: 1, MatchingType: 1, Data: "ffff"}}}, "mismatch"},
		{"PKIX-EE is only present", prober.DNSAIDLookup{DNSSEC: "secure", TLSAChecked: true, TLSAPort: 443,
			TLSA: []prober.TLSARecord{{Usage: 1, Selector: 0, MatchingType: 1, Data: "ab12"}}}, "present"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.lookup.Records = []prober.DNSAIDRecord{{
				Source: "txt", Params: map[string]string{"txtvers": "1", "proto": "a2a"},
			}, {
				Source: "svcb", Priority: 1, Target: ".",
				Params:   map[string]string{"alpn": "h2", "proto": "mcp"},
				WireKeys: map[string]string{"proto": "key65481"},
			}}
			obs := runWithDNSAID(t, cert, mockDNSAID{lookups: map[string]prober.DNSAIDLookup{"booking.example.com": tc.lookup}}, sampleEvent())
			o, ok := obs["dnsaid"]
			if !ok {
				t.Fatal("dnsaid not emitted")
			}
			mustValidate(t, o)
			v := o["value"].(map[string]any)
			if got := v["tlsa"].(map[string]any)["status"]; got != tc.want {
				t.Errorf("tlsa.status = %v, want %s", got, tc.want)
			}
			if v["owner"] != "booking.example.com" || len(v["records"].([]any)) != 2 {
				t.Errorf("unexpected value %v", v)
			}
		})
	}
}

// A failed handshake leaves no leaf to compare, so a DANE-EE record cannot
// be judged a mismatch: it is reported as present, unverified.
func TestDNSAID_CertFailureDoesNotManufactureMismatch(t *testing.T) {
	lk := prober.DNSAIDLookup{DNSSEC: "secure", TLSAChecked: true, TLSAPort: 443,
		Records: []prober.DNSAIDRecord{{Source: "txt", Params: map[string]string{"txtvers": "1"}}},
		TLSA:    []prober.TLSARecord{{Usage: 3, Selector: 1, MatchingType: 1, Data: "cd34"}}}
	url, last := recordingServer(t, http.StatusOK)
	p := prober.New(prober.Config{BaseURL: url, DNSAID: mockDNSAID{lookups: map[string]prober.DNSAIDLookup{"booking.example.com": lk}}},
		mockProbe{certErr: errors.New("connection refused")}, nil)
	if _, err := p.RunOnce(context.Background(), []tlevent.Event{sampleEvent()}); err != nil {
		t.Fatal(err)
	}
	o := decodeObs(t, *last)["dnsaid"]
	mustValidate(t, o)
	if got := o["value"].(map[string]any)["tlsa"].(map[string]any)["status"]; got != "present" {
		t.Errorf("tlsa.status = %v, want present", got)
	}
}
