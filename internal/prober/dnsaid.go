package prober

import (
	"context"
	"strings"

	"github.com/agentnameservice/agent-trust-discovery/internal/tlevent"
)

// DNSAIDProbe looks up an agent's DNS-AID records (draft-mozleywilliams-
// dawn-dnsaid-00) at its flat owner name. It is optional: a Prober built
// without one emits no dnsaid observations. The real implementation (a
// DNSSEC-aware stub resolver) lives in cmd/agent-prober.
type DNSAIDProbe interface {
	// DNSAID returns the DNS-AID records at owner. An owner that publishes
	// none returns a lookup with no Records and a nil error; a non-nil error
	// means the question could not be answered (timeout, refused, SERVFAIL
	// that is not a validation failure).
	DNSAID(ctx context.Context, owner string) (DNSAIDLookup, error)
}

// DNSAIDLookup is what one owner name yields.
type DNSAIDLookup struct {
	DNSSEC  string         // secure | insecure | bogus
	Records []DNSAIDRecord // SVCB ServiceMode and txtvers=1 TXT records
	// TLSA is the RRset at _<TLSAPort>._tcp.<owner>. It is looked up only
	// when DNSSEC is secure, and TLSAChecked says whether it was.
	TLSAChecked bool
	TLSAPort    int
	TLSA        []TLSARecord
}

// DNSAIDRecord is one record, with its keys by name.
type DNSAIDRecord struct {
	Source   string            // svcb | txt
	Priority int               // SVCB only
	Target   string            // SVCB only
	Params   map[string]string // key name → value as published
	WireKeys map[string]string // name → private-use key it was read from
}

// TLSARecord is one TLSA RR (RFC 6698), Data in lower-case hex.
type TLSARecord struct {
	Usage, Selector, MatchingType int
	Data                          string
}

// dnsaidValue mirrors the dnsaid signal's observation schema. Duplicated
// rather than imported, as wire.go explains: the HTTP JSON is the contract.
type dnsaidValue struct {
	Owner   string         `json:"owner"`
	DNSSEC  string         `json:"dnssec"`
	Records []dnsaidRecord `json:"records"`
	TLSA    *dnsaidTLSA    `json:"tlsa,omitempty"`
}

type dnsaidRecord struct {
	Source   string            `json:"source"`
	Priority int               `json:"priority,omitempty"`
	Target   string            `json:"target,omitempty"`
	Params   map[string]string `json:"params"`
	WireKeys map[string]string `json:"wireKeys,omitempty"`
}

type dnsaidTLSA struct {
	Status     string       `json:"status"`
	Port       int          `json:"port,omitempty"`
	CertSHA256 string       `json:"certSha256,omitempty"`
	SPKISHA256 string       `json:"spkiSha256,omitempty"`
	Records    []tlsaRecord `json:"records,omitempty"`
}

type tlsaRecord struct {
	Usage        int    `json:"usage"`
	Selector     int    `json:"selector"`
	MatchingType int    `json:"matchingType"`
	Data         string `json:"data"`
}

// dnsaidObservation probes one agent and returns its dnsaid observation, or
// false when there is nothing to send.
//
// Unlike the other probes this one skips rather than emitting a score-0
// value. That is deliberate: an owner name with no DNS-AID record is the
// normal case, not a failure, and the dnsaid signal is absence-aware, so the
// only honest way to say "nothing published" is to send nothing. A lookup
// error is logged and also sends nothing, because a timeout says nothing
// about the agent either.
func (p *Prober) dnsaidObservation(ctx context.Context, e tlevent.Event, cert CertResult, certErr error, mk func(string, any) observationWire) (observationWire, bool) {
	owner := normalizeOwner(e.Agent.Host)
	if owner == "" {
		return observationWire{}, false
	}
	lk, err := p.cfg.DNSAID.DNSAID(ctx, owner)
	if err != nil {
		p.logger.WarnContext(ctx, "prober: probe failed",
			"agentId", e.ANSID, "host", e.Agent.Host, "signal", "dnsaid", "name", owner, "error", err)
		return observationWire{}, false
	}
	if len(lk.Records) == 0 {
		return observationWire{}, false
	}

	v := dnsaidValue{Owner: owner, DNSSEC: lk.DNSSEC}
	for _, r := range lk.Records {
		v.Records = append(v.Records, dnsaidRecord(r))
	}

	switch {
	case !lk.TLSAChecked:
		v.TLSA = &dnsaidTLSA{Status: "not_checked"}
	case len(lk.TLSA) == 0:
		v.TLSA = &dnsaidTLSA{Status: "absent", Port: lk.TLSAPort}
	default:
		t := &dnsaidTLSA{Port: lk.TLSAPort}
		if certErr == nil {
			t.CertSHA256 = strings.ToLower(strings.TrimPrefix(cert.Fingerprint, "SHA256:"))
			t.SPKISHA256 = strings.ToLower(cert.SPKISHA256)
		}
		for _, r := range lk.TLSA {
			t.Records = append(t.Records, tlsaRecord(r))
		}
		t.Status = judgeTLSA(t.Records, t.CertSHA256, t.SPKISHA256)
		v.TLSA = t
	}
	return mk("dnsaid", v), true
}

// judgeTLSA mirrors the dnsaid signal's check (which Validate re-runs): a
// DANE-EE (usage 3) SHA-256 (matching type 1) record over the full leaf
// (selector 0) or its SPKI (selector 1) either matches the leaf the TLS probe
// was served or it does not. Any other usage needs chain validation, so a set
// without a checkable record is only "present".
func judgeTLSA(recs []tlsaRecord, certHex, spkiHex string) string {
	checkable := false
	for _, r := range recs {
		if r.Usage != 3 || r.MatchingType != 1 {
			continue
		}
		var want string
		switch r.Selector {
		case 0:
			want = certHex
		case 1:
			want = spkiHex
		default:
			continue
		}
		if want == "" {
			continue
		}
		checkable = true
		if strings.EqualFold(r.Data, want) {
			return "match"
		}
	}
	if checkable {
		return "mismatch"
	}
	return "present"
}

// normalizeOwner lower-cases a host and drops a trailing dot, so the owner
// name the observation names compares equal to the one that was queried.
func normalizeOwner(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}
