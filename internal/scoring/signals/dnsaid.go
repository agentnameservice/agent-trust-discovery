package signals

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/agentnameservice/agent-trust-discovery/internal/domain"
	"github.com/agentnameservice/agent-trust-discovery/internal/port"
)

// DNSAID scores how well an agent's DNS-AID records agree with its registry
// entry and how strongly they are authenticated, per
// draft-mozleywilliams-dawn-dnsaid-00 and the shared DAWN keys of
// draft-blwm-dawn-common-discovery-parameters-00 (proto, desc-ref,
// desc-ref-digest). See docs/dnsaid-signal.md.
//
// It deliberately does NOT score whether DNS-AID records exist. The draft
// (§6.1) says consumers MUST treat the records as a verifiable transport for
// metadata, not as a trust signal in their own right. So:
//
//   - An agent with no DNS-AID record has no observation (the producer posts
//     none), and AbsenceInformative()==false keeps it out of the roll-up.
//   - Each check counts only when the record makes the claim it checks. A
//     record without desc-ref-digest is not marked down for omitting it.
//   - proto is compared against the protocols the registry lists for the
//     agent, never against an earlier DNS read, so the match cannot be true
//     by construction.
//   - A changed desc-ref-digest is not a risk: the draft calls it a
//     freshness notice, "not a security signal".
type DNSAID struct{}

// Risk codes emitted by the dnsaid signal (design §4.7 naming).
const (
	RiskDNSAIDProtoMismatch  = "INTEGRITY_DNSAID_PROTO_MISMATCH"
	RiskDNSAIDParamMalformed = "INTEGRITY_DNSAID_PARAM_MALFORMED"
	RiskDNSAIDDNSSECBogus    = "INTEGRITY_DNSAID_DNSSEC_BOGUS"
	RiskDNSAIDTLSAMismatch   = "INTEGRITY_DNSAID_TLSA_MISMATCH"
)

// DNSSEC states the producer reports for the DNS-AID answer.
const (
	dnsaidSecure   = "secure"   // AD bit set by a validating resolver
	dnsaidInsecure = "insecure" // answered, not authenticated (unsigned zone)
	dnsaidBogus    = "bogus"    // failed validation; only visible with CD=1
)

// TLSA states, judged by the producer against the certificate it was served
// and cross-checked by Validate.
const (
	tlsaMatch      = "match"       // a DANE-EE record matches the served leaf
	tlsaMismatch   = "mismatch"    // DANE-EE records exist; none match the leaf
	tlsaPresent    = "present"     // TLSA exists but cannot be verified here
	tlsaAbsent     = "absent"      // no TLSA at _<port>._tcp.<owner>
	tlsaNotChecked = "not_checked" // the answer was not DNSSEC-secure
)

// Record sources.
const (
	dnsaidSourceSVCB = "svcb"
	dnsaidSourceTXT  = "txt"
)

type dnsaidValue struct {
	Owner   string         `json:"owner"`
	DNSSEC  string         `json:"dnssec"`
	Records []dnsaidRecord `json:"records"`
	TLSA    *dnsaidTLSA    `json:"tlsa,omitempty"`
}

type dnsaidRecord struct {
	Source   string            `json:"source"`             // svcb | txt
	Priority int               `json:"priority,omitempty"` // SVCB SvcPriority; >0 (ServiceMode)
	Target   string            `json:"target,omitempty"`   // SVCB TargetName
	Params   map[string]string `json:"params"`             // key name → value as published
	// WireKeys maps a name in Params back to the private-use SvcParamKey it
	// was read from (e.g. "proto": "key65481"). The numbers are not assigned
	// yet and differ between implementations, so they are kept as observed.
	WireKeys map[string]string `json:"wireKeys,omitempty"`
}

type dnsaidTLSA struct {
	Status     string        `json:"status"`
	Port       int           `json:"port,omitempty"`
	CertSHA256 string        `json:"certSha256,omitempty"` // hex, served leaf (DER)
	SPKISHA256 string        `json:"spkiSha256,omitempty"` // hex, served leaf SPKI
	Records    []tlsaRecordV `json:"records,omitempty"`
}

type tlsaRecordV struct {
	Usage        int    `json:"usage"`
	Selector     int    `json:"selector"`
	MatchingType int    `json:"matchingType"`
	Data         string `json:"data"` // hex
}

func (DNSAID) ID() domain.SignalID         { return "dnsaid" }
func (DNSAID) Dimension() domain.Dimension { return domain.DimensionIntegrity }
func (DNSAID) Derived() bool               { return false }

// AbsenceInformative reports false: most agents publish no DNS-AID record,
// and that says nothing about the agent (port.AbsenceAware).
func (DNSAID) AbsenceInformative() bool { return false }

var _ port.AbsenceAware = DNSAID{}

func decodeDNSAID(value json.RawMessage) (dnsaidValue, error) {
	var v dnsaidValue
	if err := json.Unmarshal(value, &v); err != nil {
		return dnsaidValue{}, fmt.Errorf("dnsaid: invalid value: %w", err)
	}
	return v, nil
}

// Validate checks the observation shape. It does not judge the records'
// conformance (that is Evaluate's job and is reported, not rejected), but it
// does reject a shape that cannot be scored honestly: no records (absence is
// "post nothing", not an empty list), an unknown dnssec or tlsa state, and a
// TLSA verdict the attached evidence contradicts.
func (DNSAID) Validate(value json.RawMessage) error {
	v, err := decodeDNSAID(value)
	if err != nil {
		return err
	}
	if strings.TrimSpace(v.Owner) == "" {
		return errors.New("dnsaid: owner is required")
	}
	switch v.DNSSEC {
	case dnsaidSecure, dnsaidInsecure, dnsaidBogus:
	default:
		return fmt.Errorf("dnsaid: dnssec must be secure, insecure or bogus, got %q", v.DNSSEC)
	}
	if len(v.Records) == 0 {
		return errors.New("dnsaid: records must be non-empty; an agent with no DNS-AID record gets no observation")
	}
	for i, r := range v.Records {
		if r.Source != dnsaidSourceSVCB && r.Source != dnsaidSourceTXT {
			return fmt.Errorf("dnsaid: records[%d].source must be svcb or txt, got %q", i, r.Source)
		}
		if r.Source == dnsaidSourceSVCB && r.Priority < 1 {
			return fmt.Errorf("dnsaid: records[%d] is AliasMode (priority 0); only ServiceMode records are scored", i)
		}
		// txtvers=1 is the only TXT format defined (common-parameters
		// §3.2.2). A TXT of another version is not one this signal can read,
		// and scoring it would turn "unreadable" into a 0, so the producer
		// leaves it out rather than sending it.
		if r.Source == dnsaidSourceTXT && r.Params["txtvers"] != "1" {
			return fmt.Errorf("dnsaid: records[%d] is a TXT record without txtvers=1", i)
		}
	}
	if v.TLSA != nil {
		if err := validateTLSA(*v.TLSA); err != nil {
			return err
		}
	}
	return nil
}

func validateTLSA(t dnsaidTLSA) error {
	switch t.Status {
	case tlsaMatch, tlsaMismatch:
		// The producer's verdict must follow from the evidence it attached,
		// the same cross-check DriftSignal applies to `matched`.
		got := judgeTLSA(t.Records, t.CertSHA256, t.SPKISHA256)
		if got != t.Status {
			return fmt.Errorf("dnsaid: tlsa.status %q contradicts the attached records (recomputed %q)", t.Status, got)
		}
	case tlsaPresent:
		if len(t.Records) == 0 {
			return errors.New("dnsaid: tlsa.status present needs records")
		}
	case tlsaAbsent, tlsaNotChecked:
	default:
		return fmt.Errorf("dnsaid: unknown tlsa.status %q", t.Status)
	}
	return nil
}

// judgeTLSA compares DANE-EE (usage 3) SHA-256 records (matching type 1)
// against the served leaf: selector 0 is the full certificate, selector 1 its
// SubjectPublicKeyInfo. Other usages need chain validation this signal does
// not do, so a set with no DANE-EE SHA-256 record is "present", unverified.
func judgeTLSA(recs []tlsaRecordV, certHex, spkiHex string) string {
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
			continue // no leaf to compare against
		}
		checkable = true
		if strings.EqualFold(r.Data, want) {
			return tlsaMatch
		}
	}
	if checkable {
		return tlsaMismatch
	}
	return tlsaPresent
}

// check is one applicable conformance check: pass (100) or fail (0).
type check struct {
	name string
	pass bool
}

// Evaluate scores the applicable checks as the integer mean of pass=100 /
// fail=0. A bogus answer short-circuits to 0: the records failed DNSSEC
// validation, so nothing else they claim can be relied on.
func (DNSAID) Evaluate(_ context.Context, agent domain.Agent, obs *domain.SignalObservation) (port.SignalResult, error) {
	if obs == nil {
		// Unreachable through the engine (AbsenceAware excludes it); kept so a
		// direct caller gets a defined answer rather than a panic.
		return port.SignalResult{Raw: 0, Explanation: "no DNS-AID record observed", Attestation: domain.AttestationUnattested}, nil
	}
	v, err := decodeDNSAID(obs.Value)
	if err != nil {
		return port.SignalResult{}, err
	}

	if v.DNSSEC == dnsaidBogus {
		return port.SignalResult{
			Raw:         0,
			Explanation: fmt.Sprintf("DNS-AID records at %s failed DNSSEC validation (bogus); not scored further", v.Owner),
			Attestation: domain.AttestationUnattested,
			RiskCodes:   []string{RiskDNSAIDDNSSECBogus},
		}, nil
	}

	var (
		checks []check
		notes  []string
		risks  []string
	)

	// 1. Well-formed: every scored record's shared DAWN keys parse.
	var malformed []string
	var protos []string
	for i, r := range v.Records {
		for _, problem := range recordProblems(r) {
			malformed = append(malformed, fmt.Sprintf("record %d (%s): %s", i, r.Source, problem))
		}
		if p, ok := r.Params["proto"]; ok && protoValid(p) {
			protos = append(protos, strings.ToLower(p))
		}
		if d, ok := r.Params["desc-ref-digest"]; ok {
			if alg, _, ok := strings.Cut(d, ":"); ok {
				notes = append(notes, fmt.Sprintf("desc-ref-digest uses %s (a freshness check for the descriptor, not scored as a risk)", alg))
			}
		}
	}
	checks = append(checks, check{"records well-formed", len(malformed) == 0})
	if len(malformed) > 0 {
		risks = append(risks, RiskDNSAIDParamMalformed)
		notes = append(notes, "malformed: "+strings.Join(malformed, "; "))
	}

	// 2. proto agrees with the registry. Applies only when a record declares a
	// proto and the registry lists protocols for the agent.
	if len(protos) > 0 && len(agent.Protocols) > 0 {
		registered := make(map[string]bool, len(agent.Protocols))
		for _, p := range agent.Protocols {
			registered[strings.ToLower(p)] = true
		}
		var unknown []string
		for _, p := range protos {
			if !registered[p] {
				unknown = append(unknown, p)
			}
		}
		checks = append(checks, check{"proto matches registry", len(unknown) == 0})
		if len(unknown) > 0 {
			risks = append(risks, RiskDNSAIDProtoMismatch)
			notes = append(notes, fmt.Sprintf("proto %s not among registered protocols %s",
				strings.Join(dedupe(unknown), ","), strings.Join(agent.Protocols, ",")))
		}
	} else if len(protos) == 0 {
		notes = append(notes, "no record declares proto; registry match not checked")
	}

	// 3. DNSSEC. Always applies: the draft says records SHOULD be signed.
	checks = append(checks, check{"dnssec secure", v.DNSSEC == dnsaidSecure})

	// 4. TLSA. Applies only when the answer is secure and a verdict was
	// reached; absence is the draft's default "permissive" posture (§6.2).
	if v.TLSA != nil {
		switch v.TLSA.Status {
		case tlsaMatch:
			checks = append(checks, check{"tlsa matches served certificate", true})
		case tlsaMismatch:
			checks = append(checks, check{"tlsa matches served certificate", false})
			risks = append(risks, RiskDNSAIDTLSAMismatch)
		case tlsaPresent:
			notes = append(notes, "tlsa present but not DANE-EE SHA-256; not verified")
		case tlsaAbsent:
			notes = append(notes, "no tlsa (neutral)")
		}
	}

	passed := 0
	var summary []string
	for _, c := range checks {
		mark := "fail"
		if c.pass {
			passed++
			mark = "pass"
		}
		summary = append(summary, c.name+": "+mark)
	}
	raw := int(math.Round(100 * float64(passed) / float64(len(checks))))
	explanation := fmt.Sprintf("DNS-AID at %s, %d of %d checks pass (%s)",
		v.Owner, passed, len(checks), strings.Join(summary, ", "))
	if len(notes) > 0 {
		explanation += "; " + strings.Join(notes, "; ")
	}
	return port.SignalResult{
		Raw:         raw,
		Explanation: explanation,
		Attestation: domain.AttestationUnattested,
		RiskCodes:   risks,
	}, nil
}

// recordProblems lists the ways a record breaks the common-parameters draft.
func recordProblems(r dnsaidRecord) []string {
	var out []string
	if r.Source == dnsaidSourceSVCB {
		if _, ok := r.Params["alpn"]; !ok {
			out = append(out, "SVCB record has no alpn (MUST)")
		}
	}
	if p, ok := r.Params["proto"]; ok && !protoValid(p) {
		if strings.Contains(p, ",") {
			out = append(out, fmt.Sprintf("proto %q lists several protocols (one per record)", p))
		} else {
			out = append(out, fmt.Sprintf("proto %q does not match ALPHA *(ALPHA / DIGIT / \"-\")", p))
		}
	}
	if d, ok := r.Params["desc-ref"]; ok && (d == "" || strings.ContainsRune(d, 0)) {
		out = append(out, "desc-ref is empty or contains NUL")
	}
	if d, ok := r.Params["desc-ref-digest"]; ok {
		if err := digestValid(d); err != nil {
			out = append(out, "desc-ref-digest "+err.Error())
		}
	}
	return out
}

// protoValid implements proto-value = ALPHA *( ALPHA / DIGIT / "-" ).
func protoValid(s string) bool {
	if s == "" || !isAlpha(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !isAlpha(c) && !isDigit(c) && c != '-' {
			return false
		}
	}
	return true
}

func isAlpha(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }
func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// namedInfoHashLen is the Named Information Hash Algorithm Registry
// (RFC 6920 §9.4): name → digest length in octets.
func namedInfoHashLen(alg string) (int, bool) {
	switch alg {
	case "sha-256", "sha3-256", "blake2s-256", "blake2b-256":
		return 32, true
	case "sha-256-128":
		return 16, true
	case "sha-256-120":
		return 15, true
	case "sha-256-96":
		return 12, true
	case "sha-256-64":
		return 8, true
	case "sha-256-32":
		return 4, true
	case "sha-384", "sha3-384":
		return 48, true
	case "sha-512", "sha3-512", "blake2b-512":
		return 64, true
	case "sha3-224":
		return 28, true
	}
	return 0, false
}

// digestValid implements digest-value = hash-alg ":" base64url-value, with the
// registered-name and decoded-length checks of common-parameters §3.2.5.
func digestValid(s string) error {
	alg, val, ok := strings.Cut(s, ":")
	if !ok || alg == "" || val == "" {
		return fmt.Errorf("%q is not hash-alg:base64url", s)
	}
	want, known := namedInfoHashLen(strings.ToLower(alg))
	if !known {
		return fmt.Errorf("algorithm %q is not in the Named Information Hash Algorithm Registry", alg)
	}
	for i := range len(val) {
		c := val[i]
		if !isAlpha(c) && !isDigit(c) && c != '-' && c != '_' && c != '=' {
			return errors.New("value has a character outside base64url")
		}
	}
	enc := base64.RawURLEncoding
	if strings.HasSuffix(val, "=") {
		enc = base64.URLEncoding
	}
	b, err := enc.DecodeString(val)
	if err != nil {
		return errors.New("value is not valid base64url")
	}
	if len(b) != want {
		return fmt.Errorf("decodes to %d octets, %s produces %d", len(b), alg, want)
	}
	return nil
}

func dedupe(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
