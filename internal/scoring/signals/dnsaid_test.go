package signals_test

import (
	"context"
	"strings"
	"testing"

	"github.com/agentnameservice/agent-trust-discovery/internal/domain"
	"github.com/agentnameservice/agent-trust-discovery/internal/port"
	"github.com/agentnameservice/agent-trust-discovery/internal/scoring/signals"
)

// A sha-256 digest of 32 zero octets, padded base64url (44 chars).
const zeroSHA256 = "sha-256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

func TestDNSAIDIsAbsenceAware(t *testing.T) {
	var s port.Signal = signals.DNSAID{}
	aa, ok := s.(port.AbsenceAware)
	if !ok || aa.AbsenceInformative() {
		t.Fatal("dnsaid must be AbsenceAware with AbsenceInformative()==false: most agents publish no DNS-AID record, and that says nothing about them")
	}
}

func TestDNSAIDValidate(t *testing.T) {
	s := signals.DNSAID{}
	ok := []string{
		`{"owner":"a.example.com","dnssec":"insecure","records":[{"source":"txt","params":{"txtvers":"1","proto":"a2a"}}]}`,
		`{"owner":"a.example.com","dnssec":"secure","records":[{"source":"svcb","priority":1,"target":".","params":{"alpn":"h2"}}],"tlsa":{"status":"absent"}}`,
		`{"owner":"a.example.com","dnssec":"secure","records":[{"source":"svcb","priority":1,"params":{"alpn":"h2"}}],
		  "tlsa":{"status":"match","certSha256":"ab12","records":[{"usage":3,"selector":0,"matchingType":1,"data":"AB12"}]}}`,
	}
	for _, v := range ok {
		if err := s.Validate([]byte(v)); err != nil {
			t.Errorf("Validate(%s) = %v, want nil", v, err)
		}
	}
	bad := map[string]string{
		"not json":           `nope`,
		"no owner":           `{"dnssec":"secure","records":[{"source":"txt","params":{"txtvers":"1"}}]}`,
		"unknown dnssec":     `{"owner":"a","dnssec":"maybe","records":[{"source":"txt","params":{"txtvers":"1"}}]}`,
		"empty records":      `{"owner":"a","dnssec":"secure","records":[]}`,
		"unknown source":     `{"owner":"a","dnssec":"secure","records":[{"source":"https","params":{}}]}`,
		"aliasmode":          `{"owner":"a","dnssec":"secure","records":[{"source":"svcb","priority":0,"target":"b.","params":{}}]}`,
		"txt without vers":   `{"owner":"a","dnssec":"secure","records":[{"source":"txt","params":{"proto":"a2a"}}]}`,
		"txt vers 2":         `{"owner":"a","dnssec":"secure","records":[{"source":"txt","params":{"txtvers":"2"}}]}`,
		"unknown tlsa":       `{"owner":"a","dnssec":"secure","records":[{"source":"txt","params":{"txtvers":"1"}}],"tlsa":{"status":"ok"}}`,
		"present no records": `{"owner":"a","dnssec":"secure","records":[{"source":"txt","params":{"txtvers":"1"}}],"tlsa":{"status":"present"}}`,
		// A producer claiming a match the evidence does not support is caught
		// here, as DriftSignal.Validate catches a lying `matched`.
		"lying match": `{"owner":"a","dnssec":"secure","records":[{"source":"txt","params":{"txtvers":"1"}}],
		  "tlsa":{"status":"match","certSha256":"ab12","records":[{"usage":3,"selector":0,"matchingType":1,"data":"ffff"}]}}`,
		"lying mismatch": `{"owner":"a","dnssec":"secure","records":[{"source":"txt","params":{"txtvers":"1"}}],
		  "tlsa":{"status":"mismatch","spkiSha256":"cd34","records":[{"usage":3,"selector":1,"matchingType":1,"data":"cd34"}]}}`,
	}
	for name, v := range bad {
		if err := s.Validate([]byte(v)); err == nil {
			t.Errorf("%s: Validate = nil, want error", name)
		}
	}
}

func TestDNSAIDEvaluate(t *testing.T) {
	s := signals.DNSAID{}
	a2a := domain.Agent{Protocols: []string{"A2A", "MCP"}}
	cases := []struct {
		name    string
		agent   domain.Agent
		value   string
		wantRaw int
		wantRsk []string
		wantIn  string // substring of the explanation
	}{
		{
			name:  "signed, proto matches registry",
			agent: a2a,
			value: `{"owner":"a.example.com","dnssec":"secure","records":[
				{"source":"txt","params":{"txtvers":"1","proto":"a2a","desc-ref":"urn:air:a.example.com:x","desc-ref-digest":"` + zeroSHA256 + `"}}]}`,
			wantRaw: 100, wantIn: "3 of 3 checks pass",
		},
		{
			name:  "unsigned scores lower, no risk, no cap",
			agent: a2a,
			value: `{"owner":"a.example.com","dnssec":"insecure","records":[
				{"source":"txt","params":{"txtvers":"1","proto":"mcp"}}]}`,
			wantRaw: 67, wantIn: "dnssec secure: fail",
		},
		{
			name:    "proto case-folds against the registry",
			agent:   domain.Agent{Protocols: []string{"A2A"}},
			value:   `{"owner":"a","dnssec":"secure","records":[{"source":"txt","params":{"txtvers":"1","proto":"A2A"}}]}`,
			wantRaw: 100,
		},
		{
			name:    "proto disagrees with registry",
			agent:   domain.Agent{Protocols: []string{"MCP"}},
			value:   `{"owner":"a","dnssec":"secure","records":[{"source":"txt","params":{"txtvers":"1","proto":"a2a"}}]}`,
			wantRaw: 67, wantRsk: []string{signals.RiskDNSAIDProtoMismatch}, wantIn: "proto a2a not among registered protocols MCP",
		},
		{
			name:  "one record per protocol is fine",
			agent: a2a,
			value: `{"owner":"a","dnssec":"secure","records":[
				{"source":"svcb","priority":1,"target":".","params":{"alpn":"h2,h3","proto":"a2a"}},
				{"source":"svcb","priority":2,"target":".","params":{"alpn":"h2,h3","proto":"mcp"}}]}`,
			wantRaw: 100,
		},
		{
			// Draft §3.1.1: "proto=a2a,mcp # MUST NOT be used".
			name:  "several protocols in one proto is malformed",
			agent: a2a,
			value: `{"owner":"a","dnssec":"secure","records":[{"source":"svcb","priority":1,"params":{"alpn":"h2","proto":"a2a,mcp"}}]}`,
			// well-formed fails; no valid proto left to match, so 2 checks.
			wantRaw: 50, wantRsk: []string{signals.RiskDNSAIDParamMalformed}, wantIn: "lists several protocols",
		},
		{
			name:    "SVCB without alpn is malformed",
			agent:   a2a,
			value:   `{"owner":"a","dnssec":"secure","records":[{"source":"svcb","priority":1,"params":{"proto":"a2a"}}]}`,
			wantRaw: 67, wantRsk: []string{signals.RiskDNSAIDParamMalformed}, wantIn: "no alpn",
		},
		{
			name:    "digest with an unregistered algorithm",
			agent:   a2a,
			value:   `{"owner":"a","dnssec":"secure","records":[{"source":"txt","params":{"txtvers":"1","proto":"a2a","desc-ref-digest":"md5:AAAAAAAAAAAAAAAAAAAAAA=="}}]}`,
			wantRaw: 67, wantRsk: []string{signals.RiskDNSAIDParamMalformed}, wantIn: "Named Information",
		},
		{
			name:    "digest of the wrong length",
			agent:   a2a,
			value:   `{"owner":"a","dnssec":"secure","records":[{"source":"txt","params":{"txtvers":"1","proto":"a2a","desc-ref-digest":"sha-256:AAAA"}}]}`,
			wantRaw: 67, wantRsk: []string{signals.RiskDNSAIDParamMalformed}, wantIn: "decodes to 3 octets",
		},
		{
			name:    "unpadded base64url digest is accepted",
			agent:   a2a,
			value:   `{"owner":"a","dnssec":"secure","records":[{"source":"txt","params":{"txtvers":"1","proto":"a2a","desc-ref-digest":"sha-256-32:AAAAAA"}}]}`,
			wantRaw: 100,
		},
		{
			// Lesson from dADAAS: a check whose claim the record does not make
			// must not count. No proto → no registry check, not a failure.
			name:    "no proto: registry match not applied",
			agent:   a2a,
			value:   `{"owner":"a","dnssec":"secure","records":[{"source":"svcb","priority":1,"params":{"alpn":"h2","key65481":"a2a"}}]}`,
			wantRaw: 100, wantIn: "registry match not checked",
		},
		{
			name:    "registry lists no protocols: match not applied",
			agent:   domain.Agent{},
			value:   `{"owner":"a","dnssec":"insecure","records":[{"source":"txt","params":{"txtvers":"1","proto":"a2a"}}]}`,
			wantRaw: 50,
		},
		{
			name:    "bogus short-circuits to 0",
			agent:   a2a,
			value:   `{"owner":"a","dnssec":"bogus","records":[{"source":"txt","params":{"txtvers":"1","proto":"a2a"}}]}`,
			wantRaw: 0, wantRsk: []string{signals.RiskDNSAIDDNSSECBogus}, wantIn: "failed DNSSEC validation",
		},
		{
			name:  "tlsa match earns a check",
			agent: a2a,
			value: `{"owner":"a","dnssec":"secure","records":[{"source":"txt","params":{"txtvers":"1","proto":"a2a"}}],
				"tlsa":{"status":"match","port":443,"spkiSha256":"cd34","records":[{"usage":3,"selector":1,"matchingType":1,"data":"cd34"}]}}`,
			wantRaw: 100, wantIn: "4 of 4 checks pass",
		},
		{
			name:  "tlsa mismatch fails a check and raises a risk",
			agent: a2a,
			value: `{"owner":"a","dnssec":"secure","records":[{"source":"txt","params":{"txtvers":"1","proto":"a2a"}}],
				"tlsa":{"status":"mismatch","port":443,"spkiSha256":"cd34","records":[{"usage":3,"selector":1,"matchingType":1,"data":"ffff"}]}}`,
			wantRaw: 75, wantRsk: []string{signals.RiskDNSAIDTLSAMismatch},
		},
		{
			// Draft §6.2: permissive posture is the default; absence is neutral.
			name:    "tlsa absent is neutral",
			agent:   a2a,
			value:   `{"owner":"a","dnssec":"secure","records":[{"source":"txt","params":{"txtvers":"1","proto":"a2a"}}],"tlsa":{"status":"absent"}}`,
			wantRaw: 100, wantIn: "no tlsa (neutral)",
		},
		{
			name:  "tlsa present but not DANE-EE is not scored",
			agent: a2a,
			value: `{"owner":"a","dnssec":"secure","records":[{"source":"txt","params":{"txtvers":"1","proto":"a2a"}}],
				"tlsa":{"status":"present","records":[{"usage":1,"selector":0,"matchingType":1,"data":"ab"}]}}`,
			wantRaw: 100, wantIn: "not verified",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := s.Validate([]byte(tc.value)); err != nil {
				t.Fatalf("fixture must pass Validate: %v", err)
			}
			res, err := s.Evaluate(context.Background(), tc.agent, obsOf(tc.value))
			if err != nil {
				t.Fatalf("Evaluate: %v", err)
			}
			if res.Raw != tc.wantRaw {
				t.Errorf("raw = %d, want %d (%s)", res.Raw, tc.wantRaw, res.Explanation)
			}
			if !sameStrings(res.RiskCodes, tc.wantRsk) {
				t.Errorf("risks = %v, want %v", res.RiskCodes, tc.wantRsk)
			}
			if tc.wantIn != "" && !strings.Contains(res.Explanation, tc.wantIn) {
				t.Errorf("explanation %q does not contain %q", res.Explanation, tc.wantIn)
			}
			if res.Attestation != domain.AttestationUnattested {
				t.Errorf("attestation = %s, want unattested", res.Attestation)
			}
		})
	}
}

// A changed desc-ref-digest is a freshness notice, not a security signal
// (common-parameters §3.2.5), so no risk code is ever attached to it.
func TestDNSAIDDigestIsNeverARisk(t *testing.T) {
	v := `{"owner":"a","dnssec":"secure","records":[{"source":"txt","params":{"txtvers":"1","proto":"a2a","desc-ref-digest":"` + zeroSHA256 + `"}}]}`
	res, err := signals.DNSAID{}.Evaluate(context.Background(), domain.Agent{Protocols: []string{"A2A"}}, obsOf(v))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.RiskCodes) != 0 {
		t.Errorf("risks = %v, want none", res.RiskCodes)
	}
	if !strings.Contains(res.Explanation, "freshness") {
		t.Errorf("explanation should name the digest as a freshness check: %q", res.Explanation)
	}
}
