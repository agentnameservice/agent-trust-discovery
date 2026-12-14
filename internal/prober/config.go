package prober

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// Settings is the resolved agent-prober configuration (config/prober.yaml,
// design §6.6). Cadence 0 means a single pass; >0 loops every Cadence.
type Settings struct {
	TargetURL   string
	AdminKey    string
	TLEventsDir string
	Cadence     time.Duration
	Timeout     time.Duration
	AIMID       string
	// DNSAIDResolver is the host:port of a DNSSEC-validating recursive
	// resolver. Empty (the default) turns the dnsaid probe off.
	DNSAIDResolver string
	// DNSAIDSVCBKeys maps a private-use SvcParamKey number to the DNS-AID
	// key name it carries. No numbers are assigned yet, so none are assumed.
	DNSAIDSVCBKeys map[uint16]string
}

// isDNSAIDKeyName reports whether the dnsaid probe will name a key from
// SVCB: the shared DAWN keys of draft-blwm-dawn-common-discovery-parameters-00.
func isDNSAIDKeyName(name string) bool {
	switch name {
	case "proto", "desc-ref", "desc-ref-digest", "proto-ver", "path", "well-known", "title":
		return true
	}
	return false
}

type configFile struct {
	Target struct {
		URL      string `yaml:"url"`
		AdminKey string `yaml:"adminKey"`
	} `yaml:"target"`
	Source struct {
		TLEventsDir string `yaml:"tlEventsDir"`
	} `yaml:"source"`
	Probe struct {
		Cadence int    `yaml:"cadence"` // seconds; 0 = single pass
		Timeout string `yaml:"timeout"` // Go duration, e.g. "5s"
	} `yaml:"probe"`
	Provenance struct {
		AIMID string `yaml:"aimId"`
	} `yaml:"provenance"`
	DNSAID struct {
		Resolver string            `yaml:"resolver"`
		SVCBKeys map[string]uint16 `yaml:"svcbKeys"` // key name → private-use number
	} `yaml:"dnsaid"`
}

// LoadConfig reads the prober config from path.
func LoadConfig(path string) (Settings, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Settings{}, fmt.Errorf("prober: read config %s: %w", path, err)
	}
	var cf configFile
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&cf); err != nil {
		return Settings{}, fmt.Errorf("prober: parse config %s: %w", path, err)
	}

	timeout := 5 * time.Second
	if cf.Probe.Timeout != "" {
		d, err := time.ParseDuration(cf.Probe.Timeout)
		if err != nil {
			return Settings{}, fmt.Errorf("prober: invalid probe.timeout %q: %w", cf.Probe.Timeout, err)
		}
		timeout = d
	}
	keys, err := dnsaidKeys(cf.DNSAID.Resolver, cf.DNSAID.SVCBKeys)
	if err != nil {
		return Settings{}, err
	}
	return Settings{
		TargetURL:   cf.Target.URL,
		AdminKey:    cf.Target.AdminKey,
		TLEventsDir: cf.Source.TLEventsDir,
		Cadence:     time.Duration(cf.Probe.Cadence) * time.Second,
		Timeout:     timeout,
		AIMID:       cf.Provenance.AIMID,

		DNSAIDResolver: cf.DNSAID.Resolver,
		DNSAIDSVCBKeys: keys,
	}, nil
}

// dnsaidKeys validates the dnsaid block and inverts its key map.
func dnsaidKeys(resolver string, byName map[string]uint16) (map[uint16]string, error) {
	keys := make(map[uint16]string, len(byName))
	for name, num := range byName {
		if !isDNSAIDKeyName(name) {
			return nil, fmt.Errorf("prober: dnsaid.svcbKeys: unknown key name %q", name)
		}
		// RFC 9460 §14.3.2: 65280-65534 is the private-use range. Mapping a
		// standard key number to a DNS-AID name would misread real records.
		if num < 65280 || num > 65534 {
			return nil, fmt.Errorf("prober: dnsaid.svcbKeys.%s: %d is outside the private-use range 65280-65534", name, num)
		}
		if prev, dup := keys[num]; dup {
			return nil, fmt.Errorf("prober: dnsaid.svcbKeys: %d mapped to both %q and %q", num, prev, name)
		}
		keys[num] = name
	}
	if len(keys) > 0 && resolver == "" {
		return nil, errors.New("prober: dnsaid.svcbKeys is set but dnsaid.resolver is empty")
	}
	if resolver != "" {
		if _, _, err := net.SplitHostPort(resolver); err != nil {
			return nil, fmt.Errorf("prober: dnsaid.resolver %q must be host:port: %w", resolver, err)
		}
	}
	return keys, nil
}
