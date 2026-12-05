package main

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/agentnameservice/agent-trust-discovery/internal/prober"
)

// dnsaidResolver is the real prober.DNSAIDProbe: a small stub resolver that
// sends SVCB, TXT and TLSA questions to one configured recursive resolver and
// reads its AD bit. The stdlib resolver cannot do this job: it has no SVCB or
// TLSA lookup, hides the AD bit, and joins a TXT record's character-strings,
// which destroys the one-key-per-string layout DNS-AID's TXT fallback uses.
//
// The resolver MUST validate DNSSEC, or every answer reads "insecure". That
// is the operator's choice of upstream, documented in docs/dnsaid-signal.md.
type dnsaidResolver struct {
	server  string            // host:port of a validating recursive resolver
	timeout time.Duration     // per query
	keys    map[uint16]string // private-use SvcParamKey → DNS-AID key name
}

// rrTypeTLSA is not in dnsmessage's named types; it parses as Unknown.
const rrTypeTLSA dnsmessage.Type = 52

// errBogus marks an answer the resolver refused (SERVFAIL) that it serves
// with checking disabled: the data exists and failed validation.
var errBogus = errors.New("dnssec validation failed")

func (r dnsaidResolver) DNSAID(ctx context.Context, owner string) (prober.DNSAIDLookup, error) {
	name, err := dnsmessage.NewName(owner + ".")
	if err != nil {
		return prober.DNSAIDLookup{}, fmt.Errorf("dnsaid: owner %q: %w", owner, err)
	}
	var (
		lk                prober.DNSAIDLookup
		secure, anyBogus  = true, false
		port              = 443
		sawSVCB           bool
		answeredWithAData bool
	)

	txt, txtAD, err := r.ask(ctx, name, dnsmessage.TypeTXT)
	switch {
	case errors.Is(err, errBogus):
		anyBogus = true
	case err != nil:
		return prober.DNSAIDLookup{}, fmt.Errorf("dnsaid: TXT %s: %w", owner, err)
	}
	for _, rr := range txt {
		if t, ok := rr.Body.(*dnsmessage.TXTResource); ok {
			if rec, ok := txtRecord(t.TXT); ok {
				lk.Records = append(lk.Records, rec)
				answeredWithAData = true
				secure = secure && txtAD
			}
		}
	}

	svcb, svcbAD, err := r.ask(ctx, name, dnsmessage.TypeSVCB)
	switch {
	case errors.Is(err, errBogus):
		anyBogus = true
	case err != nil:
		return prober.DNSAIDLookup{}, fmt.Errorf("dnsaid: SVCB %s: %w", owner, err)
	}
	for _, rr := range svcb {
		s, ok := rr.Body.(*dnsmessage.SVCBResource)
		if !ok || s.Priority == 0 {
			continue // AliasMode is not followed in v1; see docs/dnsaid-signal.md
		}
		rec := r.svcbRecord(s)
		if p, err := strconv.Atoi(rec.Params["port"]); err == nil && !sawSVCB {
			port = p // the first ServiceMode record's port names the TLSA owner
		}
		sawSVCB = true
		lk.Records = append(lk.Records, rec)
		answeredWithAData = true
		secure = secure && svcbAD
	}

	switch {
	case !answeredWithAData:
		// Nothing DNS-AID at this owner, including when a bogus answer's
		// CD=1 retry carried only unrelated TXT: no record, no observation.
		return prober.DNSAIDLookup{}, nil
	case anyBogus:
		lk.DNSSEC = "bogus"
		return lk, nil
	case secure:
		lk.DNSSEC = "secure"
	default:
		lk.DNSSEC = "insecure"
		return lk, nil
	}

	// DANE (RFC 6698) only means anything over a validated answer, so the
	// TLSA lookup runs only when the records were secure.
	lk.TLSA, lk.TLSAChecked = r.tlsa(ctx, owner, port)
	if lk.TLSAChecked {
		lk.TLSAPort = port
	}
	return lk, nil
}

// tlsa reads the TLSA RRset at _<port>._tcp.<owner>. checked is false when
// the RRset could not be read or was not itself secure: the records still
// score, and the TLSA check is reported as not_checked rather than failing
// the lookup, since a TLSA outage says nothing about the DNS-AID records.
func (r dnsaidResolver) tlsa(ctx context.Context, owner string, port int) ([]prober.TLSARecord, bool) {
	tname, err := dnsmessage.NewName(fmt.Sprintf("_%d._tcp.%s.", port, owner))
	if err != nil {
		return nil, false
	}
	rrs, ad, err := r.ask(ctx, tname, rrTypeTLSA)
	if err != nil || (len(rrs) > 0 && !ad) {
		return nil, false
	}
	var recs []prober.TLSARecord
	for _, rr := range rrs {
		u, ok := rr.Body.(*dnsmessage.UnknownResource)
		if !ok || len(u.Data) < 4 {
			continue
		}
		recs = append(recs, prober.TLSARecord{
			Usage: int(u.Data[0]), Selector: int(u.Data[1]), MatchingType: int(u.Data[2]),
			Data: hex.EncodeToString(u.Data[3:]),
		})
	}
	return recs, true
}

// txtRecord reads a DNS-AID TXT record: one key=value per character-string
// (RFC 6763 §6), txtvers=1 first (common-parameters §3.2.2). Anything else at
// the owner (SPF, site verification, another txtvers) is not DNS-AID and is
// left out, so it can neither score nor count as a malformed record.
func txtRecord(strs []string) (prober.DNSAIDRecord, bool) {
	if len(strs) == 0 || strs[0] != "txtvers=1" {
		return prober.DNSAIDRecord{}, false
	}
	params := make(map[string]string, len(strs))
	for _, s := range strs {
		k, v, _ := strings.Cut(s, "=")
		k = strings.ToLower(k)
		if k == "" {
			continue
		}
		if _, dup := params[k]; !dup { // RFC 6763 §6.4: first occurrence wins
			params[k] = v
		}
	}
	return prober.DNSAIDRecord{Source: "txt", Params: params}, true
}

// svcbRecord maps a ServiceMode SVCB record's parameters to names. The RFC
// 9460 keys this signal reads are named directly; DNS-AID's keys have no IANA
// numbers yet, so they are named only through the configured map, and any
// other key is kept as keyNNNNN with its raw value.
func (r dnsaidResolver) svcbRecord(s *dnsmessage.SVCBResource) prober.DNSAIDRecord {
	rec := prober.DNSAIDRecord{
		Source:   "svcb",
		Priority: int(s.Priority),
		Target:   s.Target.String(),
		Params:   map[string]string{},
	}
	for _, p := range s.Params {
		k := uint16(p.Key)
		switch k {
		case 1: // alpn
			rec.Params["alpn"] = strings.Join(lengthPrefixed(p.Value), ",")
			continue
		case 3: // port
			if len(p.Value) == 2 {
				rec.Params["port"] = strconv.Itoa(int(binary.BigEndian.Uint16(p.Value)))
			}
			continue
		}
		raw := fmt.Sprintf("key%d", k)
		if name, ok := r.keys[k]; ok {
			rec.Params[name] = string(p.Value)
			if rec.WireKeys == nil {
				rec.WireKeys = map[string]string{}
			}
			rec.WireKeys[name] = raw
			continue
		}
		rec.Params[raw] = string(p.Value)
	}
	return rec
}

// lengthPrefixed splits an RFC 9460 alpn value into its ids.
func lengthPrefixed(b []byte) []string {
	var out []string
	for len(b) > 0 {
		n := int(b[0])
		if 1+n > len(b) {
			break
		}
		out = append(out, string(b[1:1+n]))
		b = b[1+n:]
	}
	return out
}

// ask sends one question and returns the answer RRs of that type and the AD
// bit. NXDOMAIN and NODATA are an empty answer, not an error. A SERVFAIL is
// retried with CD=1: if the resolver then answers, the data failed
// validation (errBogus); if not, it is an ordinary failure.
func (r dnsaidResolver) ask(ctx context.Context, name dnsmessage.Name, qtype dnsmessage.Type) ([]dnsmessage.Resource, bool, error) {
	msg, err := r.exchange(ctx, name, qtype, false)
	if err != nil {
		return nil, false, err
	}
	switch msg.RCode {
	case dnsmessage.RCodeSuccess, dnsmessage.RCodeNameError:
	case dnsmessage.RCodeServerFailure:
		cd, cdErr := r.exchange(ctx, name, qtype, true)
		if cdErr == nil && cd.RCode == dnsmessage.RCodeSuccess {
			return answersOf(cd, qtype), false, errBogus
		}
		return nil, false, errors.New("SERVFAIL")
	default:
		return nil, false, fmt.Errorf("rcode %s", msg.RCode)
	}
	return answersOf(msg, qtype), msg.AuthenticData, nil
}

func answersOf(m *dnsmessage.Message, qtype dnsmessage.Type) []dnsmessage.Resource {
	var out []dnsmessage.Resource
	for _, rr := range m.Answers {
		if rr.Header.Type == qtype {
			out = append(out, rr)
		}
	}
	return out
}

// exchange sends a query over UDP, retrying over TCP when truncated.
func (r dnsaidResolver) exchange(ctx context.Context, name dnsmessage.Name, qtype dnsmessage.Type, cd bool) (*dnsmessage.Message, error) {
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	id := uint16(rand.IntN(1 << 16)) //nolint:gosec // a DNS ID is not a secret; it only pairs a reply with its query
	q, err := buildQuery(id, name, qtype, cd)
	if err != nil {
		return nil, err
	}
	m, err := r.roundTrip(ctx, "udp", id, q)
	if err != nil {
		return nil, err
	}
	if m.Truncated {
		return r.roundTrip(ctx, "tcp", id, q)
	}
	return m, nil
}

func buildQuery(id uint16, name dnsmessage.Name, qtype dnsmessage.Type, cd bool) ([]byte, error) {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID: id, RecursionDesired: true,
		AuthenticData:    true, // RFC 6840 §5.7: ask for the AD bit
		CheckingDisabled: cd,
	})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{Name: name, Type: qtype, Class: dnsmessage.ClassINET}); err != nil {
		return nil, err
	}
	if err := b.StartAdditionals(); err != nil {
		return nil, err
	}
	var opt dnsmessage.ResourceHeader
	if err := opt.SetEDNS0(1232, dnsmessage.RCodeSuccess, true); err != nil { // DO=1
		return nil, err
	}
	if err := b.OPTResource(opt, dnsmessage.OPTResource{}); err != nil {
		return nil, err
	}
	return b.Finish()
}

func (r dnsaidResolver) roundTrip(ctx context.Context, network string, id uint16, q []byte) (*dnsmessage.Message, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, r.server)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	read := readUDP
	if network == "tcp" {
		read = readTCP
	}
	resp, err := read(conn, q)
	if err != nil {
		return nil, err
	}

	var m dnsmessage.Message
	if err := m.Unpack(resp); err != nil {
		return nil, fmt.Errorf("unpack reply: %w", err)
	}
	if m.ID != id || !m.Response {
		return nil, errors.New("reply does not match query")
	}
	return &m, nil
}

// readUDP sends q as one datagram and reads one reply.
func readUDP(conn net.Conn, q []byte) ([]byte, error) {
	if _, err := conn.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// readTCP sends q with the RFC 1035 §4.2.2 two-octet length prefix and reads
// one framed reply.
func readTCP(conn net.Conn, q []byte) ([]byte, error) {
	framed := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(framed, uint16(len(q))) //nolint:gosec // a DNS query is far below 64 KiB
	copy(framed[2:], q)
	if _, err := conn.Write(framed); err != nil {
		return nil, err
	}
	var l [2]byte
	if _, err := io.ReadFull(conn, l[:]); err != nil {
		return nil, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}
