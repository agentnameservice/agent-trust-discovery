package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// zone answers one question. cd is the query's CD bit.
type zone func(q dnsmessage.Question, cd bool) (rcode dnsmessage.RCode, ad bool, add func(*dnsmessage.Builder, dnsmessage.ResourceHeader) error)

// fakeResolver serves zone over UDP and TCP on one loopback port. When
// truncateUDP is set every UDP reply has TC=1 and no answers, forcing the
// client onto TCP.
func fakeResolver(t *testing.T, z zone, truncateUDP bool) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close(); _ = ln.Close() })

	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if resp := answer(t, z, buf[:n], truncateUDP); resp != nil {
				_, _ = pc.WriteTo(resp, from)
			}
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				var l [2]byte
				if _, err := io.ReadFull(c, l[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(l[:]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				resp := answer(t, z, q, false)
				out := make([]byte, 2+len(resp))
				binary.BigEndian.PutUint16(out, uint16(len(resp)))
				copy(out[2:], resp)
				_, _ = c.Write(out)
			}(c)
		}
	}()
	return addr
}

func answer(t *testing.T, z zone, raw []byte, truncate bool) []byte {
	var m dnsmessage.Message
	if err := m.Unpack(raw); err != nil || len(m.Questions) != 1 {
		return nil
	}
	q := m.Questions[0]
	if len(m.Additionals) == 0 || !m.Additionals[0].Header.DNSSECAllowed() {
		t.Errorf("query for %s has no EDNS0 OPT with DO=1", q.Name)
	}
	rcode, ad, add := z(q, m.Header.CheckingDisabled)
	h := dnsmessage.Header{ID: m.ID, Response: true, RecursionAvailable: true, RCode: rcode, AuthenticData: ad, Truncated: truncate}
	b := dnsmessage.NewBuilder(nil, h)
	_ = b.StartQuestions()
	_ = b.Question(q)
	_ = b.StartAnswers()
	if add != nil && !truncate {
		rh := dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: dnsmessage.ClassINET, TTL: 300}
		if err := add(&b, rh); err != nil {
			t.Errorf("build answer: %v", err)
		}
	}
	out, err := b.Finish()
	if err != nil {
		t.Errorf("finish: %v", err)
	}
	return out
}

func txtAns(strs ...string) func(*dnsmessage.Builder, dnsmessage.ResourceHeader) error {
	return func(b *dnsmessage.Builder, h dnsmessage.ResourceHeader) error {
		return b.TXTResource(h, dnsmessage.TXTResource{TXT: strs})
	}
}

func svcbAns(prio uint16, params ...dnsmessage.SVCParam) func(*dnsmessage.Builder, dnsmessage.ResourceHeader) error {
	return func(b *dnsmessage.Builder, h dnsmessage.ResourceHeader) error {
		return b.SVCBResource(h, dnsmessage.SVCBResource{Priority: prio, Target: dnsmessage.MustNewName("."), Params: params})
	}
}

func tlsaAns(data ...byte) func(*dnsmessage.Builder, dnsmessage.ResourceHeader) error {
	return func(b *dnsmessage.Builder, h dnsmessage.ResourceHeader) error {
		return b.UnknownResource(h, dnsmessage.UnknownResource{Type: rrTypeTLSA, Data: data})
	}
}

func alpn(ids ...string) []byte {
	var out []byte
	for _, id := range ids {
		out = append(out, byte(len(id)))
		out = append(out, id...)
	}
	return out
}

func newResolver(addr string) dnsaidResolver {
	return dnsaidResolver{server: addr, timeout: 2 * time.Second, keys: map[uint16]string{65481: "proto", 65482: "desc-ref"}}
}

func TestDNSAIDResolver_SecureSVCBAndTXTWithTLSA(t *testing.T) {
	var (
		mu       sync.Mutex
		tlsaName string
	)
	addr := fakeResolver(t, func(q dnsmessage.Question, _ bool) (dnsmessage.RCode, bool, func(*dnsmessage.Builder, dnsmessage.ResourceHeader) error) {
		switch q.Type {
		case dnsmessage.TypeTXT:
			// The DNS-AID TXT, and an unrelated SPF that must be ignored.
			return dnsmessage.RCodeSuccess, true, func(b *dnsmessage.Builder, h dnsmessage.ResourceHeader) error {
				if err := b.TXTResource(h, dnsmessage.TXTResource{TXT: []string{"v=spf1 -all"}}); err != nil {
					return err
				}
				return b.TXTResource(h, dnsmessage.TXTResource{TXT: []string{"txtvers=1", "proto=a2a", "Proto=dup", "desc-ref=urn:air:x"}})
			}
		case dnsmessage.TypeSVCB:
			return dnsmessage.RCodeSuccess, true, svcbAns(1,
				dnsmessage.SVCParam{Key: 1, Value: alpn("h2", "h3")},
				dnsmessage.SVCParam{Key: 3, Value: []byte{0x20, 0xfb}}, // 8443
				dnsmessage.SVCParam{Key: 65481, Value: []byte("mcp")},
				dnsmessage.SVCParam{Key: 65490, Value: []byte("other")},
			)
		case rrTypeTLSA:
			mu.Lock()
			tlsaName = q.Name.String()
			mu.Unlock()
			return dnsmessage.RCodeSuccess, true, tlsaAns(3, 1, 1, 0xcd, 0x34)
		}
		return dnsmessage.RCodeSuccess, true, nil
	}, false)

	lk, err := newResolver(addr).DNSAID(context.Background(), "agent.example.com")
	if err != nil {
		t.Fatalf("DNSAID: %v", err)
	}
	if lk.DNSSEC != "secure" {
		t.Errorf("dnssec = %s, want secure", lk.DNSSEC)
	}
	if len(lk.Records) != 2 {
		t.Fatalf("records = %+v, want the DNS-AID TXT and the SVCB (SPF ignored)", lk.Records)
	}
	txt, svcb := lk.Records[0], lk.Records[1]
	if txt.Source != "txt" || txt.Params["proto"] != "a2a" || txt.Params["desc-ref"] != "urn:air:x" {
		t.Errorf("txt = %+v (first occurrence of a key must win)", txt)
	}
	if svcb.Source != "svcb" || svcb.Priority != 1 || svcb.Params["alpn"] != "h2,h3" || svcb.Params["port"] != "8443" {
		t.Errorf("svcb standard keys = %+v", svcb.Params)
	}
	if svcb.Params["proto"] != "mcp" || svcb.WireKeys["proto"] != "key65481" {
		t.Errorf("mapped key: params=%v wireKeys=%v", svcb.Params, svcb.WireKeys)
	}
	if svcb.Params["key65490"] != "other" {
		t.Errorf("unmapped key must be kept as keyNNNNN: %v", svcb.Params)
	}
	mu.Lock()
	gotTLSA := tlsaName
	mu.Unlock()
	if gotTLSA != "_8443._tcp.agent.example.com." {
		t.Errorf("TLSA queried at %q, want the SVCB port", gotTLSA)
	}
	if !lk.TLSAChecked || lk.TLSAPort != 8443 || len(lk.TLSA) != 1 || lk.TLSA[0].Data != "cd34" || lk.TLSA[0].Usage != 3 {
		t.Errorf("tlsa = checked:%v port:%d %+v", lk.TLSAChecked, lk.TLSAPort, lk.TLSA)
	}
}

func TestDNSAIDResolver_NothingPublished(t *testing.T) {
	addr := fakeResolver(t, func(q dnsmessage.Question, _ bool) (dnsmessage.RCode, bool, func(*dnsmessage.Builder, dnsmessage.ResourceHeader) error) {
		if q.Type == dnsmessage.TypeTXT {
			return dnsmessage.RCodeSuccess, false, txtAns("google-site-verification=abc")
		}
		return dnsmessage.RCodeNameError, false, nil
	}, false)
	lk, err := newResolver(addr).DNSAID(context.Background(), "agent.example.com")
	if err != nil {
		t.Fatalf("DNSAID: %v", err)
	}
	if len(lk.Records) != 0 {
		t.Errorf("records = %+v, want none", lk.Records)
	}
}

func TestDNSAIDResolver_InsecureSkipsTLSA(t *testing.T) {
	addr := fakeResolver(t, func(q dnsmessage.Question, _ bool) (dnsmessage.RCode, bool, func(*dnsmessage.Builder, dnsmessage.ResourceHeader) error) {
		switch q.Type {
		case dnsmessage.TypeTXT:
			return dnsmessage.RCodeSuccess, false, txtAns("txtvers=1", "proto=a2a")
		case rrTypeTLSA:
			t.Error("TLSA must not be queried for an insecure answer")
		}
		return dnsmessage.RCodeSuccess, false, nil
	}, false)
	lk, err := newResolver(addr).DNSAID(context.Background(), "agent.example.com")
	if err != nil {
		t.Fatalf("DNSAID: %v", err)
	}
	if lk.DNSSEC != "insecure" || lk.TLSAChecked {
		t.Errorf("dnssec=%s tlsaChecked=%v, want insecure/false", lk.DNSSEC, lk.TLSAChecked)
	}
}

// A validating resolver answers SERVFAIL for bogus data and serves it with
// CD=1; that pair, and only that pair, is "bogus".
func TestDNSAIDResolver_Bogus(t *testing.T) {
	addr := fakeResolver(t, func(q dnsmessage.Question, cd bool) (dnsmessage.RCode, bool, func(*dnsmessage.Builder, dnsmessage.ResourceHeader) error) {
		if q.Type != dnsmessage.TypeTXT {
			return dnsmessage.RCodeSuccess, true, nil
		}
		if !cd {
			return dnsmessage.RCodeServerFailure, false, nil
		}
		return dnsmessage.RCodeSuccess, false, txtAns("txtvers=1", "proto=a2a")
	}, false)
	lk, err := newResolver(addr).DNSAID(context.Background(), "agent.example.com")
	if err != nil {
		t.Fatalf("DNSAID: %v", err)
	}
	if lk.DNSSEC != "bogus" || len(lk.Records) != 1 {
		t.Errorf("dnssec=%s records=%d, want bogus/1", lk.DNSSEC, len(lk.Records))
	}
}

func TestDNSAIDResolver_ServfailIsAnError(t *testing.T) {
	addr := fakeResolver(t, func(dnsmessage.Question, bool) (dnsmessage.RCode, bool, func(*dnsmessage.Builder, dnsmessage.ResourceHeader) error) {
		return dnsmessage.RCodeServerFailure, false, nil
	}, false)
	_, err := newResolver(addr).DNSAID(context.Background(), "agent.example.com")
	if err == nil || !strings.Contains(err.Error(), "SERVFAIL") {
		t.Errorf("err = %v, want a SERVFAIL error (an outage says nothing about the agent)", err)
	}
}

func TestDNSAIDResolver_TruncatedFallsBackToTCP(t *testing.T) {
	addr := fakeResolver(t, func(q dnsmessage.Question, _ bool) (dnsmessage.RCode, bool, func(*dnsmessage.Builder, dnsmessage.ResourceHeader) error) {
		if q.Type == dnsmessage.TypeTXT {
			return dnsmessage.RCodeSuccess, false, txtAns("txtvers=1", "proto=a2a")
		}
		return dnsmessage.RCodeSuccess, false, nil
	}, true)
	lk, err := newResolver(addr).DNSAID(context.Background(), "agent.example.com")
	if err != nil {
		t.Fatalf("DNSAID: %v", err)
	}
	if len(lk.Records) != 1 {
		t.Errorf("records = %+v, want the TXT record read over TCP", lk.Records)
	}
}

func TestDNSAIDResolver_AliasModeIgnored(t *testing.T) {
	addr := fakeResolver(t, func(q dnsmessage.Question, _ bool) (dnsmessage.RCode, bool, func(*dnsmessage.Builder, dnsmessage.ResourceHeader) error) {
		if q.Type == dnsmessage.TypeSVCB {
			return dnsmessage.RCodeSuccess, true, svcbAns(0)
		}
		return dnsmessage.RCodeSuccess, true, nil
	}, false)
	lk, err := newResolver(addr).DNSAID(context.Background(), "agent.example.com")
	if err != nil {
		t.Fatalf("DNSAID: %v", err)
	}
	if len(lk.Records) != 0 {
		t.Errorf("records = %+v, want AliasMode skipped", lk.Records)
	}
}
