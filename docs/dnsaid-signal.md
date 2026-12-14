# DNS-AID Conformance Signal — Definition

`dnsaid` scores an agent's DNS-AID records in the `integrity` dimension. It
tracks two drafts:

- [draft-mozleywilliams-dawn-dnsaid-00](https://datatracker.ietf.org/doc/draft-mozleywilliams-dawn-dnsaid/)
  (2 November 2026), which replaced the dnsop-02 keys `cap`, `cap-sha256` and
  `bap` with the shared DAWN keys, and
- [draft-blwm-dawn-common-discovery-parameters-00](https://datatracker.ietf.org/doc/draft-blwm-dawn-common-discovery-parameters/),
  which defines those keys: `proto`, `desc-ref`, `desc-ref-digest`, plus
  `txtvers` for the TXT form.

It is a built-in, registered in every binary, at **weight 0 in the default
profile**. `config/examples/dnsaid-profile.yaml` weights it at 1.

The design follows what we learned running this engine in production at
[agentcensus.io](https://agentcensus.io): how absent signals, baselines that
match themselves, and private-use key numbers went wrong there. The proposal
issue covers those findings.

## What it measures, and what it does not

DNS-AID §6.1: consumers "MUST treat the records published in DNS-AID as a
verifiable transport for metadata, not as a trust signal in their own right."
So this signal does **not** reward an agent for publishing DNS-AID records.
It asks two narrower questions about records that exist:

1. **Do they agree with the registry?** The `proto` an agent advertises in DNS
   is compared with the protocols its registry entry lists.
2. **How strongly are they authenticated?** DNSSEC, and DANE TLSA where the
   answer is signed.

It does not fetch or read the descriptor that `desc-ref` points to. That
document is publisher-supplied text, and the draft warns it can carry prompt
injection aimed at the consumer.

## Absence

Most agents publish no DNS-AID record, and that says nothing about them.

- The prober sends **no observation** for an owner name with no DNS-AID
  record, and none when the lookup fails (timeout, SERVFAIL). An outage says
  nothing about the agent either.
- The signal implements `port.AbsenceAware` with `AbsenceInformative() ==
  false`, so the engine leaves it out of the roll-up for such an agent. Its
  integrity score is the same as if the signal were not registered.
  `TestDNSAIDAbsenceLeavesIntegrityUnchanged` pins this.

A value with an empty `records` list fails `Validate`: "nothing published" is
said by sending nothing, never by sending a value the signal would score 0.

## Checks

The raw score is the integer mean of the checks that **apply** to the
observation, each pass = 100, fail = 0. A check whose claim the record does
not make is left out. A record without `desc-ref-digest` is not marked down
for omitting it.

| Check | Applies when | Fails when | Risk code |
| --- | --- | --- | --- |
| records well-formed | always | `proto` breaks `ALPHA *(ALPHA / DIGIT / "-")` or lists several protocols (one per record, DNS-AID §3.1.1); `desc-ref` is empty or has NUL; `desc-ref-digest` is not `hash-alg:base64url`, names an algorithm outside the Named Information Hash Algorithm Registry, or decodes to the wrong length; an SVCB record has no `alpn` | `INTEGRITY_DNSAID_PARAM_MALFORMED` |
| `proto` matches registry | a record declares a valid `proto` **and** the registry lists protocols for the agent | a declared `proto` (case-insensitive) is not among the agent's registered protocols | `INTEGRITY_DNSAID_PROTO_MISMATCH` |
| DNSSEC secure | always | the answer was not authenticated (`insecure`) | — |
| TLSA matches served certificate | the answer is `secure` and a DANE-EE (usage 3) SHA-256 TLSA record exists | no DANE-EE record matches the leaf certificate the prober's TLS handshake was served | `INTEGRITY_DNSAID_TLSA_MISMATCH` |

Outside the mean:

- **Bogus.** If the records failed DNSSEC validation, the signal scores 0 and
  raises `INTEGRITY_DNSAID_DNSSEC_BOGUS`. Nothing else the records claim can
  be relied on.
- **No TLSA** is neutral. This is the draft's default "permissive" posture
  (§6.2): a consumer falls back to WebPKI.
- **TLSA of another usage** (PKIX-TA, PKIX-EE, DANE-TA) needs chain validation
  this signal does not do. It is noted in the explanation and not scored.
- **`desc-ref-digest`** is named in the explanation as a freshness check.
  Common-parameters §3.2.5: a changed digest "is not a security signal", so no
  risk code is ever attached to it.

An unsigned record does not cap the dimension. It scores lower than a signed
one, and that is all. A cap would land on nearly every publisher, because
most zones are unsigned today, and one capped dimension below the untrusted
floor decides the whole `recommendedProfile`.

Example: a TXT record `txtvers=1 proto=a2a` in an unsigned zone, for an agent
registered with `A2A`, scores `round((100 + 100 + 0) / 3) = 67`.

## Observation value

```json
{
  "owner": "booking.example.com",
  "dnssec": "secure",                 // secure | insecure | bogus
  "records": [
    { "source": "txt",
      "params": { "txtvers": "1", "proto": "a2a",
                  "desc-ref": "urn:air:booking.example.com:travel:bookings",
                  "desc-ref-digest": "sha-256:…" } },
    { "source": "svcb", "priority": 1, "target": ".",
      "params": { "alpn": "h2,h3", "port": "443", "proto": "mcp", "key65490": "…" },
      "wireKeys": { "proto": "key65481" } }
  ],
  "tlsa": {
    "status": "match",                // match | mismatch | present | absent | not_checked
    "port": 443,
    "certSha256": "…", "spkiSha256": "…",
    "records": [ { "usage": 3, "selector": 1, "matchingType": 1, "data": "…" } ]
  }
}
```

- `records` holds SVCB **ServiceMode** records and TXT records whose first
  string is `txtvers=1`. `Validate` rejects AliasMode records and TXT records
  of any other `txtvers`.
- `wireKeys` keeps the private-use number each named SVCB key was read from.
  IANA has not assigned numbers, so implementations disagree. An SVCB key the
  prober has no name for stays in `params` as `keyNNNNN`.
- `tlsa.status` is the producer's verdict, and `Validate` recomputes it from
  `records`, `certSha256` and `spkiSha256`. A producer reporting `match` for
  data that does not match is rejected, the same cross-check `DriftSignal`
  applies to `matched`.
- Attestation is always `unattested`: DNSSEC proves who controls the zone,
  not that a transparency log vouched for the agent.

## Producing it: `agent-prober`

Off by default. Turn it on in `config/prober.yaml`:

```yaml
dnsaid:
  resolver: 127.0.0.1:53     # a DNSSEC-VALIDATING recursive resolver
  svcbKeys: {}               # e.g. { proto: 65481, desc-ref: 65482, desc-ref-digest: 65483 }
```

For each agent the prober queries, at the flat owner name `<host>`
(DNS-AID §3.1, lower-cased, no trailing dot):

1. **TXT** and **SVCB**, with EDNS0 DO=1, and reads the resolver's AD bit.
   A SERVFAIL is retried with CD=1. If the resolver then answers, the data
   exists and failed validation (`bogus`). If not, the lookup failed and
   nothing is sent.
2. **TLSA** at `_<port>._tcp.<host>`, only when the records were secure,
   using the first SVCB record's `port` or 443. The TLSA answer must be
   secure too. It is compared with the leaf certificate from the prober's own
   TLS handshake.

The resolver choice matters. Against a non-validating resolver every answer
reads `insecure` and no TLSA is checked. The prober cannot tell the two
apart, so it trusts the AD bit of the resolver you name. Use one on a trusted
path (loopback or a private network), as RFC 6698 assumes.

**Key numbers.** TXT carries key names, so it needs no configuration and is
the interoperability path the drafts recommend until IANA assigns numbers.
SVCB keys are named only through `svcbKeys`, never from the record itself.
The map accepts only the shared DAWN key names and only the private-use range
65280–65534.

### Not covered in v0

- AliasMode SVCB records are not followed.
- The organisational index `_index._agents.<domain>` is not queried. This
  signal is per agent.
- `mandatory=` is not checked. The draft notes it cannot work reliably
  across implementations until key numbers are assigned.
- `proto-ver`, `path`, `well-known` and `title` are carried in `params` but
  not scored.
- The descriptor at `desc-ref` or `well-known` is never fetched, so the
  digest is checked for form, not against content.

## Rollout: why the default weight is 0

The engine scores the newest observation for each agent and signal, and
retention never removes it. If an agent withdraws its DNS-AID records, the
prober stops sending, and the last observation stays in effect. Sending an
explicit "nothing published" instead would score every agent without records
at 0, which is worse. This is the same limitation the OpenShell example
documents.

At weight 0 the score and explanation appear in `signalScores` for agents
that publish records, but they move neither the dimension nor the risk
factors. Use the example profile, or raise the weight in your own, once your
deployment re-probes on a cadence short enough that a stale observation is
acceptable, or once stale observations can be invalidated.

## Versioning

This is a **v0** definition tracking `-00` drafts. When the drafts move, the
checks and this page move with them. The key-name map in
`internal/prober/config.go` and the ABNF in `internal/scoring/signals/dnsaid.go`
are the two places a key change lands.
