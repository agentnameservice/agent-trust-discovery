# Extending agent-trust-discovery with a custom signal

A **signal** turns one piece of evidence about an agent into a score in
`[0, 100]`, an explanation, an attestation tier, and zero or more risk codes.
The eight built-ins (`internal/scoring/signals/`) are worked examples; adding
your own is three steps and no code generation (design §4.3).

> "Plug-in" here means *compile your own binary with extra signals registered* —
> the same model the sibling `ans` repo's adapters use. There is no dynamic
> `plugin` loading.

## The contract: `port.Signal`

```go
type Signal interface {
    ID() domain.SignalID
    Dimension() domain.Dimension

    // Derived reports whether the signal computes itself from agent state and
    // rejects imported observations (e.g. agentage). Most signals return false.
    Derived() bool

    // Validate checks an incoming observation value against this signal's own
    // schema. The import service calls it before persisting. The signal IS the
    // schema — there is no separate registry (design §5.2.1).
    Validate(value json.RawMessage) error

    // Evaluate scores the agent. ctx carries request deadlines/cancellation for
    // signals that call the network (the built-ins are pure and ignore it). obs
    // is the latest observation for this (agent, signal), or nil when none has
    // been recorded — a valid input the signal decides how to handle.
    Evaluate(ctx context.Context, agent domain.Agent, obs *domain.SignalObservation) (SignalResult, error)
}

type SignalResult struct {
    Raw         int                // 0..100
    Explanation string             // surfaced in the API response
    Attestation domain.Attestation // unattested | tl_attested | card_attested
    RiskCodes   []string           // zero or more risk codes (§4.7)
}
```

## Three steps

### 1. Implement `port.Signal` in any package

Co-locate the value schema with the signal by enforcing it in `Validate`. A
worked example — an `uptime` signal in the (currently empty) `behavior`
dimension, scoring 90-day availability:

```go
package mysignals

import (
    "context"
    "encoding/json"
    "fmt"

    "github.com/agentnameservice/agent-trust-discovery/internal/domain"
    "github.com/agentnameservice/agent-trust-discovery/internal/port"
)

type Uptime struct{}

func (Uptime) ID() domain.SignalID         { return "uptime" }
func (Uptime) Dimension() domain.Dimension { return domain.DimensionBehavior }
func (Uptime) Derived() bool               { return false }

type uptimeValue struct {
    Uptime90d float64 `json:"uptime90d"` // fraction in [0,1]
}

func (Uptime) Validate(value json.RawMessage) error {
    var v uptimeValue
    if err := json.Unmarshal(value, &v); err != nil {
        return fmt.Errorf("uptime: invalid value: %w", err)
    }
    if v.Uptime90d < 0 || v.Uptime90d > 1 {
        return fmt.Errorf("uptime: uptime90d must be in [0,1], got %v", v.Uptime90d)
    }
    return nil
}

func (Uptime) Evaluate(_ context.Context, _ domain.Agent, obs *domain.SignalObservation) (port.SignalResult, error) {
    if obs == nil {
        return port.SignalResult{
            Raw:         0,
            Explanation: "no uptime observed",
            Attestation: domain.AttestationUnattested,
            RiskCodes:   []string{"BEHAVIOR_UPTIME_UNKNOWN"},
        }, nil
    }
    var v uptimeValue
    if err := json.Unmarshal(obs.Value, &v); err != nil {
        return port.SignalResult{}, err
    }
    raw := int(v.Uptime90d * 100)
    var risks []string
    if raw < 95 {
        risks = []string{"BEHAVIOR_UPTIME_LOW"}
    }
    return port.SignalResult{
        Raw:         raw,
        Explanation: fmt.Sprintf("90-day uptime %.3f", v.Uptime90d),
        Attestation: domain.AttestationUnattested,
        RiskCodes:   risks,
    }, nil
}
```

See `fixtures/examples/example-custom.yaml` for the observation an `uptime`
hydrator would POST.

### 2. Register it

The built-ins are returned by `internal/scoring/signals.BuiltIns` and registered
by `internal/server.Build`. Add your signal to the registry there:

```go
// in internal/server.Build, after registering the built-ins
if err := reg.Register(mysignals.Uptime{}); err != nil {
    return nil, nil, fmt.Errorf("server: register uptime: %w", err)
}
```

`registry.Register` rejects an empty or duplicate ID, so a wiring mistake fails
loudly at boot rather than silently shadowing a signal.

### 3. Give it a weight

Add a weight in `config/default-profile.yaml` (or any profile selected via
`?profile=<name>` on the read endpoints):

```yaml
signalWeights:
  uptime: 1.0
```

A signal with weight `0` is **inactive**: it still computes and displays a
score, but contributes neither to its dimension's weighted average nor to the
risk-factor list (design §4.2).

## Risk codes (§4.7)

Return them in `SignalResult.RiskCodes`. The engine concatenates risk codes
across all signals in registration order, de-duplicates while preserving order,
and drops those from weight-0 signals. Name them `{DIMENSION}_{SIGNAL}_{CONDITION}`
(e.g. `BEHAVIOR_UPTIME_LOW`), matching the built-ins.

### Shared condition codes for tool-subject safety providers

More than one provider can score tools in the `safety` dimension (`subject:
tool`). When two providers report the same condition under different names, a
consumer that filters or alerts on a risk code catches one provider and misses
the other. For conditions that any tool scanner can find, use the shared code
below and leave out the vendor segment. Keep the vendor segment for codes about
your own score, such as `SAFETY_ACME_SCORE_LOW`.

| Code | Condition in the tool, MCP server or package |
|---|---|
| `SAFETY_UNSAFE_EXEC` | Runs shell commands or evaluates code built from input (`exec`, `eval`, `subprocess` with a shell) |
| `SAFETY_DYNAMIC_REMOTE_LOAD` | Downloads and runs code at run time |
| `SAFETY_SECRET_EXPOSURE` | Hardcoded or leaked credentials, tokens or keys |
| `SAFETY_EXFILTRATION` | Sends local data (files, environment variables, credentials or user content) to a host the tool does not declare as its purpose |
| `SAFETY_PROMPT_INJECTION` | Instructions aimed at the model in tool descriptions, schemas or outputs |
| `SAFETY_HIDDEN_UNICODE` | Invisible or look-alike characters that hide text from a human reviewer |
| `SAFETY_ANNOTATION_LIE` | A tool's declared behavior (for example `readOnlyHint`) contradicts what its code does |
| `SAFETY_ARTIFACT_DRIFT` | The tool definition or published artifact changed from the signed or previously seen version (rug pull) |
| `SAFETY_VULNERABLE_DEPENDENCY` | Depends on a version with a known vulnerability (CVE or advisory) |
| `SAFETY_INSTALL_HOOK` | Runs code at install time (for example `postinstall`, `setup.py`) |
| `SAFETY_OBFUSCATION` | Encoded or packed code that hides what runs |
| `SAFETY_INSECURE_DESERIALIZATION` | Loads untrusted data with an unsafe deserializer (`pickle`, unsafe YAML) |
| `SAFETY_FS_ACCESS` | Reads or writes files outside the scope it declares |
| `SAFETY_SCHEMA_RISK` | An input schema that accepts unbounded or dangerous values (raw commands, paths, URLs) |
| `SAFETY_TOXIC_FLOW` | Untrusted input can reach a sensitive action through a chain of tools |
| `SAFETY_LETHAL_TRIFECTA` | The combination across a tool set: together, its tools read private data, take in untrusted content and can send data out. No single tool needs all three |
| `SAFETY_OTHER` | A finding that fits none of the codes above |

A broader code is fine if your scanner cannot tell the narrower cases apart;
say in your signal's documentation which shared codes it covers. To add a
condition, propose it in a PR that changes this table.

One observation carries at most 16 risk codes (`maxRiskCodes`); an import with
more is rejected. The table has 17 entries, so a provider whose scan matches
all of them sends the highest-priority codes and keeps the full list of
findings in the evidence report.

The evaluation combines `riskFactors` across signals and removes duplicates, so
the response shows which condition was flagged but not which provider flagged
it. To trace a code to a particular scanner, follow the evidence linked from
that provider's entry in `signalScores`.

## Activating a previously empty dimension (§4.6 two-gate rollout)

`solvency`, `behavior`, and `safety` ship empty (no signals, dimension weight
`0`). They are always present in the Trust Vector with score `0`, but they are
**not active** — they neither block nor enable the `recommendedProfile`
cascade. A dimension becomes active only when **both** gates open:

1. it carries at least one signal with a **non-zero signal weight**, and
2. the profile sets the **dimension weight to `1`**. The dimension weight is an
   on/off gate (§4.6); v1 reads only its sign, so the loader accepts `0` or `1`
   and nothing else.

So lighting up `behavior` with the `uptime` signal takes two profile edits —
`signalWeights.uptime > 0` **and** `dimensionWeights.behavior: 1`. Until both
are set, `uptime` displays its score for transparency without affecting
classification. This lets you roll a new dimension out observably before it
gates trust decisions.

## Is a missing observation informative? (`AbsenceAware`)

By default, a signal with a profile weight but no observation for an agent
scores `0` at full weight and counts toward its dimension. For the integrity
built-ins that is correct — they are computable from public DNS and certificates
at zero marginal cost, so a *missing* observation (no DNSSEC record) is itself
meaningful.

For a **provider-fed** signal it usually is not. Absence in `solvency`,
`behavior`, or `safety` means "no provider has covered this agent yet", which
says nothing about the agent — and scoring it `0` penalizes the agent for a
coverage gap, so adding any provider becomes a global downgrade for every agent
it has not seen (issue #13).

Opt out by implementing the optional interface:

```go
// AbsenceInformative reports false when a missing observation carries no
// information about the agent. The engine then EXCLUDES this signal from the
// dimension roll-up for agents it has no observation for, instead of scoring 0.
func (s MySignal) AbsenceInformative() bool { return false }
```

Signals that do not implement it, or return `true`, keep the default
absence-scores-zero behavior. A dimension whose every signal is absent-excluded
carries no signal scores and stays inactive (unknown) rather than a misleading
active-`0`. This decides whether your signal is a *term* in the average or is
simply *not present* when you have no data on an agent; it does not change how a
present observation scores.

## Term or gate? (`DimensionCap`)

By default a signal is a **term**: its `Raw` feeds the dimension's weighted
average. That is wrong for a **gate** — a hard stop like a sanctions/compliance
screen or a safety hard-fail. Averaged, a block scoring `0` beside one co-signal
scoring `100` reads `50`, placing a blocked agent above a merely-mediocre one.
The risk code survives, but the score says "pass."

A gate returns a `DimensionCap` on its result to cap the dimension instead of
contributing a term:

```go
zero := 0
return port.SignalResult{
    Raw:          0,
    RiskCodes:    []string{"SAFETY_SANCTIONS_BLOCKED"},
    DimensionCap: &zero, // cap the whole dimension at 0 — blocked is a verdict
}, nil
```

The engine computes `score = min(weightedAverage, min(caps))` over the gating
signals in the dimension. So the block above caps safety at `0` no matter how
the other signals score. Leave `DimensionCap` nil (the default) to stay a normal
term. Notes:

- **Caps only pull down.** There is no floor in v1 — the real gates all lower a
  score, and `min` composes cleanly across several gates.
- **Only an active (weighted) gate caps.** Zeroing a gating signal's profile
  weight disables its cap, the same as it drops its risk codes.
- **Composes with `AbsenceAware`.** An absent, non-informative gate is skipped
  before `Evaluate`, so it produces no cap — only a *present* gate caps. A gate
  and the absence policy never fight: absent means "not participating," present
  means "cap applies."
- **Handle your own errors — a returned `error` loses the cap (fail-open default).**
  When `Evaluate` returns an `error`, the engine by default degrades that signal to
  a capless `Raw:0` *term* (plus `SIGNAL_EVALUATION_FAILED`), so a gate that errors
  stops gating and just averages back in — a hard stop can silently become a
  mediocre score. That default is deliberate: one buggy signal must not take out
  scoring for every agent. If a backend/lookup your gate depends on fails, you can
  either handle it inside `Evaluate` (return the `DimensionCap` with a risk code
  rather than `err`), or **opt into fail-closed** (next bullet).
- **Opt-in fail-closed on error (`FailClosedGate`, issue #24).** A gate whose job
  is to block can declare that "could not check" should mean "do not pass".
  Implement the optional `port.FailClosedGate` interface:

  ```go
  // FailClosedCap is the dimension cap applied when this gate's Evaluate errors.
  func (g MyGate) FailClosedCap() int { return 0 } // 0 = hard block
  ```

  The engine then caps the dimension at `FailClosedCap()` (clamped to `[0,100]`)
  on an `Evaluate` error. The degraded `Raw:0` term is still created alongside the
  cap, so an errored fail-closed gate behaves exactly like an ordinary gate
  returning `Raw:0` + `DimensionCap:N` — the cap rides on top of the term, and it
  is `DimensionCap:0` (not the term) that pulls the dimension to a hard block
  instead of the mediocre average a bare `Raw:0` term would give. It also surfaces
  `SIGNAL_EVALUATION_FAILED_GATED` alongside `SIGNAL_EVALUATION_FAILED` so a reader
  can tell the cap came from a *failure*, not a verdict. Still subject to the
  weight-`0` rule (a disabled gate neither scores nor caps). Opt-in only — signals
  that don't implement it keep the fail-open default above.
- **Config signals are terms; gates are code.** A signal registered from config
  (next section) is **always a term** — the config path never sets a
  `DimensionCap`. Gating is a code-level decision, so a hard stop must be a Go
  signal that returns a `DimensionCap`, not a config entry. There is deliberately
  no config knob that turns a term into a gate.

## Config-driven registration (a provider score signal, no Go code)

Steps 1–2 above compile a custom signal into the binary. A provider that just
needs a **0–100 dimension score** does not have to: it registers a generic
`scorecontainer` signal from config and hydrates it over the import API, with no
Go code at all. Such a signal is always a **term, never a gate** — "no Go code at
all" means it contributes to the dimension average and cannot cap it. A hard stop
is a code-level gate (see "Term or gate?" above), not a config entry.

Point the runtime config at a score-signals file (a relative path resolves
against the config file's directory, like the profile paths):

```yaml
# config.yaml
signals:
  path: config/score-signals.yaml
```

```yaml
# config/score-signals.yaml — one entry per provider dimension score.
# Use your own vendor segment; "acme" here is a placeholder.
signals:
  - id: acme.safety.score            # vendor.dimension.name; segment must match dimension
    dimension: safety
    threshold: 70                     # score below this adds SAFETY_ACME_SCORE_LOW;
                                      # omit for the default (70), or 0 for no backstop
  - id: agentgraph.safety.score      # a second provider, beside the first, no core change
    dimension: safety
    subject: tool                     # this score is about the tool/MCP server, not the agent
```

`subject` defaults to `agent`. Declare it (an open lowercase token — `agent`,
`tool`, `org`, …) when a score is about a different entity than the agent, so a
Trust Index can bucket by subject and never average, e.g., a tool's safety into
an agent's safety within one dimension.

At boot the engine materializes a `scorecontainer` signal per entry (§the
neutral container: `internal/scoring/signals/scorecontainer`), so each gets the
same validation, dimension-scoped risk-code passthrough, low-score backstop, and
absence semantics as a code-registered signal. Give it a weight (step 3), and
the provider's hydrator POSTs `{score, riskCodes, explanation}` observations to
`/v1/internal/observations/import` for that id, with any evidence on the
observation's `provenance` envelope. Leaving `signals.path` unset registers no
provider signals (opt-in); a path that is set but points at a missing file is a
boot error, not a silent no-op, so a misresolved path fails loudly.

## What you do not do

- No code generation, no `plugin` loading.
- No separate value-schema registry — `Validate` is the schema.
- No engine changes to add a signal — code-registered signals go through the
  registry, and provider score signals come from config (both discovered at
  boot). (The absence semantics above are an existing engine capability a
  signal opts into, not a per-signal engine change.)
