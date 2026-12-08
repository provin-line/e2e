# Changelog

All notable changes to this repository are documented here. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

A version here is a **citation, not an install target** — nothing in this
repository is published to a registry or imported by anyone, and the gates on
both sides pin by SHA rather than by tag (`provin.oss`'s `E2E_REF`, this
repository's [`pins.env`](pins.env)). What a tag names is a harness revision,
so that a claim of the form "both runtimes green against oss `<sha>`" has
something to point at. See [SECURITY.md](SECURITY.md#supported-versions).

## [Unreleased]

### Changed

- The module floor rises to Go 1.27, ahead of provin.oss's move to Go 1.27
  for the standard library's `crypto/mldsa` (root contract
  `e2e-harness-module-floor`: the harness rises first). The PDP stub image
  builds on `golang:1.27-alpine`. A harness on Go 1.26 cannot build an oss
  checkout that requires Go 1.27; Go 1.27 still builds one that requires
  Go 1.26.
- The supplychain scenario's payload-substitution probe (and the demo's)
  tampers the captured envelope as the `dplaax.pipeline.v1` `Envelope`
  message, through `google.golang.org/protobuf` (now a direct requirement),
  instead of decoding and re-encoding it through oss's `envelopecodec`. The
  probe is an adversary on the transport, so the wire message is what it
  touches; and it no longer depends on the codec's constructor, which
  provin.oss 0.4.0 changes to take bounds. The probe also requires what it
  captured to be a signed envelope (a credential and a sequence number),
  so it cannot pass vacuously.
- Node configs can list `pipeline.credential-origins`
  (`NodeConfig.CredentialOrigins`, `SeparatedConfig.CredentialOrigins`,
  rendered on both binaries), and the supplychain scenario lists every
  organization's node there. From provin.oss 0.4.0 a node shows its
  `vc-store-bearer` only to its configured destinations and to these
  origins; the retailer fetches the manufacturer's credential, two hops up,
  from a VC store that is neither, and without the token that fetch is
  refused and the chain walk never completes. The pinned oss line ignores
  the key, so the scenario passes against both.
- The module graph follows provin.oss's dependency refresh
  (provin-line/oss#83): `o3co/protobuf.interceptors` v0.3.0,
  `connectrpc.com/connect` 1.21.0, `nats.go` 1.53.1, `o3co/go.hocon` 1.13.0,
  `golang.org/x/crypto` 0.55.0, `golang.org/x/sys` 0.47.0, and their
  indirect updates. Only `go.mod` / `go.sum` change: the harness builds the
  oss checkout it is pointed at through a `replace`, so its own requirement
  list has to be at least that checkout's, or `go test` stops with "updates
  to go.mod needed".
- The module floor rises to Go 1.26 and `o3co/protobuf.interceptors` v0.6.0,
  ahead of provin.oss's move to v0.6.0 (root contract
  `e2e-harness-module-floor`: the harness rises first). The interceptors are
  now a direct requirement: the stub's test drives the real
  `NewO3coEndpoint` client against the stub. The oss binaries and images the
  runtimes start still build from the pinned checkout's own `go.mod`.
- The PDP stub (`internal/pdpstub`, served by `cmd/pdpstub` and
  `harness.StartPDPStub`) answers a whole allow decision envelope
  (`{resource, action, decision: "allow", reason: {groups: []}}`). The
  interceptors take nothing less as an allow from v0.5.0 on; an empty 200 is
  refused.

### Added

- Compose node configs name the PDP stub in
  `provin.network.auth.plain-internal = ["pdpstub:9091"]`, the key provin.oss
  will read to allow plain http to a listed private host. A provin.oss that
  does not read it yet ignores it.

## [0.2.0] - 2026-08-05

The Paper 04 measurement line: the supply-chain scenario's acceptance
became exact, and `longchain` gained a number for the steady state (the
paper's §6.8.8 revision `a9600f4` is an ancestor of this tag).

### Added

- Supply-chain: exact-view delivery across three organizations with their
  own registries — a strict source-set profile beside the linear one, and
  host-readable agent-delivery records asserted from the test.
- `longchain`: depth- and rate-parameterized steady-state measurement
  under constant open-loop load.

### Fixed

- `retail-pipeline` runs as the invoking user for its writable `/app/data`
  bind mount, so container-written 0600 delivery files stay readable — and
  mode-checkable — by the host-side test on Linux.

## [0.1.0] - 2026-07-27

The first tag, cut the day the repository went public. Everything below already
existed; this records what the harness *is* at the point it became citable.

### The harness

- **11 scenarios**, each a black-box story driven over the wire against real
  binaries — `simple`, `branching`, `longchain`, `recall`, `losswindow`,
  `httpingest`, `auditsurvival`, `archiveverify`, `aggregatebundle`,
  `sensoraggregate`, `supplychain`. No scenario reaches into the node's
  internals; each asserts only over surfaces a real client has.
- **Two runtimes, both required.** `process` builds `cmd/network` and
  `cmd/pipeline` from the pinned oss revision and runs them as local
  subprocesses against an in-process `nats-server/v2`; `compose` runs the same
  scenarios in containers. They are equivalent by rule (AGENTS.md rule 3), and
  **all 11 scenarios ship both** — `TestComposeParity` fails the suite if a
  scenario has no compose twin and no ledgered deferral, so the container half
  cannot quietly rot behind a guard that never runs against it.
- **The separated topology only.** `network` (control plane) and `pipeline`
  (data plane) as two independent processes talking over the wire — the shape
  production deployments use, and the one the retired `cmd/standalone`
  collapsed into a single process.
- **Real auth.** `wireauth` is the real implementation; the policy decision
  point is stubbed allow-all (`cmd/pdpstub`) so scenarios exercise the
  enforcement path without encoding one deployment's policy.

### Evidence discipline

- [`FINDINGS.md`](FINDINGS.md) — the findings register. Every entry carries a
  rationale, a resolution condition, and provenance; the open ones say what
  would close them rather than sitting as an untriaged list. `E2E-F-030` is
  open: an ingest handle cannot be mapped to the head it produced, which is a
  missing product surface rather than a harness gap, and the register says so
  instead of the harness papering over it.
- [`pins.env`](pins.env) — the oss revision under test, by SHA, with
  `make verify-pin` asserting the checkout actually landed on it *before* the
  suites run. A checkout that quietly resolved something else would otherwise
  produce a green run attributed to a revision it never tested.
- **Both directions gated.** This repository's CI holds oss still and varies
  the harness; `provin.oss`'s own `e2e.yml` does the reverse, pinning the
  harness and running these scenarios against each of its commits. Neither
  direction can catch the other's regressions, which is why both exist.
  `oss-crosscheck.yml` additionally runs against oss HEAD nightly as a
  non-gating drift signal, and — only once that pair is proven green — reports
  when `provin.oss`'s pin has fallen behind.

### Added at the public cut

- `LICENSE` (Apache-2.0) and `SECURITY.md`. The security policy is mostly a
  routing document: a flaw in the *system under test* belongs in `provin.oss`
  or `provin.auth`, and reading these scenarios is a reasonable way to notice
  one.

### Changed at the public cut

- Both cross-repo checkouts are anonymous. They previously minted a GitHub App
  installation token, because `GITHUB_TOKEN` cannot read a private sibling and
  the organisation disables deploy keys; publishing `provin.oss` removed the
  constraint, and with it the App, the `CI_APP_ID` variable and the
  `CI_APP_PRIVATE_KEY` secret. Two workflows that handled a private key now
  handle none.

[Unreleased]: https://github.com/provin-line/e2e/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/provin-line/e2e/releases/tag/v0.1.0
