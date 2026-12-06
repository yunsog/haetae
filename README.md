<p align="center"><img src="docs/logo/haetae_logo.png" alt="Haetae" width="320"></p>

# Haetae

Haetae is an RPKI relying party (RP) written in Go. It fetches the RPKI
repositories of the five RIRs, validates every published object and serves the
result to routers over RTR and to other systems over an HTTP API.

The name comes from the *haetae* (해태), a mythical guardian in Korean tradition
that tells right from wrong. This one checks whether a route is telling the truth.

Haetae 0.5.0 runs in a test deployment alongside other RPs, serving a test router
over RTR. It is new software: please run it next to an established RP and compare
before relying on it.

## How it was built

Haetae is a personal project, built by one person in their own time, not for
an employer. The code was written with an LLM coding agent, used heavily
throughout. The author directed the work and made the design decisions, and
without the agent would not have attempted an RP alone.

Haetae is an independent implementation. It was written from the RFCs and
Internet-Drafts, and no other relying party's source code was consulted.
rpki-client and Routinator are used only as black-box references: Haetae's
output is compared with rpki-client's on fixed repository snapshots, and with
both every day on live data. On the reference snapshot (2026-10-29) the VRPs
are identical to those of rpki-client 9.9.

## Features

- **Objects** : TA / CA certificates, CRLs, manifests, ROAs, ASPA, BGPsec router
  keys, Ghostbusters records, Signed Prefix Lists, TAKs. RSC (RFC 9323) can be
  checked as a single file (`-rsc`).
- **Fetching** : RRDP (snapshot / delta, conditional GET, preferred) with rsync
  fallback via the external `rsync` command, 32 repositories in parallel, size /
  time / depth limits, back-off for dead repositories.
- **Validation** : RFC 6487 / 3779 / 6488 / 9286 / 9582, rpki-client level
  strictness, manifest-based publication point handling with the last valid
  copy as fallback (RFC 9286 section 6.7). Optional TA constraints
  (draft-ietf-sidrops-constraining-rpki-trust-anchors, off by default).
- **RTR** : RFC 8210 version 1 (with version 0 negotiation and Router Key PDUs)
  and version 2 (ASPA PDUs, draft-ietf-sidrops-8210bis-31). Session and serial are
  kept across restarts. Transport security : TCP-MD5, TCP-AO, TLS, SSH subsystem.
- **HTTP API** : rpki-client style JSON, CSV, CCR (`rpki.ccr`,
  draft-ietf-sidrops-rpki-ccr), Routinator style `json-delta`,
  validity lookup, AS / prefix queries, ASPA path verification, object listing,
  status, `/healthz` and Prometheus metrics. Two access tiers: management
  networks see everything, the public only the lookup paths.
- **Operations** : SLURM (RFC 8416), configuration file with `systemctl reload`,
  keeps serving the last good VRPs when a cycle fails, warning / hold on large VRP
  drops, stale data alarm, systemd watchdog, the five RIR TALs built into the binary.
- **Seamless upgrade** : on `SIGUSR2` the running process hands its RTR sessions
  and listening sockets to the new binary (same pid). Routers stay connected;
  RTR pauses for about 3 seconds.
- **No dependencies** : Go standard library only.

Drafts followed (revisions as of 2026-12-05; checked against the code on 2026-11-18, later revisions compared by their changes only):
draft-ietf-sidrops-8210bis-31, aspa-profile-32, aspa-verification-32,
rpki-ccr-11, rpki-prefixlist-05, aspa-slurm-04,
constraining-rpki-trust-anchors-02 and prefer-rrdp-02 (all `draft-ietf-sidrops-`).

On the same repository snapshot and validation time, Haetae and rpki-client
(9.0 and 9.9) produce the same VRPs and router keys. ASPAs are the same except
for one difference: when ASPAs for one customer AS are merged, Haetae removes
AS0 if other providers are present, as draft-ietf-sidrops-aspa-profile
section 5.2 requires (as Routinator 0.16 does); rpki-client 9.9 keeps it, and
its OpenBSD source changed this on 2026-11-16, so the next release should
agree. The
CCR states other than ASPA are byte for byte the same.

## Download

Each [release](https://github.com/yunsog/haetae/releases) has static Linux
binaries for amd64 and arm64 (no dependencies, the TALs are built in):

```
curl -LO https://github.com/yunsog/haetae/releases/download/v0.5.0/haetae-0.5.0-linux-amd64
curl -LO https://github.com/yunsog/haetae/releases/download/v0.5.0/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
install -m 755 haetae-0.5.0-linux-amd64 haetae
```

Haetae uses the `rsync` command as a fallback when RRDP fails (or set
`fetch.rsync = false`). A full validation needs about 8 GB of memory.

## Build

Go 1.26 or later.

```
go install github.com/yunsog/haetae@latest
```

or from a clone :

```
git clone https://github.com/yunsog/haetae.git
cd haetae
CGO_ENABLED=0 go build -o haetae .
go test ./...
```

## Quick start

```
# one validation run into a folder (fetch + validate)
./haetae -validate -fetch -cache /tmp/haetae/cache -o /tmp/haetae/out

# daemon : RTR on :3323, HTTP API on 127.0.0.1:8323, a cycle every 10 minutes
./haetae -cache /var/lib/haetae/cache -o /var/lib/haetae/out -state /var/lib/haetae/state
```

For a systemd installation see `deploy/haetae.service`,
`deploy/haetae.conf.example` and the manual.

## Documentation

- [User manual](docs/manual.md) : install, options, configuration, operation
- [API guide](docs/api.md) : HTTP API and RTR
- [Trust anchors](tals/README.md)
- [Changes](CHANGELOG.md)
- Introduction slides : [English](docs/haetae_en.pdf), [Korean](docs/haetae_ko.pdf)

Source code comments, command line help and some log messages are in Korean.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
Releases 0.3.0 and earlier remain under the ISC license.
