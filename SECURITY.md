# Security policy

## What this project is

amytus is a research prototype: a 1:1 text messenger built to study
metadata-private messaging over the Nym mixnet with post-quantum hybrid
end-to-end encryption (an X25519 + ML-KEM-768 handshake feeding a Double
Ratchet). It has no accounts, no directory and no central server.

It aims for a well-understood point on the privacy / latency / bandwidth
trade-off — **not for perfect privacy or security**, which no system can
honestly claim. Overstated security claims are treated as bugs here.

## Security model (condensed)

The design is analyzed against the standard adversary of the mixnet
literature: one that observes all network links, can inject and drop
traffic, and operates some of the network's nodes. Against it, the design
protects message content and integrity, and bounds what can be learned
about who talks to whom, when, and how much.

The authoritative document is [`THREAT_MODEL.md`](THREAT_MODEL.md),
including the full table of residual weaknesses.

## What it does not protect against

Stated plainly, because honest limits are part of the design:

- **Compromised endpoints.** Malware on the device sees the plaintext.
- **Long-term traffic correlation.** Cover traffic bounds the leak; it
  cannot eliminate it. This is a theoretical limit of such systems.
- **A dominant share of the mixnet under one operator.** Staking raises
  the cost; it does not make it impossible.
- **Access to the unlocked device.** Cryptography does not help once the
  device is unlocked.
- **Quantum attacks on post-handshake ratchet steps.** The hybrid
  handshake protects the initial secrets of recorded traffic; per-message
  DH updates remain classical. That was also the limit of Signal's PQXDH;
  Signal has since added a post-quantum ratchet, amytus has not.

Additionally: **this software has not been independently audited.** The
custom post-quantum handshake layer has not had formal review. Please do
not rely on it for anything sensitive.

## Reporting a vulnerability

- Please report vulnerabilities through **GitHub Security Advisories** on
  this repository (private disclosure form).
- **Coordinated disclosure** is appreciated: a reasonable window to ship a
  fix before details are published.
- There is **no bug bounty program**.
- Reporters are credited in release notes unless they prefer otherwise.

## Release verification

Release binaries are currently unsigned and builds are not reproducible;
`SHA256SUMS.txt` detects corrupted downloads, not tampering. Reproducible
builds and signed artifacts are future work. To be sure of what you run,
build from source at a commit you have reviewed.
