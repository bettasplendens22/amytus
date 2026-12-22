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

## Known issues in released versions

**v0.1.0: the contact card does not authenticate the mixnet address.**
Fixed by contact card v2 in the release after v0.1.0.

- Someone able to alter a card in transit could replace the address in it,
  receive the sender's records and forward them. The chat would work and
  the safety numbers would match, because they cover identities, not the
  address.
- A crafted card carrying an existing contact's public Curve25519 key could,
  if the user added it, redirect that contact and leave it marked as
  verified.
- In both cases the attacker could see when and how much the sender wrote
  to that contact, and could drop delivery. They could not read message
  content: Olm's key agreement needs the contact's Curve25519 private key.
  A handshake started from a crafted card would, however, use that card's
  ML-KEM key, so the post-quantum outer layer would add nothing against
  whoever crafted it.

Builds with the fix reject v0.1.0 cards, and v0.1.0 cannot read the new
ones: after updating, exchange cards again. An address saved from an old
card was never authenticated. The remaining limit is declared in
[`THREAT_MODEL.md`](THREAT_MODEL.md) §5.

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
