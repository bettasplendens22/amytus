# ARCHITECTURE.md — Decisions and Engineering Notes

This is the English, public distillation of the project's internal ADR log.
Every non-trivial choice below was written down *when it was made*, with its
alternatives and its cost — the numbering (D1, D4b, …) is the internal ADR id.
Wire-format and cryptographic details live in [`PROTOCOL.md`](PROTOCOL.md);
security claims and their limits in [`THREAT_MODEL.md`](THREAT_MODEL.md).

## Ground rules that shaped everything

- **`#![forbid(unsafe_code)]` in `am-core`.** Unsafe belongs to audited
  dependencies, not to this codebase.
- **Fixed-size envelope.** Ciphertext length IS metadata: every record is
  padded to exactly 2048 bytes. No key IDs, no cleartext version bytes.
- **No overstated claims.** The security model documents what is and is
  not protected; UI copy and docs are not allowed to promise more.
- **Dependency whitelist.** Adding any crate requires a written decision
  first. Every runtime crate is pinned exactly (`=x.y.z`), `Cargo.lock` is
  committed, and `cargo audit` gates CI.
- **Tests and fuzzing alongside implementation, never after.** The wire
  parser and the PQ handshake have first-class fuzz targets.

## The decisions

### D1 — Adversary model: the global active adversary of the literature

The design is analyzed against the strictest standard model in mixnet
research — an observer of the whole network who can also inject, delay and
drop packets and run some of the nodes. That model is what justifies the
expensive parts (mixnet transport, cover traffic, a post-quantum hybrid
handshake), and it forces honesty about what cannot be protected —
endpoint compromise, long-term traffic correlation — which the security
model states instead of hiding. Latency and bandwidth pay the
anonymity-trilemma tax on purpose.

### D3 — Contact discovery: out-of-band cards only

Discovery is the largest social-graph leak in any messenger. A username
directory means a server that learns who knows whom. Decision: there is no
directory at all — you exchange *contact cards* (text) out-of-band,
plus Signal-style safety numbers for verification. Less convenient to get
started, accepted deliberately.

### D4 / D4b — Double Ratchet for 1:1; post-quantum hybrid handshake

The Double Ratchet is the boring, correct choice for 1:1: ten years of
deployment and formal analysis. Groups (which would push toward MLS) were
explicitly scoped out of v1. On top of it, the session handshake is hybrid
X25519 + ML-KEM-768 (the PQXDH pattern): recorded traffic stays
confidential against a future quantum adversary. The ratchet's *ongoing*
DH steps remain classical. To narrow that gap without touching Olm, the
outer layer is re-keyed in epochs with fresh ML-KEM-768 exchanges
(experimental; PROTOCOL.md §3b): coarse, per-epoch post-quantum forward
secrecy and recovery for the outer layer against a passive adversary —
deliberately simpler, and weaker, than a per-message post-quantum ratchet
such as Signal's SPQR. Both limits are stated in the security model
rather than papered over.

The re-key derivation is `OuterLayer::rekey` in `crypto/outer.rs`; the
epoch state machine (turn rule, offer/answer/switch, key retention,
export) is in `crypto/session.rs`; the messenger engine decides when an
epoch starts, retransmits the steps and persists the state before
sending.

### D7 → D7b — A hand-rolled ratchet, reconsidered; libsignal evaluated and rejected

The original plan (D7) was a custom Double Ratchet over the dalek stack
with the KEM secret mixed into the root key. It was superseded the same
day: the project's interest is identity and transport, not re-implementing
proven cryptography. `libsignal` was evaluated as the alternative and
rejected on verified facts: upstream declares external use unsupported,
it is not on crates.io, and it is AGPLv3. `vodozemac` is the opposite —
built to embed, semver on crates.io, MIT/Apache-2.0, externally audited
(Least Authority).

Final architecture: **vodozemac Olm untouched, plus a custom PQ outer
layer** — ML-KEM-768 encapsulation against the contact card's PQ key →
HKDF → an outer session key that wraps every Olm ciphertext in
XChaCha20-Poly1305. The custom (i.e. audit-critical) surface shrinks to
that outer layer and two small parsers, all bounded and fuzzable.

### D9 — ML-KEM implementation fallback

`libcrux-ml-kem` (formally verified) was the first choice but became
doubly blocked: a dependency conflict inside the Nym SDK tree, and two
HIGH advisories in the exact `libcrux-sha3` version that conflict pinned.
A KEM whose internal hash has a known wrong-output advisory is not
acceptable, so the documented fallback was activated: RustCrypto `ml-kem`
(FIPS 203, Wycheproof vectors). Wire format identical; the return path to
libcrux is written down for when upstream clears.

### D5 / D5b — Slint, no webview, and a mobile-aware core

UI stack: Slint (native GPU rendering, declarative markup, GPLv3) — not
Tauri, because a webview is exactly the attack surface this threat model
exists to avoid, and not iced/egui, which would have cost too much polish.
The core was built FFI-clean from day one: the public `Messenger` facade
exposes only serializable types and callbacks, owns its Tokio runtime,
and hides transport behind a `MixnetTransport` trait. That is why the
Android port (UniFFI → Kotlin) never touched the security-critical core.

### D8 — Ephemeral by default; persistence is opt-in and reversible

The least data at rest is none. Default: the whole profile — identity,
contacts, sessions, history — lives in RAM and is gone on close; every
launch starts with a fresh identity. Opting in seals the live profile into
an encrypted store (Argon2id → XChaCha20-Poly1305, per-record AAD); opting
back out deletes it. The usability cost (contacts need your new card on
each ephemeral launch) is declared, not hidden.

### D10 — In-band address announcements

Turning persistence on changes your mixnet address once (new transport
keys), and no Nym address is eternal — the gateway is part of it. Instead
of a directory, the engine announces its current address through every
restored session at startup, inside the sealed plaintext (`APP_KIND 2`).
Authenticated by the ratchet itself: only the session owner can redirect
its own deliveries. The alternative — two live addresses per user — was
rejected because the gateway could then link the two addresses. Declared
limit: if the peer is offline for the announcement (or both sides move at
once), the cards have to be exchanged again.

A second declared limit: the client has no way to move to another
gateway. A persistent profile always returns to the gateway it
registered with, so it cannot be opened while that gateway is
unreachable (THREAT_MODEL §5).

### D12 — The Android TLS incident (vendored, patched certificate verifier)

Android could not connect while desktop could. On-device logcat traced it
to `rustls-platform-verifier`'s Kotlin side mapping *"certificate does not
specify OCSP responder"* to **Revoked** — and Let's Encrypt removed OCSP
from its certificates in 2025, so every LE cert (including Nym's API)
failed TLS on Android. Upstream issue open, no released fix. Resolution:
vendor the single Kotlin file with a two-line patch (only
`BasicReason.REVOKED` maps to Revoked; indeterminable status passes with a
logged warning) — which is the same revocation policy the Windows and
macOS verifiers already apply. Chain and hostname validation untouched;
the accepted risk is documented and no threat-model claim depends on TLS
revocation.

### D14 — GPL-3.0-only

A privacy tool that can be forked into something unauditable defeats its
own purpose. GPL keeps every derivative's source open; Slint's free
edition is GPLv3 anyway, and vodozemac/nym-sdk (Apache-2.0) nest cleanly
under it.

### D17 — Text only, by design

No attachments, no voice, no rendered QR codes. A messenger that accepts
files hands peer-supplied bytes to image and audio decoders — the classic
remote attack surface of messaging apps — and a multi-record transfer is
an observable volume pattern on a network whose whole point is to hide
patterns. A prototype of chunked file transfer confirmed both costs and
was dropped. Contact cards are exchanged as text: at ~1.4 KiB (the ML-KEM
key alone is 1184 bytes) a card is too dense for a QR code a phone camera
reads reliably.

### D24 — Contact card v2: the address is signed, with no v1 fallback

The first card format was the self-signed key bundle followed by the
mixnet address, and the signature did not cover the address. Whoever
altered a card in transit could substitute the address and relay the
records: the chat worked and the safety numbers matched, because they bind
identities, not the address. Separately, adding a card for an existing
contact overwrote its address and Ed25519 identity without comparing that
identity or clearing the verified flag. Release v0.1.0 has both problems.

Decision: card v2 adds a second Ed25519 signature, by the bundle's own
identity key, over the whole card including the address. The bundle format
is unchanged. A card that brings a different Ed25519 identity for a known
contact is rejected without changing anything; accepting it requires
deleting the contact first.

This breaks compatibility on purpose: v0.1.0 and later builds cannot read
each other's cards. Accepting v1 as a fallback would let an attacker strip
the signature and present the card as v1, which is the flaw being fixed.
The cost is that contacts have to exchange cards again; stored contacts,
sessions and history are kept, but an address saved from a v1 card was
never authenticated. Declared limit: a card carries no freshness, so an
old genuine card can restore an earlier address (THREAT_MODEL §5).

## Field-debugging notes

Two bugs found in real use, both invisible in naive tests:

**The 40-skipped-keys wall.** The file-transfer prototype passed every
test and never worked over the real mixnet. Root cause: vodozemac's Olm
keeps at most **40 skipped message keys** per receiver chain, and the
sender burst all chunks at once. Mixnet mixing *reorders aggressively by design*, so a
receiver seeing chunk #57 first had to skip 56 keys — over the limit,
making earlier chunks permanently undecryptable. FIFO tests (and even
lossy tests that preserve order) can never catch this. Fix: paced sending
(bounded chunks per tick, repairs join the same queue), and a regression
test whose mock transport delivers with deterministic shuffled delays —
the failure reproduced in CI. The prototype is gone, but a text-burst
version of that test still guards the same window. Lesson: when your
transport's *feature* is reordering, your ratchet's skipped-key window is
a protocol parameter, not an implementation detail.

**One poisoned mutex, one frozen app.** The desktop UI shared state behind
a `std::sync::Mutex` and every callback used the defensive-looking
`let Ok(state) = state.lock() else { return }`. One panic on any thread
holding that lock poisons it — after which every later callback bails out
*silently, forever*: the app kept running but never painted another
message until restart. The pattern that looks like error handling was the
outage. Fix: recover the guard from `PoisonError` (UI state may be
mid-update; that beats a dead UI) and release the lock before any modal
dialog.

## Roadmap

- **Outer-layer re-keying follow-ups.** Periodic re-keying with fresh
  ML-KEM exchanges is implemented and experimental; the safety-number
  dialog shows the current epoch. A possible next step is a formal
  model of the re-key exchange (e.g. in ProVerif).
- **Changing gateway in persistent mode.** nym-sdk can register a
  client's existing keys with a different gateway; exposing that would
  let a profile outlive its gateway, with the new address announced
  in-band (D10).
- **A passphrase-strength check** when a store is created; today any
  passphrase is accepted.
- **Measuring cover traffic.** The client inherits nym-sdk's defaults; the
  actual real-to-cover ratio has not been measured here.

- **Battery-saver mode on Android**: background delivery holds a wake
  lock for the whole session (see THREAT_MODEL §6). An opt-in mode that
  trades cover traffic for battery is still missing.
- **In-place re-keying of the store** so existing stores can move to the
  current Argon2id cost without a reset.
- **Small experimental groups** via pairwise fan-out over existing 1:1
  sessions (Briar-style; capped membership, creator-as-admin). A real
  group protocol (MLS) over a serverless mixnet is out of scope.
- **Reproducible builds** and maintainer-signed artifacts; an independent
  review of the custom cryptographic layer.
