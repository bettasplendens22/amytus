# Security model and limitations

> This is a threat model in the usual security-engineering sense: a written
> statement of what the design protects, against which capabilities, and —
> more importantly — what it does not. It never claims perfect privacy or
> security: every protection is scoped to the mechanism that provides it
> and to that mechanism's known limits.
>
> amytus is a research prototype. The adversary below is the standard
> analytical yardstick from the academic literature on mix networks, chosen
> because it is the strictest one to reason against — not a statement about
> who the software is for.

---

## 1. System overview

A 1:1 text messenger with no accounts, no directory and no phone numbers:
there is no server-side user database, and no server sees who talks to
whom. Transport is the Nym mixnet (Loopix design): Sphinx packets, Poisson
mixing, and loop/drop cover traffic. End-to-end encryption uses a
post-quantum hybrid handshake (X25519 + ML-KEM-768, PQXDH pattern) feeding
a Double Ratchet. Contacts are added out-of-band by exchanging a text
contact card, and verified with Signal-style safety numbers. The client is
written in Rust; the `core` library is the security-critical surface.

## 2. Adversary model

The analysis assumes the strongest network adversary used in the mixnet
literature (the *global active adversary* of Loopix, USENIX Security
2017) — one that can:

- **Observe every network link at once** (global passive capability).
- **Inject, delay, drop and replay packets** anywhere in the network
  (active capability).
- **Operate some mix nodes and gateways itself** (Sybil nodes), or
  compromise honest ones.
- **Record ciphertext for later** — the "harvest now, decrypt later"
  concern that motivates post-quantum cryptography.
- **Correlate traffic patterns over long periods.**
- **Tamper with the software supply chain**: build pipeline, release
  artifacts, dependencies.

Reasoning against this model is what makes the limits in §4 and §5
explicit. Out of scope (see §4): the user's own device, and anyone who has
access to it while unlocked.

## 3. Protected properties

| Property | Mechanism | Known limits |
|---|---|---|
| Content confidentiality & integrity | AEAD under Double Ratchet keys | Bounded by endpoint security |
| Forward secrecy & post-compromise security | Double Ratchet (per-message symmetric ratchet + DH ratchet) | Classical guarantees; see the post-quantum row |
| Post-quantum confidentiality of recorded traffic | Hybrid handshake: X25519 + ML-KEM-768 → KDF → outer-layer keys; the outer keys are then re-keyed in epochs with fresh ML-KEM-768 exchanges mixed into the current keys (PROTOCOL.md §3b, experimental) | Per epoch, not per message, and against a passive adversary only: once an epoch's outer keys are erased, its recorded traffic is no longer opened by a later compromise of the outer keys, and outer keys copied once are lost at the next completed epoch. Within an epoch the outer keys are static; Olm's DH ratchet steps beneath stay X25519-only. Authentication is classical, so an active quantum adversary is out of scope; an adversary holding the full device state during a re-key is not locked out by it. Simpler and coarser than per-message post-quantum ratchets (Signal's SPQR, 2025; Apple's PQ3). Not formally verified or externally audited |
| Sender privacy at the network layer | Sphinx packet format + Poisson mixing across the mixnet | Degrades if a large share of mix nodes is controlled by one party (§4) |
| Receiver privacy under continuous delivery | Mixnet routing + gateway store-and-forward. Both contacts know each other's mixnet address by construction (cards, intro, address announcements), so all messages are direct sends; reply SURBs are not used | The gateway still sees the connection pattern (§5). Cover-traffic behavior is inherited from nym-sdk client defaults — not configured or measured in this repository |
| Who talks to whom, when, how much | Mixing + cover traffic + **fixed-size records** (ciphertext length is metadata; no key IDs or plaintext metadata on the wire) | Bounded, not eliminated, against long-term correlation (§4) |
| No central trust anchor | Out-of-band contact-card exchange + safety numbers binding both parties' Ed25519 and Olm-authenticated Curve25519 identities (PROTOCOL.md §5b); the mixnet address in a card is signed by the card's own Ed25519 identity key (card v2, PROTOCOL.md §2) | Safety numbers authenticate identities, not the address. They depend on users comparing them: until they do, the channel the card travelled over is trusted not to have replaced the whole card, since the card signature only shows that the address belongs with the identity in the card, not whose identity it is. Cards carry no freshness (§5). Release v0.1.0 used cards with an unsigned address and is affected by address substitution ([`SECURITY.md`](SECURITY.md)) |
| Tagging resistance | Sphinx (per-hop bitwise unlinkability of packets) | — |
| At-rest confidentiality | XChaCha20-Poly1305 over `redb`, key derived from the passphrase with Argon2id (64 MiB, 3 passes) | Bounded by passphrase strength and endpoint security. Stores created before the cost was raised keep the older parameters (19 MiB, 2 passes) until reset: there is no in-place re-keying. The client enforces no minimum passphrase length, and a short passphrase can be guessed offline whatever the cost. Record names are not encrypted (they are the database keys, bound to each value as associated data): the file shows how many conversations have stored history and the size of each one, not their content or the contacts' identities |
| What a lost or stolen device holds | Ephemeral profile by default: identity, contacts, sessions and messages live in RAM only and are gone on close, with a fresh identity per launch. Encrypted persistence is an explicit opt-in, and disabling it deletes everything stored | Deletion is logical (database-level), not a forensic overwrite. In persistent mode the Nym transport keys (`nym-keys/`) are managed by nym-sdk outside the passphrase-sealed store, under OS file protections only: they reveal the transport identity and gateway, not contacts or message content |
| No transferable proof of authorship | Olm authenticates messages with shared-key MACs, not per-message signatures (the "deniable authentication" property of OTR and Signal) | A property of the cryptography only |

## 4. What is explicitly not protected

Each item states **why it cannot be fully closed**. These are declared
limits, not hidden gaps.

1. **Endpoint compromise.** The trust boundary ends at the OS process.
   Malware with enough privilege sees plaintext before encryption and
   after decryption. No messaging protocol can protect the endpoint from
   inside the endpoint.
2. **Long-term traffic correlation (intersection and confirmation
   attacks).** An observer of the whole network who already suspects that
   A talks to B can correlate their activity over months. Cover traffic
   bounds the information leaked per observation, but with finite
   bandwidth and latency the leak rate cannot reach zero — the *anonymity
   trilemma*, a theoretical limit of all such systems rather than an
   implementation bug.
3. **A dominant share of the mixnet under one operator.** Nym's staking
   makes owning a large fraction of the mix nodes expensive; it cannot
   make it impossible. The consequence is a gradual loss of mixing
   quality, not a cliff — but the guarantee is economic, not
   cryptographic.
4. **Access to the unlocked device.** Outside cryptographic scope.
   At-rest encryption and disappearing messages limit what a locked, lost
   device contains; they do nothing once the device is unlocked.

## 5. Residual weaknesses

| Residual weakness | Who can exploit it | Mitigation | Eliminable? |
|---|---|---|---|
| Endpoint compromise | Anyone with local access | — (out of scope) | No |
| Long-term correlation | Network-wide observer | Cover traffic | No — bounded only |
| Mix-node concentration | Well-resourced node operator | Nym staking, path selection | No — cost raised only |
| Gateway sees the connection pattern | The user's own gateway | nym-sdk cover-traffic defaults (not measured here — §3) | No — obscured only |
| Dependence on one gateway (availability) | The gateway's operator, or anyone able to take it offline | In persistent mode the mixnet address includes the gateway, and the client always returns to the one it registered with (nym-sdk retries that same gateway; it does not move to another). While it is unreachable the profile does not open, and messages waiting there are lost if it never comes back. A profile whose gateway is gone for good can only be reset: registering the same keys with another gateway is possible in nym-sdk but not implemented here | Yes — not implemented (ARCHITECTURE.md roadmap) |
| Replay of an old contact card | Anyone who holds an earlier genuine card of a contact and can get the user to add it | The card signature covers the address but carries no freshness, so an old card is still valid and restores an earlier address of that same contact. It cannot introduce an address that identity never signed, nor change the stored identity. A current card, or an in-band address announcement from the contact, corrects it | Reduced — declared |
| Custom post-quantum handshake seam | Implementation bugs | Fuzzing (first-class targets); independent review still pending | Reduced, not zero |
| Quantum attack on post-handshake key material | Future quantum computer + recorded traffic | The hybrid handshake protects the initial secrets; per-epoch ML-KEM-768 re-keying of the outer layer (experimental) limits what one set of outer keys opens to its epoch, against a passive adversary. Within an epoch the outer keys are static, Olm's DH ratchet steps stay classical, and authentication stays classical (an active quantum adversary is out of scope) | Reduced — per epoch, not per message |
| Retransmission timing pattern | Network-wide observer | A message whose receipt is lost is re-sent after 20 s, 1 min, 3 min, 10 min and 30 min as fresh, indistinguishable records: content and recipient stay hidden, but the extra records at those delays are observable. A captured init record delivered again to the responder triggers at most 6 repeated receipts per session | No — declared |
| Re-key pattern | Network-wide observer | Each outer-layer epoch adds four records (more when retries are needed on a lossy path), whose timing correlates with conversation activity: after 50 texts or 24 h of an active conversation, never while idle. The records are indistinguishable in size and content from any other | No — declared |
| Trial-decapsulation cost | Anyone who can deliver records to the client | Bounded per record (one ML-KEM decapsulation + HKDF + AEAD per unrecognized record, after the per-session AEAD rejections: one per session, two for a session with an unfinished re-key or in its 60 s grace window). No cheap pre-filter by design: a cleartext marker would itself be metadata | No — cost accepted, not quantified |
| Bursts of activity | Network-wide observer | The protocol is text-only, so there are no multi-record transfers; a fast exchange of texts is still a burst of single records, which cover traffic bounds but does not hide | Reduced — declared |
| Supply-chain compromise | Anyone able to tamper with dependencies or builds | Exact pins + committed lockfile, `cargo audit` gating dependency changes; signing and reproducibility are not there yet (§7) | Reduced, not zero |

## 6. Mobile platforms

Mobile operating systems suspend background processes and manage battery
aggressively, which **conflicts directly with cover traffic** — the
mechanism that bounds long-term correlation. That makes background
behavior a security decision, not a porting detail. Three options were
considered: (a) an Android foreground service that keeps the client
running, (b) a user-owned always-on companion relay, (c) cover traffic in
the foreground only.

**Adopted: (a), Android only.** While a session is open, a foreground
service holds a partial wake lock so the client keeps running — and keeps
emitting whatever cover traffic nym-sdk emits — with the app in the
background. Incoming messages raise a local notification with no sender
and no content; no push service is in the path. Residual weaknesses:

- **Battery.** The wake lock keeps the CPU awake for as long as the
  session is open. That is the price of not going silent in the
  background.
- **Deep Doze.** With the device idle, unplugged and the screen off for a
  long time, Android suspends network access between maintenance windows
  regardless of the service, unless the user exempts the app from battery
  optimization. During those gaps the client is silent — an observable
  pattern — and messages wait at the gateway. The app asks for the
  exemption once and lists it, with the other device settings that affect
  background delivery, in a checklist under Settings; the decision stays
  with the user.
- **Presence.** An open session is visible to the user's own gateway as a
  long-lived connection; closing the app ends it.
- **Notification.** The alert shows anyone looking at the phone that a
  message arrived (never from whom, or what it says).
- **iOS.** Not supported: no background mode there keeps a mixnet client
  running, so an iOS port would need option (b) or a push service.

The Android app also has two optional conveniences that live entirely in
the app layer. Neither changes the protocol or the encrypted store, and
both are off by default:

- **App lock (PIN).** Covers a session that is already running once the
  app has been in the background longer than a grace period. It is a
  screen lock, not encryption: it does nothing for data at rest and stops
  mattering when the process ends, at which point the storage passphrase
  is what opens the app. Only an HMAC of the PIN is kept, under a
  non-exportable Android Keystore key, so the short PIN cannot be
  brute-forced from a copy of the app's files; wrong attempts are delayed,
  not counted towards a wipe.
- **Biometric unlock.** Stores the storage passphrase on the device,
  encrypted with an Android Keystore key that is released only after a
  strong biometric match and is invalidated when a new biometric is
  enrolled. The store's own encryption is unchanged, but its protection
  now also rests on the device's Keystore and biometric sensor instead of
  on a secret held only in memory: whoever can pass the phone's biometric
  check can open the app. Users for whom that matters should leave it off.

The `core` crate is unaffected: it stays platform-agnostic (FFI-clean
facade, transport behind a trait, no platform assumptions).

## 7. Supply chain

The build and distribution pipeline is part of the attack surface of any
security tool. In place today: exact dependency pins with a committed
`Cargo.lock`, a pinned toolchain, and `cargo audit` gating dependency
changes in CI. Every new dependency is a recorded decision — each crate is
attack surface.

**Current posture, stated plainly:** desktop binaries are unsigned; builds
are not reproducible; release checksums are generated by the same CI job
that builds, so they detect corruption, not tampering. The Android APK is
signed with a release key only when the maintainer's keystore is
configured — otherwise the pipeline publishes a clearly labeled debug
build. Reproducible builds and maintainer-held artifact signing are future
work; until then, treat downloads accordingly.

## 8. Related documents

- [`SECURITY.md`](SECURITY.md) — security policy and vulnerability
  reporting.
- [`PROTOCOL.md`](PROTOCOL.md) — wire format and protocol rules.
- [`ARCHITECTURE.md`](ARCHITECTURE.md) — design decisions and their
  rationale.
