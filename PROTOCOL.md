# PROTOCOL.md — Olm Sessions with a Post-Quantum Outer Layer

> **Status: draft v1, not independently reviewed.** The Double Ratchet is provided
> intact by `vodozemac` (audited, Least Authority); our custom surface is
> limited to the contact bundle, the ML-KEM outer layer, and the wire format.
> Nothing here claims perfect security; THREAT_MODEL.md governs scope.

## 1. Primitives

| Role | Primitive | Crate |
|---|---|---|
| Double Ratchet + X3DH (3DH) | Olm | `vodozemac` (unmodified) |
| Post-quantum KEM | ML-KEM-768 (FIPS 203) | `ml-kem` (RustCrypto; ADR D9) |
| Outer-layer KDF | HKDF-SHA-256 | `hkdf` + `sha2` |
| Outer-layer AEAD | XChaCha20-Poly1305 | `chacha20poly1305` |
| Bundle signatures | Ed25519 | `vodozemac` account key |

All HKDF invocations use domain-separated `info` labels prefixed `am-v1/`.
A protocol version bump changes the prefix, hard-failing cross-version
derivation. The wire carries no version bytes; the version travels in the
out-of-band bundle only.

## 2. Contact bundle (text, out-of-band)

Generated from a `vodozemac` `Account` plus one ML-KEM keypair:

- `IK_ed` — Ed25519 identity key (vodozemac account).
- `IK_curve` — Curve25519 identity key (vodozemac account).
- `FK` — Olm **fallback key** (reusable one-time key). A fallback key, not a
  one-time key, so a reused or widely shared card cannot be exhausted or
  race two initiators. Declared tradeoff: reuse until rotation, per Matrix practice.
- `PQK` — ML-KEM-768 encapsulation key (1184 B), **signed by `IK_ed`**.
- Bundle format version byte (out-of-band only, never on the wire).

The bundle's own signature, by `IK_ed`, covers its version byte, `IK_curve`,
`FK` and `PQK`. It knows nothing about the mixnet address.

What users exchange is the **contact card**, version 2: the bundle plus the
address, under a second signature:

```
version = 2 (1) ‖ bundle (BUNDLE_LEN) ‖ addr_len (2, u16 BE) ‖ address (UTF-8) ‖ card_sig (64)
```

`card_sig` is an Ed25519 signature by the bundle's `IK_ed` over
`"am-v2/contact-card" ‖ every card byte before card_sig`: the card version,
the whole bundle, the address length and the address. The bundle format and
its version byte are unchanged.

The parser verifies both signatures before returning anything. It rejects
inconsistent lengths, trailing bytes, an empty address and invalid UTF-8.
Version 1 cards (`1 ‖ bundle ‖ address`, used by v0.1.0) left the address
unsigned, so it could be replaced in transit; they are rejected with an
error asking for a new card. There is no fallback to version 1, which would
be a downgrade.

Adding a card whose `IK_curve` belongs to an existing contact:

- a different `IK_ed` is already stored: rejected, nothing is changed. The
  contact has to be deleted before that identity can be accepted;
- the same `IK_ed` is stored: card and address are updated, the verified
  flag is kept;
- no `IK_ed` is stored: accepted, and the verified flag is cleared.

On load, a stored card that is not a valid version 2 card is dropped; the
contact, its session and its history are kept. An address saved from a
version 1 card was never authenticated, so cards should be exchanged again.

Declared limit: a card carries no freshness. An old but genuine card can be
replayed and restores an earlier address of that same contact.

Total ≈ 1.4 KiB, shared as base64 text (too dense for a usable QR code).
Safety numbers are derived from both parties' `IK_ed ‖ IK_curve` (§5b) and
verified out-of-band by the users.

## 3. Session establishment (hybrid)

Initiator A, holding B's bundle:

1. Verify `sig(PQK_B)` under `IK_ed_B`; abort on failure.
2. Create the Olm outbound session:
   `session = account.create_outbound_session(config, IK_curve_B, FK_B)`
   (vodozemac performs its 3DH internally; we do not touch it).
3. Encapsulate: `(kem_ct, SS) = ML-KEM-768.Encaps(PQK_B)`.
4. Derive the **init key**, bound to the responder only (A's identity is not
   yet known to B at open time — it travels inside the sealed payload):
   `K_init = HKDF(salt = IK_curve_B, ikm = SS, info = "am-v1/pq-init")`
   Binding to B alone is sufficient here: only B can decapsulate `kem_ct`,
   so the record is already cryptographically addressed.
5. After the init record is opened and A's identity is known (from the Olm
   PreKey message), both sides derive the directional session keys, bound
   to both identities:
   `K_a2b = HKDF(salt = IK_curve_A ‖ IK_curve_B, ikm = SS, info = "am-v1/pq-outer/a2b")`
   `K_b2a = HKDF(salt = IK_curve_A ‖ IK_curve_B, ikm = SS, info = "am-v1/pq-outer/b2a")`
   Identity binding makes a captured `kem_ct` useless in any other pairing
   (mix-and-match rejection is a mandatory negative test).
6. Zeroize `SS` after both derivations. `kem_ct` travels in the init record;
   B decapsulates with its ML-KEM decapsulation key and derives the same keys.

**Guarantee (honest scope):** every record is wrapped in the outer AEAD, so a
quantum adversary who breaks all X25519 terms of Olm's 3DH and DH ratchet
still faces ML-KEM-768 on the recorded traffic. PQ protection of the session
establishment is PQXDH-class (same scope THREAT_MODEL.md §3 declares). The
outer keys are not static for the whole session: they are re-keyed in
epochs with fresh ML-KEM-768 exchanges (§3b), which extends PQ protection
per epoch, not per message, and only against a passive adversary. Classical
FS/PCS come from Olm's Double Ratchet, untouched beneath the outer layer.

## 3b. Outer-layer re-keying (experimental)

The directional keys of §3 step 5 are **epoch 0**. The session then moves
to new outer keys in numbered epochs, each established by a fresh
ML-KEM-768 exchange carried by three application kinds (9–11, §5). They
travel as ordinary session records — sealed by Olm, wrapped by the outer
layer, padded to the fixed 2048-byte record — so nothing new appears on
the wire: no epoch numbers, no key IDs. The handshake derivation (§3) is
unchanged.

- **Turn rule.** Epochs alternate initiator: the party with the byte-wise
  smaller Curve25519 identity key initiates odd epochs, the other party
  even epochs. At most one re-key is in progress per session. A re-key
  message for any epoch other than current + 1, or from the party whose
  turn it is not, is ignored.
- **Flow** (initiator I, responder R, current keys `K`, next keys `K'`):
  1. I generates a fresh ML-KEM-768 key pair, keeps it as its 64-byte
     seed, and sends `REKEY_EK(epoch, ek)` under `K`.
  2. R checks `ek` (FIPS 203 encapsulation-key check; an invalid key is
     ignored), encapsulates with fresh randomness, derives `K'`, and
     replies `REKEY_CT(epoch, ct)` still under `K`. From then on R opens
     records under `K` or `K'` but keeps sealing under `K`.
  3. I decapsulates, derives the same `K'`, erases the seed, switches to
     `K'` at once and sends `REKEY_DONE(epoch)` under `K'`.
  4. R switches to `K'` when the first record under `K'` opens, and
     echoes `REKEY_DONE(epoch)` under `K'` so that I sees the switch at
     once. I never echoes, so the exchange ends there.

  Rule: nobody seals under a key before knowing the peer can open it.
- **Derivation** (HKDF-SHA-256). The fresh secret `ss` is mixed with both
  current keys rather than replacing them:

  ```
  K_lo  = current key the smaller-identity party seals with
  K_hi  = current key of the other direction
  prk   = HKDF-Extract(salt = K_lo ‖ K_hi, ikm = ss)
  ctx   = epoch (u64 BE) ‖ SHA-256(ek) ‖ SHA-256(ct)
  K_lo' = HKDF-Expand(prk, "am-v1/pq-rekey/lo" ‖ ctx, 32)
  K_hi' = HKDF-Expand(prk, "am-v1/pq-rekey/hi" ‖ ctx, 32)
  ```

  Mixing means a weak or failed KEM step cannot leave the session worse
  off than its current keys; the two labels keep the directions apart;
  the epoch and the transcript hashes bind the new keys to this one
  exchange. `ss` is zeroized after the derivation; equal identities are
  rejected.
- **Old keys.** After a switch, each side keeps the previous epoch's keys
  for opening only, for records still in flight, and erases them 60 s
  after it has seen the peer use the new keys (at once after a restart).
  A party does not offer the next epoch while it still holds previous
  keys. A session never holds more
  than two opening key pairs (the current one plus either the previous or
  the pending next one), so trial dispatch (§5) costs at most two AEAD
  attempts per session — two only while a re-key is unfinished or in its
  grace window.
- **One encapsulation key per epoch.** An unanswered offer is repeated
  unchanged, never regenerated. R's first answer for an epoch is final:
  a repeated offer with the same `ek` gets the same `ct`, a different
  `ek` for that epoch gets no answer. Under loss and duplication,
  `(ek, ct, K')` stays unique per epoch.
- **Reliability.** The three kinds are not acknowledged individually;
  each step is implicitly confirmed by the next. `REKEY_EK` and
  `REKEY_DONE` are re-sent on the retransmission schedule of §5 (20 s,
  1 min, 3 min, 10 min, 30 min); a repeated offer is answered with the
  same `REKEY_CT`. An offer still unanswered after the last retry is
  paused for 7 days — the peer presumably runs a version without
  re-keying, which drops unknown kinds (§5) — and the session continues
  on its current keys; after the pause the same offer goes out again only
  once the cadence below is met anew. Replayed records are rejected by Olm (the message
  key is already consumed).
- **Cadence.** The party whose turn it is starts a re-key after 50 texts
  (sent plus received) since the last epoch change, or after 24 hours if
  there was any traffic, whichever comes first. An idle conversation
  produces no re-key traffic. Cost: four extra records per epoch (offer,
  answer, notice and its echo), plus retries on a lossy path.
- **Persistence and replacement.** In persistent mode, every re-key
  state change is written to the store before the message that depends
  on it is sent, so a crash cannot leave the two sides on different keys.
  Stored sessions carry the re-key state (contacts blob version 5;
  earlier versions load at epoch 0). A new handshake (session
  replacement) starts again at epoch 0.
- **Scope.** The granularity is the epoch, not the message: within an
  epoch the outer keys are static. Against a passive adversary, records
  of an epoch whose keys have been erased are no longer opened by a later
  compromise of the outer keys, and an adversary who copied the outer
  keys once loses them at the next completed epoch. Authentication stays
  classical (Olm, Ed25519, X25519), so an active quantum adversary is out
  of scope, as for the handshake. An adversary holding the full device
  state at the moment of a re-key — including the Olm state needed to
  read the re-key messages — is not locked out by it. The long-term
  `PQK` still protects only the handshake. The design is deliberately
  simpler than per-message post-quantum ratchets such as Signal's SPQR
  (Triple Ratchet, 2025) or Apple's PQ3, and its guarantees are weaker
  and coarser. It has not been formally verified or externally audited.

## 4. Message flow

- Outbound: `plaintext → session.encrypt() → Olm message (PreKey | Normal)
  → outer AEAD (K_dir, fresh random 24-byte nonce) → fixed-size record`.
- Inbound: reverse; Olm handles ratchet advance, out-of-order and skipped
  keys internally (vodozemac defaults).
- Olm PreKey messages already carry A's identity key inside Olm's envelope;
  our outer layer adds no identity metadata of its own.

## 5. Wire format (fixed-size records)

- **Every record is exactly 2048 bytes.** Ciphertext length is metadata;
  padding lives inside the AEAD plaintext as `payload_len (2) ‖ payload ‖
  zeros`, indistinguishable on the wire.
- **Init record**: `kem_ct (1088) ‖ nonce (24) ‖ AEAD_{K_init}(Olm PreKey message)`.
- **Session record**: `nonce (24) ‖ outer-AEAD(Olm message)`.
- **No cleartext type bytes, no key IDs, no version fields.** Receivers
  dispatch by trial processing: try known-session outer keys at the session-
  record layout first (at most two key pairs per session, §3b); on failure,
  parse as init record. Bounded cost in a
  1:1 messenger; the wire stays metadata-free.
- The wire parser and the init-record parser are the two mandatory
  `cargo-fuzz` targets; the contact-card parser (§2) has one as well.
- **Inner app-message kinds** (first plaintext byte INSIDE the sealed
  record — never on the wire). Registry:

  | Kind | Name | Payload | Notes |
  |---|---|---|---|
  | 0 | TEXT | utf8 | id-less text; decoded, never sent |
  | 1 | INTRO | addr_len(2) ‖ addr ‖ ed25519(32) ‖ utf8 | first message; carries no msg id |
  | 2 | ADDRESS | utf8 address | D10 announcement |
  | 3 | ACK | count(1) ‖ msg_id(8)… | delivery confirmations |
  | 4 | TEXT_V2 | msg_id(8) ‖ utf8 | ack-able text |
  | 5–7 | *reserved* | — | not assigned; dropped under the unknown-kind rule |
  | 8 | TTL_UPDATE | seconds(4) | disappearing-messages TTL for the conversation (0 = off); applies to messages sent afterwards; peer-side deletion is BEST-EFFORT by declared design |
  | 9 | REKEY_EK | epoch(8, u64 BE) ‖ ML-KEM-768 encapsulation key(1184) | re-key offer, sealed under the current keys (§3b) |
  | 10 | REKEY_CT | epoch(8, u64 BE) ‖ ML-KEM-768 ciphertext(1088) | re-key answer, sealed under the current keys (§3b) |
  | 11 | REKEY_DONE | epoch(8, u64 BE) | first record sealed under the new keys; echoed once by the responder (§3b) |

  **Unknown kinds are dropped silently** — a mandatory forward-compat rule
  so mixed-version chats degrade instead of erroring. Message ids are 8
  random bytes per message. The FIRST message travels inside the intro
  (no id field, for INTRO compatibility): both sides derive its ack id as
  `SHA-256("am-v1/first-msg" ‖ olm_session_id)[..8]`. Acks are sent
  immediately per received TEXT_V2 (unbatched in v1) and are idempotent;
  id-less TEXT is never acked.
- **Retransmission.** The mixnet does not guarantee
  delivery, so every own message is re-sent until its ack arrives: after
  20 s, 1 min, 3 min, 10 min and 30 min, then reported as failed. A text
  is sealed afresh on each retry (a new ratchet message, a new record), so
  retries are not linkable on the wire by content. Receivers keep the ids
  they have seen and acknowledge a duplicate again without showing it
  twice.
  The FIRST message is special: it travels inside the init record, and a
  lost init leaves the responder without a session, unable to open
  anything that follows. The initiator therefore keeps the init record
  and re-sends it verbatim until the session is *confirmed* — any record
  of the responder's that opens on it proves the responder processed the
  init, which also marks the first message delivered. A duplicate init is
  still dropped by the replay guard (§6.3); only when it matches the
  responder's LIVE session does the responder repeat the first-message
  ack, at most 6 times per session, so a replayed record cannot be used
  as an unlimited trigger. Retries are extra records at predictable
  delays — an observable timing pattern, declared in THREAT_MODEL §5.
- **Simultaneous first contact.** If both parties hold
  each other's card and send a first message at the same moment, each
  initiates its own session. Tie-break: the session initiated by the
  party with the lexicographically SMALLER Curve25519 identity wins. A
  party that receives an init from a known contact while its own init is
  still unconfirmed compares the two identities: the winner keeps its
  session and drops the incoming init (and the text inside it); the loser
  adopts the winner's session and retransmits its own first text there as
  an ordinary TEXT_V2. Both sides reach the same verdict without any
  extra message.
- **Text only, by design.** The protocol carries text and nothing else.
  Accepting files would put peer-supplied bytes in front of image and
  audio decoders, and a multi-record transfer is an observable volume
  pattern. Every conversation is a stream of single, independent records.
- **Payload budgets (facade-enforced).** The record size caps the
  inner plaintext: 2006 B for session records, 918 B for the init record
  (its inner budget additionally carries Olm PreKey framing plus the slim
  intro — reply address + Ed25519 identity). The facade therefore enforces
  explicit text limits with a clear error: 1600 bytes per message, 400 bytes
  for the FIRST message to a contact. No segmentation in v1 (declared);
  oversize input is rejected before sealing, never silently dropped.

## 5b. Safety numbers

60 decimal digits in 12 groups of 5, identical on both ends:
`digest = SHA-256("am-v1/safety-curve" ‖ sort(Ed_A ‖ Curve_A, Ed_B ‖ Curve_B))`,
then group *i* = `u32_be(SHA-256(digest ‖ i)[0..4]) mod 100000` for
i in 0..12.

Both identity keys are bound, and the Curve25519 key is the load-bearing
one. For an intro-side contact the peer's Ed25519 key is only a *claim*
carried inside the INTRO; the Curve25519 key is the one Olm's 3DH
authenticates. A number derived from the Ed25519 keys alone would let
anyone holding B's card open a session to B while claiming A's public Ed
key, and A and B would then compare *equal* digits. With Curve25519
bound, that yields mismatching digits instead. On the card side the
bundle signature binds Curve25519 and the ML-KEM key under Ed, so a
matching number also authenticates the PQ key. The user-set verified flag
resets whenever a re-handshake carries a different Ed identity; a card with
a different Ed identity is rejected instead (§2).

**The safety number authenticates identities, not the mixnet address.**
Matching digits say nothing about where records are delivered. The address
in a card is authenticated by the card signature (§2), under the card's own
`IK_ed`; whether that key belongs to the right person is what comparing the
digits establishes. Addresses received later, in the INTRO or an ADDRESS
announcement (§5), are authenticated by the Olm session that carries them.

## 6. Verification plan

1. **Olm correctness**: vodozemac's own audited test suite (upstream);
   integration tests exercise session round trips through our stack.
2. **Outer layer**: known-answer tests for the HKDF derivations; ML-KEM-768
   correctness via the `ml-kem` crate's upstream Wycheproof vectors
   (FIPS 203); mix-and-match rejection (wrong identity binding must fail);
   directional-key isolation; known-answer and binding tests for the
   re-key derivation (epoch, `ek`, `ct`, secret and current keys each
   change the result).
3. **Property tests**: FS preserved through the wrap (compromise of current
   Olm state ⇏ decrypt of prior records); out-of-order delivery; replayed
   init records must not create duplicate sessions.
4. **Fuzzing**: wire parser + init-record parser + contact-card parser — no
   panics/OOM on arbitrary input, in CI.
5. **Zeroization** (enforced by code review; there is no automated check):
   `SS` is held in `Zeroizing` so every return path wipes it; outer keys,
   the ML-KEM seed and the store key are `ZeroizeOnDrop` wrappers, and the
   re-key offer seed is held in `Zeroizing`; pickle
   subkeys, seeds-in-transit, session-export blobs and the passphrase are
   wiped after use; ml-kem's `zeroize` feature is enabled. Enforcement is
   code review, and OS paging can still copy secrets out of the process —
   see THREAT_MODEL §4 (endpoint out of scope).
