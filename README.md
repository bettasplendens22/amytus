# amytus — metadata-private messaging over a mixnet

[![CI](https://github.com/bettasplendens22/amytus/actions/workflows/ci.yml/badge.svg)](https://github.com/bettasplendens22/amytus/actions/workflows/ci.yml)
[![cargo audit](https://github.com/bettasplendens22/amytus/actions/workflows/audit.yml/badge.svg)](https://github.com/bettasplendens22/amytus/actions/workflows/audit.yml)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0--only-blue.svg)](LICENSE)

**amytus is a research prototype**: a small 1:1 text messenger built to
study how two active areas of applied cryptography fit together in a
working client — the metadata-privacy techniques of mix networks, and
post-quantum hybrid key exchange. It runs over the public
[Nym mixnet](https://nym.com), pairs an X25519 + ML-KEM-768 handshake
(NIST FIPS 203) with an audited Double Ratchet implementation, and ships
as a native Rust desktop client (Slint) and an Android app (Jetpack
Compose over UniFFI) sharing one Rust core.

> **A learning and engineering project, not a product.** It has not had an
> independent security audit and is not meant to be relied on for anything
> sensitive. The interesting part is the engineering: protocol design, a
> written security model with its limits stated, fuzzing, loss-and-reorder
> testing, and a supply-chain-aware build.
> [`THREAT_MODEL.md`](THREAT_MODEL.md) says what the design protects and
> what it does not.

<!-- SCREENSHOTS: drop images into docs/media/ and uncomment.
## A look

| Desktop (Slint) | Android (Compose) |
|---|---|
| ![Desktop chat](docs/media/desktop-chat.png) | ![Android chat](docs/media/android-chat.png) |
-->

## Why

End-to-end encryption is a solved, widely deployed problem: it protects
*what* is said. What remains hard is the *metadata* — who talks to whom,
when, and how much — which a conventional messaging server sees by design.
Mix networks are the academic answer to that problem
([Loopix](https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/piotrowska),
USENIX Security 2017), and post-quantum key exchange is being rolled out
across the industry after NIST standardized ML-KEM in 2024.

This project is an attempt to understand both by building with them: what
it costs in latency, complexity and usability to put a real messaging
protocol on top of a mixnet, and where the hard edges are.

## What it does

- **No account and no directory** — there is no sign-up, phone number or
  server-side user database. Two people connect by exchanging a *contact
  card* (a block of text) through any channel they already use.
- **Metadata protection at the network layer** — every message crosses the
  Nym mixnet as fixed-size Sphinx packets, mixed and blended into the
  network's cover traffic (nym-sdk defaults; not measured independently
  here — see the security model).
- **Post-quantum hybrid handshake** — X25519 + ML-KEM-768 (FIPS 203)
  wrapped around vodozemac's audited Double Ratchet, plus an experimental
  periodic ML-KEM re-keying of the outer layer.
- **Ephemeral by default** — nothing is written to disk unless you opt in;
  each launch starts with a fresh identity. Persistence (Argon2id →
  XChaCha20-Poly1305) is an explicit, reversible switch.
- **Reliable delivery over an unreliable network** — delivery receipts,
  retransmission with de-duplication, handshake re-send, and a tie-break
  for simultaneous first contact. A mixnet reorders and may drop packets
  by design; the protocol has to absorb that.
- **Deliberately text-only** — no images, files or voice notes, so nothing
  received from a peer is ever handed to a media decoder and the attack
  surface stays small. Also: safety-number verification, disappearing
  messages, contact blocking.

## Status

**Research prototype — text-only 1:1 messaging.** Exercised between
Windows, Linux and Android over the live mixnet. On Android a foreground
service keeps receiving in the background, with no push service involved.
Maintained on a best-effort basis; the roadmap is at the end of
[`ARCHITECTURE.md`](ARCHITECTURE.md).

## Install

Grab the latest [release](../../releases): `am-gui` for Windows and Linux
(macOS builds are temporarily disabled), plus the Android APK (arm64).
Verify downloads against `SHA256SUMS.txt`.

- **Android**: enable "install from unknown sources". A `-debug` filename
  means a debug-keystore build — fine for trying it out.
- **Windows**: SmartScreen will warn (binaries are not yet signed) — choose
  "Run anyway" if the checksum matches.
- **Linux**: `chmod +x am-gui-linux-x86_64` and run (needs X11/Wayland
  and glibc 2.35 or newer: Debian 12+, Ubuntu 22.04+).

<details>
<summary><b>Build from source</b></summary>

Requirements: [Rust](https://rustup.rs) (the exact toolchain comes from
`rust-toolchain.toml`); on Linux, Slint's system libraries:

```bash
sudo apt install libfontconfig1-dev libfreetype6-dev libxkbcommon-dev
```

Then:

```bash
git clone https://github.com/bettasplendens22/amytus.git
cd amytus
cargo run --release -p am-gui
```

The first build compiles ~750 crates (the Nym stack is large) — expect
10–30 minutes.

</details>

<details>
<summary><b>First run</b></summary>

1. Enter a passphrase (it protects the encrypted store; in ephemeral mode
   it still gates the settings file).
2. Wait for **● connected** — the app is registering with a Nym gateway.
3. Click **My card**, copy the text and send it to your contact through a
   channel you already use. Then compare safety numbers (🛡): until you
   do, you are trusting that channel not to have altered the card.
4. **Add contact** → paste their card → send the first message. The first
   message performs the post-quantum handshake inside one fixed-size
   packet.

Messages take seconds, not milliseconds: mixing latency is the price of
metadata privacy, and it is intentional.

</details>

## How it works

<details>
<summary><b>Why a mixnet — what an ordinary E2E messenger still reveals</b></summary>

Most secure messengers protect *what* you say. Far fewer protect *that you
said it, to whom, and when* — the metadata:

| | Content | Network metadata | Identifier required | Central server |
|---|---|---|---|---|
| Typical E2E messenger | ✅ encrypted | visible to the server | phone number / account | yes |
| **amytus** | ✅ PQ-hybrid E2E | mixed (Sphinx + cover traffic) | none | none |

</details>

<details>
<summary><b>How a message finds its recipient without a directory</b></summary>

The recipient's **address carries its own routing information**. When the
app connects, it registers with a Nym **gateway**, and its address — the
base58 string inside the contact card — is literally:

```
   <client key> . <encryption key> @ <gateway identity>
   └──── the client's keys ─────┘   └ where to deliver ┘
```

Nothing is looked up anywhere: holding someone's card is what lets you
route to them, and there is no directory to query.

```mermaid
flowchart LR
    A[📱 Sender's app] -->|1| GA[Gateway A<br/>sender's entry]
    GA -->|2| M1[Mix node<br/>layer 1]
    M1 -->|3| M2[Mix node<br/>layer 2]
    M2 -->|4| M3[Mix node<br/>layer 3]
    M3 -->|5| GB[Gateway B<br/>named in the address]
    GB -->|6| B[📱 Recipient's app]
```

Each mix node peels exactly one Sphinx layer and learns only the previous
hop, the next hop and how long to hold the packet — not the message, the
endpoints, or how many hops remain. Every packet is the same fixed size at
every hop. The recipient's gateway stores packets until the client comes
online, which is why messages arrive even if the recipient was offline.

| Who | Sees | Does not see |
|---|---|---|
| Your gateway | your IP, that you use Nym, packet timing | content, recipient, real vs cover packets |
| Each mix node | previous hop, next hop | everything else |
| Recipient's gateway | a packet arrived for its client | content, sender |
| A network-wide observer | fixed-size packets flowing everywhere | who talks to whom (bounded — see the security model) |

</details>

<details>
<summary><b>The encryption layers on top</b></summary>

The mixnet protects the *metadata*; the *content* was sealed before any of
it started:

```mermaid
flowchart TD
    T["your message"] --> R["Double Ratchet (vodozemac Olm)<br/>forward secrecy + post-compromise security"]
    R --> PQ["post-quantum outer layer<br/>XChaCha20-Poly1305 under ML-KEM-768-derived keys"]
    PQ --> E["fixed 2048-byte record<br/>length itself reveals nothing"]
    E --> S["Sphinx onion<br/>one layer per hop"]
    S --> N["mixnet"]
```

Even your own gateway — the one party that knows your IP — holds only an
opaque fixed-size blob. The recipient's app uses trial decryption against
its sessions to find which conversation a record belongs to, so no
conversation identifier appears on the wire. Full details:
[`PROTOCOL.md`](PROTOCOL.md).

</details>

<details>
<summary><b>Ephemeral vs persistent mode</b></summary>

| | Ephemeral (default) | Persistent (opt-in) |
|---|---|---|
| Identity & card | new every launch | stable across launches |
| Contacts & history | erased on close | encrypted on disk |
| Lost or stolen device (locked) | nothing stored | encrypted store behind your passphrase |
| Cost | contacts need your new card each launch | data exists on disk |

Switching persistence off deletes everything stored.

</details>

## Security model and limits

There has been no independent external audit. An internal review found and
fixed real issues along the way (an init-record replay, missing
per-record binding in the store, a safety-number derivation that did not
cover the authenticated key); what remains is written down in
[`THREAT_MODEL.md`](THREAT_MODEL.md).

Stated limits: it does not protect against a compromised device or anyone
with access to the unlocked device; long-term traffic correlation is
bounded, not eliminated; and after the handshake, post-quantum protection
comes only from an experimental per-epoch re-keying of the outer layer —
coarser than the per-message post-quantum ratchet Signal has since added,
and against a passive adversary only. Vulnerability
reports: [`SECURITY.md`](SECURITY.md).

## Architecture

```
crates/
├── core/    am-core   — the security-critical surface: crypto (PQ outer
│                        layer + vodozemac Olm), fixed-size wire format,
│                        encrypted storage (redb), Nym transport, facade
├── gui/     am-gui    — Slint desktop client (native rendering, no webview)
├── cli/     am-cli    — development harness
├── mobile/  am-mobile — UniFFI adapter (Kotlin bindings; no crypto here)
└── uniffi-bindgen/    — bindings generator tool crate
android/               — Jetpack Compose app over the UniFFI bindings
fuzz/                  — libFuzzer targets (wire + handshake parsers)
```

`am-core` is `#![forbid(unsafe_code)]` with exact-pinned dependencies and
`cargo audit` in CI. Why vodozemac and not libsignal, why Slint and not a
webview, why ephemeral mode is the default — the decision log is in
[`ARCHITECTURE.md`](ARCHITECTURE.md), including two field-debugging notes
(the Double Ratchet's 40-skipped-keys limit meeting mixnet reordering is
the one worth reading).

## License

[GPL-3.0-only](LICENSE), so that derivatives stay open to inspection.
