//! Transport layer: the seam between the protocol and the Nym mixnet.
//!
//! Everything above this module is transport-agnostic (D5b invariant #3):
//! protocol tests run against an in-memory mock, and per-platform cover
//! traffic policy (the open D6 question) swaps implementations without
//! touching crypto or protocol code.
//!
//! No `nym-sdk` type crosses this boundary — addresses, reply tags, and
//! payloads are owned, opaque types so the trait stays mockable and the
//! layers above never link platform specifics.

pub mod nym;

use std::error::Error;
use std::fmt;
use std::future::Future;

/// An opaque mixnet address (`identity.encryption@gateway` in Nym terms).
///
/// Carried as a raw string: this is exactly what a contact card carries,
/// and validation belongs to the transport implementation that consumes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MixnetAddress(String);

impl MixnetAddress {
    /// Wraps a raw address string without validating it.
    pub fn from_raw(raw: String) -> Self {
        Self(raw)
    }

    /// Returns the raw address string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for MixnetAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Opaque tag identifying an anonymous sender; routes SURB replies without
/// revealing the sender's address (Nym: `AnonymousSenderTag`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplyTag(Vec<u8>);

impl ReplyTag {
    /// Wraps the raw tag bytes produced by the transport implementation.
    pub fn from_raw(raw: Vec<u8>) -> Self {
        Self(raw)
    }

    /// Returns the raw tag bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// A message delivered from the mixnet. The payload has been unwrapped by
/// Sphinx but is still E2E ciphertext at this layer.
#[derive(Debug)]
pub struct Incoming {
    /// The E2E-encrypted payload.
    pub payload: Vec<u8>,
    /// Present when the sender attached SURBs and can be replied to
    /// anonymously.
    pub reply_tag: Option<ReplyTag>,
}

/// Transport-layer failures. Operational errors only — protocol and crypto
/// failures never surface here.
#[derive(Debug)]
#[non_exhaustive]
pub enum TransportError {
    /// Establishing or maintaining the mixnet connection failed.
    Connection(String),
    /// Handing a packet to the mixnet failed.
    Send(String),
    /// The receive stream ended: the client disconnected or shut down.
    Disconnected,
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connection(msg) => write!(f, "mixnet connection failed: {msg}"),
            Self::Send(msg) => write!(f, "mixnet send failed: {msg}"),
            Self::Disconnected => f.write_str("mixnet client disconnected"),
        }
    }
}

impl Error for TransportError {}

/// The seam between the protocol and the mixnet (D5b invariant #3).
///
/// The Nym implementation builds this over `nym-sdk` (`MixnetClientBuilder` →
/// `connect_to_mixnet()`, `send_plain_message`, `send_reply`); tests use an
/// in-memory loopback (see `tests` below).
pub trait MixnetTransport: Send + 'static {
    /// Our own address, shared out-of-band (card) so contacts can reach us.
    fn local_address(&self) -> MixnetAddress;

    /// Sends `payload` to `recipient`, attaching SURBs so the recipient can
    /// reply without learning our address.
    fn send(
        &mut self,
        recipient: &MixnetAddress,
        payload: Vec<u8>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send;

    /// Replies anonymously via SURB to a previously received message.
    fn reply(
        &mut self,
        tag: &ReplyTag,
        payload: Vec<u8>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send;

    /// Waits for the next incoming message.
    fn recv(&mut self) -> impl Future<Output = Result<Incoming, TransportError>> + Send;

    /// Coordinated shutdown. Implementations that queue outbound traffic
    /// MUST drain it before disconnecting — "send returned Ok" does not
    /// mean "packet left the device".
    fn shutdown(self) -> impl Future<Output = ()> + Send
    where
        Self: Sized,
    {
        std::future::ready(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// In-memory loopback: `send`/`reply` enqueue locally, `recv` dequeues.
    /// Exists to prove the trait is implementable and to anchor the contract
    /// the protocol layer will test against.
    struct LoopbackTransport {
        address: MixnetAddress,
        queue: VecDeque<Incoming>,
    }

    impl LoopbackTransport {
        fn new(address: &str) -> Self {
            Self {
                address: MixnetAddress::from_raw(address.to_owned()),
                queue: VecDeque::new(),
            }
        }
    }

    impl MixnetTransport for LoopbackTransport {
        fn local_address(&self) -> MixnetAddress {
            self.address.clone()
        }

        async fn send(
            &mut self,
            _recipient: &MixnetAddress,
            payload: Vec<u8>,
        ) -> Result<(), TransportError> {
            self.queue.push_back(Incoming {
                payload,
                reply_tag: Some(ReplyTag::from_raw(b"loopback-tag".to_vec())),
            });
            Ok(())
        }

        async fn reply(&mut self, _tag: &ReplyTag, payload: Vec<u8>) -> Result<(), TransportError> {
            self.queue.push_back(Incoming {
                payload,
                reply_tag: None,
            });
            Ok(())
        }

        async fn recv(&mut self) -> Result<Incoming, TransportError> {
            self.queue.pop_front().ok_or(TransportError::Disconnected)
        }
    }

    #[tokio::test]
    async fn send_then_recv_round_trips_payload_and_reply_tag() {
        let mut t = LoopbackTransport::new("id.enc@gateway");
        let peer = MixnetAddress::from_raw("peer.enc@gateway".to_owned());

        t.send(&peer, b"hello".to_vec()).await.expect("send");
        let incoming = t.recv().await.expect("recv");

        assert_eq!(incoming.payload, b"hello");
        let tag = incoming.reply_tag.expect("SURB reply tag attached");

        t.reply(&tag, b"pong".to_vec()).await.expect("reply");
        let reply = t.recv().await.expect("recv reply");
        assert_eq!(reply.payload, b"pong");
        assert!(reply.reply_tag.is_none(), "anonymous reply carries no tag");
    }

    #[tokio::test]
    async fn recv_on_empty_queue_reports_disconnected() {
        let mut t = LoopbackTransport::new("id.enc@gateway");
        assert!(matches!(t.recv().await, Err(TransportError::Disconnected)));
    }

    #[test]
    fn mixnet_address_display_matches_raw() {
        let addr = MixnetAddress::from_raw("id.enc@gateway".to_owned());
        assert_eq!(addr.to_string(), "id.enc@gateway");
        assert_eq!(addr.as_str(), "id.enc@gateway");
    }
}
