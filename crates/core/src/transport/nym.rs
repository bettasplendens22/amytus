//! Nym mixnet implementation of [`MixnetTransport`].
//!
//! Two connection modes mirroring ADR D8: [`NymTransport::connect`] is
//! ephemeral (fresh transport keys and address per launch — the default);
//! [`NymTransport::connect_persistent`] keeps gateway/client keys on disk
//! so the mixnet address survives restarts (persistent mode).

use std::collections::VecDeque;

use nym_sdk::mixnet::{
    AnonymousSenderTag, IncludedSurbs, MixnetClient, MixnetClientBuilder, MixnetMessageSender,
    NymNetworkDetails, Recipient, ReconstructedMessage, StoragePaths,
};

use super::{Incoming, MixnetAddress, MixnetTransport, ReplyTag, TransportError};

/// Reply SURBs attached to every outgoing message: ZERO, explicitly.
///
/// The messenger engine always replies via `send` to the contact's full
/// address and never uses `reply` — attached SURBs were pure overhead, and
/// heavy overhead at that: each SURB serializes a complete return route
/// (~1 KiB), fragmenting every 2 KiB record into several Sphinx packets.
/// NOTE: the am-cli harness's SURB-reply demo requires raising this to
/// work.
const SURBS_PER_MESSAGE: u32 = 0;

/// Which Nym network to connect to. The embedder decides — `core` never reads
/// the environment on its own (D5b: no platform assumptions).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkSelection {
    /// Default network compiled into `nym-sdk` (mainnet).
    Mainnet,
    /// Build `NymNetworkDetails` from the `NYM_*` environment variables
    /// (sandbox/testnet setups). The caller is responsible for setting them.
    FromNymEnvVars,
}

/// [`MixnetTransport`] over the real Nym mixnet via `nym-sdk`.
pub struct NymTransport {
    client: MixnetClient,
    /// `wait_for_messages` yields batches; `recv` hands out one at a time.
    buffered: VecDeque<Incoming>,
}

impl NymTransport {
    /// Connects a new ephemeral client to the selected network.
    pub async fn connect(network: NetworkSelection) -> Result<Self, TransportError> {
        let builder = MixnetClientBuilder::new_ephemeral();
        let builder = match network {
            NetworkSelection::Mainnet => builder,
            NetworkSelection::FromNymEnvVars => {
                builder.network_details(NymNetworkDetails::new_from_env())
            }
        };
        let client = builder
            .build()
            .map_err(connection_error)?
            .connect_to_mixnet()
            .await
            .map_err(connection_error)?;
        Ok(Self {
            client,
            buffered: VecDeque::new(),
        })
    }

    /// Connects with persistent gateway/key storage under `dir`: the mixnet
    /// address survives restarts (D8 persistent mode). Keys are created on
    /// first use; the embedder MUST wipe `dir` whenever the profile is
    /// wiped — stale keys are linkable identity material.
    pub async fn connect_persistent(
        network: NetworkSelection,
        dir: &std::path::Path,
    ) -> Result<Self, TransportError> {
        let paths = StoragePaths::new_from_dir(dir).map_err(connection_error)?;
        let builder = MixnetClientBuilder::new_with_default_storage(paths)
            .await
            .map_err(connection_error)?;
        let builder = match network {
            NetworkSelection::Mainnet => builder,
            NetworkSelection::FromNymEnvVars => {
                builder.network_details(NymNetworkDetails::new_from_env())
            }
        };
        let client = builder
            .build()
            .map_err(connection_error)?
            .connect_to_mixnet()
            .await
            .map_err(connection_error)?;
        Ok(Self {
            client,
            buffered: VecDeque::new(),
        })
    }

    /// Coordinated shutdown of the client's background tasks. `nym-sdk`
    /// requires calling this before drop for a clean gateway disconnect.
    pub async fn disconnect(self) {
        // Linger so queued outbound packets drain before the disconnect
        // (replies were silently dropped without it).
        // HEURISTIC, not a real flush: nym-sdk exposes no drain
        // signal, so a fixed bound is the best available — outbound loss on
        // a fast shutdown remains possible if the queue needs longer.
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        self.client.disconnect().await;
    }
}

/// Flattens an error into its `Display` text plus every `source()` level not
/// already contained in it. hyper/reqwest wrap the actual failure (TLS
/// verification, DNS, socket) in links whose `Display` hides the source, so
/// `e.to_string()` alone reports "client error (Connect)" and loses the cause.
fn describe_chain(top: &dyn std::error::Error) -> String {
    let mut message = top.to_string();
    let mut cause = top.source();
    while let Some(err) = cause {
        let text = err.to_string();
        if !message.contains(&text) {
            message.push_str(": ");
            message.push_str(&text);
        }
        cause = err.source();
    }
    message
}

fn connection_error(e: impl std::error::Error) -> TransportError {
    TransportError::Connection(describe_chain(&e))
}

fn send_error(e: impl std::error::Error) -> TransportError {
    TransportError::Send(describe_chain(&e))
}

fn parse_recipient(address: &MixnetAddress) -> Result<Recipient, TransportError> {
    Recipient::try_from_base58_string(address.as_str())
        .map_err(|e| TransportError::Send(format!("invalid recipient address: {e}")))
}

fn sender_tag(tag: &ReplyTag) -> Result<AnonymousSenderTag, TransportError> {
    let bytes: [u8; 16] = tag.as_bytes().try_into().map_err(|_| {
        TransportError::Send(format!(
            "invalid reply tag length: {} (expected 16)",
            tag.as_bytes().len()
        ))
    })?;
    Ok(AnonymousSenderTag::from_bytes(bytes))
}

fn into_incoming(message: ReconstructedMessage) -> Incoming {
    let (payload, tag) = message.into_inner();
    Incoming {
        payload,
        reply_tag: tag.map(|t| ReplyTag::from_raw(t.to_bytes().to_vec())),
    }
}

impl MixnetTransport for NymTransport {
    fn local_address(&self) -> MixnetAddress {
        MixnetAddress::from_raw(self.client.nym_address().to_string())
    }

    async fn send(
        &mut self,
        recipient: &MixnetAddress,
        payload: Vec<u8>,
    ) -> Result<(), TransportError> {
        let recipient = parse_recipient(recipient)?;
        self.client
            .send_message(recipient, payload, IncludedSurbs::Amount(SURBS_PER_MESSAGE))
            .await
            .map_err(send_error)
    }

    async fn reply(&mut self, tag: &ReplyTag, payload: Vec<u8>) -> Result<(), TransportError> {
        let tag = sender_tag(tag)?;
        self.client
            .send_reply(tag, payload)
            .await
            .map_err(send_error)
    }

    async fn recv(&mut self) -> Result<Incoming, TransportError> {
        loop {
            if let Some(incoming) = self.buffered.pop_front() {
                return Ok(incoming);
            }
            let batch = self
                .client
                .wait_for_messages()
                .await
                .ok_or(TransportError::Disconnected)?;
            self.buffered.extend(batch.into_iter().map(into_incoming));
        }
    }

    async fn shutdown(self) {
        self.disconnect().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Leaf;

    impl std::fmt::Display for Leaf {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("certificate rejected")
        }
    }

    impl std::error::Error for Leaf {}

    /// Mimics hyper's connect error: `Display` says nothing, `source()` has
    /// the actual cause.
    #[derive(Debug)]
    struct Opaque(Leaf);

    impl std::fmt::Display for Opaque {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("client error (Connect)")
        }
    }

    impl std::error::Error for Opaque {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }

    /// Mimics thiserror-style nesting: `Display` already contains the source
    /// text, which must not be appended twice.
    #[derive(Debug)]
    struct Nested(Opaque);

    impl std::fmt::Display for Nested {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "request failed: {}", self.0)
        }
    }

    impl std::error::Error for Nested {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }

    #[test]
    fn describe_chain_appends_hidden_sources() {
        assert_eq!(
            describe_chain(&Opaque(Leaf)),
            "client error (Connect): certificate rejected"
        );
    }

    #[test]
    fn describe_chain_skips_text_already_included() {
        assert_eq!(
            describe_chain(&Nested(Opaque(Leaf))),
            "request failed: client error (Connect): certificate rejected"
        );
    }

    #[test]
    fn reply_tag_round_trips_through_sender_tag() {
        let tag = ReplyTag::from_raw(vec![7u8; 16]);
        let sender = sender_tag(&tag).expect("16-byte tag is valid");
        assert_eq!(sender.to_bytes(), [7u8; 16]);
    }

    #[test]
    fn reply_tag_with_wrong_length_is_rejected() {
        let too_short = ReplyTag::from_raw(vec![7u8; 15]);
        assert!(matches!(
            sender_tag(&too_short),
            Err(TransportError::Send(_))
        ));
    }

    #[test]
    fn malformed_recipient_address_is_rejected() {
        let bogus = MixnetAddress::from_raw("not-a-nym-address".to_owned());
        assert!(matches!(
            parse_recipient(&bogus),
            Err(TransportError::Send(_))
        ));
    }
}
