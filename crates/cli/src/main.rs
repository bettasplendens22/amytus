//! Development harness: two clients exchange one Sphinx message over
//! the Nym mixnet, with a SURB reply.
//!
//! Terminal A: `am-cli listen` — prints its address, waits for one message,
//! sends one SURB reply, exits.
//! Terminal B: `am-cli send <address> <message>` — sends one message, waits
//! for the reply, exits.
//!
//! Network: mainnet by default. Set `NYM_NETWORK=sandbox` (plus the `NYM_*`
//! variables from a sandbox env file) to target the testnet instead.
//!
//! NOTE: the messenger no longer attaches SURBs (`SURBS_PER_MESSAGE` in
//! `am-core`'s Nym transport is 0), so the reply half of this demo only
//! works if that constant is raised. This harness is not shipped in
//! releases.

use std::env;
use std::process::ExitCode;

use am_core::transport::nym::{NetworkSelection, NymTransport};
use am_core::transport::{MixnetAddress, MixnetTransport};

fn network_from_env() -> NetworkSelection {
    match env::var("NYM_NETWORK").as_deref() {
        Ok("sandbox") => NetworkSelection::FromNymEnvVars,
        _ => NetworkSelection::Mainnet,
    }
}

async fn connect() -> Result<NymTransport, String> {
    eprintln!("connecting to the mixnet...");
    NymTransport::connect(network_from_env())
        .await
        .map_err(|e| e.to_string())
}

async fn listen() -> Result<(), String> {
    let mut transport = connect().await?;
    println!("LISTENING ON: {}", transport.local_address());
    eprintln!("waiting for one message...");

    let incoming = transport.recv().await.map_err(|e| e.to_string())?;
    println!("RECEIVED: {}", String::from_utf8_lossy(&incoming.payload));

    match incoming.reply_tag {
        Some(tag) => {
            transport
                .reply(&tag, b"surb-ack".to_vec())
                .await
                .map_err(|e| e.to_string())?;
            println!("REPLIED: SURB ack sent");
            // `reply` resolves when the message is queued on the client's
            // internal task, not when its packets have left for the mixnet;
            // disconnecting immediately drops the queued reply (seen in
            // testing). Linger so it drains — dev harness only, a real
            // client is long-lived.
            eprintln!("lingering 15s so the reply drains before disconnect...");
            tokio::time::sleep(std::time::Duration::from_secs(15)).await;
        }
        None => println!("NO REPLY TAG: sender attached no SURBs"),
    }

    transport.disconnect().await;
    Ok(())
}

async fn send(address: &str, message: &str) -> Result<(), String> {
    let mut transport = connect().await?;
    let recipient = MixnetAddress::from_raw(address.to_owned());

    transport
        .send(&recipient, message.as_bytes().to_vec())
        .await
        .map_err(|e| e.to_string())?;
    println!("SENT: {message}");
    eprintln!("waiting for the reply...");

    let reply = transport.recv().await.map_err(|e| e.to_string())?;
    println!("REPLY: {}", String::from_utf8_lossy(&reply.payload));

    transport.disconnect().await;
    Ok(())
}

/// Windows main threads get a 1 MiB stack and `nym-sdk`'s connect future
/// overflows it in unoptimized builds, so the async
/// entrypoint runs on a thread with an explicit 8 MiB stack instead of
/// `#[tokio::main]`.
const RUNTIME_STACK_BYTES: usize = 8 * 1024 * 1024;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let spawned = std::thread::Builder::new()
        .name("am-runtime".to_owned())
        .stack_size(RUNTIME_STACK_BYTES)
        .spawn(move || run(args));
    match spawned {
        Ok(handle) => handle.join().unwrap_or_else(|_| {
            eprintln!("error: runtime thread panicked");
            ExitCode::FAILURE
        }),
        Err(e) => {
            eprintln!("error: failed to spawn runtime thread: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Vec<String>) -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: failed to build tokio runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(async_main(args))
}

async fn async_main(args: Vec<String>) -> ExitCode {
    let result = match args.get(1).map(String::as_str) {
        Some("listen") if args.len() == 2 => listen().await,
        Some("send") if args.len() == 4 => send(&args[2], &args[3]).await,
        _ => {
            eprintln!("usage: am-cli listen | am-cli send <address> <message>");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
