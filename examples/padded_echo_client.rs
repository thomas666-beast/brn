use std::env;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use brn::{ConnectionTimeouts, PaddingPolicy, PendingClient};

const ADDRESS: &str = "127.0.0.1:7444";
const DEMO_CREDENTIAL: &[u8] = b"brn-local-demo-only";

fn policy(name: &str) -> io::Result<PaddingPolicy> {
    match name {
        "disabled" => Ok(PaddingPolicy::Disabled),
        "optional" => Ok(PaddingPolicy::Optional),
        "required" => Ok(PaddingPolicy::Required),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: padded_echo_client <disabled|optional|required> [lengths...]",
        )),
    }
}

fn main() -> io::Result<()> {
    let mut args = env::args().skip(1);
    let padding = policy(&args.next().unwrap_or_else(|| "required".into()))?;

    let mut lengths: Vec<usize> = Vec::new();
    for arg in args {
        lengths.push(arg.parse().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "lengths must be integers")
        })?);
    }
    if lengths.is_empty() {
        lengths = vec![0, 1, 255, 256, 257, 1000];
    }

    let ca = fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("certs/ca.cert.der"))?;
    let address: SocketAddr = ADDRESS
        .parse()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let timeouts = ConnectionTimeouts::new(
        Duration::from_secs(5),
        Duration::from_secs(5),
        Duration::from_secs(5),
    )?;

    println!("Connecting to {address} with client policy {padding:?}");

    let mut ready = PendingClient::connect_with_padding(
        address,
        "localhost",
        &[ca.as_slice()],
        Duration::from_secs(5),
        timeouts,
        padding,
    )?
    .authenticate(DEMO_CREDENTIAL, Duration::from_secs(5))?
    .establish_keys(Duration::from_secs(5))?;

    println!("Keys established.");

    let result = (|| -> io::Result<()> {
        for (index, length) in lengths.iter().enumerate() {
            let payload: Vec<u8> = (0..*length).map(|i| (i % 251) as u8).collect();
            let response = ready.request(&payload, Duration::from_secs(5))?;
            if response != payload {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("echo mismatch at {length} bytes"),
                ));
            }
            println!("  #{} verified {} bytes", index + 1, response.len());
        }
        Ok(())
    })();

    ready.close();

    if let Err(error) = &result {
        eprintln!("Exchange failed ({:?}): {error}", error.kind());
        eprintln!("This connection is closed.");
    }
    result
}
