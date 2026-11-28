use std::env;
use std::fs;
use std::io;
use std::net::TcpListener;
use std::path::Path;
use std::time::Duration;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use brn::{
    AuthenticationError, Authenticator, ClientIdentity, ConnectionTimeouts, PaddingPolicy, Server,
};

const ADDRESS: &str = "127.0.0.1:7444";
// Development demonstration only.
const DEMO_CREDENTIAL: &[u8] = b"brn-local-demo-only";

struct DemoAuthenticator;

impl Authenticator for DemoAuthenticator {
    fn authenticate(&self, credentials: &[u8]) -> Result<ClientIdentity, AuthenticationError> {
        if verify_slices_are_equal(credentials, DEMO_CREDENTIAL).is_err() {
            return Err(AuthenticationError::Rejected);
        }
        ClientIdentity::new("padded-demo-client").map_err(|_| AuthenticationError::Unavailable)
    }
}

fn policy(name: &str) -> io::Result<PaddingPolicy> {
    match name {
        "disabled" => Ok(PaddingPolicy::Disabled),
        "optional" => Ok(PaddingPolicy::Optional),
        "required" => Ok(PaddingPolicy::Required),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: padded_echo_server <disabled|optional|required>",
        )),
    }
}

fn development_file(name: &str) -> io::Result<Vec<u8>> {
    fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("certs")
            .join(name),
    )
}

fn main() -> io::Result<()> {
    let name = env::args().nth(1).unwrap_or_else(|| "required".into());
    let padding = policy(&name)?;

    let certificate = development_file("server.cert.der")?;
    let private_key = development_file("server.key.der")?;
    let timeouts = ConnectionTimeouts::new(
        Duration::from_secs(5),
        Duration::from_secs(5),
        Duration::from_secs(30),
    )?;

    let server =
        Server::new(&[certificate.as_slice()], &private_key, timeouts)?.with_padding(padding);

    let listener = TcpListener::bind(ADDRESS)?;
    println!("BRN v2 padded echo server on {ADDRESS}, policy {padding:?}");
    println!("Local demonstration only.");

    loop {
        let (socket, peer) = listener.accept()?;
        println!("Connection from {peer}");

        let result = (|| -> io::Result<()> {
            let mut ready = server
                .accept(socket)?
                .authenticate(&DemoAuthenticator, Duration::from_secs(5))?
                .establish_keys(Duration::from_secs(5))?;

            let mut count = 0usize;
            let outcome: io::Result<()> = loop {
                let request = match ready.receive_request(Duration::from_secs(10)) {
                    Ok(request) => request,
                    Err(error) => break Err(error),
                };
                count += 1;
                println!("  request #{count}: {} application bytes", request.len());
                if let Err(error) = ready.respond(&request, Duration::from_secs(5)) {
                    break Err(error);
                }
            };
            ready.close();
            println!("  ended after {count} exchanges: {:?}", outcome.err());
            Ok(())
        })();

        if let Err(error) = result {
            eprintln!("  setup failed ({:?}): {error}", error.kind());
        }
        println!();
    }
}
