use scoperyn::{server, SecurityGateway};
use std::net::SocketAddr;
use std::{env, error::Error};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let path = env::var("SCOPERYN_DB").unwrap_or_else(|_| "scoperyn.db".to_owned());
    let gateway = SecurityGateway::open(&path)?;
    let mut args = env::args().skip(1);
    match (args.next().as_deref(), args.next()) {
        (Some("demo-init"), None) => {
            for (subject, token) in gateway.bootstrap_demo()? {
                println!("{subject}: {token}");
            }
            return Ok(());
        }
        (None, None) => {}
        _ => return Err("usage: scoperyn [demo-init]".into()),
    }
    let address = env::var("SCOPERYN_ADDR").unwrap_or_else(|_| "127.0.0.1:8787".to_owned());
    let bind: SocketAddr = address.parse()?;
    if !bind.ip().is_loopback() && env::var("SCOPERYN_ALLOW_NON_LOOPBACK").as_deref() != Ok("1") {
        return Err("non-loopback binding requires SCOPERYN_ALLOW_NON_LOOPBACK=1 and a secured reverse proxy".into());
    }
    let listener = tokio::net::TcpListener::bind(bind).await?;
    eprintln!("Scoperyn listening on {}", listener.local_addr()?);
    axum::serve(listener, server::router(gateway)).await?;
    Ok(())
}
