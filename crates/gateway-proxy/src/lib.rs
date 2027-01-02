//! The proxy: one listener, routes from the snapshot, HTTP/1.1 upstreams.
//!
//! Implements `docs/architecture/proxy.md`. For trusted test traffic only, see [`run`].

mod own_address;
mod panics;
mod proxy;
mod tls;
mod unenforced;

use std::error::Error;
use std::fmt;
use std::io::{self, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::fd::IntoRawFd;
use std::path::Path;
use std::sync::Arc;

use gateway_config::{LoadError, Transport};
use parking_lot::Mutex;
use pingora::listeners::tls::TlsSettings;
use pingora::proxy::http_proxy_service;
use pingora::server::Fds;
use pingora::server::configuration::ServerConf;
use pingora::services::Service;
use tokio::runtime;
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::watch;

use proxy::Gateway;

/// Accept loops of the listener.
const ACCEPT_TASKS: usize = 1;

/// Why the gateway did not start. The message contains no secret and no path of a key.
#[derive(Debug)]
#[non_exhaustive]
pub enum StartError {
    Config(LoadError),
    /// Settings that this build would ignore or that cannot work, one line for each.
    Refused(Vec<String>),
    Tls {
        setting: &'static str,
        reason: String,
    },
    Runtime(io::Error),
    Listen(SocketAddr, io::Error),
    /// The listener ended without a signal.
    Stopped,
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(error) => error.fmt(f),
            Self::Refused(lines) => f.write_str(&lines.join("\n")),
            Self::Tls { setting, reason } => write!(f, "`{setting}`: {reason}"),
            Self::Runtime(error) => write!(f, "cannot start the runtime: {error}"),
            Self::Listen(address, error) => write!(f, "cannot listen on {address}: {error}"),
            Self::Stopped => f.write_str("the listener stopped"),
        }
    }
}

impl Error for StartError {}

/// Runs the gateway with the configuration file `config` until SIGTERM or SIGINT.
///
/// Requests in flight are then cut. This build is not safe for untrusted traffic. It prints a
/// warning that lists what is missing, and refuses settings that it would ignore.
///
/// Replaces the panic hook of the process with one that prints only the location.
pub fn run(config: &Path) -> Result<(), StartError> {
    panics::print_only_the_location();
    let snapshot = gateway_config::load(config).map_err(StartError::Config)?;
    let mut refusals = unenforced::refusals(&snapshot);
    refusals.extend(own_address::refusal(&snapshot));
    if !refusals.is_empty() {
        return Err(StartError::Refused(refusals));
    }
    let listener = snapshot.listener();
    let address = listener.address;
    let mut messages = vec![unenforced::WARNING.to_owned()];
    let tls = match &listener.transport {
        Transport::Tls(files) => {
            let (settings, warning) = tls::settings(files)?;
            messages.extend(warning);
            Some(settings)
        }
        Transport::Plaintext => None,
    };
    messages.push(format!("listening on {address}\n"));

    let runtime = runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(StartError::Runtime)?;
    let result = runtime.block_on(async {
        let terminate = signal(SignalKind::terminate()).map_err(StartError::Runtime)?;
        let interrupt = signal(SignalKind::interrupt()).map_err(StartError::Runtime)?;
        let socket = bind(address).map_err(|error| StartError::Listen(address, error))?;
        // Nobody may be reading.
        let _ = io::stderr().write_all(messages.join("\n").as_bytes());
        serve(
            Gateway::new(snapshot),
            address,
            socket,
            tls,
            terminate,
            interrupt,
        )
        .await
    });
    // Does not wait for requests in flight.
    runtime.shutdown_background();
    result
}

fn bind(address: SocketAddr) -> io::Result<TcpListener> {
    let socket = TcpListener::bind(address)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// Runs only Pingora's listening service. Its `Server` stays alive when it cannot bind, hands the
/// socket to another process on SIGQUIT, and waits for minutes after SIGTERM.
async fn serve(
    gateway: Gateway,
    address: SocketAddr,
    socket: TcpListener,
    tls: Option<TlsSettings>,
    mut terminate: Signal,
    mut interrupt: Signal,
) -> Result<(), StartError> {
    let settings = ServerConf {
        // One attempt. Pingora would repeat a request that the upstream may have run already.
        max_retries: 1,
        ..ServerConf::default()
    };
    let mut service = http_proxy_service(&Arc::new(settings), gateway);
    // Pingora finds the open socket by this name and does not bind again.
    let name = address.to_string();
    let mut sockets = Fds::new();
    sockets.add(name.clone(), socket.into_raw_fd());
    match tls {
        Some(tls) => service.add_tls_with_settings(&name, None, tls),
        None => service.add_tcp(&name),
    }
    // Held until the end: Pingora stops to listen when the sender is gone.
    let (_running, shutdown) = watch::channel(false);
    tokio::select! {
        () = service.start_service(Some(Arc::new(Mutex::new(sockets))), shutdown, ACCEPT_TASKS) => {
            Err(StartError::Stopped)
        }
        _ = terminate.recv() => Ok(()),
        _ = interrupt.recv() => Ok(()),
    }
}
