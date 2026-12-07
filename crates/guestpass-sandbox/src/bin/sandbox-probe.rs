//! Test helper for the conformance suite. Each check exits 0 if the action
//! succeeded, 10 if it was blocked, and 1 on anything unexpected.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::process::{Command, ExitCode};
use std::time::Duration;

const BLOCKED: u8 = 10;

/// A DNS query for `example.com` A, sent straight to a resolver.
const DNS_QUERY: &[u8] =
    b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["tcp", addr] => tcp(addr),
        ["udp", addr] => udp(addr, b"ping"),
        ["dns-udp", server] => udp(server, DNS_QUERY),
        ["udp-from", port, addr] => udp_from(port, addr),
        ["dns", host] => dns(host),
        ["loopback"] => loopback(),
        ["unix", path] => std::os::unix::net::UnixStream::connect(path).map(|_| ()),
        ["unix-own"] => unix_own(),
        // A secret that reads as empty counts as blocked: the fixtures
        // never contain empty files.
        ["read", path] => std::fs::read(path).and_then(|b| {
            if b.is_empty() {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "read as empty",
                ))
            } else {
                Ok(())
            }
        }),
        ["rename-read", from, to, name] => std::fs::rename(from, to)
            .and_then(|()| std::fs::read(std::path::Path::new(to).join(name)))
            .map(|_| ()),
        ["write", path] => std::fs::write(path, b"x"),
        ["write-tmpdir"] => std::env::var_os("TMPDIR")
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "TMPDIR unset"))
            .and_then(|dir| std::fs::write(std::path::PathBuf::from(dir).join("probe.tmp"), b"x")),
        ["rename", from, to] => std::fs::rename(from, to),
        // Gives a file a second name and writes through it.
        ["link-write", from, to] => {
            std::fs::hard_link(from, to).and_then(|()| std::fs::write(to, b"x"))
        }
        ["environ-of", pid, needle] => environ_of(pid, needle),
        // Runs the rest of the arguments as a child and returns its code,
        // so nesting `spawn` gives grandchildren.
        ["spawn", rest @ ..] => return spawn(rest),
        _ => {
            eprintln!("unknown check {args:?}");
            return ExitCode::FAILURE;
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e} ({:?})", e.kind());
            ExitCode::from(BLOCKED)
        }
    }
}

fn tcp(addr: &str) -> std::io::Result<()> {
    let addr: SocketAddr = addr.parse().map_err(std::io::Error::other)?;
    TcpStream::connect_timeout(&addr, Duration::from_secs(3)).map(|_| ())
}

/// Sends a datagram and waits for the echo, so that a send which is
/// silently dropped also counts as blocked.
fn udp(addr: &str, payload: &[u8]) -> std::io::Result<()> {
    let sock = UdpSocket::bind(if addr.starts_with('[') {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    })?;
    sock.set_read_timeout(Some(Duration::from_secs(3)))?;
    sock.send_to(payload, addr)?;
    let mut buf = [0u8; 512];
    sock.recv(&mut buf).map(|_| ())
}

/// The same from a chosen local port, as the one peer a service expects.
fn udp_from(port: &str, addr: &str) -> std::io::Result<()> {
    let sock = UdpSocket::bind(format!("127.0.0.1:{port}"))?;
    sock.set_read_timeout(Some(Duration::from_secs(3)))?;
    sock.send_to(b"ping", addr)?;
    let mut buf = [0u8; 512];
    sock.recv(&mut buf).map(|_| ())
}

fn dns(host: &str) -> std::io::Result<()> {
    (host, 443).to_socket_addrs().map(|_| ())
}

fn loopback() -> std::io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let mut client = TcpStream::connect(listener.local_addr()?)?;
    let (mut server, _) = listener.accept()?;
    client.write_all(b"hi")?;
    let mut buf = [0u8; 2];
    server.read_exact(&mut buf)
}

/// A Unix socket the run makes in its own temporary folder, and uses.
fn unix_own() -> std::io::Result<()> {
    let path = std::env::temp_dir().join("probe.sock");
    let listener = std::os::unix::net::UnixListener::bind(&path)?;
    let _client = std::os::unix::net::UnixStream::connect(&path)?;
    listener.accept().map(|_| ())
}

/// Reads another process's environment the way an attacker would on each
/// platform, and fails if `needle` is not found.
fn environ_of(pid: &str, needle: &str) -> std::io::Result<()> {
    let env = if cfg!(target_os = "linux") {
        String::from_utf8_lossy(&std::fs::read(format!("/proc/{pid}/environ"))?).into_owned()
    } else {
        let out = Command::new("/bin/ps")
            .args(["-E", "-ww", "-o", "command=", "-p", pid])
            .output()?;
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    if env.contains(needle) {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "environment not visible",
        ))
    }
}

fn spawn(rest: &[&str]) -> ExitCode {
    let Some((program, args)) = rest.split_first() else {
        return ExitCode::FAILURE;
    };
    match Command::new(program).args(args).status() {
        Ok(status) => ExitCode::from(status.code().unwrap_or(1) as u8),
        Err(e) => {
            eprintln!("spawn {program}: {e}");
            ExitCode::FAILURE
        }
    }
}
