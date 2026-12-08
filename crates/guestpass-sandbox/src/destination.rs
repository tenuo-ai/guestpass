//! Owner-selected local destinations supported by Seatbelt.
use crate::SandboxError;
use std::{net::SocketAddr, path::PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Destination {
    Tcp(SocketAddr),
    Unix(PathBuf),
}

impl Destination {
    pub fn resolve(value: &str) -> Result<Vec<Self>, SandboxError> {
        let bad = || {
            SandboxError::BadPolicy("destination must be localhost:PORT, 127.0.0.1:PORT, [::1]:PORT, or unix:/absolute/socket".into())
        };
        if let Some(path) = value.strip_prefix("unix:") {
            use std::os::unix::fs::FileTypeExt;
            let path = PathBuf::from(path);
            if !path.is_absolute() {
                return Err(bad());
            }
            let path = path.canonicalize()?;
            if !path.metadata()?.file_type().is_socket() {
                return Err(bad());
            }
            return Ok(vec![Self::Unix(path)]);
        }
        let normalized = value
            .strip_prefix("localhost:")
            .map(|port| format!("127.0.0.1:{port}"));
        let address: SocketAddr = normalized
            .as_deref()
            .unwrap_or(value)
            .parse()
            .map_err(|_| bad())?;
        if address.port() == 0
            || !matches!(address.ip(), std::net::IpAddr::V4(ip) if ip == std::net::Ipv4Addr::LOCALHOST)
                && !matches!(address.ip(), std::net::IpAddr::V6(ip) if ip == std::net::Ipv6Addr::LOCALHOST)
        {
            return Err(SandboxError::BadPolicy("--reach TCP grants support only localhost, 127.0.0.1, or [::1]; remote destinations cannot be restricted by Seatbelt".into()));
        }
        Ok(vec![Self::Tcp(address)])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn destinations_require_a_specific_address_and_port() {
        for value in [
            "",
            "127.0.0.1",
            "127.0.0.1:0",
            "0.0.0.0:80",
            "[::]:80",
            "224.0.0.1:80",
            "*:80",
            "unix:relative",
            "192.0.2.1:443",
            "db.example.com:5432",
        ] {
            assert!(Destination::resolve(value).is_err(), "{value}");
        }
        assert!(Destination::resolve("127.0.0.1:5432").is_ok());
        assert!(Destination::resolve("[::1]:5432").is_ok());
    }
}
