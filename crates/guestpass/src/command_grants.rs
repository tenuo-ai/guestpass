//! Owner CLI configuration for exact-command capabilities.
use anyhow::{Context, Result, ensure};
use clap::Args;
use guestpass_manifest::Target;
use guestpass_tools::{RunContext, host_grant::HostGrant};
use std::{
    collections::BTreeMap,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    sync::Arc,
};

#[derive(Args, Clone, Default)]
pub struct CommandGrants {
    /// Allow this exact command to connect to localhost:PORT or unix:/absolute/socket
    /// (repeatable; macOS only). 127.0.0.1 and [::1] are also accepted.
    #[arg(long, value_name = "DESTINATION")]
    pub reach: Vec<String>,
    /// Inject a UTF-8 secret file into NAME for this exact command only
    /// (repeatable; macOS only). Remove one trailing LF or CRLF.
    #[arg(long, value_name = "NAME=FILE")]
    pub secret_env: Vec<String>,
}

impl CommandGrants {
    pub fn is_empty(&self) -> bool {
        self.reach.is_empty() && self.secret_env.is_empty()
    }

    pub fn attach(&self, target: &mut Target, ctx: &mut RunContext) -> Result<()> {
        if self.is_empty() {
            return Ok(());
        }
        ensure!(
            ctx.isolation == guestpass_sandbox::Isolation::Seatbelt,
            "--reach and --secret-env require macOS Seatbelt; this platform cannot enforce these grants"
        );
        ensure!(
            matches!(
                target,
                Target::Run {
                    network: guestpass_manifest::Network::Offline,
                    ..
                }
            ),
            "command grants require an offline command; --online cannot be combined with them"
        );
        ensure!(
            matches!(target, Target::Run { params, .. } if params.is_empty()),
            "--reach and --secret-env require exact commands without template parameters"
        );
        ensure!(
            self.reach.len() <= 32 && self.secret_env.len() <= 32,
            "at most 32 destinations and secret variables may be granted"
        );
        let mut reach = Vec::new();
        for name in &self.reach {
            ensure!(
                guestpass_manifest::is_one_line(name),
                "destination must be a visible single line"
            );
            reach.extend(guestpass_sandbox::Destination::resolve(name)?);
        }
        let mut environment = BTreeMap::new();
        let mut files = Vec::new();
        for binding in &self.secret_env {
            let (name, path) = binding
                .split_once('=')
                .context("--secret-env requires NAME=FILE")?;
            ensure!(
                valid_name(name),
                "invalid or reserved secret environment variable name"
            );
            ensure!(
                !environment.contains_key(name),
                "duplicate secret environment variable"
            );
            let path = std::path::Path::new(path)
                .canonicalize()
                .context("cannot resolve secret file")?;
            let file = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open(&path)
                .context("cannot open secret file")?;
            let meta = file.metadata()?;
            ensure!(
                meta.is_file() && meta.nlink() == 1,
                "secret source must be a regular file with no hard links"
            );
            ensure!(
                meta.uid() == rustix::process::geteuid().as_raw() && meta.mode() & 0o077 == 0,
                "secret source must be owned by you and private (chmod 600)"
            );
            ensure!(
                meta.len() <= 16_386,
                "secret source exceeds 16384 bytes plus a trailing newline"
            );
            let mut value = String::new();
            (&file)
                .take(16_387)
                .read_to_string(&mut value)
                .context("secret must be UTF-8")?;
            if value.ends_with('\n') {
                value.pop();
                if value.ends_with('\r') {
                    value.pop();
                }
            }
            ensure!(
                !value.is_empty() && value.len() <= 16_384 && !value.contains('\0'),
                "secret must contain 1 to 16384 UTF-8 bytes and no NUL"
            );
            files.push(guestpass_tools::host_grant::SecretSource::capture(
                path, file,
            )?);
            environment.insert(name.to_owned(), value);
        }
        if let Target::Run { host_grants, .. } = target {
            *host_grants = Some(guestpass_manifest::HostGrants {
                destinations: reach
                    .iter()
                    .map(|destination| match destination {
                        guestpass_sandbox::Destination::Tcp(address) => {
                            format!("localhost:{}", address.port())
                        }
                        guestpass_sandbox::Destination::Unix(path) => {
                            format!("unix:{}", path.display())
                        }
                    })
                    .collect(),
                secret_env: environment.keys().cloned().collect(),
            });
        }
        // Metadata is signed and displayed without output redaction. Check
        // every serialized field, including JSON/URL forms, before publishing.
        let mut explicit = guestpass_tools::secrets::SecretValues::default();
        for value in environment.values() {
            explicit
                .register_explicit("command secret", value)
                .map_err(anyhow::Error::msg)?;
        }
        ensure!(
            !contains_credential(&serde_json::to_value(&*target)?, &explicit),
            "command metadata contains a granted secret; pass it only through its secret environment binding"
        );
        let grant = HostGrant::new(target.clone(), reach, files, environment);
        grant
            .register(Arc::make_mut(&mut ctx.secrets))
            .map_err(anyhow::Error::msg)?;
        eprintln!(
            "Command grants: destinations {:?}; secret variables {:?} (values held on the host).",
            self.reach,
            self.secret_env
                .iter()
                .filter_map(|s| s.split_once('=').map(|(n, _)| n))
                .collect::<Vec<_>>()
        );
        ctx.host_grant = Some(Arc::new(grant));
        Ok(())
    }
}

fn contains_credential(
    value: &serde_json::Value,
    secrets: &guestpass_tools::secrets::SecretValues,
) -> bool {
    match value {
        serde_json::Value::String(text) => secrets.in_name(text),
        serde_json::Value::Array(values) => values.iter().any(|v| contains_credential(v, secrets)),
        serde_json::Value::Object(values) => values
            .iter()
            .any(|(k, v)| secrets.in_name(k) || contains_credential(v, secrets)),
        value => secrets.in_name(&value.to_string()),
    }
}

fn valid_name(name: &str) -> bool {
    if name.len() > 128 {
        return false;
    }
    let mut chars = name.bytes();
    matches!(chars.next(), Some(b'A'..=b'Z' | b'a'..=b'z' | b'_'))
        && chars.all(|b| b.is_ascii_alphanumeric() || b == b'_')
        // These variables alter execution, sandbox setup, or tool lookup.
        && !["PATH", "HOME", "TMPDIR", "TMP", "TEMP", "SHELL", "ENV", "BASH_ENV", "IFS", "PYTHONPATH", "PYTHONHOME", "NODE_OPTIONS", "RUBYOPT", "PERL5OPT", "JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS"].contains(&name)
        && !["LD_", "DYLD_", "GUESTPASS_", "npm_config_", "NPM_CONFIG_"].iter().any(|p| name.starts_with(p))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn secret_names_cannot_replace_launcher_configuration() {
        for name in [
            "",
            "1KEY",
            "A=B",
            "PATH",
            "HOME",
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "GUESTPASS_DEV",
            "NODE_OPTIONS",
            "npm_config_userconfig",
        ] {
            assert!(!valid_name(name), "{name}");
        }
        for name in ["PGPASSWORD", "API_TOKEN", "CUSTOM_CREDENTIAL"] {
            assert!(valid_name(name));
        }
    }
}
