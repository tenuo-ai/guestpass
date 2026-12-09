//! Host-side Postgres access. No guest-selected credentials, databases, TLS
//! options, transaction settings, or unbounded result streams.
use anyhow::{Context, Result, bail, ensure};
use clap::Args;
use futures_util::TryStreamExt;
use guestpass_tools::secrets::SecretValues;
use rmcp::{ServerHandler, ServiceExt};
use rustls::pki_types::pem::PemObject;
use serde_json::{Value, json};
use std::{
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{sync::Semaphore, time::Instant};
use tokio_postgres::{Config, config::SslMode};
use tokio_postgres_rustls::MakeRustlsConnect;

const MAX_SQL: usize = 32 * 1024;
const MAX_ROW_CHARS: usize = 16 * 1024;
const SCHEMA_SQL: &str = "SELECT table_schema, table_name, column_name, data_type, is_nullable, ordinal_position FROM information_schema.columns WHERE table_schema NOT IN ('pg_catalog', 'information_schema') ORDER BY table_schema, table_name, ordinal_position";

#[derive(Args)]
pub struct Postgres {
    /// Database hostname. TLS verifies this name; addresses are resolved once.
    /// A database on this machine (localhost or 127.0.0.1) connects without
    /// TLS unless --ca-file is given.
    #[arg(long)]
    host: String,
    #[arg(long, default_value_t = 5432)]
    port: u16,
    /// Fixed database; callers cannot override it.
    #[arg(long)]
    database: String,
    /// Dedicated role with only CONNECT, schema USAGE, and required SELECT grants.
    #[arg(long)]
    user: String,
    /// Owner-owned private UTF-8 password file; one trailing LF/CRLF is removed.
    #[arg(long)]
    password_file: PathBuf,
    /// PEM trust roots for a private server. Uses public roots when omitted.
    /// With a local database, giving this turns TLS on.
    #[arg(long)]
    ca_file: Option<PathBuf>,
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=30))]
    query_timeout_seconds: u64,
    #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u32).range(1..=1000))]
    max_rows: u32,
    #[arg(long, default_value_t = 65536, value_parser = clap::value_parser!(u32).range(1024..=1048576))]
    max_result_bytes: u32,
    /// Connector lifetime, also enforced while a query is running.
    #[arg(long, default_value_t = 1800, value_parser = clap::value_parser!(u64).range(1..=86400))]
    seconds: u64,
}

#[derive(Clone)]
struct Connector {
    scope: String,
    db: Arc<Config>,
    tls: MakeRustlsConnect,
    secrets: Arc<SecretValues>,
    expires: Instant,
    timeout: Duration,
    max_rows: u32,
    max_bytes: usize,
    capacity: Arc<Semaphore>,
}

// Dropping a timed-out/cancelled request closes its private connection and
// sends a PostgreSQL cancellation request. No connection is reused by a later
// guest. The server's independent statement_timeout is the final backstop.
struct ConnectionGuard {
    task: tokio::task::JoinHandle<()>,
    cancel: Option<tokio_postgres::CancelToken>,
    tls: MakeRustlsConnect,
}
impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            let tls = self.tls.clone();
            tokio::spawn(async move {
                let _ =
                    tokio::time::timeout(Duration::from_secs(2), cancel.cancel_query(tls)).await;
            });
        }
        self.task.abort();
    }
}

fn password(path: &std::path::Path) -> Result<String> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .context("cannot open Postgres password file")?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file()
            && meta.nlink() == 1
            && meta.uid() == rustix::process::geteuid().as_raw()
            && meta.mode() & 0o077 == 0,
        "Postgres password file must be an owner-owned private regular file without hard links (chmod 600)"
    );
    let mut value = String::new();
    file.take(16_387)
        .read_to_string(&mut value)
        .context("password file must contain UTF-8")?;
    if value.ends_with('\n') {
        value.pop();
        if value.ends_with('\r') {
            value.pop();
        }
    }
    ensure!(
        !value.is_empty() && value.len() <= 16_384 && !value.contains('\0'),
        "invalid password file contents"
    );
    Ok(value)
}

/// The connection settings the connector takes: one TCP host, a port
/// above 0, and short visible names.
pub(super) fn settings(host: &str, port: u16, database: &str, user: &str) -> Result<()> {
    ensure!(
        port != 0 && !host.is_empty() && !host.starts_with('/') && !host.contains([',', '\0']),
        "expected one TCP database hostname or address"
    );
    for value in [host, database, user] {
        ensure!(
            !value.is_empty() && value.len() <= 253 && guestpass_manifest::is_one_line(value),
            "database settings must be short visible names"
        );
    }
    Ok(())
}

/// Whether the connector will read `path` as its password file.
pub(super) fn password_file(path: &std::path::Path) -> Result<()> {
    password(path).map(|_| ())
}

impl Connector {
    async fn new(args: Postgres) -> Result<Self> {
        settings(&args.host, args.port, &args.database, &args.user)?;
        let value = password(&args.password_file)?;
        let mut secrets = SecretValues::default();
        secrets
            .register_explicit("Postgres credential", &value)
            .map_err(anyhow::Error::msg)?;
        // The database name and username may be returned by ordinary queries;
        // do not allow a credential to double as displayed configuration.
        ensure!(
            [&args.host, &args.database, &args.user]
                .iter()
                .all(|v| !secrets.in_name(v)),
            "database configuration contains the credential"
        );
        let mut roots = rustls::RootCertStore::empty();
        if let Some(path) = &args.ca_file {
            let mut pem = Vec::new();
            std::fs::File::open(path)?
                .take(1024 * 1024 + 1)
                .read_to_end(&mut pem)?;
            ensure!(pem.len() <= 1024 * 1024, "CA bundle is too large");
            for cert in rustls::pki_types::CertificateDer::pem_slice_iter(&pem) {
                roots
                    .add(cert.context("invalid CA bundle")?)
                    .context("invalid CA certificate")?;
            }
            ensure!(!roots.is_empty(), "CA bundle has no certificates");
        } else {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        let tls = MakeRustlsConnect::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth(),
        );
        let addresses = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::lookup_host((args.host.as_str(), args.port)),
        )
        .await
        .context("database DNS lookup timed out")?
        .context("database DNS lookup failed")?;
        let mut addresses: Vec<_> = addresses.take(33).collect();
        addresses.sort();
        addresses.dedup();
        ensure!(
            !addresses.is_empty() && addresses.len() <= 32,
            "database hostname must resolve to 1..32 addresses"
        );
        let ssl = ssl_mode(&addresses, args.ca_file.is_some());
        let mut db = Config::new();
        for address in addresses {
            db.host(&args.host).hostaddr(address.ip());
        }
        db.port(args.port).dbname(&args.database).user(&args.user).password(value)
            .ssl_mode(ssl).connect_timeout(Duration::from_secs(5))
            .application_name("guestpass-postgres")
            .options(format!("-c default_transaction_read_only=on -c statement_timeout={} -c lock_timeout=1000 -c idle_in_transaction_session_timeout={} -c search_path=pg_catalog,public", args.query_timeout_seconds * 1000, args.query_timeout_seconds * 1000));
        if ssl == SslMode::Disable {
            eprintln!(
                "Postgres: {} is on this machine; connecting without TLS.",
                args.host
            );
        }
        Ok(Self {
            scope: format!(
                "database {} at {}:{} as {}",
                args.database, args.host, args.port, args.user
            ),
            db: Arc::new(db),
            tls,
            secrets: Arc::new(secrets),
            expires: Instant::now() + Duration::from_secs(args.seconds),
            timeout: Duration::from_secs(args.query_timeout_seconds),
            max_rows: args.max_rows,
            max_bytes: args.max_result_bytes as usize,
            capacity: Arc::new(Semaphore::new(2)),
        })
    }

    fn definitions(&self) -> Vec<Value> {
        vec![
            json!({"name":"postgres_schema","description":format!("Inspect visible table columns in {}, with bounded output.", self.scope),"inputSchema":{"type":"object","properties":{},"additionalProperties":false},"annotations":{"readOnlyHint":true,"destructiveHint":false}}),
            json!({"name":"postgres_query","description":format!("Run one SELECT, VALUES, or read-only WITH query in {}. Writes, multiple statements, parameters, and transaction commands are refused. Results and runtime are bounded.", self.scope),"inputSchema":{"type":"object","properties":{"sql":{"type":"string","minLength":1,"maxLength":MAX_SQL}},"required":["sql"],"additionalProperties":false},"annotations":{"readOnlyHint":true,"destructiveHint":false}}),
        ]
    }

    async fn invoke(&self, name: &str, arguments: Value) -> Result<Value> {
        ensure!(
            Instant::now() < self.expires,
            "Postgres connector access expired"
        );
        let args = arguments.as_object().context("expected tool arguments")?;
        let sql = match name {
            "postgres_schema" => {
                ensure!(args.is_empty(), "schema inspection takes no arguments");
                SCHEMA_SQL
            }
            "postgres_query" => {
                ensure!(
                    args.len() == 1 && args.contains_key("sql"),
                    "query requires only sql"
                );
                args["sql"].as_str().context("sql must be text")?
            }
            _ => bail!("unknown Postgres tool"),
        };
        ensure!(
            !sql.trim().is_empty() && sql.len() <= MAX_SQL && !sql.contains('\0'),
            "query must contain 1..32768 bytes and no NUL"
        );
        let _permit = self
            .capacity
            .try_acquire()
            .context("Postgres connector is busy; retry later")?;
        let deadline = self.expires.min(Instant::now() + self.timeout);
        tokio::time::timeout_at(deadline, self.query(sql, deadline))
            .await
            .map_err(|_| anyhow::anyhow!("Postgres query timed out or access expired"))?
    }

    async fn query(&self, sql: &str, deadline: Instant) -> Result<Value> {
        let (mut client, mut connection) =
            self.db.connect(self.tls.clone()).await.map_err(|_| {
                anyhow::anyhow!("Postgres connection, authentication, or TLS verification failed")
            })?;
        let mut connection_guard = ConnectionGuard {
            cancel: Some(client.cancel_token()),
            tls: self.tls.clone(),
            task: tokio::spawn(async move {
                // Poll explicitly: Connection's Future implementation logs server
                // notices verbatim. Discard notices and notifications here.
                while let Some(Ok(_)) = std::future::poll_fn(|cx| connection.poll_message(cx)).await
                {
                }
            }),
        };
        let tx = client
            .build_transaction()
            .read_only(true)
            .start()
            .await
            .map_err(db_error)?;
        let role = tx.query_one("SELECT rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls FROM pg_catalog.pg_roles WHERE rolname = current_user", &[]).await.map_err(db_error)?;
        ensure!(
            !role.get::<_, bool>(0),
            "Postgres requires a restricted role without administrative or BYPASSRLS privileges"
        );
        // Parse independently before embedding: malformed parentheses or a
        // second statement cannot escape the bounded SELECT wrapper below.
        let sql = sql.trim().trim_end_matches(';');
        let original = tx.prepare(sql).await.map_err(db_error)?;
        ensure!(
            original.params().is_empty() && !original.columns().is_empty(),
            "only a single row-returning query without parameters is supported"
        );
        let row_chars = self.max_bytes.min(MAX_ROW_CHARS);
        let bounded = format!(
            "SELECT pg_catalog.left(pg_catalog.row_to_json(guestpass_row.*)::text, {}) FROM (\n{sql}\n) AS guestpass_row LIMIT {}",
            row_chars + 1,
            self.max_rows + 1
        );
        // A query that parses alone can still fail inside the subquery, such
        // as one ending in `; -- note`. Say what to change, not just SQLSTATE.
        let statement = match tx.prepare(&bounded).await {
            Ok(statement) => statement,
            Err(error) if error.code() == Some(&tokio_postgres::error::SqlState::SYNTAX_ERROR) => {
                bail!(
                    "the query must also work as a subquery: end it without a semicolon or trailing comment"
                )
            }
            Err(error) => return Err(db_error(error)),
        };
        ensure!(
            statement.params().is_empty(),
            "query parameters are not supported"
        );
        let portal = tx.bind(&statement, &[]).await.map_err(db_error)?;
        // Reset after Parse/Bind, then send exactly one Execute. A guest's
        // set_config can change the value for a future command, but cannot
        // disarm the already-running statement timer. Never resume this portal
        // with a second Execute after guest SQL has changed session settings.
        let remaining = deadline.saturating_duration_since(Instant::now());
        ensure!(
            !remaining.is_zero(),
            "Postgres query timed out or access expired"
        );
        let millis = remaining.as_millis().max(1);
        tx.batch_execute(&format!("SET LOCAL statement_timeout = {millis}"))
            .await
            .map_err(db_error)?;
        let mut stream = Box::pin(
            tx.query_portal_raw(&portal, (self.max_rows + 1) as i32)
                .await
                .map_err(db_error)?,
        );
        let mut rows = Vec::new();
        let mut bytes = 32;
        let mut truncated = false;
        while let Some(row) = stream.try_next().await.map_err(db_error)? {
            let text: &str = row.try_get(0).map_err(db_error)?;
            if rows.len() >= self.max_rows as usize || text.chars().count() > row_chars {
                truncated = true;
                break;
            }
            let mut value = parse_row(text, 0)?;
            scrub_value(&mut value, &self.secrets);
            bytes += serde_json::to_vec(&value)?.len() + 1;
            if bytes > self.max_bytes {
                truncated = true;
                break;
            }
            rows.push(value);
        }
        drop(stream);
        tx.rollback().await.map_err(db_error)?;
        // The backend acknowledged completion; no cancellation connection is
        // needed. Failed rollback and interrupted requests remain armed.
        connection_guard.cancel = None;
        Ok(json!({"rows":rows,"truncated":truncated}))
    }
}

/// TLS is required unless every address is on this machine and no private CA
/// was given. A local or Docker-published server usually has no TLS, and no
/// public certificate can name it, so requiring TLS there could never work.
fn ssl_mode(addresses: &[std::net::SocketAddr], private_ca: bool) -> SslMode {
    if !private_ca && addresses.iter().all(|a| a.ip().is_loopback()) {
        SslMode::Disable
    } else {
        SslMode::Require
    }
}

// JCS session records use IEEE-754 numbers. Preserve database decimals and
// integers outside the exact interoperable range as strings instead. RawValue
// avoids an intermediate f64 conversion, including for nested JSON columns.
fn parse_row(text: &str, depth: usize) -> Result<Value> {
    ensure!(depth <= 64, "Postgres row exceeds the JSON nesting limit");
    let raw: Box<serde_json::value::RawValue> =
        serde_json::from_str(text).context("Postgres returned an invalid row")?;
    let text = raw.get();
    Ok(match text.as_bytes().first() {
        Some(b'{') => {
            let fields: std::collections::BTreeMap<String, Box<serde_json::value::RawValue>> =
                serde_json::from_str(text)?;
            Value::Object(
                fields
                    .into_iter()
                    .map(|(key, value)| Ok((key, parse_row(value.get(), depth + 1)?)))
                    .collect::<Result<_>>()?,
            )
        }
        Some(b'[') => {
            let items: Vec<Box<serde_json::value::RawValue>> = serde_json::from_str(text)?;
            Value::Array(
                items
                    .into_iter()
                    .map(|value| parse_row(value.get(), depth + 1))
                    .collect::<Result<_>>()?,
            )
        }
        Some(b'-' | b'0'..=b'9') => match text.parse::<i64>() {
            Ok(integer) if (-9_007_199_254_740_991..=9_007_199_254_740_991).contains(&integer) => {
                json!(integer)
            }
            _ => Value::String(text.into()),
        },
        _ => serde_json::from_str(text)?,
    })
}

// Never forward database error text: server messages can echo credentials,
// query text, or contents outside the requested result. SQLSTATE is fixed ASCII.
fn db_error(error: tokio_postgres::Error) -> anyhow::Error {
    match error.code() {
        Some(code)
            if code.code().len() == 5
                && code
                    .code()
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()) =>
        {
            anyhow::anyhow!("Postgres refused the query (SQLSTATE {})", code.code())
        }
        _ => anyhow::anyhow!("Postgres connection interrupted"),
    }
}
fn scrub_value(value: &mut Value, secrets: &SecretValues) {
    match value {
        Value::String(text) => *text = secrets.scrub(text, false).text,
        Value::Array(values) => values.iter_mut().for_each(|v| scrub_value(v, secrets)),
        Value::Object(values) => {
            *values = std::mem::take(values)
                .into_iter()
                .map(|(k, mut v)| {
                    scrub_value(&mut v, secrets);
                    (secrets.scrub(&k, false).text, v)
                })
                .collect();
        }
        other if secrets.in_name(&other.to_string()) => *other = Value::String("[redacted]".into()),
        _ => {}
    }
}

impl ServerHandler for Connector {
    fn get_info(&self) -> rmcp::model::ServerConfig {
        rmcp::model::ServerConfig::new(
            rmcp::model::ServerCapabilities::builder()
                .enable_tools()
                .build(),
        )
        .with_server_info(rmcp::model::Implementation::new(
            "guestpass-postgres",
            env!("CARGO_PKG_VERSION"),
        ))
    }
    async fn list_tools(
        &self,
        _: Option<rmcp::model::PaginatedRequestParams>,
        _: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> std::result::Result<rmcp::model::ListToolsResult, rmcp::ErrorData> {
        let tools = self
            .definitions()
            .into_iter()
            .map(serde_json::from_value)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|_| rmcp::ErrorData::internal_error("invalid tool definitions", None))?;
        Ok(rmcp::model::ListToolsResult::with_all_items(tools))
    }
    async fn call_tool(
        &self,
        request: rmcp::model::CallToolRequestParams,
        context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> std::result::Result<rmcp::model::CallToolResponse, rmcp::ErrorData> {
        let result = tokio::select! {
            result = self.invoke(&request.name, Value::Object(request.arguments.unwrap_or_default())) => result,
            _ = context.ct.cancelled() => Err(anyhow::anyhow!("Postgres query cancelled")),
        };
        let result = match result {
            Ok(value) => {
                json!({"content":[{"type":"text","text":value.to_string()}],"structuredContent":value,"isError":false})
            }
            Err(error) => {
                json!({"content":[{"type":"text","text":self.secrets.scrub(&error.to_string(), false).text}],"isError":true})
            }
        };
        super::tool_result(result)
            .map(Into::into)
            .map_err(|_| rmcp::ErrorData::internal_error("invalid tool result", None))
    }
}

pub async fn run(args: Postgres) -> Result<()> {
    Connector::new(args)
        .await?
        .serve(rmcp::transport::stdio())
        .await?
        .waiting()
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn credentials_are_scrubbed_from_nested_results_and_column_names() {
        let mut secrets = SecretValues::default();
        secrets.register_explicit("fixture", "a\"b").unwrap();
        secrets
            .register_explicit("numeric fixture", "12345")
            .unwrap();
        let mut value = json!({"a\"b": ["a\"b", {"encoded": "a%22b"}], "numeric": 12345});
        scrub_value(&mut value, &secrets);
        assert_eq!(
            value,
            json!({"[redacted]": ["[redacted]", {"encoded":"[redacted]"}], "numeric":"[redacted]"})
        );
    }

    #[test]
    fn numeric_results_round_trip_without_precision_loss() {
        let original = r#"{"precise":9007199254740993.0,"huge":1e1000,"nested":[9007199254740993,1,true,null]}"#;
        let mut value = parse_row(original, 0).unwrap();
        scrub_value(&mut value, &SecretValues::default());
        assert_eq!(
            value,
            json!({"precise":"9007199254740993.0", "huge":"1e1000",
            "nested":["9007199254740993",1,true,null]})
        );
        let round_trip: Value = serde_json::from_str(&value.to_string()).unwrap();
        assert_eq!(round_trip, value);
        assert!(parse_row(&format!("{}0{}", "[".repeat(66), "]".repeat(66)), 0).is_err());
    }

    #[test]
    fn only_a_local_database_without_a_private_ca_skips_tls() {
        let at = |s: &str| s.parse::<std::net::SocketAddr>().unwrap();
        let local = [at("127.0.0.1:5432"), at("[::1]:5432")];
        assert_eq!(ssl_mode(&local, false), SslMode::Disable);
        assert_eq!(ssl_mode(&local, true), SslMode::Require);
        for remote in [
            vec![at("10.0.0.5:5432")],
            vec![at("127.0.0.1:5432"), at("192.0.2.1:5432")],
            vec![at("[::ffff:127.0.0.1]:5432")],
        ] {
            assert_eq!(ssl_mode(&remote, false), SslMode::Require, "{remote:?}");
        }
    }

    #[test]
    fn password_files_are_private_bounded_and_newline_trimmed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("credential");
        std::fs::write(&path, "fixture-value\r\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(password(&path).unwrap(), "fixture-value");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(password(&path).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&path, "x".repeat(16_387)).unwrap();
        assert!(password(&path).is_err());
        std::fs::write(&path, "").unwrap();
        assert!(password(&path).is_err());
        std::fs::write(&path, "fixture").unwrap();
        std::fs::hard_link(&path, dir.path().join("alias")).unwrap();
        assert!(password(&path).is_err());
    }
}
