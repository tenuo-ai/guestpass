//! Bounded template parameters for `Target::Run` commands.
//!
//! A host can allow bounded arguments inside a shared command without exposing
//! a shell or arbitrary flags, for example:
//!
//! - `["tail", "-n", "{n:int:1..50}", "{file:path:logs/**}"]`
//! - `["git", "log", "-n", "{n:int:1..50}", "--oneline"]`
//! - `["git", "show", "--stat", "{sha:hex:7..40}"]`
//! - `["cargo", "test", "-p", "{pkg:enum:guestpass,guestpass-authz}", "{filter:ident}"]`
//!
//! `argv[0]` (the program itself) is never parameterized and stays pinned by
//! SHA-256. Each argument in `argv[1..]` may contain at most one placeholder
//! (`prefix{name}suffix`), making both substitution and reverse verification
//! deterministic and O(n). File inputs must occupy a whole argument; execution
//! substitutes an inherited descriptor path for the approved logical filename.

use crate::is_one_line;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Component, Path};

/// Maximum distinct parameters allowed on a single command template.
pub const MAX_PARAMS: usize = 8;
/// Maximum length of a parameter name.
pub const MAX_PARAM_NAME: usize = 32;
/// Maximum length of a path parameter value.
pub const MAX_PATH_VALUE: usize = 256;
/// Maximum length of a glob pattern on a path parameter.
pub const MAX_GLOB_LEN: usize = 128;
/// Maximum `*` wildcard tokens in a glob pattern (keeps matching strictly linear).
pub const MAX_GLOB_WILDCARDS: usize = 8;
/// Maximum number of allowed values on an `enum` parameter.
pub const MAX_ENUM_VALUES: usize = 32;
/// Maximum length of a single `enum` or `ident` value.
pub const MAX_TOKEN_VALUE: usize = 128;
/// Maximum length of a `hex` value.
pub const MAX_HEX_LEN: usize = 128;
/// Maximum length of a single rendered argv element after substitution.
pub const MAX_RENDERED_ARG: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ParamSpec {
    /// Existing file relative to the command cwd (no leading `/`, no leading `-`, no `..`,
    /// no backslashes or hidden characters), optionally constrained to a glob.
    Path {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        glob: Option<String>,
    },
    /// Signed 64-bit integer within `min..=max`.
    Int { min: i64, max: i64 },
    /// One of an explicit list of literal string values.
    Enum { values: Vec<String> },
    /// ASCII hexadecimal string whose length is within `min..=max`.
    Hex { min: usize, max: usize },
    /// Safe identifier: `[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}` with no `..`.
    Ident,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ParamError {
    #[error("the program name (argv[0]) cannot contain a template parameter")]
    ProgramParameterized,
    #[error(
        "invalid parameter name `{0}` (use 1..=32 lowercase letters, digits, or `_`, starting with a letter)"
    )]
    InvalidName(String),
    #[error("invalid parameter specification for `{name}`: {reason}")]
    InvalidSpec { name: String, reason: String },
    #[error("argument at index {0} has more than one template placeholder")]
    MultiplePlaceholders(usize),
    #[error(
        "argument at index {index} holds the literal text `{{{name}}}`, which is also a parameter's name; rename the parameter"
    )]
    LiteralPlaceholder { index: usize, name: String },
    #[error("command has more than {MAX_PARAMS} template parameters")]
    TooManyParams,
    #[error("parameter `{0}` is declared twice with different constraints")]
    ConflictingParam(String),
    #[error("parameter `{0}` is declared in `params` but never referenced in `argv`")]
    UnusedParam(String),
    #[error("expected a JSON object of command arguments")]
    NotAnObject,
    #[error("unexpected argument `{0}`")]
    UnexpectedArg(String),
    #[error("missing required argument `{0}`")]
    MissingArg(String),
    #[error("invalid value for `{name}`: {reason}")]
    InvalidValue { name: String, reason: String },
    #[error("resolved argv does not match the approved command template")]
    ArgvMismatch,
}

impl ParamSpec {
    /// Validates that the spec itself is well-formed and within safety caps.
    pub fn validate(&self, name: &str) -> Result<(), ParamError> {
        let err = |reason: String| ParamError::InvalidSpec {
            name: name.to_string(),
            reason,
        };
        match self {
            ParamSpec::Path { glob } => {
                if let Some(pattern) = glob {
                    validate_glob(pattern).map_err(err)?;
                }
            }
            ParamSpec::Int { min, max } => {
                if min > max {
                    return Err(err(format!("min ({min}) must be <= max ({max})")));
                }
            }
            ParamSpec::Enum { values } => {
                if values.is_empty() || values.len() > MAX_ENUM_VALUES {
                    return Err(err(format!("enum must have 1..={MAX_ENUM_VALUES} values")));
                }
                let mut seen = std::collections::BTreeSet::new();
                for v in values {
                    if v.is_empty()
                        || v.len() > MAX_TOKEN_VALUE
                        || v.contains('\0')
                        || !is_one_line(v)
                    {
                        return Err(err(
                            "enum values must be non-empty single-line strings <= 128 bytes".into(),
                        ));
                    }
                    if !seen.insert(v) {
                        return Err(err(format!("duplicate enum value `{v}`")));
                    }
                }
            }
            ParamSpec::Hex { min, max } => {
                if *min == 0 || min > max || *max > MAX_HEX_LEN {
                    return Err(err(format!(
                        "hex length bounds must satisfy 1 <= min <= max <= {MAX_HEX_LEN}"
                    )));
                }
            }
            ParamSpec::Ident => {}
        }
        Ok(())
    }

    /// Formats the inline specification text, e.g. `path:tests/**` or `int:1..50`.
    pub fn display_spec(&self) -> String {
        match self {
            ParamSpec::Path { glob: Some(g) } => format!("path:{g}"),
            ParamSpec::Path { glob: None } => "path".into(),
            ParamSpec::Int { min, max } => format!("int:{min}..{max}"),
            ParamSpec::Enum { values } => format!("enum:{}", values.join(",")),
            ParamSpec::Hex { min, max } => format!("hex:{min}..{max}"),
            ParamSpec::Ident => "ident".into(),
        }
    }

    /// Generates a strict JSON Schema property object for MCP tool discovery.
    pub fn json_schema(&self) -> Value {
        match self {
            ParamSpec::Path { glob } => {
                let description = match glob {
                    Some(g) => format!(
                        "Existing non-secret regular file relative to the command cwd matching `{g}`; passed as /dev/fd/N (no links, `..`, or leading `-`)."
                    ),
                    None => {
                        "Existing non-secret regular file relative to the command cwd; passed as /dev/fd/N (no links, `..`, or leading `-`).".into()
                    }
                };
                json!({
                    "type": "string",
                    "minLength": 1,
                    "maxLength": MAX_PATH_VALUE,
                    "description": description
                })
            }
            ParamSpec::Int { min, max } => json!({
                "type": "integer",
                "minimum": min,
                "maximum": max,
                "description": format!("Integer between {min} and {max}.")
            }),
            ParamSpec::Enum { values } => json!({
                "type": "string",
                "enum": values,
                "description": format!("One of: {}.", values.join(", "))
            }),
            ParamSpec::Hex { min, max } => json!({
                "type": "string",
                "minLength": min,
                "maxLength": max,
                "pattern": format!("^[0-9a-fA-F]{{{min},{max}}}$"),
                "description": format!("Hex string ({min} to {max} hex characters).")
            }),
            ParamSpec::Ident => json!({
                "type": "string",
                "minLength": 1,
                "maxLength": MAX_TOKEN_VALUE,
                "pattern": "^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$",
                "description": "Safe identifier starting with a letter or digit (no leading `-`, no `..`)."
            }),
        }
    }

    /// Validates a JSON argument value and renders its string form for argv.
    pub fn render_value(&self, name: &str, value: &Value) -> Result<String, ParamError> {
        let bad = |reason: String| ParamError::InvalidValue {
            name: name.to_string(),
            reason,
        };
        match self {
            ParamSpec::Int { min, max } => {
                let n = value
                    .as_i64()
                    .filter(|_| !value.is_f64())
                    .ok_or_else(|| bad("must be an integer".into()))?;
                if n < *min || n > *max {
                    return Err(bad(format!("must be between {min} and {max}")));
                }
                Ok(n.to_string())
            }
            ParamSpec::Enum { values } => {
                let s = value
                    .as_str()
                    .ok_or_else(|| bad("must be a string".into()))?;
                if !values.iter().any(|v| v == s) {
                    return Err(bad(format!("must be one of: {}", values.join(", "))));
                }
                Ok(s.to_string())
            }
            ParamSpec::Hex { min, max } => {
                let s = value
                    .as_str()
                    .ok_or_else(|| bad("must be a string".into()))?;
                if s.len() < *min || s.len() > *max || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(bad(format!("must be {min}..={max} ASCII hex characters")));
                }
                Ok(s.to_string())
            }
            ParamSpec::Ident => {
                let s = value
                    .as_str()
                    .ok_or_else(|| bad("must be a string".into()))?;
                validate_ident(s).map_err(bad)?;
                Ok(s.to_string())
            }
            ParamSpec::Path { glob } => {
                let s = value
                    .as_str()
                    .ok_or_else(|| bad("must be a string".into()))?;
                validate_path_value(s, glob.as_deref()).map_err(bad)?;
                Ok(s.to_string())
            }
        }
    }

    /// Parses and validates a raw string extracted from a resolved argv element.
    pub fn parse_raw(&self, name: &str, raw: &str) -> Result<Value, ParamError> {
        let bad = |reason: String| ParamError::InvalidValue {
            name: name.to_string(),
            reason,
        };
        match self {
            ParamSpec::Int { min, max } => {
                let n: i64 = raw.parse().map_err(|_| bad("must be an integer".into()))?;
                if n.to_string() != raw || n < *min || n > *max {
                    return Err(bad(format!("must be a canonical integer in {min}..={max}")));
                }
                Ok(Value::Number(n.into()))
            }
            ParamSpec::Enum { .. }
            | ParamSpec::Hex { .. }
            | ParamSpec::Ident
            | ParamSpec::Path { .. } => {
                let v = Value::String(raw.to_string());
                self.render_value(name, &v)?;
                Ok(v)
            }
        }
    }
}

/// Whether `name` is a valid parameter identifier (`[a-z][a-z0-9_]*`, 1..=32).
pub fn is_valid_param_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_PARAM_NAME
        && bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

fn validate_ident(s: &str) -> Result<(), String> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_TOKEN_VALUE {
        return Err(format!("must be 1..={MAX_TOKEN_VALUE} characters"));
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return Err("must start with an ASCII letter or digit (cannot start with `-`)".into());
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'@' | b'-'))
    {
        return Err("contains disallowed characters".into());
    }
    if s.contains("..") {
        return Err("cannot contain `..`".into());
    }
    Ok(())
}

fn validate_path_value(s: &str, glob: Option<&str>) -> Result<(), String> {
    if s.is_empty() || s.len() > MAX_PATH_VALUE {
        return Err(format!("must be 1..={MAX_PATH_VALUE} bytes"));
    }
    if s.contains('\0') || s.contains('\\') || !is_one_line(s) {
        return Err("must be a single-line `/`-separated relative path".into());
    }
    if s.starts_with('-') {
        return Err("path cannot start with `-`".into());
    }
    if s.starts_with('/') || s.ends_with('/') || s.contains("//") {
        return Err(
            "path must be a clean relative path without leading, trailing, or empty slashes".into(),
        );
    }
    let path = Path::new(s);
    if s.split('/').any(|part| matches!(part, "." | ".."))
        || !path.components().all(|c| matches!(c, Component::Normal(_)))
    {
        return Err("path cannot contain `.`, `..`, or root components".into());
    }
    if let Some(pattern) = glob
        && !glob_matches(pattern, s)
    {
        return Err(format!("path `{s}` does not match `{pattern}`"));
    }
    Ok(())
}

fn validate_glob(pattern: &str) -> Result<(), String> {
    if pattern.is_empty() || pattern.len() > MAX_GLOB_LEN {
        return Err(format!("glob must be 1..={MAX_GLOB_LEN} bytes"));
    }
    if pattern.contains('\0') || pattern.contains('\\') || !is_one_line(pattern) {
        return Err("glob must be a single-line `/`-separated pattern".into());
    }
    if pattern.starts_with('/') || pattern.ends_with('/') || pattern.contains("//") {
        return Err("glob must be relative without leading, trailing, or empty slashes".into());
    }
    let mut wildcards = 0usize;
    for seg in pattern.split('/') {
        if seg == "." || seg == ".." || seg.is_empty() {
            return Err("glob cannot contain `.` or `..` segments".into());
        }
        if seg == "**" {
            wildcards += 1;
        } else if seg.contains("**") {
            return Err("`**` must occupy its own path segment (for example `tests/**`)".into());
        } else {
            wildcards += seg.bytes().filter(|&b| b == b'*').count();
        }
    }
    if wildcards > MAX_GLOB_WILDCARDS {
        return Err(format!("glob has more than {MAX_GLOB_WILDCARDS} wildcards"));
    }
    Ok(())
}

/// Linear-time segment-aware glob matcher supporting `*` (within a segment),
/// `?` (single non-`/` char), and `**` (zero or more path segments).
pub fn glob_matches(pattern: &str, path: &str) -> bool {
    let p_segs: Vec<&str> = pattern.split('/').collect();
    let s_segs: Vec<&str> = path.split('/').collect();
    let (m, n) = (p_segs.len(), s_segs.len());
    // DP over segments: O(m * n) with bounded segment lengths -> strictly linear/fast, ReDoS-proof.
    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[0][0] = true;
    for i in 1..=m {
        if p_segs[i - 1] == "**" {
            dp[i][0] = dp[i - 1][0];
        }
    }
    for i in 1..=m {
        let p = p_segs[i - 1];
        for j in 1..=n {
            if p == "**" {
                dp[i][j] = dp[i - 1][j] || dp[i][j - 1];
            } else if dp[i - 1][j - 1] && seg_matches(p, s_segs[j - 1]) {
                dp[i][j] = true;
            }
        }
    }
    dp[m][n]
}

fn seg_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || (p[pi] != '*' && p[pi] == t[ti])) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(s) = star {
            pi = s + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn parse_spec(name: &str, kind: &str, rest: Option<&str>) -> Result<ParamSpec, ParamError> {
    let bad = |reason: String| ParamError::InvalidSpec {
        name: name.to_string(),
        reason,
    };
    let spec = match kind {
        "path" => match rest {
            None => ParamSpec::Path { glob: None },
            Some(g) => ParamSpec::Path {
                glob: Some(g.to_string()),
            },
        },
        "int" => {
            let range =
                rest.ok_or_else(|| bad("int requires a range such as `int:1..50`".into()))?;
            let (min_s, max_s) = range
                .split_once("..")
                .ok_or_else(|| bad("int range must use `min..max`".into()))?;
            let min: i64 = min_s
                .parse()
                .map_err(|_| bad("invalid min integer".into()))?;
            let max: i64 = max_s
                .parse()
                .map_err(|_| bad("invalid max integer".into()))?;
            ParamSpec::Int { min, max }
        }
        "enum" => {
            let list = rest.ok_or_else(|| bad("enum requires comma-separated values".into()))?;
            let values: Vec<String> = list.split(',').map(str::to_string).collect();
            ParamSpec::Enum { values }
        }
        "hex" => match rest {
            None => ParamSpec::Hex { min: 4, max: 64 },
            Some(range) => {
                let (min_s, max_s) = range
                    .split_once("..")
                    .ok_or_else(|| bad("hex range must use `min..max`".into()))?;
                let min: usize = min_s
                    .parse()
                    .map_err(|_| bad("invalid min length".into()))?;
                let max: usize = max_s
                    .parse()
                    .map_err(|_| bad("invalid max length".into()))?;
                ParamSpec::Hex { min, max }
            }
        },
        "ident" => {
            if rest.is_some() {
                return Err(bad("ident does not take a constraint suffix".into()));
            }
            ParamSpec::Ident
        }
        _ => return Err(bad(format!("unknown parameter kind `{kind}`"))),
    };
    spec.validate(name)?;
    Ok(spec)
}

/// Checks if a `{...}` slice (without the outer braces) is a typed parameter
/// declaration (`name:kind` or `name:kind:constraint`) for one of the five
/// recognized kinds. Leaves literal JSON/jq/format braces untouched, unless
/// they name a declared parameter, which `parse_command_template` refuses.
fn split_typed_placeholder(inner: &str) -> Option<(&str, &str, Option<&str>)> {
    let (name, after_name) = inner.split_once(':')?;
    let (kind, rest) = match after_name.split_once(':') {
        Some((k, r)) => (k, Some(r)),
        None => (after_name, None),
    };
    if matches!(kind, "path" | "int" | "enum" | "hex" | "ident") {
        Some((name, kind, rest))
    } else {
        None
    }
}

/// Finds all `{...}` spans in `arg` that are typed parameter declarations.
fn find_typed_placeholders(arg: &str) -> Vec<(usize, usize, &str, &str, Option<&str>)> {
    let mut found = Vec::new();
    let bytes = arg.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{'
            && let Some(rel_end) = arg[i + 1..].find('}')
        {
            let end = i + 1 + rel_end;
            let inner = &arg[i + 1..end];
            if !inner.contains('{')
                && let Some((name, kind, rest)) = split_typed_placeholder(inner)
            {
                found.push((i, end + 1, name, kind, rest));
                i = end + 1;
                continue;
            }
        }
        i += 1;
    }
    found
}

/// Parses inline `{name:kind[:constraint]}` placeholders out of a CLI `argv`.
///
/// Returns `(normalized_argv, params)` where each declaration is normalized to
/// `{name}` in `normalized_argv` and its constraint is stored in `params`.
/// Commands without typed placeholders return `(argv.to_vec(), BTreeMap::new())`.
pub fn parse_command_template(
    argv: &[String],
) -> Result<(Vec<String>, BTreeMap<String, ParamSpec>), ParamError> {
    if argv.is_empty() {
        return Ok((Vec::new(), BTreeMap::new()));
    }
    if !find_typed_placeholders(&argv[0]).is_empty() {
        return Err(ParamError::ProgramParameterized);
    }
    let mut normalized = Vec::with_capacity(argv.len());
    normalized.push(argv[0].clone());
    let mut params: BTreeMap<String, ParamSpec> = BTreeMap::new();
    // Arguments written without a typed placeholder: a `{name}` in one of
    // them is the owner's literal text, and must not be filled in.
    let mut literal = Vec::new();

    for (idx, arg) in argv.iter().enumerate().skip(1) {
        let found = find_typed_placeholders(arg);
        if found.is_empty() {
            literal.push(idx);
            normalized.push(arg.clone());
            continue;
        }
        if found.len() > 1 {
            return Err(ParamError::MultiplePlaceholders(idx));
        }
        let (start, end, name, kind, rest) = found[0];
        if !is_valid_param_name(name) {
            return Err(ParamError::InvalidName(name.to_string()));
        }
        let spec = parse_spec(name, kind, rest)?;
        if let Some(existing) = params.get(name) {
            if existing != &spec {
                return Err(ParamError::ConflictingParam(name.to_string()));
            }
        } else {
            if params.len() >= MAX_PARAMS {
                return Err(ParamError::TooManyParams);
            }
            params.insert(name.to_string(), spec);
        }
        let mut out = String::with_capacity(arg.len());
        out.push_str(&arg[..start]);
        out.push('{');
        out.push_str(name);
        out.push('}');
        out.push_str(&arg[end..]);
        normalized.push(out);
    }
    for idx in literal {
        if let Some((_, name, _)) = find_declared_placeholder(&normalized[idx], &params, idx)? {
            return Err(ParamError::LiteralPlaceholder {
                index: idx,
                name: name.to_string(),
            });
        }
    }
    if !params.is_empty() {
        validate_template(&normalized, &params)?;
    }
    Ok((normalized, params))
}

/// Finds the single `{name}` placeholder (for a declared key in `params`) inside
/// one normalized `argv[i]`, returning `(prefix, name, suffix)`.
fn find_declared_placeholder<'a>(
    arg: &'a str,
    params: &'a BTreeMap<String, ParamSpec>,
    index: usize,
) -> Result<Option<(&'a str, &'a str, &'a str)>, ParamError> {
    let mut found: Option<(&'a str, &'a str, &'a str)> = None;
    let bytes = arg.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{'
            && let Some(rel_end) = arg[i + 1..].find('}')
        {
            let end = i + 1 + rel_end;
            let key = &arg[i + 1..end];
            if params.contains_key(key) {
                if found.is_some() {
                    return Err(ParamError::MultiplePlaceholders(index));
                }
                found = Some((&arg[..i], key, &arg[end + 1..]));
                i = end + 1;
                continue;
            }
        }
        i += 1;
    }
    Ok(found)
}

/// Validates a deserialized `(argv, params)` template pair.
pub fn validate_template(
    argv: &[String],
    params: &BTreeMap<String, ParamSpec>,
) -> Result<(), ParamError> {
    if params.is_empty() {
        return Ok(());
    }
    if params.len() > MAX_PARAMS {
        return Err(ParamError::TooManyParams);
    }
    for (name, spec) in params {
        if !is_valid_param_name(name) {
            return Err(ParamError::InvalidName(name.clone()));
        }
        spec.validate(name)?;
    }
    if let Some(first) = argv.first()
        && find_declared_placeholder(first, params, 0)?.is_some()
    {
        return Err(ParamError::ProgramParameterized);
    }
    let mut used = std::collections::BTreeSet::new();
    for (idx, arg) in argv.iter().enumerate().skip(1) {
        if let Some((prefix, name, suffix)) = find_declared_placeholder(arg, params, idx)? {
            if matches!(params[name], ParamSpec::Path { .. })
                && (!prefix.is_empty() || !suffix.is_empty())
            {
                return Err(ParamError::InvalidSpec {
                    name: name.into(),
                    reason: "path parameters must occupy a whole argument (no prefix or suffix)"
                        .into(),
                });
            }
            used.insert(name);
        }
    }
    for name in params.keys() {
        if !used.contains(name.as_str()) {
            return Err(ParamError::UnusedParam(name.clone()));
        }
    }
    Ok(())
}

/// Validates `arguments` against `params` and renders the concrete `argv` to run.
pub fn resolve_run_argv(
    argv: &[String],
    params: &BTreeMap<String, ParamSpec>,
    arguments: &Value,
) -> Result<Vec<String>, ParamError> {
    let supplied = arguments.as_object().ok_or(ParamError::NotAnObject)?;
    if params.is_empty() {
        if let Some(extra) = supplied.keys().next() {
            return Err(ParamError::UnexpectedArg(extra.clone()));
        }
        return Ok(argv.to_vec());
    }
    validate_template(argv, params)?;
    for key in supplied.keys() {
        if !params.contains_key(key) {
            return Err(ParamError::UnexpectedArg(key.clone()));
        }
    }
    let mut rendered_values: BTreeMap<&str, String> = BTreeMap::new();
    for (name, spec) in params {
        let value = supplied
            .get(name)
            .ok_or_else(|| ParamError::MissingArg(name.clone()))?;
        rendered_values.insert(name.as_str(), spec.render_value(name, value)?);
    }
    let mut out = Vec::with_capacity(argv.len());
    if let Some(first) = argv.first() {
        out.push(first.clone());
    }
    for (idx, arg) in argv.iter().enumerate().skip(1) {
        if let Some((prefix, name, suffix)) = find_declared_placeholder(arg, params, idx)? {
            let val = &rendered_values[name];
            let mut combined = String::with_capacity(prefix.len() + val.len() + suffix.len());
            combined.push_str(prefix);
            combined.push_str(val);
            combined.push_str(suffix);
            if combined.len() > MAX_RENDERED_ARG || combined.contains('\0') {
                return Err(ParamError::InvalidValue {
                    name: name.to_string(),
                    reason: format!("rendered argument exceeds {MAX_RENDERED_ARG} bytes"),
                });
            }
            out.push(combined);
        } else {
            out.push(arg.clone());
        }
    }
    Ok(out)
}

/// Verifies that a concrete PoP-signed `resolved_argv` matches the approved
/// `(template_argv, params)` template and returns the extracted validated values.
pub fn verify_resolved_run_argv(
    template_argv: &[String],
    params: &BTreeMap<String, ParamSpec>,
    resolved_argv: &[String],
) -> Result<BTreeMap<String, Value>, ParamError> {
    if params.is_empty() {
        if resolved_argv == template_argv {
            return Ok(BTreeMap::new());
        }
        return Err(ParamError::ArgvMismatch);
    }
    validate_template(template_argv, params)?;
    if resolved_argv.len() != template_argv.len() || resolved_argv.first() != template_argv.first()
    {
        return Err(ParamError::ArgvMismatch);
    }
    let mut extracted: BTreeMap<String, Value> = BTreeMap::new();
    for (idx, (tmpl, actual)) in template_argv.iter().zip(resolved_argv).enumerate().skip(1) {
        if let Some((prefix, name, suffix)) = find_declared_placeholder(tmpl, params, idx)? {
            if actual.len() > MAX_RENDERED_ARG || actual.contains('\0') {
                return Err(ParamError::ArgvMismatch);
            }
            let rest = actual
                .strip_prefix(prefix)
                .and_then(|s| s.strip_suffix(suffix))
                .ok_or(ParamError::ArgvMismatch)?;
            let spec = &params[name];
            let parsed = spec.parse_raw(name, rest)?;
            if let Some(prev) = extracted.get(name) {
                if prev != &parsed {
                    return Err(ParamError::ArgvMismatch);
                }
            } else {
                extracted.insert(name.to_string(), parsed);
            }
        } else if actual != tmpl {
            return Err(ParamError::ArgvMismatch);
        }
    }
    if extracted.len() != params.len() {
        return Err(ParamError::ArgvMismatch);
    }
    Ok(extracted)
}

/// Builds a strict MCP `inputSchema` JSON Schema for a parameterized command.
pub fn run_input_schema(params: &BTreeMap<String, ParamSpec>) -> Value {
    let mut properties = serde_json::Map::new();
    let mut required = Vec::with_capacity(params.len());
    for (name, spec) in params {
        properties.insert(name.clone(), spec.json_schema());
        required.push(Value::String(name.clone()));
    }
    json!({
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": false
    })
}

/// Renders a human-readable command string, expanding `{name}` placeholders to
/// `{name:spec}` when `params` is non-empty.
pub fn format_run_command(argv: &[String], params: &BTreeMap<String, ParamSpec>) -> String {
    if params.is_empty() {
        return argv.join(" ");
    }
    argv.iter()
        .enumerate()
        .map(|(idx, arg)| {
            if idx > 0
                && let Ok(Some((prefix, name, suffix))) =
                    find_declared_placeholder(arg, params, idx)
            {
                format!("{prefix}{{{name}:{}}}{suffix}", params[name].display_spec())
            } else {
                arg.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_literal_placeholder_matching_a_parameter_is_refused() {
        let err = parse_command_template(&["printf".into(), "{n}".into(), "{n:int:1..3}".into()])
            .unwrap_err();
        assert_eq!(
            err,
            ParamError::LiteralPlaceholder {
                index: 1,
                name: "n".into()
            }
        );
        // Literal braces that name no parameter stay as written.
        let (argv, _) =
            parse_command_template(&["jq".into(), "{a}".into(), "{n:int:1..3}".into()]).unwrap();
        assert_eq!(argv, vec!["jq", "{a}", "{n}"]);
    }

    #[test]
    fn parses_all_five_param_kinds_and_preserves_literals() {
        let raw: Vec<String> = vec![
            "cargo",
            "test",
            "-p",
            "{pkg:enum:guestpass,guestpass-authz}",
            "--filter={filter:ident}",
            "{file:path:tests/**}",
            "{n:int:1..50}",
            "{sha:hex:7..40}",
            "--format={%H}",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let (norm, params) = parse_command_template(&raw).unwrap();
        assert_eq!(
            norm,
            vec![
                "cargo",
                "test",
                "-p",
                "{pkg}",
                "--filter={filter}",
                "{file}",
                "{n}",
                "{sha}",
                "--format={%H}",
            ]
        );
        assert_eq!(params.len(), 5);
        assert_eq!(
            params["pkg"],
            ParamSpec::Enum {
                values: vec!["guestpass".into(), "guestpass-authz".into()]
            }
        );
        assert_eq!(params["filter"], ParamSpec::Ident);
        assert_eq!(
            params["file"],
            ParamSpec::Path {
                glob: Some("tests/**".into())
            }
        );
        assert_eq!(params["n"], ParamSpec::Int { min: 1, max: 50 });
        assert_eq!(params["sha"], ParamSpec::Hex { min: 7, max: 40 });
    }

    #[test]
    fn resolves_and_round_trip_verifies_argv() {
        let raw: Vec<String> = vec!["tail", "-n", "{lines:int:1..200}", "{log:path:logs/*.log}"]
            .into_iter()
            .map(String::from)
            .collect();
        let (norm, params) = parse_command_template(&raw).unwrap();

        let resolved =
            resolve_run_argv(&norm, &params, &json!({"lines": 50, "log": "logs/app.log"})).unwrap();
        assert_eq!(resolved, vec!["tail", "-n", "50", "logs/app.log"]);

        let extracted = verify_resolved_run_argv(&norm, &params, &resolved).unwrap();
        assert_eq!(extracted["lines"], json!(50));
        assert_eq!(extracted["log"], json!("logs/app.log"));
    }

    #[test]
    fn blocks_traversal_flag_injection_out_of_range_and_non_canonical_ints() {
        let (norm, params) = parse_command_template(&[
            "pytest".into(),
            "{file:path:tests/**}".into(),
            "-k".into(),
            "{expr:ident}".into(),
            "--maxfail={n:int:1..5}".into(),
        ])
        .unwrap();

        // Path traversal blocked
        assert!(
            resolve_run_argv(
                &norm,
                &params,
                &json!({"file": "tests/../.env", "expr": "auth", "n": 2})
            )
            .is_err()
        );
        // Leading dash in path blocked
        assert!(
            resolve_run_argv(
                &norm,
                &params,
                &json!({"file": "-rf", "expr": "auth", "n": 2})
            )
            .is_err()
        );
        // Leading dash in ident blocked
        assert!(
            resolve_run_argv(
                &norm,
                &params,
                &json!({"file": "tests/a.py", "expr": "--exec", "n": 2})
            )
            .is_err()
        );
        // Out of range int blocked
        assert!(
            resolve_run_argv(
                &norm,
                &params,
                &json!({"file": "tests/a.py", "expr": "auth", "n": 99})
            )
            .is_err()
        );
        // Float rejected for int
        assert!(
            resolve_run_argv(
                &norm,
                &params,
                &json!({"file": "tests/a.py", "expr": "auth", "n": 2.5})
            )
            .is_err()
        );
        // Non-canonical int (`02`) rejected during reverse verify
        assert!(
            verify_resolved_run_argv(
                &norm,
                &params,
                &[
                    "pytest".into(),
                    "tests/a.py".into(),
                    "-k".into(),
                    "auth".into(),
                    "--maxfail=02".into()
                ]
            )
            .is_err()
        );
    }

    #[test]
    fn path_globs_reject_raw_dot_segments_before_normalization() {
        let (argv, params) =
            parse_command_template(&["cat".into(), "{file:path:tests/*/*.txt}".into()]).unwrap();
        for file in [
            "tests/./input.txt",
            "tests/unit/../input.txt",
            "./tests/unit/input.txt",
            "tests/unit/input.txt/.",
        ] {
            assert!(resolve_run_argv(&argv, &params, &json!({"file": file})).is_err());
            assert!(
                verify_resolved_run_argv(&argv, &params, &["cat".into(), file.into()]).is_err()
            );
        }
        assert!(resolve_run_argv(&argv, &params, &json!({"file": "tests/unit/input.txt"})).is_ok());
        assert!(resolve_run_argv(&argv, &params, &json!({"file": "tests/input.txt"})).is_err());
        assert!(validate_path_value("tests/./input.txt", None).is_err());
    }

    #[test]
    fn fixed_long_arguments_round_trip_but_substitutions_stay_bounded() {
        let literal = "x".repeat(MAX_RENDERED_ARG + 1);
        let (argv, params) =
            parse_command_template(&["printf".into(), literal.clone(), "{n:int:1..5}".into()])
                .unwrap();
        let resolved = resolve_run_argv(&argv, &params, &json!({"n": 2})).unwrap();
        assert_eq!(resolved[1], literal);
        assert_eq!(
            verify_resolved_run_argv(&argv, &params, &resolved).unwrap()["n"],
            json!(2)
        );
        let mut tampered = resolved.clone();
        tampered[1].push('x');
        assert!(verify_resolved_run_argv(&argv, &params, &tampered).is_err());
        let (argv, params) = parse_command_template(&[
            "echo".into(),
            format!("{}{{n:int:1..5}}", "x".repeat(MAX_RENDERED_ARG)),
        ])
        .unwrap();
        assert!(resolve_run_argv(&argv, &params, &json!({"n": 2})).is_err());
        assert!(
            verify_resolved_run_argv(
                &argv,
                &params,
                &["echo".into(), format!("{}2", "x".repeat(MAX_RENDERED_ARG))]
            )
            .is_err()
        );
    }

    #[test]
    fn path_parameters_must_be_whole_file_operands() {
        for operand in [
            "tests/{file:path}.txt",
            "--file={file:path}",
            "{file:path}/child",
        ] {
            assert!(parse_command_template(&["cat".into(), operand.into()]).is_err());
        }
        let params = BTreeMap::from([("file".into(), ParamSpec::Path { glob: None })]);
        assert!(validate_template(&["cat".into(), "tests/{file}.txt".into()], &params).is_err());
        assert!(validate_template(&["cat".into(), "{file}".into()], &params).is_ok());
    }

    #[test]
    fn program_name_cannot_be_parameterized() {
        let err = parse_command_template(&["{bin:ident}".into()]).unwrap_err();
        assert_eq!(err, ParamError::ProgramParameterized);
    }

    #[test]
    fn glob_matching_handles_recursive_and_single_segment_wildcards() {
        assert!(glob_matches("*.rs", "*test.rs"));
        assert!(glob_matches("tests/*.rs", "tests/*test.rs"));
        assert!(!glob_matches("*.rs", "*test.txt"));
        assert!(glob_matches("tests/**", "tests/unit/auth.rs"));
        assert!(glob_matches("tests/**/*.rs", "tests/a.rs"));
        assert!(glob_matches("tests/**/*.rs", "tests/unit/a.rs"));
        assert!(!glob_matches("tests/**/*.rs", "src/a.rs"));
        assert!(glob_matches("logs/*.log", "logs/app.log"));
        assert!(!glob_matches("logs/*.log", "logs/nested/app.log"));
    }
}
