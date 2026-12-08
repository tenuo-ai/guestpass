//! Capabilities configured by the host, never accepted from guest requests.
use guestpass_manifest::Target;
use guestpass_sandbox::Destination;
use std::{collections::BTreeMap, os::unix::fs::MetadataExt, path::PathBuf, sync::Arc};

/// The source inode remains open for the session, preventing inode reuse after
/// unlinking. The path and original identity are both protected by file tools.
#[derive(Clone)]
pub struct SecretSource {
    pub path: PathBuf,
    file: Arc<std::fs::File>,
    device: u64,
    inode: u64,
    uid: u32,
}
impl SecretSource {
    pub fn capture(path: PathBuf, file: std::fs::File) -> std::io::Result<Self> {
        let meta = file.metadata()?;
        Ok(Self {
            path,
            file: Arc::new(file),
            device: meta.dev(),
            inode: meta.ino(),
            uid: meta.uid(),
        })
    }
    pub fn matches(&self, meta: &std::fs::Metadata) -> bool {
        meta.dev() == self.device && meta.ino() == self.inode
    }
    fn intact(&self) -> bool {
        let valid = |meta: std::fs::Metadata| {
            meta.is_file()
                && meta.nlink() == 1
                && meta.uid() == self.uid
                && meta.mode() & 0o077 == 0
                && self.matches(&meta)
        };
        self.file.metadata().is_ok_and(&valid) && self.path.symlink_metadata().is_ok_and(valid)
    }
}

#[derive(Clone)]
pub struct HostGrant {
    pub target: Target,
    pub reach: Vec<Destination>,
    pub files: Vec<SecretSource>,
    environment: BTreeMap<String, String>,
}

impl std::fmt::Debug for HostGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostGrant")
            .field("reach", &self.reach)
            .field("variables", &self.environment.keys())
            .finish_non_exhaustive()
    }
}

impl HostGrant {
    pub fn new(
        target: Target,
        reach: Vec<Destination>,
        files: Vec<SecretSource>,
        environment: BTreeMap<String, String>,
    ) -> Self {
        Self {
            target,
            reach,
            files,
            environment,
        }
    }
    pub(crate) fn validate_sources(&self) -> Result<(), String> {
        if self.files.iter().all(SecretSource::intact) {
            Ok(())
        } else {
            Err(
                "an explicit secret source changed or gained another link; restart the session"
                    .into(),
            )
        }
    }
    pub(crate) fn environment(&self) -> &BTreeMap<String, String> {
        &self.environment
    }
    pub fn register(&self, values: &mut crate::secrets::SecretValues) -> Result<(), String> {
        for (name, value) in &self.environment {
            values.register_explicit(&format!("command variable {name}"), value)?;
        }
        Ok(())
    }
}
