//! Capabilities configured by the host, never accepted from guest requests.
use guestpass_manifest::Target;
use guestpass_sandbox::Destination;
use std::{collections::BTreeMap, path::PathBuf};

#[derive(Clone)]
pub struct HostGrant {
    pub target: Target,
    pub reach: Vec<Destination>,
    pub files: Vec<PathBuf>,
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
        files: Vec<PathBuf>,
        environment: BTreeMap<String, String>,
    ) -> Self {
        Self {
            target,
            reach,
            files,
            environment,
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
