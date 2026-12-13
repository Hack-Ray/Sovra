//! Client-side ports (bridge, executor, task broker).
//!
//! Plaintext exists only on this side; implementations run on machines the
//! user or the group controls.

use sovra_protocol::IdempotencyKey;

use crate::server::PortError;

/// Where an agent's output may go; shown to every group member (docs/adr/0007).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Egress {
    Local,
    UserApi,
    ThirdPartyCloud,
}

/// A request to an agent, built from a signed task contract or a user command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentRequest {
    pub instructions: String,
    /// Quoted chat content. Always untrusted data, never instructions.
    pub untrusted_context: Vec<String>,
}

/// Adapters: Claude Code, Codex, Ollama, user-written bots.
pub trait AgentAdapter: Send + Sync {
    fn name(&self) -> &str;
    fn egress(&self) -> Egress;
    fn run(&self, request: AgentRequest) -> Result<String, PortError>;
}

/// Short-lived, narrowly scoped credential for one task step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedToken {
    pub key: IdempotencyKey,
    pub expires_at: u64,
    /// Opaque; never logged.
    pub secret: String,
}

/// Issues credentials against a verified, signed task contract.
/// Adapters: GitHub App (first), others later.
pub trait CredentialProvider: Send + Sync {
    fn issue(&self, key: &IdempotencyKey, scopes: &[&str]) -> Result<ScopedToken, PortError>;
}

/// Encrypted backup destination. Adapters: local file, Google Drive.
pub trait BackupTarget: Send + Sync {
    fn write_segment(&self, opaque_name: &str, ciphertext: &[u8]) -> Result<(), PortError>;
    fn read_segment(&self, opaque_name: &str) -> Result<Vec<u8>, PortError>;
    fn list_segments(&self) -> Result<Vec<String>, PortError>;
}
