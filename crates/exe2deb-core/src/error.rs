use std::path::PathBuf;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, Exe2DebError>;

#[derive(Debug, Error)]
pub enum Exe2DebError {
    #[error("I/O error at '{path}': {source}")]
    IoPath {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("unsupported or unrecognized binary format at '{path}': {detail}")]
    UnsupportedFormat { path: PathBuf, detail: String },

    #[error("corrupt or invalid PE binary: {0}")]
    InvalidPe(String),

    #[error("resource error: {0}")]
    Resource(String),

    #[error("XML manifest parse/patch error: {0}")]
    ManifestXml(String),

    #[error("icon extraction/encoding error: {0}")]
    Icon(String),

    #[error("unpacking failed ({backend}): {detail}")]
    Unpack { backend: String, detail: String },

    #[error("Debian package build/validation error: {0}")]
    DebBuild(String),

    #[error("TOML deserialization error: {0}")]
    Toml(#[from] toml::de::Error),

    #[error("TOML serialization error: {0}")]
    TomlSer(#[from] toml::ser::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("HTTP request error: {0}")]
    Http(String),

    #[error("external tool '{tool}' missing or failed: {detail}")]
    ExternalTool { tool: String, detail: String },

    #[error("unsupported conversion: {0}")]
    Unsupported(String),
}

impl Exe2DebError {
    pub fn io_path(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::IoPath {
            path: path.into(),
            source,
        }
    }
}
