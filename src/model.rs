//! Types shared by the file formats, the crypto layer and the CLI.

pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T> = std::result::Result<T, Error>;

pub fn err(msg: impl Into<String>) -> Error {
    msg.into().into()
}

/// One step in the path to a value. The encoded path is bound to the
/// ciphertext as associated data, so a ciphertext cannot be moved to
/// another key without decryption failing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Seg {
    Key(String),
    Index(usize),
}

impl Seg {
    /// Unambiguous encoding: a table key "0" and array index 0 differ.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Seg::Key(k) => [b"k:".as_slice(), k.as_bytes()].concat(),
            Seg::Index(i) => format!("i:{i}").into_bytes(),
        }
    }
}

/// Human-readable path for error messages, e.g. `db.replicas[0].password`.
pub fn display_path(path: &[Seg]) -> String {
    if path.is_empty() {
        return "file contents".to_string();
    }
    let mut s = String::new();
    for seg in path {
        match seg {
            Seg::Key(k) => {
                if !s.is_empty() {
                    s.push('.');
                }
                s.push_str(k);
            }
            Seg::Index(i) => s.push_str(&format!("[{i}]")),
        }
    }
    s
}

/// Prefix on a plaintext value that asks for it to be encrypted.
pub const MARKER: &str = "seal:";

/// What a sealed file stores besides its values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Meta {
    /// Encrypt every string value, not only those marked with [`MARKER`].
    pub all: bool,
    /// `None` only for a decrypted `all` file, which keeps its mode so that
    /// re-encrypting it doesn't silently leave everything in plaintext.
    pub sealed: Option<Sealed>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    /// age recipients (public keys) the data key is wrapped for.
    pub recipients: Vec<String>,
    /// base64 of the age-encrypted data key.
    pub key: String,
}

/// Called with each string value; return `Some(new)` to replace it.
pub type Visitor<'a> = dyn FnMut(&[Seg], &str) -> Result<Option<String>> + 'a;

/// A parsed file that can be sealed or unsealed.
pub trait Doc {
    fn meta(&self) -> Result<Option<Meta>>;
    fn set_meta(&mut self, meta: Option<&Meta>);
    fn visit_strings(&mut self, f: &mut Visitor) -> Result<()>;
    fn render(&self) -> String;
}
