//! PEM files, encrypted as a whole.
//!
//! The plaintext is treated as one opaque value, so certificate chains, text
//! around the blocks and line endings all come back byte-for-byte. A sealed
//! file looks like:
//!
//!   # ageseal: recipient=age1...
//!   # ageseal: key=<base64>
//!   -----BEGIN AGESEAL ENCRYPTED FILE-----
//!   <base64 ciphertext>
//!   -----END AGESEAL ENCRYPTED FILE-----

use crate::crypto;
use crate::envfile::META_PREFIX;
use crate::model::*;

const BEGIN: &str = "-----BEGIN AGESEAL ENCRYPTED FILE-----";
const END: &str = "-----END AGESEAL ENCRYPTED FILE-----";
const WIDTH: usize = 64;

pub struct PemDoc {
    /// The plaintext file, or the ciphertext as a single encrypted value.
    body: String,
    sealed: Option<Sealed>,
}

impl PemDoc {
    pub fn parse(text: &str) -> Result<Self> {
        // Any trace of sealing means the file must be entirely sealed, so that
        // plaintext added around the block is reported rather than ignored.
        if !text.lines().any(|l| l.starts_with(META_PREFIX) || l == BEGIN) {
            return Ok(Self {
                body: text.to_string(),
                sealed: None,
            });
        }
        let mut lines = text.lines();
        let mut recipients = Vec::new();
        let mut key = None;
        loop {
            let line = lines.next().ok_or_else(|| err(format!("missing {BEGIN}")))?;
            if line == BEGIN {
                break;
            }
            let meta = line
                .strip_prefix(META_PREFIX)
                .ok_or_else(|| err(format!("unexpected text before {BEGIN}")))?
                .trim();
            if let Some(r) = meta.strip_prefix("recipient=") {
                recipients.push(r.trim().to_string());
            } else if let Some(k) = meta.strip_prefix("key=") {
                if key.replace(k.trim().to_string()).is_some() {
                    return Err(err("duplicate ageseal key line"));
                }
            } else {
                return Err(err("unknown ageseal metadata line"));
            }
        }
        let key = key
            .filter(|_| !recipients.is_empty())
            .ok_or_else(|| err("incomplete ageseal metadata (need recipient and key lines)"))?;

        let mut body = crypto::PREFIX.to_string();
        loop {
            let line = lines.next().ok_or_else(|| err(format!("missing {END}")))?;
            if line == END {
                break;
            }
            body.push_str(line.trim());
        }
        if lines.any(|l| !l.trim().is_empty()) {
            return Err(err(format!("unexpected text after {END}")));
        }
        Ok(Self {
            body,
            sealed: Some(Sealed { recipients, key }),
        })
    }
}

impl Doc for PemDoc {
    /// Always `all` mode: there are no markers, the whole file is the secret.
    fn meta(&self) -> Result<Option<Meta>> {
        Ok(Some(Meta {
            all: true,
            sealed: self.sealed.clone(),
        }))
    }

    fn set_meta(&mut self, meta: Option<&Meta>) {
        self.sealed = meta.and_then(|m| m.sealed.clone());
    }

    fn visit_strings(&mut self, f: &mut Visitor) -> Result<()> {
        // The empty path can't collide with a value in an env or TOML file.
        if let Some(new) = f(&[], &self.body)? {
            self.body = new;
        }
        Ok(())
    }

    fn render(&self) -> String {
        let Some(s) = &self.sealed else {
            return self.body.clone();
        };
        let mut out = String::new();
        for r in &s.recipients {
            out.push_str(&format!("{META_PREFIX} recipient={r}\n"));
        }
        out.push_str(&format!("{META_PREFIX} key={}\n{BEGIN}\n", s.key));
        let mut rest = self.body.strip_prefix(crypto::PREFIX).unwrap_or(&self.body);
        while !rest.is_empty() {
            let (line, tail) = rest.split_at(rest.len().min(WIDTH));
            out.push_str(line);
            out.push('\n');
            rest = tail;
        }
        out.push_str(END);
        out.push('\n');
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sealed() -> String {
        let mut d = PemDoc::parse("").unwrap();
        d.body = format!("{}{}", crypto::PREFIX, "A".repeat(100));
        d.sealed = Some(Sealed {
            recipients: vec!["age1a".into(), "age1b".into()],
            key: "K".into(),
        });
        d.render()
    }

    #[test]
    fn sealed_roundtrips_with_either_line_ending() {
        let src = sealed();
        assert!(src.lines().any(|l| l == "A".repeat(WIDTH)));
        assert_eq!(PemDoc::parse(&src).unwrap().render(), src);
        assert_eq!(PemDoc::parse(&src.replace('\n', "\r\n")).unwrap().render(), src);
    }

    #[test]
    fn rejects_partially_sealed_files() {
        let src = sealed();
        for bad in [
            format!("{src}-----BEGIN PRIVATE KEY-----\n"),
            format!("-----BEGIN PRIVATE KEY-----\n{src}"),
            src.replace(END, ""),
            src.replace("# ageseal: key=K\n", ""),
        ] {
            assert!(PemDoc::parse(&bad).is_err(), "accepted:\n{bad}");
        }
    }
}
