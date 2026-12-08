//! `.env` files: `KEY=value` lines, optional `export `, `#` comments.
//!
//! Values may be unquoted, 'single-quoted' (literal) or "double-quoted"
//! (escapes: \n \r \t \\ \" \$). An unquoted value ends at ` #` (a `#`
//! preceded by whitespace starts an inline comment). Multi-line values are
//! not supported; write them as "line1\nline2".
//!
//! Metadata lives in comment lines at the top of the file:
//!   # ageseal: mode=all          (only for files that encrypt every value)
//!   # ageseal: recipient=age1...
//!   # ageseal: key=<base64>

use crate::model::*;

pub const META_PREFIX: &str = "# ageseal:";

struct Entry {
    /// Everything before the value, e.g. `export KEY = `.
    head: String,
    key: String,
    value: String,
    /// The value as originally written; dropped when the value changes so
    /// untouched lines render byte-for-byte as they were.
    raw: Option<String>,
    /// Whitespace and inline comment after the value.
    trailing: String,
}

enum Line {
    Entry(Entry),
    Raw(String),
}

pub struct EnvDoc {
    lines: Vec<Line>,
    meta: Option<Meta>,
    newline: &'static str,
    final_newline: bool,
}

impl EnvDoc {
    pub fn parse(text: &str) -> Result<Self> {
        let newline = if text.contains("\r\n") { "\r\n" } else { "\n" };
        let final_newline = text.is_empty() || text.ends_with('\n');
        let mut lines = Vec::new();
        let mut recipients = Vec::new();
        let mut key = None;
        let mut all = false;
        let body = text.strip_suffix('\n').unwrap_or(text);
        if !text.is_empty() {
            for (n, raw) in body.split('\n').enumerate() {
                let raw = raw.strip_suffix('\r').unwrap_or(raw);
                let lineno = n + 1;
                if let Some(m) = raw.trim().strip_prefix(META_PREFIX) {
                    let m = m.trim();
                    if let Some(r) = m.strip_prefix("recipient=") {
                        recipients.push(r.trim().to_string());
                    } else if let Some(k) = m.strip_prefix("key=") {
                        if key.replace(k.trim().to_string()).is_some() {
                            return Err(err(format!("line {lineno}: duplicate ageseal key line")));
                        }
                    } else if m == "mode=all" {
                        all = true;
                    } else {
                        return Err(err(format!("line {lineno}: unknown ageseal metadata line")));
                    }
                    continue;
                }
                lines.push(parse_line(raw).map_err(|e| err(format!("line {lineno}: {e}")))?);
            }
        }
        let meta = match (key, recipients.is_empty()) {
            (None, true) => all.then_some(Meta { all, sealed: None }),
            (Some(key), false) => Some(Meta {
                all,
                sealed: Some(Sealed { recipients, key }),
            }),
            _ => return Err(err("incomplete ageseal metadata (need recipient and key lines)")),
        };
        Ok(Self {
            lines,
            meta,
            newline,
            final_newline,
        })
    }

    /// Key/value pairs in file order (for `exec`).
    pub fn vars(&self) -> Vec<(String, String)> {
        self.lines
            .iter()
            .filter_map(|l| match l {
                Line::Entry(e) => Some((e.key.clone(), e.value.clone())),
                Line::Raw(_) => None,
            })
            .collect()
    }
}

impl Doc for EnvDoc {
    fn meta(&self) -> Result<Option<Meta>> {
        Ok(self.meta.clone())
    }

    fn set_meta(&mut self, meta: Option<&Meta>) {
        self.meta = meta.cloned();
    }

    fn visit_strings(&mut self, f: &mut Visitor) -> Result<()> {
        for line in &mut self.lines {
            if let Line::Entry(e) = line {
                let path = [Seg::Key(e.key.clone())];
                if let Some(new) = f(&path, &e.value)?
                    && new != e.value
                {
                    e.value = new;
                    e.raw = None;
                }
            }
        }
        Ok(())
    }

    fn render(&self) -> String {
        let mut out: Vec<String> = Vec::new();
        if let Some(m) = &self.meta {
            if m.all {
                out.push(format!("{META_PREFIX} mode=all"));
            }
            if let Some(s) = &m.sealed {
                for r in &s.recipients {
                    out.push(format!("{META_PREFIX} recipient={r}"));
                }
                out.push(format!("{META_PREFIX} key={}", s.key));
            }
        }
        for line in &self.lines {
            out.push(match line {
                Line::Raw(s) => s.clone(),
                Line::Entry(e) => {
                    let v = e.raw.clone().unwrap_or_else(|| quote(&e.value));
                    format!("{}{}{}", e.head, v, e.trailing)
                }
            });
        }
        let mut s = out.join(self.newline);
        if self.final_newline && !s.is_empty() {
            s.push_str(self.newline);
        }
        s
    }
}

fn parse_line(raw: &str) -> Result<Line> {
    let t = raw.trim_start();
    if t.is_empty() || t.starts_with('#') {
        return Ok(Line::Raw(raw.to_string()));
    }
    let eq = raw.find('=').ok_or_else(|| err("expected KEY=VALUE"))?;
    let mut key = raw[..eq].trim();
    if let Some(k) = key.strip_prefix("export ") {
        key = k.trim_start();
    }
    let valid = key
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c));
    if !valid {
        return Err(err(format!("invalid variable name {key:?}")));
    }
    let after = &raw[eq + 1..];
    let rest = after.trim_start_matches([' ', '\t']);
    let head = raw[..raw.len() - rest.len()].to_string();
    let (value, raw_value, trailing) = parse_value(rest)?;
    let tt = trailing.trim_start();
    if !(tt.is_empty() || tt.starts_with('#')) {
        return Err(err("unexpected text after value"));
    }
    Ok(Line::Entry(Entry {
        head,
        key: key.to_string(),
        value,
        raw: Some(raw_value),
        trailing,
    }))
}

/// Returns (value, value as written, trailing text).
fn parse_value(s: &str) -> Result<(String, String, String)> {
    if let Some(body) = s.strip_prefix('\'') {
        let end = body.find('\'').ok_or_else(|| err("unterminated ' quote"))?;
        let written = &s[..end + 2];
        return Ok((body[..end].to_string(), written.into(), s[end + 2..].into()));
    }
    if let Some(body) = s.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = body.char_indices();
        while let Some((i, c)) = chars.next() {
            match c {
                '"' => {
                    let written = &s[..i + 2];
                    return Ok((out, written.into(), s[i + 2..].into()));
                }
                '\\' => match chars.next() {
                    Some((_, 'n')) => out.push('\n'),
                    Some((_, 'r')) => out.push('\r'),
                    Some((_, 't')) => out.push('\t'),
                    Some((_, '\\')) => out.push('\\'),
                    Some((_, '"')) => out.push('"'),
                    Some((_, '$')) => out.push('$'),
                    Some((_, other)) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => break,
                },
                c => out.push(c),
            }
        }
        return Err(err(
            "unterminated \" quote (multi-line values are not supported; use \\n)",
        ));
    }
    // Unquoted: ends at a '#' preceded by whitespace.
    let bytes = s.as_bytes();
    let end = (1..bytes.len())
        .find(|&i| bytes[i] == b'#' && (bytes[i - 1] == b' ' || bytes[i - 1] == b'\t'))
        .unwrap_or(s.len());
    let v = s[..end].trim_end();
    Ok((v.to_string(), v.to_string(), s[v.len()..].to_string()))
}

/// Render a value so that `parse_value` reads it back unchanged.
fn quote(v: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "_-./:@+,=%^~".contains(c);
    if v.chars().all(plain) {
        v.to_string()
    } else if !v.contains(['\'', '\n', '\r']) {
        format!("'{v}'")
    } else {
        let mut s = String::from("\"");
        for c in v.chars() {
            match c {
                '\\' => s.push_str("\\\\"),
                '"' => s.push_str("\\\""),
                '\n' => s.push_str("\\n"),
                '\r' => s.push_str("\\r"),
                '\t' => s.push_str("\\t"),
                '$' => s.push_str("\\$"),
                c => s.push(c),
            }
        }
        s.push('"');
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(src: &str) -> Vec<(String, String)> {
        EnvDoc::parse(src).unwrap().vars()
    }

    #[test]
    fn parses_common_forms() {
        let v = values(
            "# c\n\nA=1\nexport B = two words # note\nC='lit $X \\n'\nD=\"a\\nb\\\"c\\$\"\nE=\nF=x#y\n",
        );
        let v: Vec<(&str, &str)> = v.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        assert_eq!(
            v,
            [
                ("A", "1"),
                ("B", "two words"),
                ("C", "lit $X \\n"),
                ("D", "a\nb\"c$"),
                ("E", ""),
                ("F", "x#y")
            ]
        );
    }

    #[test]
    fn untouched_file_renders_identically() {
        for src in [
            "# c\nexport  A = \"x\"  # hi\nB='y'\n",
            "A=1\r\nB=2\r\n",
            "A=1",
            "",
            "A=1\n\n# end\n",
        ] {
            assert_eq!(EnvDoc::parse(src).unwrap().render(), src);
        }
    }

    #[test]
    fn quote_roundtrips() {
        for v in [
            "",
            "plain",
            "has space",
            "it's",
            "a\nb",
            "q\"$\\",
            "tab\there",
            "#x",
        ] {
            let (back, _, trailing) = parse_value(&quote(v)).unwrap();
            assert_eq!(back, v);
            assert_eq!(trailing, "");
        }
    }

    #[test]
    fn meta_lines() {
        let src = "# ageseal: mode=all\n# ageseal: recipient=age1a\n# ageseal: recipient=age1b\n# ageseal: key=K\nA=1\n";
        let d = EnvDoc::parse(src).unwrap();
        assert_eq!(
            d.meta().unwrap().unwrap().sealed.unwrap().recipients,
            ["age1a", "age1b"]
        );
        assert_eq!(d.render(), src);
        assert!(EnvDoc::parse("# ageseal: key=K\n").is_err());
    }

    #[test]
    fn errors() {
        assert!(EnvDoc::parse("NOEQUALS\n").is_err());
        assert!(EnvDoc::parse("A=\"open\n").is_err());
        assert!(EnvDoc::parse("A='x' junk\n").is_err());
        assert!(EnvDoc::parse("1A=x\n").is_err());
    }
}
