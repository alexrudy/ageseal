//! TOML files. Uses toml_edit so comments, ordering and formatting survive.
//! Only string values are encrypted; numbers, booleans and dates stay as-is.

use toml_edit::{Array, DocumentMut, Formatted, Item, Table, Value};

use crate::model::*;

const META_TABLE: &str = "_ageseal";

pub struct TomlDoc(DocumentMut);

impl TomlDoc {
    pub fn parse(text: &str) -> Result<Self> {
        text.parse::<DocumentMut>()
            .map(TomlDoc)
            .map_err(|e| err(format!("invalid TOML: {e}")))
    }
}

impl Doc for TomlDoc {
    fn meta(&self) -> Result<Option<Meta>> {
        let Some(item) = self.0.as_table().get(META_TABLE) else {
            return Ok(None);
        };
        let bad = || err(format!("malformed [{META_TABLE}] table"));
        let t = item.as_table().ok_or_else(bad)?;
        let all = match t.get("mode") {
            Some(v) if v.as_str() == Some("all") => true,
            Some(_) => return Err(bad()),
            None => false,
        };
        let sealed = match (t.get("recipients"), t.get("key")) {
            (None, None) if all => None,
            (Some(r), Some(k)) => Some(Sealed {
                recipients: r
                    .as_array()
                    .ok_or_else(bad)?
                    .iter()
                    .map(|v| v.as_str().map(str::to_string).ok_or_else(bad))
                    .collect::<Result<Vec<_>>>()?,
                key: k.as_str().ok_or_else(bad)?.to_string(),
            }),
            _ => return Err(bad()),
        };
        Ok(Some(Meta { all, sealed }))
    }

    fn set_meta(&mut self, meta: Option<&Meta>) {
        let Some(m) = meta else {
            self.0.as_table_mut().remove(META_TABLE);
            return;
        };
        if self.meta().ok().flatten().as_ref() == Some(m) {
            return; // unchanged: keep existing formatting
        }
        let item = self
            .0
            .as_table_mut()
            .entry(META_TABLE)
            .or_insert(toml_edit::table());
        if !item.is_table() {
            *item = toml_edit::table();
        }
        let t: &mut Table = item.as_table_mut().expect("just ensured table");
        if m.all {
            t.insert("mode", toml_edit::value("all"));
        } else {
            t.remove("mode");
        }
        let Some(sealed) = &m.sealed else {
            t.remove("recipients");
            t.remove("key");
            return;
        };
        // One recipient per line keeps recipient changes readable in diffs.
        let mut arr = Array::new();
        for r in &sealed.recipients {
            arr.push(r.as_str());
        }
        for v in arr.iter_mut() {
            v.decor_mut().set_prefix("\n  ");
        }
        arr.set_trailing_comma(true);
        arr.set_trailing("\n");
        t.insert("recipients", Item::Value(Value::Array(arr)));
        t.insert("key", toml_edit::value(sealed.key.as_str()));
    }

    fn visit_strings(&mut self, f: &mut Visitor) -> Result<()> {
        let mut path = Vec::new();
        for (k, item) in self.0.as_table_mut().iter_mut() {
            if k.get() == META_TABLE {
                continue;
            }
            path.push(Seg::Key(k.get().to_string()));
            walk_item(item, &mut path, f)?;
            path.pop();
        }
        Ok(())
    }

    fn render(&self) -> String {
        self.0.to_string()
    }
}

fn walk_table(t: &mut Table, path: &mut Vec<Seg>, f: &mut Visitor) -> Result<()> {
    for (k, item) in t.iter_mut() {
        path.push(Seg::Key(k.get().to_string()));
        walk_item(item, path, f)?;
        path.pop();
    }
    Ok(())
}

fn walk_item(item: &mut Item, path: &mut Vec<Seg>, f: &mut Visitor) -> Result<()> {
    match item {
        Item::None => Ok(()),
        Item::Value(v) => walk_value(v, path, f),
        Item::Table(t) => walk_table(t, path, f),
        Item::ArrayOfTables(a) => {
            for (i, t) in a.iter_mut().enumerate() {
                path.push(Seg::Index(i));
                walk_table(t, path, f)?;
                path.pop();
            }
            Ok(())
        }
    }
}

fn walk_value(v: &mut Value, path: &mut Vec<Seg>, f: &mut Visitor) -> Result<()> {
    match v {
        Value::String(s) => {
            if let Some(new) = f(path, s.value())? {
                let decor = s.decor().clone();
                let mut n = Formatted::new(new);
                *n.decor_mut() = decor;
                *s = n;
            }
        }
        Value::Array(a) => {
            for (i, v) in a.iter_mut().enumerate() {
                path.push(Seg::Index(i));
                walk_value(v, path, f)?;
                path.pop();
            }
        }
        Value::InlineTable(t) => {
            for (k, v) in t.iter_mut() {
                path.push(Seg::Key(k.get().to_string()));
                walk_value(v, path, f)?;
                path.pop();
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn visits_nested_strings_and_keeps_comments() {
        let src = "# top\nname = \"x\" # c\nport = 5\n[db]\npass = 'p'\nhosts = [\"a\", \"b\"]\n\
                   inline = { tok = \"t\" }\n[[svc]]\nkey = \"k\"\n";
        let mut d = TomlDoc::parse(src).unwrap();
        let mut seen = Vec::new();
        d.visit_strings(&mut |p, v| {
            seen.push((display_path(p), v.to_string()));
            Ok(Some(format!("<{v}>")))
        })
        .unwrap();
        assert_eq!(
            seen.iter().map(|(p, _)| p.as_str()).collect::<Vec<_>>(),
            [
                "name",
                "db.pass",
                "db.hosts[0]",
                "db.hosts[1]",
                "db.inline.tok",
                "svc[0].key"
            ]
        );
        let out = d.render();
        assert!(out.contains("# top") && out.contains("# c") && out.contains("port = 5"));
        assert!(out.contains("\"<x>\""));
    }

    #[test]
    fn meta_roundtrip() {
        let mut d = TomlDoc::parse("a = \"b\"\n").unwrap();
        let m = Meta {
            all: false,
            sealed: Some(Sealed {
                recipients: vec!["age1x".into(), "age1y".into()],
                key: "Zm9v".into(),
            }),
        };
        d.set_meta(Some(&m));
        let mut d2 = TomlDoc::parse(&d.render()).unwrap();
        assert_eq!(d2.meta().unwrap(), Some(m));
        d2.set_meta(None);
        assert_eq!(d2.render(), "a = \"b\"\n");
    }
}
