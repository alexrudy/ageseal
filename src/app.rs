//! Command-line interface.

use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::crypto::{self, DataKey, Identities};
use crate::envfile::EnvDoc;
use crate::model::*;
use crate::pemfile::PemDoc;
use crate::tomlfile::TomlDoc;

#[derive(Clone, Copy, PartialEq, Eq, Debug, ValueEnum)]
enum Format {
    Env,
    Toml,
    Pem,
}

/// Keep secrets in .env, TOML and PEM files.
///
/// In .env and TOML files, keys stay readable; mark a value to encrypt it by prefixing it with
/// seal: (e.g. PASSWORD=seal:hunter2). PEM files are always encrypted whole.
#[derive(Parser)]
#[command(
    name = "ageseal",
    version,
    after_help = "\
IDENTITY (secret key) lookup, first match wins:
  $AGESEAL_KEY (the key itself), $AGESEAL_KEY_FILE, $XDG_CONFIG_HOME/ageseal/key.txt, ~/.config/ageseal/key.txt"
)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create an age identity (default: ~/.config/ageseal/key.txt)
    Keygen {
        /// Write the identity to this path, or - for stdout
        #[arg(short, long, value_name = "FILE")]
        output: Option<String>,
    },
    /// Encrypt marked values (already-encrypted ones are kept)
    Encrypt {
        #[command(flatten)]
        common: Common,
        #[command(flatten)]
        seal: SealArgs,
        /// Rewrite FILE instead of printing to stdout
        #[arg(short, long)]
        in_place: bool,
        /// Generate a new data key and re-encrypt every value (do this after removing someone)
        #[arg(long)]
        rotate: bool,
    },
    /// Print the plaintext file (or rewrite it with -i)
    Decrypt {
        #[command(flatten)]
        common: Common,
        /// Rewrite FILE instead of printing to stdout
        #[arg(short, long)]
        in_place: bool,
    },
    /// Open the decrypted file in $VISUAL/$EDITOR, re-encrypt on save
    Edit {
        #[command(flatten)]
        common: Common,
        #[command(flatten)]
        seal: SealArgs,
    },
    /// Run COMMAND with the env file's variables set
    Exec {
        /// File format (default: by extension, .toml => toml, .pem => pem, otherwise env)
        #[arg(short, long, value_enum)]
        format: Option<Format>,
        file: String,
        #[arg(last = true, required = true, value_name = "COMMAND")]
        command: Vec<String>,
    },
    /// Exit 1 if any file has values still waiting to be encrypted
    Check {
        /// File format (default: by extension, .toml => toml, .pem => pem, otherwise env)
        #[arg(short, long, value_enum)]
        format: Option<Format>,
        #[arg(required = true)]
        files: Vec<String>,
    },
}

#[derive(Args)]
struct Common {
    /// File format (default: by extension, .toml => toml, .pem => pem, otherwise env)
    #[arg(short, long, value_enum)]
    format: Option<Format>,
    file: String,
}

#[derive(Args)]
struct SealArgs {
    /// Encrypt every string value, not just marked ones (remembered in the file)
    #[arg(long)]
    all: bool,
    /// Encrypt to this age public key (repeatable); replaces the file's recipient list.
    /// Default: the file's existing recipients, else your own public key
    #[arg(short, long = "recipient", value_name = "KEY")]
    recipients: Vec<String>,
    /// Like -r, reading keys from FILE: an identity file from keygen (only its public key
    /// is used) or a list of public keys. Repeatable, and combines with -r
    #[arg(short = 'R', long = "recipients-file", value_name = "FILE")]
    recipient_files: Vec<String>,
}

#[derive(Default)]
struct Opts {
    in_place: bool,
    rotate: bool,
    all: bool,
    recipients: Vec<String>,
    recipient_files: Vec<String>,
    format: Option<Format>,
    output: Option<String>,
    files: Vec<String>,
    command: Vec<String>,
}

impl Opts {
    fn common(c: Common) -> Self {
        Opts {
            format: c.format,
            files: vec![c.file],
            ..Default::default()
        }
    }

    fn sealing(mut self, s: SealArgs) -> Self {
        self.all = s.all;
        self.recipients = s.recipients;
        self.recipient_files = s.recipient_files;
        self
    }
}

pub fn main() {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("ageseal: {e}");
            std::process::exit(1);
        }
    }
}

fn run(cli: Cli) -> Result<i32> {
    let (cmd, mut o): (fn(&Opts) -> Result<i32>, Opts) = match cli.command {
        Cmd::Keygen { output } => (
            keygen,
            Opts {
                output,
                ..Default::default()
            },
        ),
        Cmd::Encrypt {
            common,
            seal,
            in_place,
            rotate,
        } => (
            encrypt,
            Opts {
                in_place,
                rotate,
                ..Opts::common(common)
            }
            .sealing(seal),
        ),
        Cmd::Decrypt { common, in_place } => (
            decrypt,
            Opts {
                in_place,
                ..Opts::common(common)
            },
        ),
        Cmd::Edit { common, seal } => (edit, Opts::common(common).sealing(seal)),
        Cmd::Exec {
            format,
            file,
            command,
        } => (
            exec,
            Opts {
                format,
                files: vec![file],
                command,
                ..Default::default()
            },
        ),
        Cmd::Check { format, files } => (
            check,
            Opts {
                format,
                files,
                ..Default::default()
            },
        ),
    };
    for file in &o.recipient_files {
        let keys = crypto::recipients_from_file(&read(file)?).map_err(|e| err(format!("{file}: {e}")))?;
        o.recipients.extend(keys);
    }
    cmd(&o)
}

fn one_file(o: &Opts) -> Result<&str> {
    match o.files.as_slice() {
        [f] => Ok(f),
        [] => Err(err("missing FILE argument")),
        _ => Err(err("expected exactly one FILE")),
    }
}

fn format_for(o: &Opts, path: &str) -> Format {
    o.format.unwrap_or(if path.ends_with(".toml") {
        Format::Toml
    } else if path.ends_with(".pem") {
        Format::Pem
    } else {
        Format::Env
    })
}

fn parse_doc(fmt: Format, text: &str) -> Result<Box<dyn Doc>> {
    Ok(match fmt {
        Format::Env => Box::new(EnvDoc::parse(text)?),
        Format::Toml => Box::new(TomlDoc::parse(text)?),
        Format::Pem => Box::new(PemDoc::parse(text)?),
    })
}

fn read(path: &str) -> Result<String> {
    fs::read_to_string(path).map_err(|e| err(format!("reading {path}: {e}")))
}

// ---------------------------------------------------------------- identities

fn default_key_path() -> Option<PathBuf> {
    if let Some(x) = env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(x).join("ageseal").join("key.txt"));
    }
    env::var_os("HOME").map(|h| PathBuf::from(h).join(".config").join("ageseal").join("key.txt"))
}

fn load_identities() -> Result<Option<Identities>> {
    if let Ok(v) = env::var("AGESEAL_KEY")
        && !v.trim().is_empty()
    {
        return Identities::parse(&v)
            .map(Some)
            .map_err(|e| err(format!("$AGESEAL_KEY: {e}")));
    }
    let path = match env::var_os("AGESEAL_KEY_FILE").filter(|v| !v.is_empty()) {
        Some(p) => PathBuf::from(p),
        None => match default_key_path() {
            Some(p) if p.exists() => p,
            _ => return Ok(None),
        },
    };
    let text = fs::read_to_string(&path).map_err(|e| err(format!("reading {}: {e}", path.display())))?;
    Identities::parse(&text)
        .map(Some)
        .map_err(|e| err(format!("{}: {e}", path.display())))
}

fn require(ids: Option<&Identities>) -> Result<&Identities> {
    ids.ok_or_else(|| {
        err("no age identity found: set $AGESEAL_KEY or $AGESEAL_KEY_FILE, or run `ageseal keygen`")
    })
}

// ---------------------------------------------------------------- core

/// Encrypt the marked plaintext values in `doc`, or all of them in `all` mode.
///
/// Keeps the existing data key (and its wrapped form) unless `rotate` is set
/// or the recipients change, so re-sealing an unchanged file is a no-op.
fn seal(
    doc: &mut dyn Doc,
    explicit: &[String],
    rotate: bool,
    all: bool,
    ids: Option<&Identities>,
) -> Result<()> {
    let previous = doc.meta()?;
    let was_all = previous.as_ref().is_some_and(|m| m.all);
    let all = all || was_all;
    let meta = previous.and_then(|m| m.sealed);
    let recipients = if !explicit.is_empty() {
        explicit.to_vec()
    } else if let Some(m) = &meta {
        m.recipients.clone()
    } else {
        require(ids)?.recipients()
    };
    let mut seen = Vec::new();
    for r in recipients {
        let r = r.trim().to_string();
        crypto::validate_recipient(&r)?;
        if !seen.contains(&r) {
            seen.push(r);
        }
    }
    let recipients = seen;

    let old_key = match &meta {
        Some(m) => Some(DataKey::unwrap(&m.key, require(ids)?)?),
        None => None,
    };
    let fresh;
    let key = match (&old_key, rotate) {
        (Some(k), false) => k,
        _ => {
            fresh = DataKey::generate()?;
            &fresh
        }
    };

    doc.visit_strings(&mut |path, v| {
        if !crypto::is_encrypted(v) {
            // In a file already in `all` mode, "seal:" is just part of the value.
            let marked = if was_all { None } else { v.strip_prefix(MARKER) };
            return match marked.or(all.then_some(v)) {
                Some(plain) => key.encrypt_value(path, plain).map(Some),
                None => Ok(None),
            };
        }
        let old = old_key.as_ref().ok_or_else(|| {
            err(format!(
                "{}: value is already encrypted but the file has no ageseal metadata",
                display_path(path)
            ))
        })?;
        let plain = old.decrypt_value(path, v)?; // also verifies it belongs here
        if rotate {
            key.encrypt_value(path, &plain).map(Some)
        } else {
            Ok(None)
        }
    })?;

    let wrapped = match &meta {
        Some(m) if !rotate && m.recipients == recipients => m.key.clone(),
        _ => key.wrap(&recipients)?,
    };
    if let Some(m) = &meta
        && !rotate
        && m.recipients.iter().any(|r| !recipients.contains(r))
    {
        eprintln!(
            "ageseal: warning: removed recipients could already decrypt this file's data key; \
             run with --rotate (and rotate the secrets themselves) to cut them off"
        );
    }
    doc.set_meta(Some(&Meta {
        all,
        sealed: Some(Sealed {
            recipients,
            key: wrapped,
        }),
    }));
    Ok(())
}

/// Decrypt every encrypted value and drop the key and recipients.
///
/// With `keep_markers`, the result can be sealed again: marked files get
/// `seal:` back on decrypted values, and `all` files keep their mode.
/// Without it, the result is what a program should consume.
fn unseal(doc: &mut dyn Doc, ids: Option<&Identities>, keep_markers: bool) -> Result<()> {
    let (all, sealed) = match doc.meta()? {
        Some(Meta { all, sealed: Some(s) }) => (all, s),
        _ => return Err(err("file is not encrypted (no ageseal key)")),
    };
    let key = DataKey::unwrap(&sealed.key, require(ids)?)?;
    if !keep_markers && !all {
        strip_markers(doc)?; // not yet encrypted
    }
    doc.visit_strings(&mut |path, v| {
        if !crypto::is_encrypted(v) {
            return Ok(None);
        }
        let plain = key.decrypt_value(path, v)?;
        Ok(Some(if keep_markers && !all {
            format!("{MARKER}{plain}")
        } else {
            plain
        }))
    })?;
    let stub = Meta { all, sealed: None };
    doc.set_meta((keep_markers && all).then_some(&stub));
    Ok(())
}

/// Remove one `seal:` prefix from each value that has one.
fn strip_markers(doc: &mut dyn Doc) -> Result<()> {
    doc.visit_strings(&mut |_, v| Ok(v.strip_prefix(MARKER).map(str::to_string)))
}

// ---------------------------------------------------------------- commands

fn keygen(o: &Opts) -> Result<i32> {
    let (secret, public) = crypto::generate_identity();
    let content = format!("# created by ageseal\n# public key: {public}\n{secret}\n");
    match o.output.as_deref() {
        Some("-") => print!("{content}"),
        out => {
            let path = out
                .map(PathBuf::from)
                .or_else(default_key_path)
                .ok_or_else(|| err("cannot determine key path; use -o"))?;
            if path.exists() {
                return Err(err(format!(
                    "{} already exists; refusing to overwrite",
                    path.display()
                )));
            }
            if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
                fs::create_dir_all(dir)?;
            }
            let mut f = create_private(&path)?;
            f.write_all(content.as_bytes())?;
            eprintln!("wrote identity to {}", path.display());
        }
    }
    eprintln!("public key: {public}");
    Ok(0)
}

fn encrypt(o: &Opts) -> Result<i32> {
    let path = one_file(o)?;
    let ids = load_identities()?;
    let mut doc = parse_doc(format_for(o, path), &read(path)?)?;
    seal(doc.as_mut(), &o.recipients, o.rotate, o.all, ids.as_ref())?;
    let mut found = false;
    doc.visit_strings(&mut |_, v| {
        found |= crypto::is_encrypted(v);
        Ok(None)
    })?;
    if !found {
        eprintln!("ageseal: warning: nothing encrypted; prefix values with {MARKER} or use --all");
    }
    emit(o, path, &doc.render())
}

fn decrypt(o: &Opts) -> Result<i32> {
    let path = one_file(o)?;
    let ids = load_identities()?;
    let mut doc = parse_doc(format_for(o, path), &read(path)?)?;
    unseal(doc.as_mut(), ids.as_ref(), o.in_place)?;
    emit(o, path, &doc.render())
}

fn emit(o: &Opts, path: &str, text: &str) -> Result<i32> {
    if o.in_place {
        atomic_write(Path::new(path), text)?;
    } else {
        io::stdout().write_all(text.as_bytes())?;
    }
    Ok(0)
}

fn check(o: &Opts) -> Result<i32> {
    if o.files.is_empty() {
        return Err(err("missing FILE argument"));
    }
    let mut ok = true;
    for path in &o.files {
        let mut doc = parse_doc(format_for(o, path), &read(path)?)?;
        let all = match doc.meta()? {
            Some(Meta { all, sealed: Some(_) }) => all,
            _ => {
                println!("{path}: not encrypted (no ageseal key)");
                ok = false;
                continue;
            }
        };
        doc.visit_strings(&mut |p, v| {
            if !crypto::is_encrypted(v) && (all || v.starts_with(MARKER)) {
                println!("{path}: {} is plaintext", display_path(p));
                ok = false;
            }
            Ok(None)
        })?;
    }
    Ok(if ok { 0 } else { 1 })
}

fn exec(o: &Opts) -> Result<i32> {
    let path = one_file(o)?;
    if format_for(o, path) != Format::Env {
        return Err(err("exec only supports env files"));
    }
    let Some((prog, args)) = o.command.split_first() else {
        return Err(err("usage: ageseal exec FILE -- COMMAND [ARGS...]"));
    };
    let mut doc = EnvDoc::parse(&read(path)?)?;
    match doc.meta()? {
        Some(Meta { sealed: Some(_), .. }) => {
            let ids = load_identities()?;
            unseal(&mut doc, ids.as_ref(), false)?;
        }
        Some(Meta { all: true, .. }) => {}
        _ => strip_markers(&mut doc)?,
    }
    let mut cmd = Command::new(prog);
    cmd.args(args).envs(doc.vars());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let e = cmd.exec();
        Err(err(format!("running {prog}: {e}")))
    }
    #[cfg(not(unix))]
    {
        let status = cmd.status().map_err(|e| err(format!("running {prog}: {e}")))?;
        Ok(status.code().unwrap_or(1))
    }
}

fn edit(o: &Opts) -> Result<i32> {
    let path = one_file(o)?;
    let fmt = format_for(o, path);
    let ids = load_identities()?;
    let exists = Path::new(path).exists();
    let original = if exists { read(path)? } else { String::new() };
    let mut doc = parse_doc(fmt, &original)?;
    let meta = doc.meta()?;
    if meta.as_ref().is_some_and(|m| m.sealed.is_some()) {
        unseal(doc.as_mut(), ids.as_ref(), true)?;
    } else if exists && !original.trim().is_empty() {
        return Err(err(format!(
            "{path} is not encrypted yet; run `ageseal encrypt -i {path}` first"
        )));
    }
    let plaintext = doc.render();

    let tmp = TempFile::create(match fmt {
        Format::Env => ".env",
        Format::Toml => ".toml",
        Format::Pem => ".pem",
    })?;
    fs::write(&tmp.path, &plaintext)?;
    loop {
        run_editor(&tmp.path)?;
        let edited = fs::read_to_string(&tmp.path)?;
        if exists && edited == plaintext && o.recipients.is_empty() && !o.all {
            eprintln!("ageseal: no changes");
            return Ok(0);
        }
        let result = (|| -> Result<String> {
            let mut d = parse_doc(fmt, &edited)?;
            d.set_meta(meta.as_ref());
            seal(d.as_mut(), &o.recipients, false, o.all, ids.as_ref())?;
            Ok(d.render())
        })();
        match result {
            Ok(text) => {
                atomic_write(Path::new(path), &text)?;
                return Ok(0);
            }
            Err(e) => {
                eprintln!("ageseal: {e}");
                eprint!("press Enter to fix it in the editor, or type q then Enter to discard changes: ");
                let mut answer = String::new();
                if io::stdin().read_line(&mut answer)? == 0 || answer.trim() == "q" {
                    return Err(err("changes discarded"));
                }
            }
        }
    }
}

fn run_editor(path: &Path) -> Result<()> {
    let editor = ["VISUAL", "EDITOR"]
        .iter()
        .find_map(|v| env::var(v).ok().filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| "vi".to_string());
    let mut parts = editor.split_whitespace();
    let prog = parts.next().expect("non-empty");
    let status = Command::new(prog)
        .args(parts)
        .arg(path)
        .status()
        .map_err(|e| err(format!("running editor {prog:?}: {e}")))?;
    if !status.success() {
        return Err(err("editor exited with an error; changes discarded"));
    }
    Ok(())
}

// ---------------------------------------------------------------- files

fn create_private(path: &Path) -> io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Write via a temp file + rename so a crash never leaves a half-written file.
fn atomic_write(path: &Path, contents: &str) -> Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| err(format!("{}: not a file path", path.display())))?
        .to_string_lossy();
    let tmp = dir.join(format!(".{name}.ageseal-{}.tmp", std::process::id()));
    let perms = fs::metadata(path).ok().map(|m| m.permissions());
    let res = (|| -> Result<()> {
        let mut f = create_private(&tmp)?;
        f.write_all(contents.as_bytes())?;
        f.sync_all()?;
        if let Some(p) = perms {
            fs::set_permissions(&tmp, p)?;
        }
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res.map_err(|e| err(format!("writing {}: {e}", path.display())))
}

/// Private temp file for `edit`; overwritten and removed on drop. Uses
/// /dev/shm (RAM) when available so plaintext doesn't touch disk.
struct TempFile {
    path: PathBuf,
}

impl TempFile {
    fn create(suffix: &str) -> Result<Self> {
        let shm = Path::new("/dev/shm");
        let base = if shm.is_dir() {
            shm.to_path_buf()
        } else {
            env::temp_dir()
        };
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        for attempt in 0..100 {
            let p = base.join(format!(
                "ageseal-{}-{nanos}-{attempt}{suffix}",
                std::process::id()
            ));
            match create_private(&p) {
                Ok(_) => return Ok(Self { path: p }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(err(format!("creating temp file: {e}"))),
            }
        }
        Err(err("could not create a temp file"))
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if let Ok(m) = fs::metadata(&self.path) {
            let _ = fs::write(&self.path, vec![0u8; m.len() as usize]);
        }
        let _ = fs::remove_file(&self.path);
    }
}
