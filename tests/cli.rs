//! End-to-end tests that run the `ageseal` binary.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Env {
    dir: PathBuf,
}

impl Env {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("ageseal-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Env { dir }
    }

    fn path(&self, p: &str) -> PathBuf {
        self.dir.join(p)
    }

    /// Run ageseal with the identity stored under `cfg_<who>`.
    fn run(&self, who: &str, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_ageseal"))
            .args(args)
            .current_dir(&self.dir)
            .env("XDG_CONFIG_HOME", self.path(&format!("cfg_{who}")))
            .env_remove("AGESEAL_KEY")
            .env_remove("AGESEAL_KEY_FILE")
            .output()
            .unwrap()
    }

    fn ok(&self, who: &str, args: &[&str]) -> String {
        let o = self.run(who, args);
        assert!(
            o.status.success(),
            "{args:?} failed: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8(o.stdout).unwrap()
    }

    fn fails(&self, who: &str, args: &[&str]) -> String {
        let o = self.run(who, args);
        assert!(!o.status.success(), "{args:?} unexpectedly succeeded");
        String::from_utf8(o.stderr).unwrap()
    }

    /// Generate an identity for `who`; returns the public key.
    fn keygen(&self, who: &str) -> String {
        let o = self.run(who, &["keygen"]);
        assert!(o.status.success());
        let err = String::from_utf8(o.stderr).unwrap();
        err.lines()
            .find_map(|l| l.strip_prefix("public key: "))
            .unwrap()
            .to_string()
    }

    fn write(&self, p: &str, s: &str) {
        fs::write(self.path(p), s).unwrap();
    }

    fn read(&self, p: &str) -> String {
        fs::read_to_string(self.path(p)).unwrap()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn line<'a>(text: &'a str, prefix: &str) -> &'a str {
    text.lines().find(|l| l.starts_with(prefix)).unwrap()
}

const PLAIN: &str =
    "# database\nDB_HOST=localhost\nexport DB_PASS='p@ss word' # prod\nTOKEN=abc123\nEMPTY=\n";

#[test]
fn env_roundtrip_and_stable_reencryption() {
    let t = Env::new("roundtrip");
    t.keygen("me");
    t.write(".env", PLAIN);
    assert_eq!(t.run("me", &["check", ".env"]).status.code(), Some(1));

    t.ok("me", &["encrypt", "--all", "-i", ".env"]);
    let sealed = t.read(".env");
    assert!(!sealed.contains("abc123") && !sealed.contains("localhost"));
    assert!(sealed.contains("# database") && sealed.contains("# prod"));
    t.ok("me", &["check", ".env"]);

    // Re-encrypting an unchanged file is byte-for-byte identical.
    t.ok("me", &["encrypt", "--all", "-i", ".env"]);
    assert_eq!(t.read(".env"), sealed);

    assert_eq!(t.ok("me", &["decrypt", ".env"]), PLAIN);

    // Adding a value changes exactly one line.
    t.write(".env", &format!("{sealed}NEW=val\n"));
    t.ok("me", &["encrypt", "--all", "-i", ".env"]);
    let after = t.read(".env");
    assert!(after.starts_with(&sealed));
    assert_eq!(after.lines().count(), sealed.lines().count() + 1);
    eprintln!("{}", after);

    let out = t.ok("me", &["exec", ".env", "--", "printenv", "NEW"]);
    assert_eq!(out, "val\n");
}

#[test]
fn tampering_and_moving_values_is_detected() {
    let t = Env::new("tamper");
    t.keygen("me");
    t.write(".env", "A=one\nB=two\n");
    t.ok("me", &["encrypt", "--all", "-i", ".env"]);
    let sealed = t.read(".env");

    let a = line(&sealed, "A=").strip_prefix("A=").unwrap();
    let b_line = line(&sealed, "B=");
    t.write("moved.env", &sealed.replace(b_line, &format!("B={a}")));
    assert!(
        t.fails("me", &["decrypt", "moved.env"])
            .contains("B: decryption failed")
    );
    assert!(
        t.fails("me", &["encrypt", "moved.env"])
            .contains("B: decryption failed")
    );

    // Flip one base64 character inside the authentication tag.
    let mut bytes = a.as_bytes().to_vec();
    let i = "enc:v1:".len() + 5;
    bytes[i] = if bytes[i] == b'A' { b'B' } else { b'A' };
    let tampered = sealed.replace(a, std::str::from_utf8(&bytes).unwrap());
    t.write("tampered.env", &tampered);
    assert!(
        t.fails("me", &["decrypt", "tampered.env"])
            .contains("A: decryption failed")
    );
}

#[test]
fn recipients_and_rotation() {
    let t = Env::new("recipients");
    let me = t.keygen("me");
    let bob = t.keygen("bob");
    t.write(".env", "SECRET=s3cret\n");
    t.ok("me", &["encrypt", "--all", "-i", ".env"]);
    t.fails("bob", &["decrypt", ".env"]);

    // Adding bob only touches the metadata lines.
    let before = t.read(".env");
    t.ok("me", &["encrypt", "--all", "-i", "-r", &me, "-r", &bob, ".env"]);
    let after = t.read(".env");
    assert_eq!(line(&before, "SECRET="), line(&after, "SECRET="));
    assert_eq!(t.ok("bob", &["decrypt", ".env"]), "SECRET=s3cret\n");

    // Removing bob without --rotate warns; with --rotate he's locked out.
    let o = t.run("me", &["encrypt", "--all", "-i", "-r", &me, ".env"]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("--rotate"));
    t.ok("me", &["encrypt", "--all", "-i", "--rotate", ".env"]);
    t.fails("bob", &["decrypt", ".env"]);
    assert_ne!(line(&after, "SECRET="), line(&t.read(".env"), "SECRET="));
    assert_eq!(t.ok("me", &["decrypt", ".env"]), "SECRET=s3cret\n");

    // Someone with only public keys can create a file for others.
    t.write("forbob.env", "X=1\n");
    t.ok("nobody", &["encrypt", "--all", "-i", "-r", &bob, "forbob.env"]);
    assert_eq!(t.ok("bob", &["decrypt", "forbob.env"]), "X=1\n");
}

#[test]
fn edit_changes_only_edited_value() {
    let t = Env::new("edit");
    t.keygen("me");
    t.write(".env", "A=one\nB=two\n");
    t.ok("me", &["encrypt", "--all", "-i", ".env"]);
    let before = t.read(".env");

    let script = t.path("ed.sh");
    fs::write(
        &script,
        "#!/bin/sh\nsed -i.bak 's/^B=.*/B=changed/' \"$1\" && rm -f \"$1.bak\"\n",
    )
    .unwrap();
    make_executable(&script);
    let o = Command::new(env!("CARGO_BIN_EXE_ageseal"))
        .args(["edit", ".env"])
        .current_dir(&t.dir)
        .env("XDG_CONFIG_HOME", t.path("cfg_me"))
        .env("EDITOR", &script)
        .env_remove("VISUAL")
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let after = t.read(".env");
    assert_eq!(line(&before, "A="), line(&after, "A="));
    assert_ne!(line(&before, "B="), line(&after, "B="));
    assert_eq!(t.ok("me", &["decrypt", ".env"]), "A=one\nB=changed\n");
}

#[test]
fn toml_roundtrip() {
    let t = Env::new("toml");
    t.keygen("me");
    let src = "# app config\nname = \"svc\"\nport = 8080 # not a string: stays plaintext\n\n[db]\npassword = \"hunter2\"\nreplicas = [\"r1\", \"r2\"]\n";
    t.write("cfg.toml", src);
    t.ok("me", &["encrypt", "--all", "-i", "cfg.toml"]);
    let sealed = t.read("cfg.toml");
    assert!(!sealed.contains("hunter2") && sealed.contains("port = 8080") && sealed.contains("# app config"));
    t.ok("me", &["check", "cfg.toml"]);
    t.ok("me", &["encrypt", "--all", "-i", "cfg.toml"]);
    assert_eq!(t.read("cfg.toml"), sealed);
    let plain = t.ok("me", &["decrypt", "cfg.toml"]);
    for want in [
        "# app config",
        "name = \"svc\"",
        "# not a string",
        "password = \"hunter2\"",
        "\"r1\", \"r2\"",
    ] {
        assert!(plain.contains(want), "missing {want:?} in:\n{plain}");
    }
    assert!(!plain.contains("_ageseal"));
}

#[test]
fn marked_values_roundtrip() {
    for (file, src, plain) in [
        (
            ".env",
            "HOST=localhost\nPASS=seal:hunter2\nODD=seal:seal:x\n",
            "HOST=localhost\nPASS=hunter2\nODD=seal:x\n",
        ),
        (
            "c.toml",
            "host = \"localhost\"\npass = \"seal:hunter2\"\nodd = [\"seal:seal:x\"]\n",
            "host = \"localhost\"\npass = \"hunter2\"\nodd = [\"seal:x\"]\n",
        ),
    ] {
        let t = Env::new(&format!("marked-{file}"));
        t.keygen("me");
        t.write(file, src);
        t.ok("me", &["encrypt", "-i", file]);
        let sealed = t.read(file);
        assert!(sealed.contains("localhost") && !sealed.contains("hunter2"));
        t.ok("me", &["check", file]);
        assert_eq!(t.ok("me", &["decrypt", file]).trim_start(), plain);

        // In-place decryption keeps the markers, so it re-encrypts correctly.
        t.ok("me", &["decrypt", "-i", file]);
        assert_eq!(t.read(file).trim_start(), src);
        t.ok("me", &["encrypt", "-i", file]);
        assert!(!t.read(file).contains("hunter2"));
    }
}

#[test]
fn pending_markers_fail_check_and_are_stripped_by_exec() {
    let t = Env::new("pending");
    t.keygen("me");
    t.write(".env", "A=seal:one\n");
    assert_eq!(t.ok("me", &["exec", ".env", "--", "printenv", "A"]), "one\n");
    t.ok("me", &["encrypt", "-i", ".env"]);
    let sealed = t.read(".env");
    t.write(".env", &format!("{sealed}B=seal:two\n"));
    assert_eq!(t.run("me", &["check", ".env"]).status.code(), Some(1));
    assert_eq!(t.ok("me", &["exec", ".env", "--", "printenv", "B"]), "two\n");
}

#[test]
fn all_mode_survives_in_place_decryption() {
    let t = Env::new("allmode");
    t.keygen("me");
    t.write(".env", "A=one\n");
    t.ok("me", &["encrypt", "--all", "-i", ".env"]);
    t.ok("me", &["decrypt", "-i", ".env"]);
    assert_eq!(t.read(".env"), "# ageseal: mode=all\nA=one\n");
    assert_eq!(t.run("me", &["check", ".env"]).status.code(), Some(1));
    t.ok("me", &["encrypt", "-i", ".env"]);
    assert!(!t.read(".env").contains("A=one"));
}

#[test]
fn recipients_from_key_files() {
    let t = Env::new("keyfiles");
    let me = t.keygen("me");
    t.keygen("bob");
    t.write("team.pub", &format!("# me\n{me}\n"));
    t.write(".env", "A=seal:one\n");
    let args = [
        "encrypt",
        "-i",
        "-R",
        "team.pub",
        "-R",
        "cfg_bob/ageseal/key.txt",
        ".env",
    ];
    t.ok("nobody", &args);
    assert!(!t.read(".env").contains("AGE-SECRET-KEY"));
    for who in ["me", "bob"] {
        assert_eq!(t.ok(who, &["decrypt", ".env"]), "A=one\n");
    }

    // A bad line is reported without echoing it.
    t.write("bad.key", "AGE-SECRET-KEY-1OOPS\n");
    let e = t.fails("me", &["encrypt", "-R", "bad.key", ".env"]);
    assert!(e.contains("bad.key: line 1") && !e.contains("OOPS"));
}

#[test]
fn pem_whole_file_roundtrip() {
    let t = Env::new("pem");
    t.keygen("me");
    let bob = t.keygen("bob");
    // Not a real key. CRLF and no final newline must survive.
    let src = "subject=test\r\n-----BEGIN PRIVATE KEY-----\r\nbm90IGEga2V5\r\n-----END PRIVATE KEY-----";
    for (file, format) in [("k.pem", &[][..]), ("server.key", &["-f", "pem"][..])] {
        let run = |who: &str, args: &[&str]| t.ok(who, &[args, format, &[file]].concat());
        t.write(file, src);
        assert_eq!(
            t.run("me", &[&["check"], format, &[file]].concat()).status.code(),
            Some(1)
        );

        run("me", &["encrypt", "-i"]);
        let sealed = t.read(file);
        assert!(!sealed.contains("PRIVATE KEY") && !sealed.contains("subject"));
        run("me", &["check"]);
        run("me", &["encrypt", "-i"]);
        assert_eq!(t.read(file), sealed);
        assert_eq!(run("me", &["decrypt"]), src);

        run("me", &["encrypt", "-i", "--rotate", "-r", &bob]);
        assert_ne!(t.read(file), sealed);
        assert_eq!(run("bob", &["decrypt"]), src);

        run("bob", &["decrypt", "-i"]);
        assert_eq!(t.read(file), src);
    }
}

#[test]
fn pem_edit() {
    let t = Env::new("pem-edit");
    t.keygen("me");
    t.write("k.pem", "seal:one\n");
    t.ok("me", &["encrypt", "-i", "k.pem"]);
    // A leading "seal:" is content, not a marker.
    assert_eq!(t.ok("me", &["decrypt", "k.pem"]), "seal:one\n");
    let before = t.read("k.pem");

    let script = t.path("ed.sh");
    fs::write(&script, "#!/bin/sh\necho two >> \"$1\"\n").unwrap();
    make_executable(&script);
    let o = Command::new(env!("CARGO_BIN_EXE_ageseal"))
        .args(["edit", "k.pem"])
        .current_dir(&t.dir)
        .env("XDG_CONFIG_HOME", t.path("cfg_me"))
        .env("EDITOR", &script)
        .env_remove("VISUAL")
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_ne!(t.read("k.pem"), before);
    assert_eq!(t.ok("me", &["decrypt", "k.pem"]), "seal:one\ntwo\n");
}

fn make_executable(p: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
    }
}
