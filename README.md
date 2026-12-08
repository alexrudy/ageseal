# ageseal

Commit secrets in `.env` and TOML files. Keys, comments and layout stay readable;
string values you mark with `seal:` are encrypted. Unchanged values keep identical ciphertext, so
`git diff` shows exactly which secrets changed. PEM files are encrypted whole.

```
# ageseal: recipient=age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p
# ageseal: key=YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSB...
# database
DB_HOST=enc:v1:q2b1N3dXh0aW4yZGx0c2Vjb25kZXJ...
export DB_PASS=enc:v1:8yQmV0dGVyX3RoYW5fYV9wYXNz... # prod
```

## Install

```sh
cargo install --path .
```

## Use

```sh
ageseal keygen                       # writes ~/.config/ageseal/key.txt, prints your public key
ageseal encrypt -i .env              # encrypt every marked value (to your own key by default)
ageseal edit .env                    # decrypt into $EDITOR, re-encrypt on save
ageseal decrypt .env                 # print plaintext
ageseal exec .env -- ./server        # run with the variables set; nothing written to disk
ageseal check .env config.toml       # exit 1 if anything awaits encryption (pre-commit / CI)
```

Adding a secret: append `NEW=seal:value` and run `ageseal encrypt -i`, or use `edit`.

### What gets encrypted

By default, only values starting with `seal:`. **A secret you forget to mark stays
in plaintext, and `check` cannot detect it.**

`edit` and `decrypt -i` put the marker back on decrypted values; `decrypt` (to
stdout) and `exec` remove it. Only one marker is removed, so `seal:seal:x` stores
the literal `seal:x`. Remove the marker in `edit` to make a value plaintext.

To encrypt every string value instead, use `ageseal encrypt --all -i FILE`. The
file remembers this (`mode=all`), including after `decrypt -i`.

### Teams

```sh
ageseal encrypt -i -r age1me... -r age1alice... .env   # set the recipient list
ageseal encrypt -i -R ~/.config/ageseal/key.txt -R team.pub .env   # same, from key files
ageseal encrypt -i -r age1me... --rotate .env          # remove someone: new data key
```

`-R` takes an identity file (only its public key is used) or a file of public
keys, one per line. As with `-r`, the result replaces the recipient list, so
include your own key.

Anyone can create a file for others with just their public keys (`-r`) and no
identity of their own. Changing an existing file needs an identity that is a
recipient. After removing someone, `--rotate` stops them decrypting *future*
versions; they still have the old values from git history, so rotate the
secrets themselves too.

### Identity lookup

`$AGESEAL_KEY` (the key text itself, handy in CI), then `$AGESEAL_KEY_FILE`, then
`$XDG_CONFIG_HOME/ageseal/key.txt` or `~/.config/ageseal/key.txt`. Identity
files use the standard age format, so `age-keygen`/`rage-keygen` keys work.

### Pre-commit hook

```sh
#!/bin/sh
# .git/hooks/pre-commit
exec ageseal check .env.production config/secrets.toml
```

## Formats

**env**: `KEY=value`, optional `export `, `#` comments, `'single'` (literal) and
`"double"` quotes (escapes `\n \r \t \\ \" \$`). An inline comment needs
whitespace before `#`. Multi-line values must be written with `\n`. Untouched
lines are kept byte-for-byte; decrypted values may come back with different
quoting.

**TOML**: string values at any depth (tables, arrays, inline tables, arrays
of tables) can be encrypted. Numbers, booleans and dates stay plaintext; to encrypt
one, store it as a string. Comments and formatting are preserved. Metadata is a
`[_ageseal]` table.

**PEM**: the whole file is encrypted as one value, so there are no markers and
`--all` is unnecessary. Certificate chains, surrounding text and line endings
come back byte-for-byte. The input must be UTF-8 text (not DER). The result is
the metadata lines followed by an `AGESEAL ENCRYPTED FILE` block. `exec` is not
supported.

```sh
ageseal encrypt -i server.pem            # encrypt
ageseal decrypt server.pem               # print the original
ageseal encrypt -f pem -i server.key     # other extensions need -f pem
```

Files ending in `.toml` are TOML, files ending in `.pem` are PEM, and everything
else is env. Override with `-f`.

## Design

- Each file has a random 64-byte **data key**, encrypted with age (X25519) to
  every recipient and stored base64-encoded in the metadata. It is only
  re-wrapped when the recipients change or you `--rotate`, so the header is
  stable too.
- Values are encrypted with **AES-256-SIV** (RFC 5297) using the data key.
  The associated data is a domain string plus the value's path (`k:db`,
  `k:password`, `i:0`, ...), so a ciphertext copied to another key or file fails
  to decrypt. `encrypt` verifies existing ciphertexts too.
- SIV is deterministic: the same value at the same path always gives the same
  ciphertext. That's what makes diffs clean. The trade-off is that someone
  without the key can tell whether a value changed between commits, or whether
  two files share a data key and value. They can't learn anything else. The
  value's length is also visible (ciphertext = 16-byte tag + plaintext length).
- No whole-file MAC: deleting or reordering whole entries isn't detected
  cryptographically (each value is still authenticated). Review your diffs.
- `edit` decrypts into a 0600 temp file in `/dev/shm` when available, then
  overwrites and deletes it. If the process is killed mid-edit, the file can
  be left behind.

## Not supported (by design)

sops compatibility, PGP, cloud KMS, age plugins, SSH keys as identities,
passphrase-encrypted identity files, non-string encryption.
