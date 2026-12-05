# gpgedit

![Python package](https://github.com/jaryaman/gpgedit/workflows/Python%20package/badge.svg)

A python package for making and editing gpg-encrypted files on Linux.

## Installation
Requires [uv](https://docs.astral.sh/uv/getting-started/installation/), `gpg` and `vim`.

```
uv tool install git+https://github.com/jaryaman/gpgedit@master
```

## Usage
```bash
gpgedit /path/to/file.gpg
```
If the file exists it is decrypted to RAM and opened in vim; otherwise you are prompted for its contents and a new encrypted file is made.

### Changing the password of existing files
```bash
gpgedit --rekey file1.gpg file2.gpg file3.gpg
```
You are asked for the old password once, so the files must all share it, and then for the new password twice.
Each file is decrypted in memory, re-encrypted, and checked before the original is replaced.
If any file cannot be decrypted, none of them are changed.

Files written by GnuPG 1.x have no integrity protection, and gpg refuses to decrypt them.
Add `--allow-legacy` to accept them; they are written back with integrity protection.
```bash
gpgedit --rekey --allow-legacy old_enc.txt
```

### Encryption
Files are encrypted with AES-256 and integrity protection, and the password is stretched with SHA-512 at gpg's highest iteration count.
These are pinned, so they hold whatever gpg version or `gpg.conf` is in use.
gpgedit uses only password-based (symmetric) encryption, which quantum computers threaten far less than public-key encryption: a 256-bit key keeps about 128 bits of security against Grover's algorithm.
The password is then the weakest link, so use a long, random one.

### Checking existing files
```bash
gpgedit --audit *.gpg
```
Reports how each file is encrypted and whether it should be rekeyed, without asking for a password or changing anything.
It exits with status 1 if any file needs attention.
Files written before these settings were pinned can be brought up to them with `--rekey`, giving the same password as old and new if you wish to keep it.

## Development
```
git clone https://github.com/jaryaman/gpgedit
cd gpgedit
uv sync
uv run pytest
```
