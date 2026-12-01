# iTunesBeautify

**iTunesBeautify** is a Python CLI tool that converts modern iTunes/iPhone backups into a readable directory structure. It reads `Manifest.db`, recreates the original file paths, restores original filenames, and can decrypt encrypted backups and restore available metadata.

## Features

- **Readable extraction** - Rebuilds files as `<output>/<domain>/<relativePath>`.
- **Modern backup support** - Works with iTunes backups that contain `Manifest.db` (iOS 10+ style).
- **Encrypted backup decryption** *(best-effort)* - Unlocks the backup keybag, decrypts `Manifest.db`, and decrypts encrypted file payloads.
- **Metadata restoration** *(best-effort)* - Restores permissions and timestamps where possible; preserves extra backup metadata as xattrs or AppleDouble `._` sidecars when native xattrs are unavailable.
- **Flexible output modes** - `copy` (default), `hardlink`, or `symlink`.
- **Filtering controls** - Include/exclude domains, overwrite existing files, and disable metadata restoration.

## Requirements

- **Python**: 3.9+ recommended (tested with Python 3.12)
- **OS**: Linux, macOS, or Windows (core extraction/decryption). Some metadata behaviors are platform/filesystem-dependent.
- **Dependencies**:
  - Standard library only for unencrypted backups
  - [`cryptography`](https://pypi.org/project/cryptography/) for encrypted backups

## Installation

### 1. Get the project

Clone the repository:

```bash
git clone https://github.com/mac4icsDF/iTunesBeautify.git
cd iTunesBeautify
```

Or download/copy `iTunesBeautify.py` into a directory of your choice.

### 2. (Recommended) Create a virtual environment

#### Linux / macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
```

#### Windows (PowerShell)

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
```

### 3. Install dependencies

For encrypted backup support:

```bash
pip install cryptography
```

If you only plan to extract **unencrypted** backups, you can skip this step.

## Usage

### Basic extraction

```bash
python3 iTunesBeautify.py /path/to/Backup/<UDID> /path/to/output
```

### Encrypted backup

Provide the backup password via `--password`, `BACKUP_PASSWORD`, or the interactive prompt:

```bash
python3 iTunesBeautify.py /path/to/Backup/<UDID> /path/to/output --password "YOUR_BACKUP_PASSWORD"
```

```bash
BACKUP_PASSWORD="YOUR_BACKUP_PASSWORD" python3 iTunesBeautify.py /path/to/Backup/<UDID> /path/to/output
```

### Common options

```bash
python3 iTunesBeautify.py BACKUP_DIR OUTPUT_DIR \
  --mode copy|hardlink|symlink \
  --password PASSWORD \
  --domain HomeDomain \
  --exclude-domain AppDomain-com.example.app \
  --overwrite \
  --no-metadata
```

## Command-line options

| Option | Description |
|---|---|
| `backup_dir` | Path to the iTunes backup directory (contains `Manifest.db`). |
| `output_dir` | Directory where extracted files will be written. |
| `--mode {copy,hardlink,symlink}` | How to place files in output. Default: `copy`. Encrypted files are decrypted to regular output files when needed. |
| `--password PASSWORD` | Password for encrypted backups. If omitted, `BACKUP_PASSWORD` is used; if still missing, you may be prompted. |
| `--domain DOMAINS` | Only extract the specified domain. Can be passed multiple times. |
| `--exclude-domain EXCLUDE_DOMAINS` | Exclude the specified domain. Can be passed multiple times. |
| `--overwrite` | Overwrite existing files in the output directory. |
| `--no-metadata` | Do not restore file/directory metadata from `Manifest.db`. |

## Output modes

- **`copy` (default)** - Safest option. Creates regular files in the output directory.
- **`hardlink`** - Saves space for *unencrypted* backups when the backup and output are on the same filesystem. Caveats: hardlinks share inodes with backup blobs, so edits or metadata changes may affect the original backup files. Encrypted files are decrypted as regular copies.
- **`symlink`** - Useful for quick, space-efficient browsing of *unencrypted* backups. Caveats: symlinks point to hashed backup files and are less portable; metadata operations may affect targets on some platforms. Encrypted files are decrypted as regular copies.

> **Tip:** If you use `hardlink` or `symlink`, consider `--no-metadata` to avoid modifying backup-linked targets.

## Metadata and xattrs

iTunesBeautify attempts to restore available metadata from backup records:

- File mode/permissions
- Access/modification timestamps (where supported)
- Extra fields stored as `user.itunesbackup.*` extended attributes when supported (`inode`, `flags`, `protection_class`, `size`, `mtime`, `atime`, `birthtime`)

If native xattrs are not supported or allowed by the filesystem, iTunesBeautify writes an AppleDouble `._<filename>` sidecar containing the extended attributes as a best-effort fallback.

## Limitations

- **Modern backups only** - Requires `Manifest.db`. Legacy `Manifest.mbdb` backups are not supported.
- **Encrypted backup support is best-effort** - Implements common iTunes backup encryption (keybag unlock, `Manifest.db` decryption, per-file key unwrap + AES-CBC decryption). Some backup/iOS variants may not be fully supported.
- **Metadata restoration is best-effort** - Filesystem and OS differences may prevent full restoration of timestamps, birthtime, or xattrs.
- **Symlink records** - Backup symlink records may be emitted as `.itunes-symlink.txt` placeholders when the original target cannot be represented portably.
- **Not a full backup restore** - This tool extracts files into a readable layout; it does not recreate a fully restorable Apple backup structure.

## Troubleshooting

- **`Backup is encrypted. Provide --password...`** - Pass `--password`, set `BACKUP_PASSWORD`, or enter the password when prompted.
- **`Manifest.db not found...`** - Verify `backup_dir` points to the backup folder containing `Manifest.db`.
- **Decryption errors** - Confirm the password is correct and the backup is a supported modern encrypted iTunes backup.
- **Missing xattrs** - This can be normal on filesystems that do not support xattrs; check for `._<filename>` AppleDouble sidecars.

## Development / quick check

Compile-check the script:

```bash
python3 -m py_compile iTunesBeautify.py
```

## Disclaimer

Use this tool only on backups you own or have permission to access. Decryption and metadata restoration are provided as-is and may not work for every backup format or device/iOS version.