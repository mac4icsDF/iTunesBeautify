#!/usr/bin/env python3
"""Extract iTunes/iPhone backups into a readable directory structure.

Features:
- Reads Manifest.db from modern iTunes backups (iOS 10+ layout).
- Recreates original paths as <output>/<domain>/<relativePath>.
- Restores original filenames.
- Optional decryption for encrypted backups (--password), using cryptography.
- Restores available metadata from Manifest.db (mtime/atime/birthtime/mode/flags).

Encrypted backup decryption is implemented for common modern backups (AES-256-CBC
file payloads, Keybag-unwrapped file keys, Manifest.db decryption). It is best-effort
and may not cover every iOS/backup variant.
"""

from __future__ import annotations

import argparse
import getpass
import os
import plistlib
import shutil
import sqlite3
import struct
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.backends import default_backend
except Exception:  # pragma: no cover - optional at runtime unless decrypting
    hashes = None
    Cipher = None
    algorithms = None
    modes = None
    PBKDF2HMAC = None
    default_backend = None


# Protection class metadata keys in backup keybag
WRAP_DEVICE = 1
WRAP_PASSPHRASE = 2
AES_BLOCK = 16
DEFAULT_MAX_DPIC_ITERATIONS = 1_000_000
DEFAULT_MAX_ITER_ITERATIONS = 1_000_000


class BackupError(RuntimeError):
    pass


@dataclass
class FileRecord:
    file_id: str
    domain: str
    relative_path: str
    flags: int
    file_plist: dict | None


def _require_crypto() -> None:
    if Cipher is None:
        raise BackupError(
            "Decryption requires the 'cryptography' package, but it could not be imported."
        )


def _load_plist_bytes(data: bytes):
    # Some blobs are NSKeyedArchive; plistlib still loads them as plist structures.
    return plistlib.loads(data)


def load_manifest_plist(backup_dir: Path) -> dict:
    path = backup_dir / "Manifest.plist"
    if not path.exists():
        return {}
    with path.open("rb") as f:
        return plistlib.load(f)


def is_encrypted(backup_dir: Path) -> bool:
    try:
        return bool(load_manifest_plist(backup_dir).get("IsEncrypted"))
    except Exception:
        return False


def find_backup_file(backup_dir: Path, file_id: str) -> Path | None:
    candidate = backup_dir / file_id[:2] / file_id
    if candidate.exists():
        return candidate
    candidate = backup_dir / file_id
    if candidate.exists():
        return candidate
    return None


def safe_join(base: Path, relative: str) -> Path:
    rel = relative.replace("\\", "/").lstrip("/")
    parts: list[str] = []
    for part in Path(rel).parts:
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    return base.joinpath(*parts) if parts else base


def remove_cbc_padding(data: bytes, blocksize: int = AES_BLOCK) -> bytes:
    if not data or len(data) % blocksize != 0:
        raise BackupError("Invalid CBC data length for padding removal.")
    pad = data[-1]
    if pad < 1 or pad > blocksize:
        raise BackupError("Invalid CBC padding.")
    if data[-pad:] != bytes([pad]) * pad:
        raise BackupError("Invalid CBC padding bytes.")
    return data[:-pad]


def aes_decrypt_cbc(data: bytes, key: bytes, iv: bytes | None = None) -> bytes:
    _require_crypto()
    iv = iv or (b"\x00" * AES_BLOCK)
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend()).decryptor()
    return decryptor.update(data) + decryptor.finalize()


def aes_decrypt_cbc_file(src: Path, dst: Path, key: bytes, iv: bytes | None = None) -> int:
    _require_crypto()
    iv = iv or (b"\x00" * AES_BLOCK)
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend()).decryptor()
    total = 0
    bufsize = 64 * 1024
    pending = b""
    with src.open("rb") as inf, dst.open("wb") as outf:
        while True:
            chunk = inf.read(bufsize)
            if not chunk:
                break
            pending += decryptor.update(chunk)
            # keep last block for padding removal
            keep = AES_BLOCK + (len(pending) % AES_BLOCK)
            if len(pending) > keep:
                to_write = pending[:-keep]
                outf.write(to_write)
                total += len(to_write)
                pending = pending[-keep:]
        pending += decryptor.finalize()
        plain = remove_cbc_padding(pending)
        outf.write(plain)
        total += len(plain)
    return total


def aes_unwrap(key: bytes, wrapped: bytes) -> bytes | None:
    """RFC3394 AES key unwrap. Returns None on IV mismatch."""
    _require_crypto()
    if len(wrapped) % 8 != 0 or len(wrapped) < 24:
        raise BackupError("Invalid wrapped key length.")
    n = len(wrapped) // 8 - 1
    r = [int.from_bytes(wrapped[i * 8:(i + 1) * 8], "big") for i in range(n + 1)]
    a = r[0]
    decrypt = Cipher(algorithms.AES(key), modes.ECB(), backend=default_backend()).decryptor()

    for j in range(5, -1, -1):
        for i in range(n, 0, -1):
            todec = ((a ^ (n * j + i)).to_bytes(8, "big") + r[i].to_bytes(8, "big"))
            b = decrypt.update(todec) + decrypt.finalize()
            a = int.from_bytes(b[:8], "big")
            r[i] = int.from_bytes(b[8:], "big")
            decrypt = Cipher(algorithms.AES(key), modes.ECB(), backend=default_backend()).decryptor()

    if a != 0xA6A6A6A6A6A6A6A6:
        return None
    return b"".join(x.to_bytes(8, "big") for x in r[1:])


def _loop_tlv(blob: bytes) -> Iterator[tuple[bytes, bytes]]:
    i = 0
    while i + 8 <= len(blob):
        tag = blob[i:i + 4]
        length = struct.unpack(">I", blob[i + 4:i + 8])[0]
        data = blob[i + 8:i + 8 + length]
        yield tag, data
        i += 8 + length


class BackupKeyBag:
    def __init__(self, data: bytes):
        self.attrs: dict[bytes, bytes | int] = {}
        self.class_keys: dict[int, dict[bytes, bytes | int]] = {}
        self._parse(data)
        self.unlocked = False

    def _parse(self, data: bytes) -> None:
        current: dict[bytes, bytes | int] | None = None
        for tag, value in _loop_tlv(data):
            if len(value) == 4:
                value = struct.unpack(">I", value)[0]
            if tag == b"UUID" and b"UUID" in self.attrs and current is None:
                # first UUID is bag UUID; subsequent UUIDs start class entries
                pass
            if tag == b"UUID":
                if current is not None and b"CLAS" in current:
                    self.class_keys[int(current[b"CLAS"])] = current
                current = {b"UUID": value}
            elif tag in (b"CLAS", b"WRAP", b"WPKY", b"KTYP", b"PBKY") and current is not None:
                current[tag] = value
                if tag == b"CLAS":
                    # keep class key accessible immediately
                    pass
            else:
                self.attrs[tag] = value
        if current is not None and b"CLAS" in current:
            self.class_keys[int(current[b"CLAS"])] = current

    @staticmethod
    def _validate_iterations(value: int | bytes, name: str, limit: int) -> int:
        if isinstance(value, bytes):
            value = int.from_bytes(value, "big")
        value = int(value)
        if value < 1 or value > limit:
            raise BackupError(f"Unreasonable {name} iteration count: {value}")
        return value

    def unlock_with_passphrase(self, passphrase: bytes) -> bool:
        _require_crypto()
        if b"DPSL" not in self.attrs or b"SALT" not in self.attrs:
            raise BackupError("Keybag missing DPSL/SALT attributes.")
        dpic = self._validate_iterations(self.attrs.get(b"DPIC", 0), "DPIC", DEFAULT_MAX_DPIC_ITERATIONS)
        iters = self._validate_iterations(self.attrs.get(b"ITER", 0), "ITER", DEFAULT_MAX_ITER_ITERATIONS)

        kdf1 = PBKDF2HMAC(hashes.SHA256(), 32, bytes(self.attrs[b"DPSL"]), dpic, backend=default_backend())
        passphrase_round1 = kdf1.derive(passphrase)
        kdf2 = PBKDF2HMAC(hashes.SHA1(), 32, bytes(self.attrs[b"SALT"]), iters, backend=default_backend())
        passphrase_key = kdf2.derive(passphrase_round1)

        unlocked_any = False
        for cls, ck in self.class_keys.items():
            wpky = ck.get(b"WPKY")
            wrap = int(ck.get(b"WRAP", 0))
            if not isinstance(wpky, (bytes, bytearray)):
                continue
            if wrap & WRAP_PASSPHRASE:
                key = aes_unwrap(passphrase_key, bytes(wpky))
                if key is not None:
                    ck[b"KEY"] = key
                    unlocked_any = True
        self.unlocked = unlocked_any
        return self.unlocked

    def unwrap_key_for_class(self, protection_class: int, persistent_key: bytes) -> bytes:
        ck = self.class_keys.get(int(protection_class))
        if not ck or b"KEY" not in ck:
            raise BackupError(f"Keybag class {protection_class} is not unlocked/available.")
        if len(persistent_key) != 0x28:
            # Some implementations prefix class; caller should pass persistent key bytes.
            raise BackupError(f"Invalid persistent key length: {len(persistent_key)}")
        plain = aes_unwrap(bytes(ck[b"KEY"]), persistent_key)
        if plain is None:
            raise BackupError(f"Failed to unwrap key for class {protection_class}.")
        return plain


def parse_file_record_plist(file_blob: bytes | None) -> dict | None:
    if not file_blob:
        return None
    try:
        obj = _load_plist_bytes(file_blob)
        if isinstance(obj, dict):
            return obj
        # NSKeyedArchive top-level can be dict-like through plistlib; if not, wrap.
        return {"_raw": obj}
    except Exception:
        return None


def get_file_plist_metadata(file_plist: dict | None) -> dict:
    meta = {
        "size": None,
        "mode": None,
        "mtime": None,
        "atime": None,
        "birthtime": None,
        "inode": None,
        "flags": None,
        "protection_class": None,
        "encryption_key": None,
    }
    if not file_plist:
        return meta

    objects = file_plist.get("$objects")
    top = file_plist.get("$top")
    root_obj = None
    if isinstance(objects, list) and isinstance(top, dict) and "root" in top:
        root = top.get("root")
        if isinstance(root, plistlib.UID) and root.data < len(objects):
            root_obj = objects[root.data]
    if root_obj is None and isinstance(file_plist, dict):
        root_obj = file_plist

    def deref(val):
        if isinstance(val, plistlib.UID) and isinstance(objects, list) and val.data < len(objects):
            return objects[val.data]
        return val

    if isinstance(root_obj, dict):
        for k in ("Size", "Mode", "LastModified", "LastStatusChange", "Birth", "InodeNumber", "Flags", "ProtectionClass"):
            if k in root_obj:
                meta_key = {
                    "Size": "size",
                    "Mode": "mode",
                    "LastModified": "mtime",
                    "LastStatusChange": "atime",
                    "Birth": "birthtime",
                    "InodeNumber": "inode",
                    "Flags": "flags",
                    "ProtectionClass": "protection_class",
                }[k]
                meta[meta_key] = deref(root_obj[k])
        # Encryption key can appear as 'EncryptionKey' -> UID -> dict with NS.data
        enc = root_obj.get("EncryptionKey")
        enc = deref(enc)
        if isinstance(enc, dict):
            # NSKeyedArchive NSData wrapper
            data = enc.get("NS.data") or enc.get("NS.mutabledata")
            if isinstance(data, plistlib.UID):
                data = deref(data)
            if isinstance(data, (bytes, bytearray)):
                meta["encryption_key"] = bytes(data)
        elif isinstance(enc, (bytes, bytearray)):
            meta["encryption_key"] = bytes(enc)

    # Normalize numeric types
    for k in ("size", "mode", "mtime", "atime", "birthtime", "inode", "flags", "protection_class"):
        v = meta[k]
        if isinstance(v, (int, float)):
            meta[k] = int(v)
        elif v is None:
            pass
        else:
            # sometimes NSNumber-like wrappers survive oddly; ignore if not int
            try:
                meta[k] = int(v)
            except Exception:
                meta[k] = None
    return meta


class BackupDecryptor:
    def __init__(self, backup_dir: Path, password: str | None):
        self.backup_dir = backup_dir
        self.password = password
        self.manifest_plist = load_manifest_plist(backup_dir)
        self.keybag: BackupKeyBag | None = None
        self._manifest_db_path: Path | None = None
        self._tmpdir: tempfile.TemporaryDirectory | None = None

    @property
    def encrypted(self) -> bool:
        return bool(self.manifest_plist.get("IsEncrypted"))

    def unlock(self) -> None:
        if not self.encrypted:
            return
        if not self.password:
            raise BackupError(
                "Backup is encrypted. Provide --password (or BACKUP_PASSWORD env var)."
            )
        kb_data = self.manifest_plist.get("BackupKeyBag")
        if not isinstance(kb_data, (bytes, bytearray)):
            raise BackupError("Manifest.plist missing BackupKeyBag.")
        self.keybag = BackupKeyBag(bytes(kb_data))
        if not self.keybag.unlock_with_passphrase(self.password.encode("utf-8")):
            raise BackupError("Failed to unlock keybag. Wrong password?")

    def get_manifest_db_path(self) -> Path:
        if self._manifest_db_path and self._manifest_db_path.exists():
            return self._manifest_db_path

        manifest_db = self.backup_dir / "Manifest.db"
        if not manifest_db.exists():
            raise FileNotFoundError(f"Manifest.db not found in {self.backup_dir}")

        if not self.encrypted:
            self._manifest_db_path = manifest_db
            return manifest_db

        if not self.password:
            raise BackupError("Backup is encrypted. Provide --password (or BACKUP_PASSWORD env var).")
        self.unlock()
        assert self.keybag is not None
        manifest_key = self.manifest_plist.get("ManifestKey")
        if not isinstance(manifest_key, (bytes, bytearray)) or len(manifest_key) < 44:
            raise BackupError("Manifest.plist missing/invalid ManifestKey.")
        manifest_key = bytes(manifest_key)
        key_class = struct.unpack("<I", manifest_key[:4])[0]
        wrapped = manifest_key[4:]
        key = self.keybag.unwrap_key_for_class(key_class, wrapped)

        self._tmpdir = tempfile.TemporaryDirectory(prefix="itunesbeautify-")
        out = Path(self._tmpdir.name) / "Manifest.db"
        # Manifest.db is AES-CBC encrypted; decrypt and strip padding.
        aes_decrypt_cbc_file(manifest_db, out, key)
        # sanity check sqlite header
        with out.open("rb") as f:
            hdr = f.read(16)
        if not hdr.startswith(b"SQLite format 3\0"):
            raise BackupError("Decrypted Manifest.db header is invalid; decryption failed.")
        self._manifest_db_path = out
        return out

    def decrypt_file(self, src: Path, dst: Path, meta: dict) -> bool:
        """Decrypt file to dst. Returns True if decrypted, False if copied plaintext."""
        enc_key = meta.get("encryption_key")
        protection_class = meta.get("protection_class")
        if not self.encrypted or not enc_key:
            shutil.copy2(src, dst)
            return False
        self.unlock()
        assert self.keybag is not None
        enc_key = bytes(enc_key)
        # persistent key is usually 4-byte class + 0x28 wrapped key
        if len(enc_key) == 40:
            if protection_class is None:
                raise BackupError("Encrypted file key missing protection class.")
            persistent = enc_key
            cls = int(protection_class)
        elif len(enc_key) == 44:
            cls = struct.unpack("<I", enc_key[:4])[0]
            persistent = enc_key[4:]
        else:
            raise BackupError(f"Unexpected encrypted file key length: {len(enc_key)}")

        file_key = self.keybag.unwrap_key_for_class(cls, persistent)
        try:
            aes_decrypt_cbc_file(src, dst, file_key)
        except Exception as e:
            # Fall back to raw copy? No - better surface error for encrypted backups.
            raise BackupError(f"Failed to decrypt file {src.name}: {e}") from e
        return True

    def cleanup(self) -> None:
        if self._tmpdir is not None:
            self._tmpdir.cleanup()
            self._tmpdir = None


def apply_metadata(path: Path, meta: dict) -> list[str]:
    warnings: list[str] = []
    if not path.exists():
        return warnings

    mode = meta.get("mode")
    if isinstance(mode, int) and mode > 0:
        # Manifest stores unix mode; mask to permission/special bits.
        perm = mode & 0o7777
        try:
            os.chmod(path, perm)
        except Exception as e:
            warnings.append(f"chmod failed: {e}")

    mtime = meta.get("mtime")
    atime = meta.get("atime")
    birthtime = meta.get("birthtime")
    # os.utime takes (atime, mtime); ns variants not widely portable.
    if isinstance(mtime, int) or isinstance(atime, int):
        a = float(atime if isinstance(atime, int) else mtime)
        m = float(mtime if isinstance(mtime, int) else atime)
        try:
            os.utime(path, (a, m))
        except Exception as e:
            warnings.append(f"utime failed: {e}")

    # Birthtime setting is platform-specific and often unsupported; best effort on macOS.
    if isinstance(birthtime, int):
        try:
            if hasattr(os, "setattrlist"):  # unlikely on Linux; placeholder guard
                pass
        except Exception:
            pass
        # No portable API; record as xattr-like metadata is not appropriate. Ignore silently.

    # Try to set extended attributes with useful backup metadata where supported.
    xattrs = build_xattrs(meta)
    if xattrs:
        set_xattrs_with_fallback(path, xattrs)

    return warnings


def build_xattrs(meta: dict) -> dict[str, bytes]:
    xattrs: dict[str, bytes] = {}
    for k in ("inode", "flags", "protection_class", "size"):
        v = meta.get(k)
        if isinstance(v, int):
            xattrs[f"user.itunesbackup.{k}"] = str(v).encode()
    for k in ("mtime", "atime", "birthtime"):
        v = meta.get(k)
        if isinstance(v, int):
            xattrs[f"user.itunesbackup.{k}"] = str(v).encode()
    return xattrs


def _appledouble_appledouble_file(path: Path) -> Path:
    # AppleDouble sidecar for "file.txt" is "._file.txt" in the same directory.
    return path.with_name("._" + path.name)


def _build_appledouble_ea_blob(xattrs: dict[str, bytes]) -> bytes:
    """Build macOS-style ATTR extended attribute blob for AppleDouble entry."""
    # Header: magic, debug_tag, total_size, data_start, data_length,
    # reserved[3], flags, num_attrs
    # Each attr header: offset, length, flags, namelen(1), reserved(3), name + NUL
    items = []
    for name, value in xattrs.items():
        name_b = name.encode("utf-8")
        if len(name_b) > 255:
            continue
        items.append((name_b, bytes(value)))
    num = len(items)

    header_size = 36
    entry_hdr_size = 12  # offset,len,flags
    # macOS ATTR attr header: offset(4), length(4), flags(2), namelen(1), padding(1)=12 bytes? 
    # Common layout: uint32 offset; uint32 length; uint16 flags; uint8 namelen; uint8 reserved; char name[]; NUL
    # We'll use this common layout.
    attr_hdrs = b""
    data = b""
    # First pass compute offsets
    hdrs_len = 0
    for name_b, _ in items:
        hdrs_len += 12 + len(name_b) + 1
    data_start = header_size + hdrs_len
    cursor = data_start
    for name_b, val in items:
        data_off = cursor
        attr_hdrs += struct.pack(">IIHBB", data_off, len(val), 0, len(name_b), 0)
        attr_hdrs += name_b + b"\x00"
        data += val
        pad = (-len(val)) % 4
        if pad:
            data += b"\x00" * pad
        cursor += len(val) + pad
    total = data_start + len(data)
    hdr = struct.pack(">IIIIIIIHH", 0x41545452, 0, total, data_start, len(data), 0, 0, 0, num)
    return hdr + attr_hdrs + data


def write_appledouble_xattrs(path: Path, xattrs: dict[str, bytes]) -> bool:
    """Write xattrs as AppleDouble (._) sidecar. Returns True on success.

    Best-effort AppleDouble v2 file with FinderInfo (entry 9) and extended
    attributes (entry 4, ATTR blob) so metadata is not lost on filesystems
    without native xattr support.
    """
    if not xattrs:
        return False

    finder_info = b"\x00" * 32
    ea_blob = _build_appledouble_ea_blob(xattrs)

    num_entries = 2
    header_len = 26 + num_entries * 12
    finder_off = header_len
    ea_off = finder_off + len(finder_info)
    file_header = struct.pack(">I", 0x00051607)  # AppleDouble magic
    file_header += struct.pack(">I", 0x00020000)  # version 2
    file_header += b"\x00" * 16
    file_header += struct.pack(">H", num_entries)
    file_header += struct.pack(">III", 9, finder_off, len(finder_info))  # FinderInfo
    file_header += struct.pack(">III", 4, ea_off, len(ea_blob))         # Extended attributes
    content = file_header + finder_info + ea_blob

    sidecar = _appledouble_appledouble_file(path)
    try:
        sidecar.write_bytes(content)
        return True
    except Exception:
        return False


def set_xattrs_with_fallback(path: Path, xattrs: dict[str, bytes]) -> None:
    # Try native xattrs first.
    any_ok = False
    any_fail = False
    for name, value in xattrs.items():
        try:
            os.setxattr(path, name, value, follow_symlinks=False)
            any_ok = True
        except Exception:
            any_fail = True
    # If filesystem didn't accept xattrs, write AppleDouble sidecar as fallback.
    if any_fail and not any_ok:
        write_appledouble_xattrs(path, xattrs)


def iter_file_records(conn: sqlite3.Connection) -> Iterator[FileRecord]:
    cur = conn.cursor()
    cur.execute(
        "SELECT fileID, domain, relativePath, flags, file FROM Files ORDER BY domain, relativePath"
    )
    for file_id, domain, relative_path, flags, file_blob in cur.fetchall():
        fp = parse_file_record_plist(file_blob)
        yield FileRecord(
            file_id=file_id or "",
            domain=domain or "",
            relative_path=relative_path or "",
            flags=int(flags) if flags is not None else 0,
            file_plist=fp,
        )


def extract_backup(
    backup_dir: Path,
    output_dir: Path,
    *,
    mode: str = "copy",
    include_domains: set[str] | None = None,
    exclude_domains: set[str] | None = None,
    overwrite: bool = False,
    password: str | None = None,
    restore_metadata: bool = True,
) -> dict[str, int]:
    stats = {
        "files": 0,
        "dirs": 0,
        "symlinks": 0,
        "missing": 0,
        "skipped": 0,
        "errors": 0,
        "decrypted": 0,
        "metadata_warnings": 0,
    }

    decryptor = BackupDecryptor(backup_dir, password)
    try:
        if decryptor.encrypted and not password:
            raise BackupError(
                "Backup is encrypted. Provide --password or set BACKUP_PASSWORD."
            )

        manifest_db = decryptor.get_manifest_db_path()
        output_dir.mkdir(parents=True, exist_ok=True)

        db_uri = f"file:{manifest_db.as_posix()}?mode=ro"
        conn = sqlite3.connect(db_uri, uri=True)
        conn.row_factory = sqlite3.Row
        try:
            records = list(iter_file_records(conn))
        finally:
            conn.close()

        # Create directories first so metadata can be applied after files.
        dirs: list[tuple[Path, dict]] = []
        files: list[tuple[FileRecord, Path, dict]] = []

        for rec in records:
            if include_domains and rec.domain not in include_domains:
                stats["skipped"] += 1
                continue
            if exclude_domains and rec.domain in exclude_domains:
                stats["skipped"] += 1
                continue

            target_base = safe_join(output_dir, rec.domain) if rec.domain else output_dir
            target_path = safe_join(target_base, rec.relative_path) if rec.relative_path else target_base
            meta = get_file_plist_metadata(rec.file_plist)

            is_dir = rec.flags == 2 or (not rec.relative_path and rec.flags != 1)
            is_symlink = rec.flags == 4
            if is_dir:
                dirs.append((target_path, meta))
                continue
            if is_symlink:
                # Symlink target is not always in Manifest.db payloads in a portable form.
                # Best effort: record as placeholder if target unknown.
                if not dry_run:
                    target_path.parent.mkdir(parents=True, exist_ok=True)
                    target_info = target_path.with_name(target_path.name + ".itunes-symlink.txt")
                    with target_info.open("w", encoding="utf-8") as f:
                        f.write(f"Symlink record from backup\nDomain: {rec.domain}\nPath: {rec.relative_path}\n")
                        f.write(f"Metadata: {meta}\n")
                stats["symlinks"] += 1
                continue
            files.append((rec, target_path, meta))

        for path, meta in dirs:
            try:
                path.mkdir(parents=True, exist_ok=True)
                stats["dirs"] += 1
            except Exception as e:
                print(f"ERROR: mkdir {path}: {e}", file=sys.stderr)
                stats["errors"] += 1

            for rec, target_path, meta in files:
                if not rec.file_id:
                    stats["skipped"] += 1
                    continue
                src = find_backup_file(backup_dir, rec.file_id)
                if src is None:
                    print(f"MISSING: {rec.domain}:{rec.relative_path} ({rec.file_id})", file=sys.stderr)
                    stats["missing"] += 1
                    continue
                if target_path.exists() and not overwrite:
                    stats["skipped"] += 1
                    continue
                if dry_run:
                    stats["files"] += 1
                    continue

                try:
                    target_path.parent.mkdir(parents=True, exist_ok=True)
                    if target_path.exists() and overwrite:
                        if target_path.is_dir():
                            shutil.rmtree(target_path)
                        else:
                            target_path.unlink()

                    was_decrypted = False
                    if mode == "copy":
                        was_decrypted = decryptor.decrypt_file(src, target_path, meta)
                    elif mode in ("hardlink", "symlink"):
                        if decryptor.encrypted and meta.get("encryption_key"):
                            # cannot hardlink/symlink encrypted source; must decrypt to output
                            was_decrypted = decryptor.decrypt_file(src, target_path, meta)
                        elif mode == "hardlink":
                            os.link(src, target_path)
                        else:
                            os.symlink(src.resolve(), target_path)
                    else:
                        raise ValueError(f"Unknown mode: {mode}")

                    if was_decrypted:
                        stats["decrypted"] += 1

                    if restore_metadata:
                        mw = apply_metadata(target_path, meta)
                        stats["metadata_warnings"] += len(mw)
                        for w in mw:
                            print(f"META: {rec.domain}:{rec.relative_path}: {w}", file=sys.stderr)

                    stats["files"] += 1
                except Exception as e:
                    print(f"ERROR: {rec.domain}:{rec.relative_path} ({rec.file_id}): {e}", file=sys.stderr)
                    stats["errors"] += 1

    
        # Apply directory metadata after contents are written.
            if restore_metadata and not dry_run:
                for path, meta in sorted(dirs, key=lambda p: len(p[0].parts), reverse=True):
                    mw = apply_metadata(path, meta, dry_run=dry_run)
                    stats["metadata_warnings"] += len(mw)

            return stats
    finally:
        decryptor.cleanup()


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Convert an iTunes backup into readable files with original paths/names."
    )
    parser.add_argument("backup_dir", help="Path to the iTunes backup directory (contains Manifest.db).")
    parser.add_argument("output_dir", help="Directory where extracted files will be written.")
    parser.add_argument("--mode", choices=["copy", "hardlink", "symlink"], default="copy",
                        help="How to place files in output (default: copy). Encrypted files are decrypted to output when needed.")
    parser.add_argument("--password", default=None,
                        help="Backup password for encrypted backups. If omitted, BACKUP_PASSWORD env var is used; if still missing you will be prompted when needed.")
    parser.add_argument("--domain", action="append", dest="domains", default=None,
                        help="Only extract this domain. Can be passed multiple times.")
    parser.add_argument("--exclude-domain", action="append", dest="exclude_domains", default=None,
                        help="Exclude this domain. Can be passed multiple times.")
    parser.add_argument("--overwrite", action="store_true", help="Overwrite existing files in the output directory.")
    parser.add_argument("--no-metadata", action="store_true", help="Do not restore file/directory metadata from Manifest.db.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv or sys.argv[1:])
    backup_dir = Path(args.backup_dir).expanduser().resolve()
    output_dir = Path(args.output_dir).expanduser().resolve()

    if not backup_dir.is_dir():
        print(f"Error: backup directory not found: {backup_dir}", file=sys.stderr)
        return 2
    if backup_dir == output_dir:
        print("Error: output_dir must be different from backup_dir", file=sys.stderr)
        return 2

    password = args.password or os.environ.get("BACKUP_PASSWORD")
    if is_encrypted(backup_dir) and not password:
        try:
            password = getpass.getpass("Backup password: ")
        except Exception:
            password = None

    include = set(args.domains) if args.domains else None
    exclude = set(args.exclude_domains) if args.exclude_domains else None

    try:
        stats = extract_backup(
            backup_dir,
            output_dir,
            mode=args.mode,
            include_domains=include,
            exclude_domains=exclude,
            overwrite=args.overwrite,
            password=password,
            restore_metadata=not args.no_metadata,
        )
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(
        f"Extracted: {stats['files']} files, {stats['dirs']} directories, {stats['symlinks']} symlinks, "
        f"{stats['decrypted']} decrypted, {stats['missing']} missing, {stats['skipped']} skipped, "
        f"{stats['errors']} errors, {stats['metadata_warnings']} metadata warnings."
    )
    return 0 if stats["errors"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
