from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
from getpass import getpass
import json
import os
from pathlib import Path
import re
import shutil
import sys
from typing import Any, Callable

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

DEFAULT_VAULT_PATH = Path.home() / ".envvault" / "vault.enc.json"
VAULT_PATH = DEFAULT_VAULT_PATH
STORE_PATH = DEFAULT_VAULT_PATH
PBKDF2_ITERATIONS = 390_000


def _resolve_vault_path(vault_path: Path | str | None = None) -> Path:
    if vault_path is not None:
        return Path(vault_path)
    return Path(STORE_PATH)


def generate_salt(length: int = 16) -> bytes:
    return os.urandom(length)


def derive_fernet(passphrase: str, salt: bytes) -> Fernet:
    if not passphrase:
        raise ValueError("Passphrase cannot be empty.")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    key = base64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))
    return Fernet(key)


def _normalize_entries(raw_entries: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(raw_entries, dict):
        return {}
    normalized: dict[str, dict[str, Any]] = {}
    for key, item in raw_entries.items():
        k = str(key)
        if isinstance(item, dict):
            val = item.get("value", "")
            raw_tags = item.get("tags", [])
            tags = (
                [str(t).strip() for t in raw_tags if str(t).strip()]
                if isinstance(raw_tags, (list, tuple, set))
                else []
            )
            normalized[k] = {"value": "" if val is None else str(val), "tags": tags}
        else:
            normalized[k] = {"value": "" if item is None else str(item), "tags": []}
    return normalized


def _resolve_passphrase(passphrase: str | None) -> str:
    phrase = passphrase if passphrase is not None else os.environ.get("ENVVAULT_PASS", "")
    if not phrase:
        raise ValueError("Master passphrase required (pass argument or set ENVVAULT_PASS).")
    return phrase


def atomic_write_json(vault_path: Path | str | None, data: dict[str, Any]) -> None:
    target = _resolve_vault_path(vault_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.with_name(f"{target.name}.tmp")
    tmp_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(tmp_path, target)


def backup_vault(
    vault_path: Path | str | None = None,
    backup_dir: Path | str | None = None,
) -> Path:
    source = _resolve_vault_path(vault_path)
    if not source.exists():
        raise FileNotFoundError(f"Vault not found: {source}")
    dest_dir = Path(backup_dir) if backup_dir else (source.parent / "backups")
    dest_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = dest_dir / f"{source.stem}.{stamp}.bak.json"
    shutil.copy2(source, dest)
    return dest


def _build_envelope(
    entries: dict[str, dict[str, Any]],
    passphrase: str,
    salt: bytes,
) -> dict[str, Any]:
    fernet = derive_fernet(passphrase, salt)
    plaintext = json.dumps({"entries": entries}).encode("utf-8")
    token = fernet.encrypt(plaintext).decode("utf-8")
    return {
        "version": 1,
        "kdf": "pbkdf2-hmac-sha256",
        "iterations": PBKDF2_ITERATIONS,
        "salt": base64.b64encode(salt).decode("ascii"),
        "ciphertext": token,
    }


def load_vault(
    vault_path: Path | str | None = None,
    passphrase: str | None = None,
) -> dict[str, Any]:
    target = _resolve_vault_path(vault_path)
    if not target.exists():
        return {"entries": {}}

    phrase = _resolve_passphrase(passphrase)
    raw = json.loads(target.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Invalid vault envelope format.")

    salt_b64 = raw.get("salt")
    ciphertext = raw.get("ciphertext")
    if not isinstance(salt_b64, str) or not isinstance(ciphertext, str):
        raise ValueError("Vault envelope missing salt or ciphertext.")

    salt = base64.b64decode(salt_b64.encode("ascii"))
    fernet = derive_fernet(phrase, salt)
    try:
        decrypted = fernet.decrypt(ciphertext.encode("utf-8"))
    except InvalidToken as exc:
        raise ValueError("Invalid passphrase or corrupted vault data.") from exc

    payload = json.loads(decrypted.decode("utf-8"))
    entries = _normalize_entries(payload.get("entries", payload)) if isinstance(payload, dict) else {}
    return {"entries": entries}


def save_vault(
    vault_path: Path | str | None,
    passphrase: str,
    payload_or_salt: dict[str, Any] | bytes | None = None,
) -> None:
    target = _resolve_vault_path(vault_path)
    phrase = _resolve_passphrase(passphrase)

    if isinstance(payload_or_salt, (bytes, bytearray)):
        salt = bytes(payload_or_salt)
        existing_entries: dict[str, dict[str, Any]] = {}
        if target.exists():
            existing_entries = load_vault(target, phrase).get("entries", {})
        atomic_write_json(target, _build_envelope(existing_entries, phrase, salt))
        return

    if isinstance(payload_or_salt, dict):
        entries = _normalize_entries(payload_or_salt.get("entries", payload_or_salt))
    else:
        entries = {}

    atomic_write_json(target, _build_envelope(entries, phrase, generate_salt()))


def save_entries(
    entries: dict[str, Any],
    vault_path: Path | str | None = None,
    passphrase: str | None = None,
) -> None:
    phrase = _resolve_passphrase(passphrase)
    save_vault(vault_path, phrase, {"entries": _normalize_entries(entries)})


def rotate_passphrase(
    vault_path: Path | str | None,
    old_passphrase: str,
    new_passphrase: str,
    load_entries_fn: Callable[[Path, str], dict[str, Any]] | None = None,
    backup_dir: Path | str | None = None,
) -> Path:
    target = _resolve_vault_path(vault_path)
    if not target.exists():
        raise FileNotFoundError(f"Vault not found: {target}")
    if not new_passphrase:
        raise ValueError("New passphrase cannot be empty.")

    backup_path = backup_vault(target, backup_dir=backup_dir)
    entries = (
        _normalize_entries(load_entries_fn(target, old_passphrase))
        if load_entries_fn is not None
        else load_vault(target, old_passphrase).get("entries", {})
    )
    atomic_write_json(target, _build_envelope(entries, new_passphrase, generate_salt()))
    return backup_path


def _prompt_passphrase(explicit: str | None, env_var: str, prompt_text: str, confirm: bool = False) -> str:
    if explicit:
        return explicit
    env_val = os.environ.get(env_var)
    if env_val:
        return env_val
    phrase = getpass(prompt_text)
    if confirm:
        second = getpass(f"Confirm {prompt_text.lower()}")
        if phrase != second:
            raise ValueError("Passphrases do not match.")
    return phrase


def _parse_tags(raw_tags: str | None, default: list[str] | None = None) -> list[str]:
    if raw_tags is None:
        return list(default or [])
    return [t.strip() for t in raw_tags.split(",") if t.strip()]


def _parse_env_text(content: str, tags: list[str]) -> dict[str, dict[str, Any]]:
    parsed: dict[str, dict[str, Any]] = {}
    for line in content.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        parsed[key] = {"value": val, "tags": list(tags)}
    return parsed


def _format_env_text(entries: dict[str, dict[str, Any]], tag_filter: str | None = None) -> tuple[str, int]:
    lines: list[str] = []
    for key in sorted(entries.keys()):
        item = entries[key]
        tags = item.get("tags", [])
        if tag_filter and tag_filter != "All" and tag_filter not in tags:
            continue
        val = str(item.get("value", ""))
        if re.fullmatch(r"[A-Za-z0-9_./:-]+", val):
            lines.append(f"{key}={val}")
        else:
            escaped = val.replace("\\", "\\\\").replace('"', '\\"')
            lines.append(f'{key}="{escaped}"')
    return ("\n".join(lines) + ("\n" if lines else "")), len(lines)


def _add_common_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument("--vault", default=None)
    p.add_argument("-p", "--passphrase", default=None)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="envvault",
        description="Encrypted local .env and secrets manager",
        conflict_handler="resolve",
    )
    _add_common_flags(parser)

    sub = parser.add_subparsers(dest="command", required=True)

    for cmd in ("set", "add"):
        p = sub.add_parser(cmd, conflict_handler="resolve")
        _add_common_flags(p)
        p.add_argument("key")
        p.add_argument("value")
        p.add_argument("--tags", default="")

    p_get = sub.add_parser("get", conflict_handler="resolve")
    _add_common_flags(p_get)
    p_get.add_argument("key")

    p_del = sub.add_parser("delete", conflict_handler="resolve")
    _add_common_flags(p_del)
    p_del.add_argument("key")

    p_list = sub.add_parser("list", conflict_handler="resolve")
    _add_common_flags(p_list)
    p_list.add_argument("--tag", default=None)

    p_search = sub.add_parser("search", conflict_handler="resolve")
    _add_common_flags(p_search)
    p_search.add_argument("query")

    for cmd in ("import-env", "import"):
        p = sub.add_parser(cmd, conflict_handler="resolve")
        _add_common_flags(p)
        p.add_argument("file")
        p.add_argument("--tags", default="imported")

    for cmd in ("export-env", "export"):
        p = sub.add_parser(cmd, conflict_handler="resolve")
        _add_common_flags(p)
        p.add_argument("output", nargs="?", default=None)
        p.add_argument("--output", dest="output_opt", default=None)
        p.add_argument("--tag", default=None)

    p_bak = sub.add_parser("backup", conflict_handler="resolve")
    _add_common_flags(p_bak)
    p_bak.add_argument("--backup-dir", default=None)

    p_rot = sub.add_parser("rotate", conflict_handler="resolve")
    _add_common_flags(p_rot)
    p_rot.add_argument("--backup-dir", default=None)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        raise SystemExit(code) from exc

    vault_path = _resolve_vault_path(args.vault)

    try:
        if args.command == "backup":
            dest = backup_vault(vault_path, backup_dir=args.backup_dir)
            print(f"Backup created: {dest}")
            sys.stdout.flush()
            return 0

        if args.command == "rotate":
            old_pass = _prompt_passphrase(args.passphrase, "ENVVAULT_OLD_PASS", "Current passphrase: ")
            new_pass = _prompt_passphrase(None, "ENVVAULT_NEW_PASS", "New passphrase: ", confirm=True)
            bak = rotate_passphrase(vault_path, old_pass, new_pass, backup_dir=args.backup_dir)
            print(f"Passphrase rotated. Backup saved at: {bak}")
            sys.stdout.flush()
            return 0

        phrase = _prompt_passphrase(args.passphrase, "ENVVAULT_PASS", "Master passphrase: ")
        vault_existed = vault_path.exists()
        entries = load_vault(vault_path, phrase).get("entries", {})

        if args.command in ("set", "add"):
            entries[args.key] = {"value": args.value, "tags": _parse_tags(args.tags)}
            save_vault(vault_path, phrase, {"entries": entries})
            print(f"Encrypted & saved '{args.key}'")
        elif args.command == "get":
            if args.key not in entries:
                print(f"Key not found: {args.key}", file=sys.stderr)
                raise SystemExit(1)
            print(entries[args.key]["value"])
        elif args.command == "delete":
            if args.key not in entries:
                print(f"Key not found: {args.key}", file=sys.stderr)
                raise SystemExit(1)
            del entries[args.key]
            save_vault(vault_path, phrase, {"entries": entries})
            print(f"Deleted '{args.key}'")
        elif args.command == "list":
            for key in sorted(entries.keys()):
                tags = entries[key].get("tags", [])
                if args.tag and args.tag not in tags:
                    continue
                print(f"{key}\t[{', '.join(tags)}]")
        elif args.command == "search":
            q = args.query.lower()
            for key in sorted(entries.keys()):
                tags = entries[key].get("tags", [])
                if q in key.lower() or any(q in t.lower() for t in tags):
                    print(f"{key}\t[{', '.join(tags)}]")
        elif args.command in ("import-env", "import"):
            content = Path(args.file).read_text(encoding="utf-8")
            imported = _parse_env_text(content, _parse_tags(args.tags, ["imported"]))
            if vault_existed and not entries and not imported:
                raise ValueError("Invalid passphrase or corrupted vault data.")
            entries.update(imported)
            save_vault(vault_path, phrase, {"entries": entries})
            print(f"Imported {len(imported)} entries")
        elif args.command in ("export-env", "export"):
            rendered, count = _format_env_text(entries, tag_filter=args.tag)
            out_path = args.output or args.output_opt
            if out_path:
                Path(out_path).write_text(rendered, encoding="utf-8")
            else:
                print(rendered, end="")
            print(f"Exported {count} entries")
        sys.stdout.flush()
        return 0
    except SystemExit:
        raise
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.stderr.flush()
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()
