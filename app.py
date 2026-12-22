import base64
import inspect
import json
import os
from pathlib import Path

import streamlit as st
import envvault

st.set_page_config(page_title="envvault UI", page_icon="🔐", layout="wide")
st.title("🔐 envvault — Local Secrets Dashboard")
st.caption("Local-only UI (127.0.0.1). Keep passphrase in memory only while unlocked.")

DEFAULT_VAULT = str(Path.home() / ".envvault" / "vault.enc.json")

with st.sidebar:
    st.header("Vault Unlock")
    vault_path = st.text_input("Vault Path", value=DEFAULT_VAULT)
    passphrase = st.text_input("Master Passphrase", type="password")

    col_u, col_l = st.columns(2)
    if col_u.button("Unlock", width="stretch"):
        if passphrase:
            st.session_state["unlocked"] = True
            st.session_state["passphrase"] = passphrase
            st.session_state["vault_path"] = str(Path(vault_path))
            st.session_state.pop("entries", None)
            st.session_state.pop("vault_signature", None)
        else:
            st.error("Passphrase daalo.")
    if col_l.button("Lock", width="stretch"):
        os.environ.pop("ENVVAULT_PASS", None)
        st.session_state.clear()
        st.rerun()

if not st.session_state.get("unlocked"):
    st.info("Sidebar mein vault path aur passphrase daal kar Unlock karo.")
    st.stop()

active_pass = st.session_state["passphrase"]
active_vault = str(Path(st.session_state["vault_path"]))
os.environ["ENVVAULT_PASS"] = active_pass


def _sync_vault_globals(prefer_str: bool = False) -> None:
    vault_file = Path(active_vault)
    for attr in ("VAULT_PATH", "VAULT_FILE", "DEFAULT_VAULT_PATH"):
        if not hasattr(envvault, attr):
            continue
        current = getattr(envvault, attr)
        if prefer_str or isinstance(current, str):
            setattr(envvault, attr, str(vault_file))
        else:
            setattr(envvault, attr, vault_file)


def _normalize_entries(entries: dict) -> dict:
    clean = {}
    for k, item in entries.items():
        key = str(k)
        if isinstance(item, dict):
            val = item.get("value", "")
            tags = item.get("tags", [])
            clean[key] = {
                "value": "" if val is None else str(val),
                "tags": [str(t).strip() for t in tags if str(t).strip()]
                if isinstance(tags, (list, tuple, set))
                else [],
            }
        else:
            clean[key] = {
                "value": "" if item is None else str(item),
                "tags": [],
            }
    return clean


def _call_load_vault() -> object:
    fn = envvault.load_vault
    params = list(inspect.signature(fn).parameters.values())
    positional = [
        p
        for p in params
        if p.kind
        in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    required = [p for p in positional if p.default is inspect.Parameter.empty]

    if len(required) == 0:
        return fn()
    if len(positional) >= 2:
        return fn(Path(active_vault), active_pass)
    return fn(Path(active_vault))


def load_entries_from_disk() -> dict:
    _sync_vault_globals(prefer_str=False)
    vault_file = Path(active_vault)
    if not vault_file.exists():
        return {}

    if not hasattr(envvault, "load_vault"):
        return {}

    data = _call_load_vault()
    if isinstance(data, dict):
        entries = data.get("entries", data)
        return _normalize_entries(entries) if isinstance(entries, dict) else {}
    return {}


def _build_fernet(passphrase_str: str, salt: bytes):
    if hasattr(envvault, "derive_fernet"):
        return envvault.derive_fernet(passphrase_str, salt)

    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=390000,
    )
    key = base64.urlsafe_b64encode(kdf.derive(passphrase_str.encode("utf-8")))
    return Fernet(key)


def _save_via_vault_schema(vault_file: Path, payload: dict) -> bool:
    raw = None
    salt = None

    if vault_file.exists():
        try:
            parsed = json.loads(vault_file.read_text(encoding="utf-8"))
            if isinstance(parsed, dict):
                raw = parsed
        except Exception:
            raw = None

    if isinstance(raw, dict) and "salt" in raw:
        salt_raw = raw["salt"]
        if isinstance(salt_raw, str):
            try:
                salt = base64.b64decode(salt_raw)
            except Exception:
                try:
                    salt = bytes.fromhex(salt_raw)
                except Exception:
                    salt = None

    if salt is None:
        salt = os.urandom(16)

    fernet = _build_fernet(active_pass, salt)
    token = fernet.encrypt(json.dumps(payload).encode("utf-8")).decode("utf-8")

    updated = dict(raw) if isinstance(raw, dict) else {}
    updated["salt"] = base64.b64encode(salt).decode("ascii")
    if "ciphertext" in updated:
        updated["ciphertext"] = token
    elif "data" in updated:
        updated["data"] = token
    elif "payload" in updated:
        updated["payload"] = token
    else:
        updated["ciphertext"] = token

    vault_file.write_text(json.dumps(updated, indent=2), encoding="utf-8")
    return True


def save_entries(entries: dict) -> tuple[bool, str]:
    clean_entries = _normalize_entries(entries)
    payload = {"entries": clean_entries}
    vault_file = Path(active_vault)
    vault_file.parent.mkdir(parents=True, exist_ok=True)
    _sync_vault_globals(prefer_str=True)

    # 1. Try dedicated entry/vault writers if present
    for helper_name in ("save_entries", "write_vault", "encrypt_vault"):
        helper = getattr(envvault, helper_name, None)
        if not callable(helper):
            continue
        params = list(inspect.signature(helper).parameters.values())
        if len(params) == 1:
            helper(payload)
            return True, f"Saved via envvault.{helper_name}"
        if len(params) == 2:
            helper(str(vault_file), payload)
            return True, f"Saved via envvault.{helper_name}"
        if len(params) >= 3:
            helper(str(vault_file), active_pass, payload)
            return True, f"Saved via envvault.{helper_name}"

    # 2. Check if save_vault takes a payload directly (not salt)
    if hasattr(envvault, "save_vault"):
        fn = envvault.save_vault
        params = list(inspect.signature(fn).parameters.values())
        names = [p.name.lower() for p in params]
        positional = [
            p
            for p in params
            if p.kind
            in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        is_salt_3rd = len(names) >= 3 and any(k in names[2] for k in ("salt", "key", "fernet"))
        if not is_salt_3rd:
            if len(positional) == 1:
                fn(payload)
                return True, "Saved via envvault.save_vault"
            if len(positional) == 2:
                fn(str(vault_file), payload)
                return True, "Saved via envvault.save_vault"
            if len(positional) >= 3:
                fn(str(vault_file), active_pass, payload)
                return True, "Saved via envvault.save_vault"

    # 3. Write encrypted JSON envelope directly
    if _save_via_vault_schema(vault_file, payload):
        return True, "Saved encrypted vault.enc.json (schema fallback)"

    return False, "Disk writer not matched; kept in current session only."


vault_sig = (
    active_vault,
    Path(active_vault).stat().st_mtime_ns if Path(active_vault).exists() else None,
)

try:
    if (
        "entries" not in st.session_state
        or st.session_state.get("vault_signature") != vault_sig
    ):
        st.session_state["entries"] = load_entries_from_disk()
        st.session_state["vault_signature"] = vault_sig
    entries = st.session_state["entries"]
except Exception as exc:
    st.error(f"Vault unlock/read failed: {exc}")
    st.stop()

if "last_status" in st.session_state:
    kind, msg = st.session_state.pop("last_status")
    if kind == "success":
        st.success(msg)
    elif kind == "warning":
        st.warning(msg)

tab_browse, tab_add, tab_io = st.tabs(
    ["Browse & Manage", "Add / Update Secret", ".env Import / Export"]
)

with tab_browse:
    c1, c2 = st.columns([2, 1])
    query = c1.text_input("Search key or tag")
    all_tags = sorted(
        {
            t
            for item in entries.values()
            for t in (item.get("tags", []) if isinstance(item, dict) else [])
        }
    )
    selected_tag = c2.selectbox("Filter by tag", ["All"] + all_tags)

    rows = []
    for key, val in sorted(entries.items()):
        if isinstance(val, dict):
            secret_val = val.get("value", "")
            tags = val.get("tags", [])
        else:
            secret_val = str(val)
            tags = []

        tag_str = ", ".join(tags)
        haystack = f"{key} {tag_str}".lower()
        if query and query.lower() not in haystack:
            continue
        if selected_tag != "All" and selected_tag not in tags:
            continue
        rows.append({"Key": key, "Tags": tag_str, "Value": secret_val})

    reveal = st.checkbox("Reveal secret values", value=False)
    display_rows = [
        {
            "Key": r["Key"],
            "Tags": r["Tags"],
            "Value": r["Value"] if reveal else "••••••••",
        }
        for r in rows
    ]
    st.dataframe(display_rows, width="stretch", hide_index=True)

    if rows:
        del_key = st.selectbox("Delete entry", [r["Key"] for r in rows])
        if st.button("Delete Selected", type="secondary"):
            try:
                entries.pop(del_key, None)
                st.session_state["entries"] = entries
                ok, info = save_entries(entries)
                st.session_state["vault_signature"] = (
                    active_vault,
                    Path(active_vault).stat().st_mtime_ns
                    if Path(active_vault).exists()
                    else None,
                )
                st.session_state["last_status"] = (
                    "success" if ok else "warning",
                    f"Deleted {del_key} — {info}",
                )
                st.rerun()
            except Exception as exc:
                st.error(f"Save failed: {exc}")

with tab_add:
    with st.form("add_secret_form"):
        key_in = st.text_input("Key (e.g. RENDER_API_KEY)").strip()
        val_in = st.text_input("Value", type="password")
        tags_in = st.text_input("Tags (comma-separated)", value="api,local")
        submitted = st.form_submit_button("Save Entry")

    if submitted:
        if not key_in:
            st.error("Key required hai.")
        else:
            try:
                tags_list = [t.strip() for t in tags_in.split(",") if t.strip()]
                entries[key_in] = {"value": val_in, "tags": tags_list}
                st.session_state["entries"] = entries
                ok, info = save_entries(entries)
                st.session_state["vault_signature"] = (
                    active_vault,
                    Path(active_vault).stat().st_mtime_ns
                    if Path(active_vault).exists()
                    else None,
                )
                st.session_state["last_status"] = (
                    "success" if ok else "warning",
                    f"Saved {key_in} — {info}",
                )
                st.rerun()
            except Exception as exc:
                st.error(f"Save failed: {exc}")

with tab_io:
    st.subheader("Import .env")
    uploaded = st.file_uploader("Upload .env file", type=["env", "txt"])
    import_tags = st.text_input("Tags for imported keys", value="imported")
    if uploaded and st.button("Import to Vault"):
        try:
            tags_list = [t.strip() for t in import_tags.split(",") if t.strip()]
            imported = 0
            for line in uploaded.getvalue().decode("utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                entries[k] = {"value": v, "tags": tags_list}
                imported += 1
            st.session_state["entries"] = entries
            ok, info = save_entries(entries)
            st.session_state["vault_signature"] = (
                active_vault,
                Path(active_vault).stat().st_mtime_ns
                if Path(active_vault).exists()
                else None,
            )
            st.session_state["last_status"] = (
                "success" if ok else "warning",
                f"Imported {imported} entries — {info}",
            )
            st.rerun()
        except Exception as exc:
            st.error(f"Import/save failed: {exc}")

    st.subheader("Export .env")
    export_tag = st.selectbox("Export tag filter", ["All"] + all_tags, key="export_tag")
    lines = []
    for k, item in sorted(entries.items()):
        val = item.get("value", "") if isinstance(item, dict) else str(item)
        tags = item.get("tags", []) if isinstance(item, dict) else []
        if export_tag != "All" and export_tag not in tags:
            continue
        escaped = val.replace('"', '\\"')
        lines.append(f'{k}="{escaped}"')

    st.download_button(
        "Download .env",
        data="\n".join(lines) + ("\n" if lines else ""),
        file_name="vault.exported.env",
        mime="text/plain",
    )
