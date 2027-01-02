# envvault (`vaultenv`)

A Python-based secrets and environment variable manager with an encrypted CLI (`envvault.py`), unit test suite (`test_envvault.py`), and a local-only Streamlit dashboard (`app.py`). Vault data is encrypted at rest using PBKDF2-HMAC-SHA256 key derivation and Fernet symmetric encryption.

## Features                 
              
* **Encrypted Local Vault**: Stores secrets in `~/.envvault/vault.enc.json` instead of plaintext `.env` files.
* **CLI Workflow**: Add, list, read, update, delete, and import/export environment variables from the terminal.
* **Local Web UI (`app.py`)**: Browser dashboard bound to `127.0.0.1` with passphrase unlock/lock, key/tag search, tag filtering, masked/revealed values, add/update/delete forms, and `.env` import/export.
* **Automated Tests**: Unit test coverage in `test_envvault.py`.

## Project Structure    

```text            
vaultenv/
├── app.py              # Local Streamlit secrets dashboard
├── envvault.py         # Core encryption, vault I/O, and CLI
├── test_envvault.py    # Unit tests
├── requirements.txt    # Python dependencies
├── .env.example        # Sample environment file for import/export testing
├── .gitignore
└── README.md
```

## Installation

```bash
git clone https://github.com/cyriljaiswal/vaultenv.git
cd vaultenv
pip install -r requirements.txt
```

## Usage

### 1. CLI

```bash
python envvault.py --help
```

### 2. Local Web UI (Loopback Only)

```bash   
streamlit run app.py --server.address 127.0.0.1
```

1. Enter the vault path (default: `~/.envvault/vault.enc.json`) and your master passphrase in the sidebar.
2. Click **Unlock** to browse, filter, add, or import/export secrets.
3. Click **Lock** when finished to clear the passphrase from session state and `ENVVAULT_PASS`.

## Running Tests

```bash
python -m unittest discover -v
```

## Security Notes

* Keep the Streamlit server bound to `127.0.0.1`; do not expose it on public interfaces or deploy it as a shared web app.
* Never commit real `.env` files or encrypted vault dumps with sensitive test data if avoidable.
* Rotate your master passphrase and back up `~/.envvault/vault.enc.json` separately before major edits.
