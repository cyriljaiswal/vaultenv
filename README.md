# envvault

A passphrase-encrypted local CLI vault in Python for storing environment variables, API keys, and reusable shell or Git commands safely—without risking plaintext secrets in `.env` files or Git commits.    
        
## Features
  
- **Strong Local Encryption: ** Derives a 256-bit key using **PBKDF2-HMAC-SHA256** (480,000 iterations) with a random salt and encrypts vault payloads using **Fernet** (`cryptography`).   
- **Fast CLI Management:** Add/update, list, search by name or tag, fetch values, copy directly to clipboard (`--copy`), and delete entries.
- **`.env` Import & Export:** Bulk-import `KEY=VALUE` entries from `.env` files into the encrypted vault and export filtered `.env` files when needed.
- **Automated Unit Tests:** Includes `unittest` coverage for encryption at rest, wrong passphrase rejection, overwrites, and `.env` import/export.

## Tech Stack

- **Language:** Python 3.10+   
- **Cryptography:** `cryptography` (`Fernet`, `PBKDF2HMAC`, `SHA-256`)
- **Testing:** `unittest` (Python standard library)

## Project Structure   

```text
envvault/
├── envvault.py
├── test_envvault.py
├── .env.example
├── requirements.txt
├── .gitignore
└── README.md
    
