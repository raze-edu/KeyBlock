---
name: keyblock
description: >-
  Read, create, edit, delete, and batch-update encrypted credential/attribute blocks in a
  KeyBlock vault backed by a FIDO2 YubiKey (Windows WebAuthn PRF). Use this skill whenever an
  agent needs to retrieve or store API keys, passwords, certificates, session cookies, or
  structured secrets via keyblock-cli.exe or python -m keyblock.
---

# KeyBlock Agent Skill

**KeyBlock** is a Windows credential and attribute-block vault encrypted with `HKDF-SHA256` +
`AES-256-GCM` using keys derived on demand from a **FIDO2 YubiKey** (`prf` / `hmac-secret`).
Vault data is stored at `%APPDATA%\KeyBlock\vault.kbv` (overridable with `--vault-dir <path>`
or the `KEYBLOCK_DIR` environment variable).

## Resolving the CLI Executable

Prefer the compiled standalone binary if present; otherwise fall back to the project venv or PATH:

```powershell
# 1. Standalone executable (fastest, no Python required)
.\dist\keyblock-cli.exe <command>

# 2. Installed on PATH
keyblock-cli <command>

# 3. Development virtual environment
.\.venv\Scripts\python.exe -m keyblock <command>
```

## Mandatory Agent Guardrails

1. **Always check status first** (`status --json`) — requires **no YubiKey** and confirms whether
   `vault.kbv` is initialized before prompting the user.
2. **Warn the user before YubiKey commands**: `setup`, `read`, `create`, `edit`, `delete`, and
   `batch` invoke Windows Security and wait for the user to insert (if not already inserted) and
   touch their YubiKey. Tell the user to touch their YubiKey and allow a generous command timeout
   (at least 60s).
3. **Minimize YubiKey touches**: Use `batch --stdin` when creating/updating/deleting multiple
   blocks so everything commits atomically in **one** YubiKey touch. Note that `edit` and `delete`
   perform a read + store (two touches), whereas `create` and `batch --stdin` need only **one**
   touch.
4. **Never expose secrets in logs, chats, or shell history**:
   - Do not print secret values verbatim in chat responses unless the user explicitly asks to see
     them.
   - Prefer `batch --stdin` or `--file name:type=path` over passing sensitive values directly on
     command lines.
   - When piping a single secret to another tool or variable, use `read <block> --attr <name> --raw`.
5. **Silent overwrite rule**: `create <block_name>` replaces any existing block with the same name
   without prompting. Use `edit <block_name>` to modify or remove individual attributes without
   losing other attributes in that block.

## Supported Attribute Types

| Type | Validation / Notes |
|---|---|
| `string` | Arbitrary UTF-8 text (default when `:type` is omitted) |
| `number` | Validated as a decimal number (`Decimal`) |
| `password` | Masked in table output unless `--reveal`, `--raw`, or `--json` is passed |
| `certificate` | PEM / CRT text; load cleanly with `--file cert:certificate=path\to\cert.pem` |
| `session_cookie` | Session cookie strings or serialized cookie payloads |

## Command Reference (PowerShell)

Global option `--vault-dir <path>` must appear **before** the subcommand.

### 1. Check Vault Status (No YubiKey)

```powershell
.\dist\keyblock-cli.exe status --json
# With custom directory:
.\dist\keyblock-cli.exe --vault-dir "C:\path\to\vault" status --json
```

### 2. Initialize a New Vault (1–2 YubiKey Touches)

```powershell
.\dist\keyblock-cli.exe setup
# Overwrite an existing vault:
.\dist\keyblock-cli.exe setup --force
```

### 3. Read Blocks or Attributes (1 YubiKey Touch)

```powershell
# List all block names as JSON
.\dist\keyblock-cli.exe read --json

# Inspect one block (passwords masked)
.\dist\keyblock-cli.exe read prod-aws

# Inspect one block with passwords revealed or as JSON
.\dist\keyblock-cli.exe read prod-aws --reveal
.\dist\keyblock-cli.exe read prod-aws --json

# Extract one exact raw attribute value for scripting (no trailing newline)
$apiKey = .\dist\keyblock-cli.exe read prod-aws --attr api_key --raw
```

### 4. Create or Overwrite a Block (1 YubiKey Touch)

```powershell
.\dist\keyblock-cli.exe create prod-aws `
  --attr region:string=eu-central-1 `
  --attr retries:number=3 `
  --file tls_cert:certificate=.\client.pem
```

For interactive human entry without shell history, use `--secret api_key:password` (prompts via
`getpass`). For non-interactive agent writes, prefer `batch --stdin`.

### 5. Edit an Existing Block

```powershell
.\dist\keyblock-cli.exe edit prod-aws `
  --set region:string=us-east-1 `
  --delete-attr retries
```

### 6. Delete a Block or Attribute

```powershell
# Delete one attribute
.\dist\keyblock-cli.exe delete prod-aws --attr old_token

# Delete the entire block
.\dist\keyblock-cli.exe delete prod-aws
```

### 7. Atomic Multi-Operation Batch (Recommended for Agents — 1 YubiKey Touch)

Pipe a JSON array of `upsert` and `delete` operations into `batch --stdin`:

```powershell
@'
[
  {
    "op": "upsert",
    "block": "prod-db",
    "attributes": [
      {"name": "host", "type": "string", "value": "db.internal"},
      {"name": "port", "type": "number", "value": 5432},
      {"name": "password", "type": "password", "value": "replace-me"}
    ]
  },
  {
    "op": "delete",
    "block": "deprecated-service"
  }
]
'@ | .\dist\keyblock-cli.exe batch --stdin
```

## Troubleshooting

| Symptom / Error | Cause & Resolution |
|---|---|
| `initialized: false` or `VaultNotFoundError` | Vault has not been created yet. Run `keyblock-cli setup` (or launch `KeyBlock.exe`). |
| `YubiKeyCancelledError` | User cancelled or Windows Security timed out. Re-run and ask the user to touch the YubiKey promptly. |
| `YubiKeyNotFoundError` | No matching YubiKey detected. Ensure the registered YubiKey is plugged into USB. |
| `YubiKeyUnsupportedError` | Authenticator does not support FIDO2 `prf` / `hmac-secret`. Use a YubiKey 5 Series or Security Key Series. |
| `VaultAuthenticationError` | Wrong YubiKey touched or vault check value failed. Insert the YubiKey originally registered with this vault. |
