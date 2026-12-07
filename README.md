# KeyBlock

**KeyBlock** is a Windows desktop (`KeyBlock.exe`) and CLI (`keyblock-cli.exe`) credential and
attribute-block vault backed by a **FIDO2 YubiKey** (`prf` / `hmac-secret`).

Symmetric encryption keys are derived on demand via `HKDF-SHA256`, payloads are authenticated and
encrypted with `AES-256-GCM` (binding envelope metadata as AAD), keys are never cached between
operations, and sensitive buffers are explicitly zeroized in memory (`SecureBytes`).

## Vault Storage

- Default path: `%APPDATA%\KeyBlock\vault.kbv`
- Override via `--vault-dir <path>` or the `KEYBLOCK_DIR` environment variable.
- Every write uses atomic replacement (`vault.kbv.tmp` + `fsync` → backup `vault.kbv.bak` → `os.replace`).

## Quick Start

### Desktop GUI

Launch `.\dist\KeyBlock.exe` (or `.\.venv\Scripts\python.exe -m keyblock`):

1. **First-run Setup**: If `vault.kbv` does not exist, KeyBlock prompts you to insert and touch
   your YubiKey to register a FIDO2 security-key credential, writes the encrypted vault with a
   cryptographic check value, and restarts into normal mode.
2. **Main Hub**:
   - **Read**: Unlocks blocks into an ephemeral session with a 45-second inactivity auto-wipe
     countdown (300-second hard cap), 15-second SHA-256-checked clipboard clearing, and instant
     wipe on minimize or **Lock & Wipe Now**.
   - **Create**: Stages a new named block (`string`, `number`, `password`, `certificate`,
     `session_cookie`) without needing the YubiKey yet.
   - **Store**: Prompts for the YubiKey, applies all staged creations/edits/deletions (silently
     overwriting existing blocks on name collision), re-encrypts with fresh nonces, saves
     atomically, and wipes memory.

### CLI (`keyblock-cli.exe`)

```powershell
# Check status (no YubiKey needed)
.\dist\keyblock-cli.exe status --json

# Initialize vault
.\dist\keyblock-cli.exe setup

# Create or silently overwrite a block
.\dist\keyblock-cli.exe create prod-aws --attr region:string=eu-central-1 --secret api_key:password

# Read block list, block details, or exact raw attribute value
.\dist\keyblock-cli.exe read
.\dist\keyblock-cli.exe read prod-aws --reveal
.\dist\keyblock-cli.exe read prod-aws --attr api_key --raw

# Edit or delete
.\dist\keyblock-cli.exe edit prod-aws --set region:string=us-east-1
.\dist\keyblock-cli.exe delete prod-aws --attr api_key

# Atomic multi-operation batch in a single YubiKey touch
'[{"op":"upsert","block":"demo","attributes":[{"name":"env","type":"string","value":"prod"}]}]' | .\dist\keyblock-cli.exe batch --stdin
```

## AI Agent Skill

An Antigravity workspace skill for AI agents is included at
[.agents/skills/keyblock/SKILL.md](.agents/skills/keyblock/SKILL.md). Agents working in this
workspace automatically discover it for safe CLI usage, YubiKey prompting rules, and `batch --stdin`
workflows.

## Development & Building Executables

```powershell
# Create environment and install dev dependencies
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"

# Lint and run test suite
.\.venv\Scripts\ruff.exe check .
.\.venv\Scripts\pytest.exe -v

# Run full validation and build dist\KeyBlock.exe + dist\keyblock-cli.exe
.\build.ps1
```
