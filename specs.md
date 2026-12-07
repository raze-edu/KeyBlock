# KeyBlock — Coding Agent Implementation Specification (`specs.md`)

## 1. Project Overview & Objective

**KeyBlock** is a Windows desktop and CLI credential/attribute-block vault written in Python and compiled into standalone Windows executables. It uses a **FIDO2 YubiKey** (via the WebAuthn `prf` / `hmac-secret` extension) to derive symmetric encryption keys on demand, encrypting named blocks of typed attributes into a single vault file stored in `%APPDATA%\KeyBlock\vault.kbv`.

### Core Operational Model
1. **First-Run Setup Mode**: On launch, if `%APPDATA%\KeyBlock\vault.kbv` does not exist, the application enters **Setup Mode**, guides the user to register a FIDO2 credential on their YubiKey, derives a key via the FIDO2 `prf` extension, writes `vault.kbv` containing an encrypted cryptographic **check value** and an empty payload, wipes all keys from memory, and **restarts** cleanly into normal mode.
2. **Main GUI (Locked State)**: Starts with a clean, stylish dark-mode interface displaying **3 primary action buttons**: **Read**, **Create**, and **Store**.
   - **Read**: Prompts for the YubiKey, verifies the check value, decrypts stored blocks into an ephemeral in-memory session with a strict auto-wipe timer, lists saved block names, and allows viewing, editing, and deleting attributes or entire blocks (all modifications are staged as **pending updates**).
   - **Create**: Opens a form (without requiring the YubiKey) to specify a unique block identifier and add typed attributes (`string`, `number`, `password`, `certificate`, `session_cookie`) with **OK** and **Cancel**. Pressing **OK** stages the block as a **pending update** (if a block with the same name already exists in the vault, it will be **overwritten silently without prompting** when stored).
   - **Store**: Prompts for the YubiKey, reads and decrypts the existing vault file from disk, applies all pending creations, edits, and deletions (silently overwriting existing blocks on name collision), re-encrypts with fresh nonces, atomically writes `vault.kbv`, and **immediately wipes** all keys, decrypted data, and pending updates from memory.
3. **Full CLI Parity**: A companion CLI executable (`keyblock-cli.exe`) exposes all vault operations (`setup`, `read`, `create`, `edit`, `delete`, `status`, and atomic multi-op `batch`) directly from Windows Terminal / PowerShell / CMD without ever writing unencrypted staging files to disk.
4. **Strict Memory Lifetime & Zeroization**: Cryptographic keys are **never cached** between operations and are zeroed immediately after each encrypt/decrypt call via Windows `RtlSecureZeroMemory`. Decrypted vault data, pending secret buffers, UI fields, and clipboard entries enforce strict short lifetimes, automatic scrubbing timers, and explicit memory wiping.

### Design Decisions & Defaults Applied
- **App Name & Storage Path**: `KeyBlock`, storing vault data at `%APPDATA%\KeyBlock\vault.kbv` (overridable via `KEYBLOCK_DIR` or `--vault-dir` for testing).
- **FIDO2 Protocol**: Native Windows WebAuthn API (`fido2.client.windows.WindowsClient`) using the WebAuthn `prf` extension (backed by CTAP2 `hmac-secret`), requiring **no Administrator privileges** on Windows 10 (19H1+) / Windows 11, with automatic fallback to raw HID `Fido2Client` if running elevated.
- **Cryptography**: `HKDF-SHA256` key derivation + `AES-256-GCM` authenticated encryption with header metadata bound as Additional Authenticated Data (AAD).
- **GUI Framework & Aesthetic**: `PySide6` with a custom modern dark-slate QSS theme.
- **Executable Packaging**: `PyInstaller` building two standalone Windows executables from the same core package: `KeyBlock.exe` (`--windowed`, GUI) and `keyblock-cli.exe` (`--console`, CLI).
- **Atomic File Safety**: Every `Store` writes ciphertext to `vault.kbv.tmp`, rotates the previous valid file to `vault.kbv.bak`, and atomically replaces `vault.kbv` via `os.replace`.

### Definition of Done
- All unit and integration tests pass (`pytest`), including mock-FIDO2 end-to-end vault lifecycle tests, memory zeroization tests, and CLI tests.
- `ruff check .` passes with zero errors.
- Both `KeyBlock.exe` and `keyblock-cli.exe` build cleanly via PyInstaller on Windows and execute setup, read, edit, delete, create (including silent overwrite), and store workflows with strict memory wiping.

---

## 2. Tech Stack & Dependencies

- **OS Target**: Windows 10 (19H1 / Build 18362+) and Windows 11 (64-bit).
- **Python Version**: Python `3.12+` (64-bit).
- **Runtime Dependencies**:
  - `fido2>=2.1.1,<3.0.0` — Yubico `python-fido2` v2.x (`WindowsClient`, `Fido2Client`, `DefaultClientDataCollector`, `HmacSecretExtension`).
  - `cryptography>=44.0.0,<47.0.0` — `AESGCM`, `HKDF`, `hashes.SHA256`.
  - `PySide6>=6.8.0,<7.0.0` — Modern Qt6 GUI, threading (`QThread`), timers (`QTimer`), clipboard control.
  - `typer>=0.15.0,<1.0.0` — Typed CLI subcommands and argument parsing.
  - `rich>=13.9.0,<15.0.0` — Clean terminal tables and styled status output.
- **Dev & Build Dependencies**:
  - `pyinstaller>=6.11.0` — Windows `.exe` compilation.
  - `pytest>=8.3.0` — Test runner.
  - `pytest-qt>=4.4.0` — Headless/automated PySide6 GUI testing.
  - `ruff>=0.8.0` — Linting and formatting.

### Environment Setup Commands (PowerShell)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev]"
```

---

## 3. Target Directory & File Structure

```text
keyblock/
├── pyproject.toml                       # Project metadata, dependencies, ruff/pytest config
├── build.ps1                            # PyInstaller build script for KeyBlock.exe & keyblock-cli.exe
├── pyinstaller/
│   ├── keyblock_gui.spec                # Windowed GUI executable spec (KeyBlock.exe)
│   └── keyblock_cli.spec                # Console CLI executable spec (keyblock-cli.exe)
├── src/
│   └── keyblock/
│       ├── __init__.py                  # Package version & app constants
│       ├── __main__.py                  # Dev entry: GUI if no args, CLI if args provided
│       ├── config.py                    # %APPDATA%\KeyBlock path resolution & runtime constants
│       ├── models.py                    # AttributeType, Attribute, Block, PendingOp, PendingChangeSet
│       ├── security/
│       │   ├── __init__.py
│       │   ├── memory.py                # SecureBytes (RtlSecureZeroMemory), secure_wipe_str_widget, process hardening
│       │   ├── crypto.py                # HKDF-SHA256 key derivation, AES-256-GCM check value & payload encrypt/decrypt
│       │   └── fido2_provider.py        # Fido2Provider ABC, WindowsFido2Provider (WindowsClient/Fido2Client), MockFido2Provider
│       ├── storage/
│       │   ├── __init__.py
│       │   └── vault_store.py           # VaultEnvelope JSON schema, atomic write (.tmp -> .bak -> os.replace), path guards
│       ├── core/
│       │   ├── __init__.py
│       │   ├── vault_service.py         # Orchestrates setup(), read_vault(), store_pending() with zero key caching
│       │   └── session.py               # EphemeralVaultSession (strict TTL, auto-wipe callbacks, pending merge view)
│       ├── gui/
│       │   ├── __init__.py
│       │   ├── app.py                   # QApplication bootstrap, setup-vs-main routing, clean restart logic, exit wipe hook
│       │   ├── theme.py                 # Modern dark-mode QSS stylesheet, palette constants, SVG/icon helpers
│       │   ├── workers.py               # QThread workers for non-blocking YubiKey WebAuthn calls
│       │   ├── setup_window.py          # First-run FIDO2 setup wizard + check value creation + restart trigger
│       │   ├── main_window.py           # Clean 3-button hub (Read, Create, Store), pending badge, status toast
│       │   ├── read_edit_dialog.py      # Decrypted block browser/editor/deleter with live auto-wipe countdown & lock button
│       │   ├── create_block_dialog.py   # Block creation UI (identifier + dynamic typed attribute rows + OK/Cancel)
│       │   └── widgets.py               # Type-aware attribute editors (masked password, PEM cert loader, cookie editor, clipboard timer)
│       └── cli/
│           ├── __init__.py
│           └── main.py                  # Typer CLI (setup, read, create, edit, delete, batch, status)
└── tests/
    ├── conftest.py                      # Temp vault dir fixtures, deterministic MockFido2Provider
    ├── test_memory.py                   # Verifies SecureBytes zeroization & redaction
    ├── test_crypto.py                   # Verifies HKDF, AES-GCM, AAD tampering rejection, check value verification
    ├── test_vault_service.py            # End-to-end setup, read, create, silent overwrite, edit, delete, atomic backup
    ├── test_cli.py                      # Typer CliRunner tests for all CLI subcommands
    └── test_gui.py                      # pytest-qt tests for setup mode, 3-button hub, create/edit/delete, auto-wipe
```

---

## 4. Architecture & Design Specifications

### 4.1 Strict Memory Security Model (`src/keyblock/security/memory.py`)

Because Python `bytes` and `str` objects are immutable and garbage-collected lazily, **all cryptographic keys and secret values must be managed using mutable `bytearray` buffers with explicit Windows zeroization**.

1. **`SecureBytes` Class**:
   - Internal storage: `self._buf: bytearray`.
   - Construction: accepts `bytes | bytearray | memoryview` (copies into a fresh `bytearray`; if given a `bytearray` with `take_ownership=True`, adopts it directly). Factory `SecureBytes.from_str(text: str)` encodes UTF-8 directly into a `bytearray`.
   - Zeroization (`wipe()`):
     - On Windows, resolve `ctypes.windll.kernel32.RtlSecureZeroMemory` (or `ctypes.cdll.ntdll.RtlSecureZeroMemory`; fallback to `ctypes.memset` if unavailable).
     - Obtain the exact raw memory pointer of `self._buf` via `ctypes.addressof((ctypes.c_char * len(self._buf)).from_buffer(self._buf))`.
     - Overwrite all `len(self._buf)` bytes with `0x00`, then run `self._buf.clear()` and mark `self._wiped = True`.
     - Implement `__enter__` / `__exit__` and `__del__` to guarantee `wipe()` always runs, even on exceptions.
   - Safe Representation: `__repr__` and `__str__` MUST return `f"<SecureBytes [REDACTED len={len(self._buf)}]>"` — never secret content.
   - Accessors: `as_memoryview() -> memoryview` (zero-copy view for `AESGCM` and `HKDF`), `to_ephemeral_str() -> str` (used strictly inside short-lived UI display or CLI print scopes).

2. **Zero Key Caching Guarantee**:
   - `prf_secret`, `check_key`, and `data_key` MUST ONLY exist as local `SecureBytes` context managers inside `VaultService.setup()`, `VaultService.read_vault()`, and `VaultService.store_pending()`.
   - Keys MUST NEVER be stored on `self`, in Qt widgets, in global variables, or in session state.
   - Immediately upon completing `AESGCM.encrypt()` or `AESGCM.decrypt()`, exit the `SecureBytes` context manager so key material lives in RAM for milliseconds only.

3. **Strict Decrypted Data Lifetime & Scrubbing**:
   - **Auto-Wipe TTL**: `EphemeralVaultSession` enforces a default **45-second inactivity TTL** (`DEFAULT_SESSION_TTL_SECONDS = 45`) and a **hard maximum lifetime of 300 seconds** (`MAX_SESSION_TTL_SECONDS = 300`).
   - **Immediate Wipe Triggers**:
     - Countdown timer reaches `0` seconds.
     - User clicks **Lock & Wipe Now** or closes the Read/Edit dialog.
     - Application window is minimized (`QEvent.WindowStateChange` -> `Qt.WindowMinimized`).
     - **Store** completes successfully (wipes BOTH `EphemeralVaultSession` and `PendingChangeSet`).
     - Application exits (`QApplication.aboutToQuit` and `atexit`).
   - **Widget & Memory Scrubbing**:
     - Helper `scrub_text_widget(widget)` overwrites `QLineEdit` / `QPlainTextEdit` contents with `"0" * len(text)` (to drop the displayed buffer) before calling `.clear()`.
     - Helper `SecureClipboardManager` records a SHA-256 digest of any value copied by KeyBlock and starts a **15-second `QTimer`**; when expired (or on app wipe/quit), if the current clipboard text still hashes to that digest, it overwrites the clipboard with `""` and calls `clipboard.clear()`.
     - After wiping `SecureBytes` collections, invoke `gc.collect()`.
   - **Windows Process Hardening (`harden_process()`)**:
     - Call `ctypes.windll.kernel32.SetErrorMode(0x0001 | 0x0002)` (`SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX`) to suppress crash dialogs/dumps.
     - Ensure Python `logging` never logs attribute values, plaintext payloads, or keys.

### 4.2 Data Models (`src/keyblock/models.py`)

```python
class AttributeType(str, Enum):
    STRING = "string"
    NUMBER = "number"
    PASSWORD = "password"
    CERTIFICATE = "certificate"
    SESSION_COOKIE = "session_cookie"
```

- **`Attribute`**:
  - `name: str` (non-empty, trimmed, unique within a block).
  - `attr_type: AttributeType`.
  - `value: SecureBytes` (UTF-8 encoded secret/value buffer; for `NUMBER`, validated against `Decimal` before storing).
  - `wipe() -> None`: wipes `self.value`.
- **`Block`**:
  - `name: str` (unique identifier key, 1–128 chars, stripped, non-empty).
  - `attributes: dict[str, Attribute]` (keyed by `Attribute.name`, preserving insertion order).
  - `updated_at: str` (ISO-8601 UTC timestamp).
  - `wipe() -> None`: wipes every `Attribute` and clears `self.attributes`.
- **`PendingOpType(str, Enum)`**: `UPSERT = "upsert"`, `DELETE = "delete"`.
- **`PendingChangeSet`**:
  - Stores ordered pending operations keyed by `block_name`:
    - `upserts: dict[str, Block]` (full replacement block; creating a new block with an existing vault name silently overwrites it upon Store).
    - `deletes: set[str]` (block names marked for deletion).
  - `stage_upsert(block: Block) -> None`: removes `block.name` from `deletes` if present; wipes any prior pending `Block` for `block.name` before replacing it.
  - `stage_delete(block_name: str) -> None`: wipes and removes `block_name` from `upserts` if present; adds `block_name` to `deletes`.
  - `has_changes() -> bool`, `count() -> int`, `summary() -> list[tuple[str, str]]` (returns only `(block_name, "UPSERT" | "DELETE")` — never attribute values).
  - `wipe() -> None`: wipes all staged `Block`s and clears both collections.

### 4.3 Vault File Format & Cryptography (`vault_store.py` & `crypto.py`)

Vault location: `%APPDATA%\KeyBlock\vault.kbv`.

**JSON Envelope Schema (`vault.kbv`)**:
```json
{
  "format_version": 1,
  "rp_id": "keyblock.local",
  "credential_id": "<base64url-encoded FIDO2 credential id>",
  "prf_salt": "<base64-encoded 32-byte random salt>",
  "kdf_salt": "<base64-encoded 32-byte random salt>",
  "check_nonce": "<base64-encoded 12-byte AES-GCM nonce>",
  "check_ciphertext": "<base64-encoded AES-GCM ciphertext + 16-byte tag>",
  "data_nonce": "<base64-encoded 12-byte AES-GCM nonce>",
  "data_ciphertext": "<base64-encoded AES-GCM ciphertext + 16-byte tag>"
}
```

**Cryptographic Rules**:
1. **Key Derivation (HKDF-SHA256)**:
   - Input Keying Material (IKM): 32-byte `prf_secret` returned by the YubiKey via FIDO2 `prf` (`hmac-secret`).
   - Salt: 32-byte `kdf_salt` from the vault header.
   - Derive two domain-separated 32-byte keys (both wrapped in `SecureBytes`):
     - `check_key = HKDF(SHA256, length=32, salt=kdf_salt, info=b"keyblock-v1-check-key").derive(prf_secret)`
     - `data_key  = HKDF(SHA256, length=32, salt=kdf_salt, info=b"keyblock-v1-data-key").derive(prf_secret)`
2. **Additional Authenticated Data (AAD)**:
   - Canonical UTF-8 JSON bytes of `{"format_version": 1, "rp_id": rp_id, "credential_id": credential_id, "prf_salt": prf_salt, "kdf_salt": kdf_salt}` (with `sort_keys=True, separators=(",", ":")`).
   - Passed as `associated_data` to BOTH `check_ciphertext` and `data_ciphertext` AES-256-GCM operations so modifying any header field causes decryption to fail with `InvalidTag`.
3. **Check Value Verification**:
   - Plaintext constant: `CHECK_VALUE_PLAINTEXT = b"KEYBLOCK_VAULT_CHECK_OK_V1"`.
   - On every `read_vault()` and `store_pending()`, decrypt `check_ciphertext` with `check_key`, `check_nonce`, and `AAD`, and verify `hmac.compare_digest(decrypted, CHECK_VALUE_PLAINTEXT)`. Raise `VaultAuthenticationError` immediately if verification fails.
4. **Payload Serialization**:
   - Decrypted `data_ciphertext` is UTF-8 JSON:
     ```json
     {
       "schema": 1,
       "blocks": {
         "prod-aws": {
           "updated_at": "2026-12-07T12:00:00Z",
           "attributes": [
             {"name": "api_key", "type": "password", "value": "..."},
             {"name": "region", "type": "string", "value": "eu-central-1"}
           ]
         }
       }
     }
     ```
   - Immediately upon JSON deserialization, convert attribute values into `SecureBytes` and wipe the raw plaintext `bytearray` buffer.
   - On every `store_pending()`, generate **new random 12-byte nonces** (`os.urandom(12)`) for both `check_nonce` and `data_nonce`.
5. **Atomic Disk Write**:
   - Write serialized JSON envelope to `vault.kbv.tmp`, call `f.flush()` and `os.fsync(f.fileno())`.
   - If `vault.kbv` already exists, copy/replace it to `vault.kbv.bak`.
   - Call `os.replace(tmp_path, vault_path)`.

### 4.4 FIDO2 YubiKey Integration (`src/keyblock/security/fido2_provider.py`)

Use `python-fido2` v2.x (`fido2>=2.1.1`) APIs strictly:
- **Relying Party**: `rp = {"id": "keyblock.local", "name": "KeyBlock Vault"}`, origin `"https://keyblock.local"`.
- **Client Selection**:
  - Use `from fido2.client.windows import WindowsClient` and `from fido2.client import DefaultClientDataCollector, Fido2Client`.
  - Check `WindowsClient.is_available() and not bool(ctypes.windll.shell32.IsUserAnAdmin())`.
  - When available (normal non-admin Windows user): instantiate `WindowsClient(DefaultClientDataCollector("https://keyblock.local"), handle=hwnd, allow_hmac_secret=True)`. Pass the Qt main window `int(widget.winId())` as `handle` in GUI mode so the native Windows Security prompt parents cleanly over the KeyBlock window!
  - When running elevated (Admin) or if `WindowsClient` is unavailable: enumerate CTAP HID devices via `fido2.hid.CtapHidDevice.list_devices()` and instantiate `Fido2Client(dev, client_data_collector=DefaultClientDataCollector("https://keyblock.local"), user_interaction=..., extensions=[HmacSecretExtension(allow_hmac_secret=True)])`.
- **Registration (`register_credential(prf_salt: bytes) -> tuple[bytes, SecureBytes]`)**:
  1. Generate random 32-byte `user_id` and 32-byte `challenge`.
  2. Call `client.make_credential(...)` with:
     - `rp={"id": "keyblock.local", "name": "KeyBlock Vault"}`
     - `user={"id": user_id, "name": "keyblock-user", "displayName": "KeyBlock Vault Owner"}`
     - `pubKeyCredParams=[{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -257}]` (ES256, RS256)
     - `authenticatorSelection={"authenticatorAttachment": "cross-platform", "residentKey": "discouraged", "userVerification": "preferred"}`
     - `extensions={"prf": {"eval": {"first": prf_salt}}}`
  3. Extract `credential_id` from `reg_result.response.attestation_object.auth_data.credential_data.credential_id`.
  4. Check `reg_result.client_extension_results.get("prf", {})`:
     - If `results.first` is already returned during registration, wrap it in `SecureBytes` and return `(credential_id, prf_secret)`.
     - Otherwise (standard on many YubiKeys / Windows WebAuthn where `make_credential` only returns `{"enabled": True}`), immediately invoke `derive_secret(credential_id, prf_salt)` to confirm the YubiKey supports PRF/hmac-secret and obtain the 32-byte `SecureBytes` secret.
     - If `prf` is not enabled / unsupported by the authenticator, raise `YubiKeyUnsupportedError` with a clear message instructing the user to use a FIDO2 authenticator supporting `hmac-secret`/`prf` (e.g., YubiKey 5 Series or YubiKey Security Key).
- **Assertion (`derive_secret(credential_id: bytes, prf_salt: bytes) -> SecureBytes`)**:
  1. Generate random 32-byte `challenge`.
  2. Call `client.get_assertion(...)` with:
     - `rpId="keyblock.local"`
     - `challenge=challenge`
     - `allowCredentials=[{"type": "public-key", "id": credential_id}]`
     - `userVerification="preferred"`
     - `extensions={"prf": {"eval": {"first": prf_salt}}}`
  3. Extract `assertion = assertion_selection.get_response(0)`.
  4. Extract `raw_secret = assertion.client_extension_results["prf"]["results"]["first"]` (32 bytes).
  5. Immediately wrap `raw_secret` into `SecureBytes(raw_secret)` and return it.
- **Testability (`MockFido2Provider`)**:
  - Deterministic in-memory provider implementing `Fido2Provider` using `hmac.new(master_secret, credential_id + prf_salt, hashlib.sha256).digest()`, enabling 100% automated unit/GUI/CLI tests without physical hardware attached.

### 4.5 UI/UX & Layout Specifications (`src/keyblock/gui/`)

#### Visual Theme (`theme.py`)
- **Style**: Modern, ultra-clean dark slate aesthetic.
- **Palette**:
  - Window background: `#0F1419`
  - Surface / Card: `#18202A` with `1px solid #263241`, `border-radius: 12px`
  - Elevated input background: `#111820` with `1px solid #2D3B4D` (`#3B82F6` on focus)
  - Primary text: `#F1F5F9`; Secondary text: `#94A3B8`
  - Accent Blue (Read / Primary): `#3B82F6` (hover `#2563EB`)
  - Accent Emerald (Create / Success): `#10B981` (hover `#059669`)
  - Accent Amber (Store / Pending): `#F59E0B` (hover `#D97706`)
  - Danger Red (Delete / Wipe): `#EF4444` (hover `#DC2626`)
- **Typography**: `Segoe UI` (14px body, 20px titles, 12px muted labels), `Cascadia Mono` / `Consolas` for certificates, cookies, and passwords.

#### Screen 1: Setup Mode Window (`setup_window.py`)
Shown automatically if `vault.kbv` does not exist.
- Centered card (`520x440`), clean 3-step progress indicator:
  1. **Step 1 — Connect YubiKey**: Clear instructions to plug in a FIDO2 YubiKey and click **Configure YubiKey**.
  2. **Step 2 — Passkey & Key Verification**: Runs `VaultService.setup()` on a background `QThread` (displays animated spinner + `"Follow the Windows Security prompt and touch your YubiKey..."`).
  3. **Step 3 — Vault Initialized**: Confirms `vault.kbv` was created with encrypted check value, displays a brief `"Setup complete — restarting KeyBlock..."` state, and triggers a clean application restart (`QProcess.startDetached(sys.executable, restart_args)` followed by `QApplication.quit()`).

#### Screen 2: Main Window — 3-Button Hub (`main_window.py`)
Compact, balanced, clutter-free window (`460x360`, centered on screen):
- **Header**: `KeyBlock` title + security status pill (`Vault Locked • Memory Clear`).
- **Center Action Stack** — **3 prominent, stylish buttons**:
  1. **Read** — Unlock & browse/edit stored blocks (prompts YubiKey).
  2. **Create** — Stage a new named attribute block (no YubiKey needed yet).
  3. **Store** — Commit pending updates to encrypted vault (prompts YubiKey). Displays a subtle pill badge when pending changes exist (e.g., `Store  [2 pending]`).
- **Footer Bar** (subtle, non-intrusive):
  - Shows transient status toast messages (e.g., `"Block 'prod-db' staged for update"`, `"Vault saved & memory wiped"`).
  - Only when `pending.has_changes()` is true, reveals a small muted link: `Discard pending changes`.

#### Screen 3: Create Block Dialog (`create_block_dialog.py`)
Modal dialog (`680x540`):
- **Top Field**: `Block Identifier (Unique Key)` input with inline validation (required, trimmed; subtle helper note: *"If this identifier already exists in the vault, storing will overwrite it."*).
- **Middle Section**: Scrollable attribute rows list + `+ Add Attribute` button. Each row displays:
  - Attribute Name (`QLineEdit`)
  - Type selector (`QComboBox`: `string`, `number`, `password`, `certificate`, `session_cookie`)
  - Type-aware value editor (`AttributeValueWidget` from `widgets.py`):
    - `string`: single-line text input.
    - `number`: single-line input validated via `Decimal`.
    - `password`: masked `QLineEdit.Password` + eye reveal toggle button.
    - `certificate`: compact multiline preview / expand editor + `Load .pem/.crt...` file button.
    - `session_cookie`: monospace multiline/expandable text editor.
  - Row Delete (`✕`) button.
- **Bottom Action Bar**: **Cancel** and **OK** buttons.
  - **OK** validates unique non-empty attribute names and number types, builds a `Block` with `SecureBytes` values, stages it in `PendingChangeSet.stage_upsert(block)`, scrubs all dialog widgets, and closes.
  - **Cancel** scrubs all dialog widgets and closes.

#### Screen 4: Read & Edit Dialog (`read_edit_dialog.py`)
Opened after **Read** succeeds (`860x580`), using a clean 2-pane split layout:
- **Top Security Strip**:
  - Live countdown indicator: `Auto-wipe in 45s` (updates every second, turns amber at `<=15s`, red at `<=5s`).
  - `Lock & Wipe Now` button (immediately wipes session, scrubs all widgets, closes dialog).
- **Left Pane (260px)**:
  - Search/filter input for block names.
  - List of all block names (combining decrypted vault blocks + any currently staged pending creates/edits/deletions, with clear status tags: `Modified`, `Pending New`, `Marked Deleted`).
  - `Delete Block` button at bottom of left pane (stages block deletion in `PendingChangeSet` immediately or marks deleted).
- **Right Pane (Flexible)**:
  - Selected block title + last-updated timestamp.
  - Attribute table/cards showing each attribute with:
    - Name, Type badge, Value viewer/editor (passwords masked by default with Reveal toggle; Copy button wired to 15-second `SecureClipboardManager`; certificate export/load support).
    - Inline Edit / Add Attribute / Delete Attribute controls.
  - **Apply Changes (Pending)** button: stages edits to the selected block into `PendingChangeSet` and shows confirmation badge (`Changes staged — press Store on main screen to encrypt & save`).
- **Auto-Wipe & Reset Behavior**:
  - Any click or keystroke inside the dialog resets the inactivity timer (up to the hard max session cap of 300s).
  - On dialog close, minimize, Lock button, or timeout: wipes `EphemeralVaultSession`, scrubs every `QLineEdit` / `QPlainTextEdit` / list widget, clears KeyBlock-owned clipboard entries, and runs `gc.collect()`.

### 4.6 CLI Specification (`src/keyblock/cli/main.py`)

Compiled as `keyblock-cli.exe` (and invocable via `python -m keyblock <subcommand>`).
Every CLI command that touches secrets runs end-to-end in a single process invocation and wipes all `SecureBytes` in `finally:` before exiting (never writing unencrypted pending files to disk).

Global option: `--vault-dir <path>` (defaults to `%APPDATA%\KeyBlock`).

| Command | Arguments / Options | Behavior |
|---|---|---|
| `status` | `--json` | Checks if `vault.kbv` exists, displays path, format version, and setup status. No YubiKey needed. |
| `setup` | `--force` (required if vault already exists) | Guides user in terminal to touch YubiKey, registers FIDO2 credential, creates `vault.kbv` with check value, wipes keys. |
| `read` | `[block_name]`, `--attr <name>`, `--json`, `--raw` | Prompts for YubiKey. If no `block_name`, lists all block names. If `block_name` given, displays its attributes (masking `password` unless `--reveal` or `--raw` or `--json` is passed). If `--attr` given with `--raw`, prints exact raw value to stdout for scripting. Wipes memory before exit. |
| `create` | `<block_name>`, `--attr name:type=value` (repeatable), `--secret name:type` (repeatable, prompts via `getpass` to avoid shell history), `--file name:type=path` (repeatable, loads file content e.g. `.pem`) | Prompts for YubiKey, decrypts existing vault, inserts block (**silently overwrites if `<block_name>` already exists**), re-encrypts, atomically saves, wipes memory. |
| `edit` | `<block_name>`, `--set name:type=value` (repeatable), `--set-secret name:type` (repeatable), `--set-file name:type=path` (repeatable), `--delete-attr <name>` (repeatable) | Prompts for YubiKey, decrypts vault, modifies existing block (errors if block does not exist), re-encrypts, saves, wipes memory. |
| `delete` | `<block_name>`, `--attr <name>` (optional) | Prompts for YubiKey, decrypts vault, deletes either the specified attribute or the entire block, re-encrypts, saves, wipes memory. |
| `batch` | `--stdin` | Reads a JSON list of `upsert`/`delete` operations from stdin, applies all atomically in a single YubiKey touch, saves, wipes memory. |

---

## 5. Step-by-Step Implementation Plan

Execute each step sequentially. Do not proceed to the next step until the current step's **Verification** passes.

### Step 1: Project Scaffolding & Configuration
- **Goal**: Initialize the Python package structure, dependencies, configuration resolver, and test harness.
- **Files Affected**:
  - `pyproject.toml`
  - `src/keyblock/__init__.py`
  - `src/keyblock/config.py`
  - `tests/conftest.py`
- **Implementation Details**:
  - Configure `pyproject.toml` using `setuptools` with `src/` layout, Python `>=3.12`, exact runtime & dev dependencies listed in Section 2, console script entry points (`keyblock-cli = "keyblock.cli.main:app"`), GUI script entry point (`keyblock = "keyblock.gui.app:main"`), and `ruff` + `pytest` configuration.
  - In `config.py`, implement `get_vault_dir(override: Path | None = None) -> Path` resolving `override` -> `os.environ.get("KEYBLOCK_DIR")` -> `Path(os.environ["APPDATA"]) / "KeyBlock"` -> fallback `Path.home() / "AppData" / "Roaming" / "KeyBlock"`. Define `VAULT_FILENAME = "vault.kbv"`, `RP_ID = "keyblock.local"`, `DEFAULT_SESSION_TTL_SECONDS = 45`, `MAX_SESSION_TTL_SECONDS = 300`, `CLIPBOARD_TTL_SECONDS = 15`.
- **Verification**:
  - Run `pip install -e ".[dev]"` and `python -c "import keyblock; from keyblock.config import get_vault_dir; print(get_vault_dir())"`.

### Step 2: Strict Memory Security Module & Data Models
- **Goal**: Build `SecureBytes` with Windows `RtlSecureZeroMemory` wiping, process hardening, and typed vault data models (`Attribute`, `Block`, `PendingChangeSet`).
- **Files Affected**:
  - `src/keyblock/security/__init__.py`
  - `src/keyblock/security/memory.py`
  - `src/keyblock/models.py`
  - `tests/test_memory.py`
- **Implementation Details**:
  - Implement `SecureBytes` in `memory.py` with `wipe()`, context manager, redacted `__repr__`/`__str__`, `from_str()`, `to_ephemeral_str()`, `as_memoryview()`, and `clone()`.
  - Implement `secure_zero_bytearray(buf: bytearray)` using `ctypes.windll.kernel32.RtlSecureZeroMemory` on Windows (with `ctypes.memset` fallback) operating on `(ctypes.c_char * len(buf)).from_buffer(buf)`.
  - Implement `harden_process()` to suppress Windows crash error boxes.
  - Implement `AttributeType`, `Attribute` (with validation for `NUMBER` using `Decimal`, non-empty trimmed names), `Block`, and `PendingChangeSet` (with `stage_upsert`, `stage_delete`, `summary`, `wipe`).
  - Write unit tests in `tests/test_memory.py` verifying raw buffer memory is overwritten with zero bytes before clearing, `__repr__` never leaks plaintext, and `PendingChangeSet.wipe()` zeroes all nested `SecureBytes`.
- **Verification**:
  - Run `pytest tests/test_memory.py -v`.

### Step 3: Cryptographic Engine & Atomic Vault Storage
- **Goal**: Implement HKDF-SHA256 + AES-256-GCM encryption/decryption with check value verification, AAD binding, and atomic file persistence.
- **Files Affected**:
  - `src/keyblock/security/crypto.py`
  - `src/keyblock/storage/__init__.py`
  - `src/keyblock/storage/vault_store.py`
  - `tests/test_crypto.py`
- **Implementation Details**:
  - Define custom exceptions: `VaultError`, `VaultNotFoundError`, `VaultCorruptedError`, `VaultAuthenticationError`.
  - In `crypto.py`, implement:
    - `derive_keys(prf_secret: SecureBytes, kdf_salt: bytes) -> tuple[SecureBytes, SecureBytes]` returning `(check_key, data_key)`.
    - `build_aad(format_version: int, rp_id: str, credential_id_b64: str, prf_salt_b64: str, kdf_salt_b64: str) -> bytes`.
    - `encrypt_vault_envelope(prf_secret: SecureBytes, credential_id: bytes, prf_salt: bytes, kdf_salt: bytes, blocks: dict[str, Block]) -> dict[str, Any]` — generates fresh 12-byte `check_nonce` and `data_nonce`, encrypts `CHECK_VALUE_PLAINTEXT` and JSON blocks payload, immediately wipes `check_key`, `data_key`, and temporary plaintext `bytearray` inside `finally:`.
    - `decrypt_vault_envelope(prf_secret: SecureBytes, envelope: dict[str, Any]) -> dict[str, Block]` — verifies `check_ciphertext` first (raising `VaultAuthenticationError` on mismatch or `InvalidTag`), decrypts payload into `dict[str, Block]` (with `SecureBytes` attribute values), and wipes `check_key`, `data_key`, and plaintext buffer inside `finally:`.
  - In `vault_store.py`, implement `VaultStore(vault_dir: Path)` with `exists()`, `read_envelope()`, and `write_envelope_atomic(envelope)` (ensures directory exists, writes `.tmp` + `fsync`, backs up existing `.kbv` to `.bak`, replaces via `os.replace`).
  - Write thorough tests in `tests/test_crypto.py`: round-trip encryption/decryption of all 5 attribute types, wrong key rejection, check value corruption rejection, AAD header tampering rejection, and nonce uniqueness across saves.
- **Verification**:
  - Run `pytest tests/test_crypto.py -v`.

### Step 4: FIDO2 YubiKey Provider (`WindowsClient` + Fallback + Mock)
- **Goal**: Implement FIDO2 WebAuthn `prf` (`hmac-secret`) credential registration and secret derivation for Windows YubiKeys, plus a deterministic mock provider for tests.
- **Files Affected**:
  - `src/keyblock/security/fido2_provider.py`
  - `tests/conftest.py`
- **Implementation Details**:
  - Define `Fido2Provider(ABC)` with:
    - `register_credential(self, prf_salt: bytes, window_handle: int | None = None) -> tuple[bytes, SecureBytes]`
    - `derive_secret(self, credential_id: bytes, prf_salt: bytes, window_handle: int | None = None) -> SecureBytes`
  - Define typed exceptions: `YubiKeyError`, `YubiKeyCancelledError`, `YubiKeyNotFoundError`, `YubiKeyUnsupportedError`.
  - Implement `WindowsFido2Provider(Fido2Provider)` using `python-fido2` v2.x (`WindowsClient` with `DefaultClientDataCollector("https://keyblock.local")` and `allow_hmac_secret=True`, with `Fido2Client` HID fallback when elevated).
  - Translate `fido2` client errors / Windows WebAuthn cancel codes cleanly into user-friendly exceptions.
  - Implement `MockFido2Provider(Fido2Provider)` for automated testing (supports simulating wrong key and cancellation).
- **Verification**:
  - Run `python -c "from keyblock.security.fido2_provider import WindowsFido2Provider, MockFido2Provider; print('FIDO2 provider loaded')"` and confirm `MockFido2Provider` round-trips deterministically.

### Step 5: Core Vault Service & Ephemeral Session Manager
- **Goal**: Wire together `VaultStore`, `crypto`, and `Fido2Provider` into `VaultService` (zero key caching) and `EphemeralVaultSession` (strict TTL + pending overlay + wipe).
- **Files Affected**:
  - `src/keyblock/core/__init__.py`
  - `src/keyblock/core/vault_service.py`
  - `src/keyblock/core/session.py`
  - `tests/test_vault_service.py`
- **Implementation Details**:
  - `VaultService(store: VaultStore, fido2: Fido2Provider)`:
    - `is_initialized() -> bool`
    - `setup(window_handle: int | None = None, force: bool = False) -> Path`: generates 32-byte `prf_salt` and 32-byte `kdf_salt`, calls `fido2.register_credential(...)`, encrypts empty vault + check value using `with prf_secret:`, writes atomically, ensures `prf_secret` is wiped before returning.
    - `read_vault(window_handle: int | None = None) -> dict[str, Block]`: reads envelope, calls `fido2.derive_secret(...)` inside `with prf_secret:`, verifies check value and decrypts blocks, wipes `prf_secret` immediately, returns `dict[str, Block]`.
    - `store_pending(pending: PendingChangeSet, window_handle: int | None = None) -> int`: reads current envelope from disk, calls `fido2.derive_secret(...)` inside `with prf_secret:`, decrypts current blocks, applies `pending.deletes` and `pending.upserts` (**overwriting existing blocks silently without prompting**), re-encrypts with fresh nonces, writes atomically, wipes decrypted blocks + keys in `finally:`, and wipes `pending` upon success. Returns count of applied operations.
  - `EphemeralVaultSession`:
    - Holds currently decrypted `blocks: dict[str, Block]` with `loaded_at`, `last_activity_at`, `ttl_seconds`, `max_lifetime_seconds`.
    - `remaining_seconds() -> int`, `touch() -> None`, `is_expired() -> bool`.
    - `merged_view(pending: PendingChangeSet) -> dict[str, tuple[Block | None, str]]` returning combined state (`"saved"`, `"modified"`, `"new"`, `"deleted"`) for GUI rendering without mutating decrypted baseline.
    - `wipe() -> None`: wipes every `Block` in session, clears dictionary, calls `gc.collect()`.
  - Write comprehensive tests in `tests/test_vault_service.py` covering setup, read, create without prior read, silent overwrite on duplicate block name, edit, delete attribute, delete block, wrong YubiKey rejection, and `.bak` creation.
- **Verification**:
  - Run `pytest tests/test_vault_service.py -v`.

### Step 6: CLI Implementation (`keyblock-cli`)
- **Goal**: Implement full CLI parity using `typer` and `rich` with strict memory wiping on every command exit.
- **Files Affected**:
  - `src/keyblock/cli/__init__.py`
  - `src/keyblock/cli/main.py`
  - `src/keyblock/__main__.py`
  - `tests/test_cli.py`
- **Implementation Details**:
  - Implement all subcommands defined in Section 4.6 (`status`, `setup`, `read`, `create`, `edit`, `delete`, `batch`).
  - Parse `--attr name:type=value` cleanly (split on first `=`, then first `:` on the left side; default type to `string` if `:` is omitted; validate against `AttributeType`).
  - Support `--secret name[:type]` prompting via `getpass.getpass()` so passwords/cookies never touch shell history.
  - Support `--file name[:type]=path` to load `.pem`/`.crt`/cookie files cleanly.
  - Wrap every command body in `try ... finally:` wiping all `Block`s, `PendingChangeSet`, and calling `gc.collect()`.
  - In `src/keyblock/__main__.py`, launch GUI if `len(sys.argv) == 1`, else invoke CLI `app()`.
  - Write tests in `tests/test_cli.py` using `typer.testing.CliRunner` and `MockFido2Provider` covering every command, `--json`, `--raw`, silent overwrite, and error exit codes.
- **Verification**:
  - Run `pytest tests/test_cli.py -v`.

### Step 7: Stylish Dark-Mode PySide6 GUI & Workers
- **Goal**: Build the complete modern Qt6 GUI: Setup Wizard (with restart), 3-Button Main Hub, Create Block Dialog, Read/Edit/Delete Dialog with live auto-wipe countdown, and non-blocking YubiKey workers.
- **Files Affected**:
  - `src/keyblock/gui/__init__.py`
  - `src/keyblock/gui/theme.py`
  - `src/keyblock/gui/workers.py`
  - `src/keyblock/gui/widgets.py`
  - `src/keyblock/gui/setup_window.py`
  - `src/keyblock/gui/create_block_dialog.py`
  - `src/keyblock/gui/read_edit_dialog.py`
  - `src/keyblock/gui/main_window.py`
  - `src/keyblock/gui/app.py`
  - `tests/test_gui.py`
- **Implementation Details**:
  - **`theme.py`**: Apply dark slate QSS stylesheet (`#0F1419` window, `#18202A` cards, rounded buttons, clear focus rings, type pill badges, crisp spacing).
  - **`workers.py`**: Implement `YubiKeyWorker(QThread)` running `setup`, `read_vault`, or `store_pending` off the GUI thread and emitting `succeeded(object)` or `failed(str)` signals, paired with a clean modal busy overlay dialog (`"Waiting for YubiKey — complete the Windows Security prompt..."`).
  - **`widgets.py`**:
    - `SecureClipboardManager(QObject)` with 15-second auto-clear timer + hash check + `clear_if_owned()`.
    - `AttributeRowWidget` adapting its input controls to `string`, `number`, `password`, `certificate` (`.pem`/`.crt` file loader + multiline dialog), and `session_cookie`, plus `scrub()` method that overwrites all child text fields before clearing.
  - **`setup_window.py`**: Guides user through FIDO2 setup, runs `VaultService.setup()` via `YubiKeyWorker`, shows confirmation, and restarts the app cleanly via `QProcess.startDetached` (preserving frozen `.exe` vs. `python -m keyblock` launch arguments) + `QApplication.quit()`.
  - **`main_window.py`**: Displays **exactly 3 primary buttons**: **Read**, **Create**, **Store** (with pending count badge on Store, subtle status toast, and subtle Discard Pending link only when pending changes exist). Minimizing the main window triggers immediate memory wipe of any active session.
  - **`create_block_dialog.py`**: Unique identifier input, dynamic `AttributeRowWidget` list, **OK** and **Cancel**. On OK, stages `UPSERT` in `PendingChangeSet` and scrubs inputs.
  - **`read_edit_dialog.py`**: Left block list (with filter + Pending status tags + Delete Block), right attribute viewer/editor (reveal/copy with 15s auto-clear, add/edit/delete attributes, Apply Changes to Pending), top live `Auto-wipe in XXs` countdown bar + `Lock & Wipe Now` button. Installs event filter to reset inactivity countdown on user interaction up to hard cap. Scrubs all widgets and wipes `EphemeralVaultSession` on close, timeout, minimize, or Lock.
  - **`app.py`**: Calls `harden_process()`, attaches `aboutToQuit` and `atexit` hooks to wipe session, pending changes, and clipboard, and routes to `SetupWindow` if `not service.is_initialized()` else `MainWindow`.
  - Write automated GUI tests in `tests/test_gui.py` using `pytest-qt` (`qtbot`) verifying setup mode trigger, 3-button hub, creating a block (staging pending), reading/editing/deleting, silent overwrite on Store, auto-wipe countdown triggering widget scrub + session wipe, and minimize wipe.
- **Verification**:
  - Run `pytest tests/test_gui.py -v` and full suite `pytest -v`.

### Step 8: Windows Executable Packaging (PyInstaller) & Final Validation
- **Goal**: Package `KeyBlock.exe` (GUI) and `keyblock-cli.exe` (CLI) as standalone Windows executables and verify linting and full test suite.
- **Files Affected**:
  - `pyinstaller/keyblock_gui.spec`
  - `pyinstaller/keyblock_cli.spec`
  - `build.ps1`
- **Implementation Details**:
  - Configure `pyinstaller/keyblock_gui.spec` (`console=False`, `onefile=True`, name `KeyBlock`, explicit `hiddenimports` for `fido2.client.windows`, `fido2.hid.windows`, `cryptography.hazmat.backends.openssl`, `PySide6.QtCore`, `PySide6.QtGui`, `PySide6.QtWidgets`).
  - Configure `pyinstaller/keyblock_cli.spec` (`console=True`, `onefile=True`, name `keyblock-cli`, excluding `PySide6` to keep the CLI binary compact and fast).
  - Create `build.ps1` that runs `ruff check .`, `pytest -v`, builds both `.spec` files into `dist/`, and performs a smoke test (`.\dist\keyblock-cli.exe status`).
- **Verification**:
  - Run `ruff check .`
  - Run `pytest -v`
  - Run `.\build.ps1` on Windows and verify both `dist\KeyBlock.exe` and `dist\keyblock-cli.exe` are produced and `.\dist\keyblock-cli.exe status` exits cleanly with code `0`.

---

## 6. Coding Standards & Guardrails

1. **Zero Placeholders**: Never leave `TODO`, `pass`, `NotImplementedError` (outside ABC methods), or stubbed crypto/UI logic anywhere in the codebase.
2. **Strict Memory Hygiene**:
   - NEVER cache `prf_secret`, `check_key`, or `data_key` on any instance attribute or module global.
   - NEVER pass raw secret values to `logging`, `print` (outside explicit CLI `read` output), exception messages, or tracebacks.
   - NEVER write decrypted vault JSON or unencrypted pending updates to disk, temp directories, or registry.
   - ALWAYS wrap every key and secret buffer in `SecureBytes` and wipe inside `finally:` blocks.
   - ALWAYS scrub Qt input widgets before closing dialogs or timing out sessions.
3. **Silent Overwrite Rule**: Creating a block whose identifier already exists in the stored vault MUST silently overwrite the existing block when **Store** executes—do NOT display a confirmation dialog or fail with a duplicate-key error on Store.
4. **Type Hints & Code Quality**: Use strict Python 3.12+ type annotations (`from __future__ import annotations`), `pathlib.Path` for all file paths, and keep all modules compliant with `ruff check .`.
5. **Non-Blocking GUI**: Every FIDO2 YubiKey operation in the GUI MUST run inside a `QThread` worker so Windows WebAuthn prompts never freeze the Qt event loop.
6. **Non-Admin Windows Execution**: Prefer `fido2.client.windows.WindowsClient` so end users can run `KeyBlock.exe` and `keyblock-cli.exe` under standard non-administrator Windows user accounts.
7. **Atomic Persistence**: Never overwrite `vault.kbv` directly in place; always write to `vault.kbv.tmp`, `fsync`, rotate backup to `vault.kbv.bak`, and swap via `os.replace`.