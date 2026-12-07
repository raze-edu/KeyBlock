"""Typer CLI implementation for KeyBlock with strict memory zeroization."""

from __future__ import annotations

import gc
import getpass
import json
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from keyblock.config import get_vault_dir
from keyblock.core.vault_service import VaultService
from keyblock.models import (
    Attribute,
    AttributeType,
    Block,
    PendingChangeSet,
    PendingOpType,
    utc_now_iso,
)
from keyblock.security.crypto import VaultError
from keyblock.security.fido2_provider import (
    Fido2Provider,
    WindowsFido2Provider,
    YubiKeyError,
)
from keyblock.security.memory import SecureBytes, harden_process
from keyblock.storage.vault_store import VaultStore

ProviderFactory = Callable[[], Fido2Provider]

_provider_factory: ProviderFactory = WindowsFido2Provider

app = typer.Typer(
    name="keyblock",
    help="KeyBlock FIDO2 YubiKey-backed credential and attribute-block vault.",
    no_args_is_help=True,
)


def set_provider_factory(factory: ProviderFactory | None) -> None:
    """Set the FIDO2 provider factory (pass None to restore WindowsFido2Provider)."""
    global _provider_factory
    _provider_factory = WindowsFido2Provider if factory is None else factory


def get_provider_factory() -> ProviderFactory:
    """Return the active FIDO2 provider factory."""
    return _provider_factory


def _out_console() -> Console:
    return Console()


def _err_console() -> Console:
    return Console(stderr=True)


def _fail(message: str, code: int = 1) -> typer.Exit:
    _err_console().print(f"[bold red]Error:[/bold red] {message}")
    return typer.Exit(code=code)


def _get_vault_dir_from_ctx(ctx: typer.Context) -> Path:
    if isinstance(ctx.obj, Path):
        return ctx.obj
    return get_vault_dir()


def _build_service(ctx: typer.Context) -> VaultService:
    store = VaultStore(_get_vault_dir_from_ctx(ctx))
    provider = _provider_factory()
    return VaultService(store=store, fido2=provider)


def _parse_name_and_type(
    left: str, *, default_type: AttributeType
) -> tuple[str, AttributeType]:
    if ":" in left:
        raw_name, raw_type = left.split(":", 1)
        type_str = raw_type.strip()
        if not type_str:
            raise ValueError("Attribute type after ':' must not be empty")
        try:
            attr_type = AttributeType(type_str)
        except ValueError as exc:
            valid = ", ".join(t.value for t in AttributeType)
            raise ValueError(
                f"Invalid attribute type '{type_str}'. Expected one of: {valid}"
            ) from exc
    else:
        raw_name = left
        attr_type = default_type

    name = raw_name.strip()
    if not name:
        raise ValueError("Attribute name must not be empty")
    return name, attr_type


def _parse_attr_spec(spec: str) -> Attribute:
    if "=" not in spec:
        raise ValueError("Expected attribute format 'name[:type]=value'")
    left, raw_value = spec.split("=", 1)
    name, attr_type = _parse_name_and_type(left, default_type=AttributeType.STRING)
    return Attribute(
        name=name,
        attr_type=attr_type,
        value=SecureBytes.from_str(raw_value),
    )


def _parse_file_spec(spec: str) -> Attribute:
    if "=" not in spec:
        raise ValueError("Expected file attribute format 'name[:type]=path'")
    left, raw_path = spec.split("=", 1)
    name, attr_type = _parse_name_and_type(left, default_type=AttributeType.STRING)
    path_str = raw_path.strip()
    if not path_str:
        raise ValueError(f"File path for attribute '{name}' must not be empty")
    file_path = Path(path_str).expanduser()
    if not file_path.is_file():
        raise ValueError(f"File not found for attribute '{name}': {file_path}")
    try:
        content = file_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"Unable to read UTF-8 file '{file_path}': {exc}") from exc
    return Attribute(
        name=name,
        attr_type=attr_type,
        value=SecureBytes.from_str(content),
    )


def _prompt_secret_spec(spec: str) -> Attribute:
    name, attr_type = _parse_name_and_type(spec, default_type=AttributeType.PASSWORD)
    raw_secret = getpass.getpass(f"Enter secret for '{name}' ({attr_type.value}): ")
    secret_buf = SecureBytes.from_str(raw_secret)
    del raw_secret
    try:
        return Attribute(name=name, attr_type=attr_type, value=secret_buf)
    except Exception:
        secret_buf.wipe()
        raise


def _collect_attributes(
    attrs: list[str],
    files: list[str],
    secrets: list[str],
) -> dict[str, Attribute]:
    collected: dict[str, Attribute] = {}
    try:
        for spec in attrs:
            attr = _parse_attr_spec(spec)
            prior = collected.get(attr.name)
            if prior is not None:
                prior.wipe()
            collected[attr.name] = attr

        for spec in files:
            attr = _parse_file_spec(spec)
            prior = collected.get(attr.name)
            if prior is not None:
                prior.wipe()
            collected[attr.name] = attr

        for spec in secrets:
            attr = _prompt_secret_spec(spec)
            prior = collected.get(attr.name)
            if prior is not None:
                prior.wipe()
            collected[attr.name] = attr
    except Exception:
        for attr in collected.values():
            attr.wipe()
        collected.clear()
        raise
    return collected


def _wipe_blocks(blocks: dict[str, Block]) -> None:
    for block in blocks.values():
        block.wipe()
    blocks.clear()


def _format_display_value(attr: Attribute, *, reveal: bool) -> str:
    if attr.attr_type is AttributeType.PASSWORD and not reveal:
        return "••••••••"
    return attr.value.to_ephemeral_str()


@app.callback()
def main_callback(
    ctx: typer.Context,
    vault_dir: Annotated[
        Path | None,
        typer.Option(
            "--vault-dir",
            help="Vault directory override (defaults to KEYBLOCK_DIR or %APPDATA%\\KeyBlock).",
            dir_okay=True,
            file_okay=False,
        ),
    ] = None,
) -> None:
    """Initialize process hardening and resolve the target vault directory."""
    harden_process()
    ctx.obj = get_vault_dir(vault_dir)


@app.command()
def status(
    ctx: typer.Context,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit vault status as JSON."),
    ] = False,
) -> None:
    """Show vault initialization status, file path, and format metadata (no YubiKey needed)."""
    store = VaultStore(_get_vault_dir_from_ctx(ctx))
    initialized = store.exists()
    format_version: int | None = None
    rp_id: str | None = None
    metadata_error: str | None = None

    if initialized:
        try:
            envelope = store.read_envelope()
            raw_ver = envelope.get("format_version")
            format_version = int(raw_ver) if isinstance(raw_ver, int) else None
            raw_rp = envelope.get("rp_id")
            rp_id = str(raw_rp) if isinstance(raw_rp, str) else None
        except VaultError as exc:
            metadata_error = str(exc)

    payload: dict[str, Any] = {
        "initialized": initialized,
        "vault_path": str(store.vault_path),
        "vault_dir": str(store.vault_dir),
        "backup_exists": store.backup_path.is_file(),
        "format_version": format_version,
        "rp_id": rp_id,
    }
    if metadata_error is not None:
        payload["error"] = metadata_error

    if json_output:
        typer.echo(json.dumps(payload, indent=2))
        return

    table = Table(show_header=False, box=None, padding=(0, 2))
    table.add_column("Field", style="bold cyan")
    table.add_column("Value")
    status_label = (
        "[green]Initialized[/green]" if initialized else "[yellow]Not initialized[/yellow]"
    )
    table.add_row("Status", status_label)
    table.add_row("Vault Path", str(store.vault_path))
    table.add_row("Backup Exists", "Yes" if payload["backup_exists"] else "No")
    if format_version is not None:
        table.add_row("Format Version", str(format_version))
    if rp_id is not None:
        table.add_row("RP ID", rp_id)
    if metadata_error is not None:
        table.add_row("Metadata Error", f"[red]{metadata_error}[/red]")

    _out_console().print(Panel(table, title="KeyBlock Vault Status", expand=False))
    if not initialized:
        _out_console().print("Run [bold]keyblock-cli setup[/bold] to initialize your vault.")


@app.command()
def setup(
    ctx: typer.Context,
    force: Annotated[
        bool,
        typer.Option("--force", help="Overwrite an existing vault.kbv if present."),
    ] = False,
) -> None:
    """Register a FIDO2 YubiKey credential and initialize an empty encrypted vault."""
    service = _build_service(ctx)
    try:
        if service.is_initialized() and not force:
            raise _fail(
                f"Vault already exists at {service.store.vault_path}. "
                "Pass --force to re-initialize."
            )

        _out_console().print(
            "Insert your YubiKey (if not inserted already) and touch it when prompted..."
        )
        vault_path = service.setup(force=force)
        _out_console().print(
            f"[bold green]Vault initialized successfully:[/bold green] {vault_path}"
        )
    except (VaultError, YubiKeyError) as exc:
        raise _fail(str(exc)) from exc
    finally:
        gc.collect()


@app.command()
def read(
    ctx: typer.Context,
    block_name: Annotated[
        str | None,
        typer.Argument(help="Optional block identifier to inspect."),
    ] = None,
    attr: Annotated[
        str | None,
        typer.Option("--attr", help="Specific attribute name to read from block_name."),
    ] = None,
    reveal: Annotated[
        bool,
        typer.Option("--reveal", help="Display password values instead of masking them."),
    ] = False,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit decrypted output as JSON."),
    ] = False,
    raw: Annotated[
        bool,
        typer.Option("--raw", help="Write exact raw attribute value to stdout."),
    ] = False,
) -> None:
    """Decrypt vault via YubiKey and list blocks or display a block's attributes."""
    if raw and (block_name is None or attr is None):
        raise _fail("--raw requires both <block_name> and --attr <name>.")
    if attr is not None and block_name is None:
        raise _fail("--attr requires <block_name>.")
    if raw and json_output:
        raise _fail("--raw and --json cannot be used together.")

    service = _build_service(ctx)
    blocks: dict[str, Block] = {}
    try:
        blocks = service.read_vault()

        if block_name is None:
            if json_output:
                payload = {
                    "blocks": [
                        {
                            "name": blk.name,
                            "updated_at": blk.updated_at,
                            "attributes": list(blk.attributes.keys()),
                        }
                        for blk in blocks.values()
                    ]
                }
                typer.echo(json.dumps(payload, indent=2))
                return

            if not blocks:
                _out_console().print("[dim]Vault is empty (no blocks stored).[/dim]")
                return

            table = Table(title="Stored Blocks")
            table.add_column("Block Name", style="bold cyan")
            table.add_column("Attributes", justify="right")
            table.add_column("Updated At", style="dim")
            for blk in blocks.values():
                table.add_row(blk.name, str(len(blk.attributes)), blk.updated_at)
            _out_console().print(table)
            return

        target_name = block_name.strip()
        block = blocks.get(target_name)
        if block is None:
            raise _fail(f"Block '{target_name}' not found.")

        if attr is not None:
            attr_name = attr.strip()
            attr_obj = block.attributes.get(attr_name)
            if attr_obj is None:
                raise _fail(
                    f"Attribute '{attr_name}' not found in block '{target_name}'."
                )

            if raw:
                typer.echo(attr_obj.value.to_ephemeral_str(), nl=False)
                return

            if json_output:
                payload = {
                    "block": block.name,
                    "updated_at": block.updated_at,
                    "attribute": {
                        "name": attr_obj.name,
                        "type": attr_obj.attr_type.value,
                        "value": attr_obj.value.to_ephemeral_str(),
                    },
                }
                typer.echo(json.dumps(payload, indent=2))
                return

            table = Table(title=f"Block: {block.name}")
            table.add_column("Attribute", style="bold cyan")
            table.add_column("Type", style="magenta")
            table.add_column("Value")
            table.add_row(
                attr_obj.name,
                attr_obj.attr_type.value,
                _format_display_value(attr_obj, reveal=reveal),
            )
            _out_console().print(table)
            return

        if json_output:
            payload = {
                "name": block.name,
                "updated_at": block.updated_at,
                "attributes": [
                    {
                        "name": a.name,
                        "type": a.attr_type.value,
                        "value": a.value.to_ephemeral_str(),
                    }
                    for a in block.attributes.values()
                ],
            }
            typer.echo(json.dumps(payload, indent=2))
            return

        table = Table(title=f"Block: {block.name} (updated {block.updated_at})")
        table.add_column("Attribute", style="bold cyan")
        table.add_column("Type", style="magenta")
        table.add_column("Value")
        for a in block.attributes.values():
            table.add_row(
                a.name,
                a.attr_type.value,
                _format_display_value(a, reveal=reveal),
            )
        _out_console().print(table)
    except (VaultError, YubiKeyError) as exc:
        raise _fail(str(exc)) from exc
    finally:
        _wipe_blocks(blocks)
        gc.collect()


@app.command()
def create(
    ctx: typer.Context,
    block_name: Annotated[
        str,
        typer.Argument(help="Unique block identifier (silently overwrites if existing)."),
    ],
    attr: Annotated[
        list[str] | None,
        typer.Option(
            "--attr",
            help="Attribute in 'name[:type]=value' format (default type: string).",
        ),
    ] = None,
    secret: Annotated[
        list[str] | None,
        typer.Option(
            "--secret",
            help="Prompt securely via getpass for 'name[:type]' (default type: password).",
        ),
    ] = None,
    file: Annotated[
        list[str] | None,
        typer.Option(
            "--file",
            help="Load UTF-8 file content in 'name[:type]=path' format (default type: string).",
        ),
    ] = None,
) -> None:
    """Create (or silently overwrite) a block and save it to the encrypted vault."""
    service = _build_service(ctx)
    pending = PendingChangeSet()
    block: Block | None = None
    attrs: dict[str, Attribute] = {}

    try:
        attrs = _collect_attributes(attr or [], file or [], secret or [])
        block = Block(name=block_name, attributes=attrs)
        attrs = {}  # ownership transferred to block
        pending.stage_upsert(block)
        block = None  # ownership transferred to pending
        service.store_pending(pending)
        _out_console().print(
            f"[bold green]Block '{block_name.strip()}' saved to vault.[/bold green]"
        )
    except (VaultError, YubiKeyError, ValueError, TypeError) as exc:
        raise _fail(str(exc)) from exc
    finally:
        for a in attrs.values():
            a.wipe()
        attrs.clear()
        if block is not None:
            block.wipe()
        pending.wipe()
        gc.collect()


@app.command()
def edit(
    ctx: typer.Context,
    block_name: Annotated[
        str,
        typer.Argument(help="Existing block identifier to modify."),
    ],
    set_attr: Annotated[
        list[str] | None,
        typer.Option(
            "--set",
            help="Set/add attribute in 'name[:type]=value' format (default type: string).",
        ),
    ] = None,
    set_secret: Annotated[
        list[str] | None,
        typer.Option(
            "--set-secret",
            help="Prompt securely via getpass to set 'name[:type]' (default type: password).",
        ),
    ] = None,
    set_file: Annotated[
        list[str] | None,
        typer.Option(
            "--set-file",
            help="Load UTF-8 file content to set 'name[:type]=path' (default type: string).",
        ),
    ] = None,
    delete_attr: Annotated[
        list[str] | None,
        typer.Option(
            "--delete-attr",
            help="Delete an attribute by name from the block.",
        ),
    ] = None,
) -> None:
    """Modify an existing block (set/add attributes or delete attributes) and re-encrypt."""
    attrs_in = set_attr or []
    secrets_in = set_secret or []
    files_in = set_file or []
    deletes_in = [name.strip() for name in (delete_attr or [])]

    if not (attrs_in or secrets_in or files_in or deletes_in):
        raise _fail(
            "Provide at least one --set, --set-secret, --set-file, or --delete-attr option."
        )
    if any(not name for name in deletes_in):
        raise _fail("--delete-attr name must not be empty.")

    service = _build_service(ctx)
    blocks: dict[str, Block] = {}
    new_attrs: dict[str, Attribute] = {}
    updated_block: Block | None = None
    pending = PendingChangeSet()

    try:
        new_attrs = _collect_attributes(attrs_in, files_in, secrets_in)
        blocks = service.read_vault()

        target_name = block_name.strip()
        existing = blocks.get(target_name)
        if existing is None:
            raise _fail(f"Block '{target_name}' not found.")

        updated_block = existing.clone()
        _wipe_blocks(blocks)

        for del_name in deletes_in:
            removed = updated_block.attributes.pop(del_name, None)
            if removed is None:
                raise _fail(
                    f"Attribute '{del_name}' not found in block '{target_name}'."
                )
            removed.wipe()

        for attr_name, new_attr in new_attrs.items():
            prior = updated_block.attributes.pop(attr_name, None)
            if prior is not None:
                prior.wipe()
            updated_block.attributes[attr_name] = new_attr
        new_attrs.clear()  # ownership transferred to updated_block

        updated_block.updated_at = utc_now_iso()
        pending.stage_upsert(updated_block)
        updated_block = None  # ownership transferred to pending

        service.store_pending(pending)
        _out_console().print(
            f"[bold green]Block '{target_name}' updated and saved.[/bold green]"
        )
    except (VaultError, YubiKeyError, ValueError, TypeError) as exc:
        raise _fail(str(exc)) from exc
    finally:
        for a in new_attrs.values():
            a.wipe()
        new_attrs.clear()
        if updated_block is not None:
            updated_block.wipe()
        _wipe_blocks(blocks)
        pending.wipe()
        gc.collect()


@app.command()
def delete(
    ctx: typer.Context,
    block_name: Annotated[
        str,
        typer.Argument(help="Existing block identifier to delete or modify."),
    ],
    attr: Annotated[
        str | None,
        typer.Option("--attr", help="Delete only this attribute instead of the whole block."),
    ] = None,
) -> None:
    """Delete an entire block or a single attribute from an existing block."""
    service = _build_service(ctx)
    blocks: dict[str, Block] = {}
    updated_block: Block | None = None
    pending = PendingChangeSet()

    try:
        blocks = service.read_vault()
        target_name = block_name.strip()
        existing = blocks.get(target_name)
        if existing is None:
            raise _fail(f"Block '{target_name}' not found.")

        if attr is None:
            _wipe_blocks(blocks)
            pending.stage_delete(target_name)
            service.store_pending(pending)
            _out_console().print(
                f"[bold green]Block '{target_name}' deleted from vault.[/bold green]"
            )
            return

        attr_name = attr.strip()
        if attr_name not in existing.attributes:
            _wipe_blocks(blocks)
            raise _fail(
                f"Attribute '{attr_name}' not found in block '{target_name}'."
            )

        updated_block = existing.clone()
        _wipe_blocks(blocks)

        removed = updated_block.attributes.pop(attr_name)
        removed.wipe()
        updated_block.updated_at = utc_now_iso()

        pending.stage_upsert(updated_block)
        updated_block = None  # ownership transferred to pending
        service.store_pending(pending)
        _out_console().print(
            f"[bold green]Attribute '{attr_name}' deleted from block '{target_name}'.[/bold green]"
        )
    except (VaultError, YubiKeyError, ValueError) as exc:
        raise _fail(str(exc)) from exc
    finally:
        if updated_block is not None:
            updated_block.wipe()
        _wipe_blocks(blocks)
        pending.wipe()
        gc.collect()


def _parse_batch_operations(raw_json: str, pending: PendingChangeSet) -> None:
    try:
        operations = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON input: {exc}") from exc

    if not isinstance(operations, list):
        raise ValueError("Batch input must be a JSON array of operations.")

    for idx, entry in enumerate(operations):
        if not isinstance(entry, dict):
            raise ValueError(f"Batch item at index {idx} must be a JSON object.")

        raw_op = entry.get("op")
        if not isinstance(raw_op, str):
            raise ValueError(f"Batch item at index {idx} is missing string field 'op'.")
        try:
            op = PendingOpType(raw_op.strip().lower())
        except ValueError as exc:
            raise ValueError(
                f"Unsupported batch op '{raw_op}' at index {idx}; expected 'upsert' or 'delete'."
            ) from exc

        block_name = entry.get("block")
        if not isinstance(block_name, str) or not block_name.strip():
            raise ValueError(f"Batch item at index {idx} requires a non-empty string 'block'.")

        if op is PendingOpType.DELETE:
            pending.stage_delete(block_name)
            continue

        attrs_raw = entry.get("attributes", [])
        if not isinstance(attrs_raw, list):
            raise ValueError(
                f"Batch upsert for '{block_name}' must provide 'attributes' as a list."
            )

        attrs: dict[str, Attribute] = {}
        try:
            for attr_idx, attr_entry in enumerate(attrs_raw):
                if not isinstance(attr_entry, dict):
                    raise ValueError(
                        f"Attribute {attr_idx} in block '{block_name}' must be a JSON object."
                    )
                attr_name = attr_entry.get("name")
                if not isinstance(attr_name, str) or not attr_name.strip():
                    raise ValueError(
                        f"Attribute {attr_idx} in block '{block_name}' requires a non-empty 'name'."
                    )
                raw_type = attr_entry.get("type", AttributeType.STRING.value)
                if not isinstance(raw_type, str):
                    raise ValueError(
                        f"Attribute '{attr_name}' in block '{block_name}' has invalid 'type'."
                    )
                try:
                    attr_type = AttributeType(raw_type.strip())
                except ValueError as exc:
                    valid = ", ".join(t.value for t in AttributeType)
                    raise ValueError(
                        f"Invalid attribute type '{raw_type}' for '{attr_name}'. "
                        f"Expected one of: {valid}"
                    ) from exc

                raw_val = attr_entry.get("value")
                if isinstance(raw_val, str):
                    val_str = raw_val
                elif (
                    attr_type is AttributeType.NUMBER
                    and isinstance(raw_val, (int, float))
                    and not isinstance(raw_val, bool)
                ):
                    val_str = str(raw_val)
                else:
                    raise ValueError(
                        f"Attribute '{attr_name}' in block '{block_name}' "
                        "requires a string 'value'."
                    )

                built = Attribute(
                    name=attr_name,
                    attr_type=attr_type,
                    value=SecureBytes.from_str(val_str),
                )
                prior = attrs.get(built.name)
                if prior is not None:
                    prior.wipe()
                attrs[built.name] = built

            block = Block(name=block_name, attributes=attrs)
            attrs = {}  # ownership transferred
            pending.stage_upsert(block)
        except Exception:
            for a in attrs.values():
                a.wipe()
            attrs.clear()
            raise


@app.command()
def batch(
    ctx: typer.Context,
    stdin: Annotated[
        bool,
        typer.Option("--stdin", help="Read JSON list of upsert/delete operations from stdin."),
    ] = False,
) -> None:
    """Apply multiple upsert/delete operations atomically from stdin in one YubiKey touch."""
    if not stdin:
        raise _fail("Pass --stdin to read batch operations from standard input.")

    service = _build_service(ctx)
    pending = PendingChangeSet()
    raw_input = ""
    try:
        raw_input = typer.get_text_stream("stdin").read()
        _parse_batch_operations(raw_input, pending)
        del raw_input
        raw_input = ""

        if not pending.has_changes():
            _out_console().print("[dim]No batch operations provided; nothing changed.[/dim]")
            return

        applied = service.store_pending(pending)
        _out_console().print(
            f"[bold green]Applied {applied} batch operation(s) to vault.[/bold green]"
        )
    except (VaultError, YubiKeyError, ValueError, TypeError) as exc:
        raise _fail(str(exc)) from exc
    finally:
        del raw_input
        pending.wipe()
        gc.collect()
