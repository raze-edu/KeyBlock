"""Typer CliRunner and module entrypoint tests for KeyBlock CLI."""

from __future__ import annotations

import getpass
import json
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType

import pytest
from typer.testing import CliRunner

from keyblock import __main__ as entry_mod
from keyblock.cli.main import app, set_provider_factory
from keyblock.security.fido2_provider import MockFido2Provider

runner = CliRunner()


@pytest.fixture
def cli_fido2(mock_fido2: MockFido2Provider) -> Iterator[MockFido2Provider]:
    """Inject MockFido2Provider into the CLI for the duration of a test."""
    set_provider_factory(lambda: mock_fido2)
    try:
        yield mock_fido2
    finally:
        set_provider_factory(None)


def test_cli_never_imports_pyside6() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys, keyblock.cli.main; "
                "assert 'PySide6' not in sys.modules, 'PySide6 imported by CLI!'"
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_main_entrypoint_routing(monkeypatch: pytest.MonkeyPatch) -> None:
    called: dict[str, int] = {"gui": 0, "cli": 0}

    fake_gui_app = ModuleType("keyblock.gui.app")

    def _fake_gui_main() -> int:
        called["gui"] += 1
        return 0

    fake_gui_app.main = _fake_gui_main  # type: ignore[attr-defined]
    fake_gui_pkg = ModuleType("keyblock.gui")
    monkeypatch.setitem(sys.modules, "keyblock.gui", fake_gui_pkg)
    monkeypatch.setitem(sys.modules, "keyblock.gui.app", fake_gui_app)

    monkeypatch.setattr(sys, "argv", ["keyblock"])
    assert entry_mod.main() == 0
    assert called["gui"] == 1

    monkeypatch.setattr(
        "keyblock.cli.main.app",
        lambda: called.__setitem__("cli", called["cli"] + 1),
    )
    monkeypatch.setattr(sys, "argv", ["keyblock", "status"])
    assert entry_mod.main() == 0
    assert called["cli"] == 1


def test_status_uninitialized_and_initialized(
    vault_dir: Path, cli_fido2: MockFido2Provider
) -> None:
    res = runner.invoke(app, ["--vault-dir", str(vault_dir), "status", "--json"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.stdout)
    assert data["initialized"] is False
    assert data["format_version"] is None
    assert Path(data["vault_path"]) == vault_dir / "vault.kbv"

    res_text = runner.invoke(app, ["--vault-dir", str(vault_dir), "status"])
    assert res_text.exit_code == 0
    assert "Not initialized" in res_text.stdout

    # Setup and re-check status
    setup_res = runner.invoke(app, ["--vault-dir", str(vault_dir), "setup"])
    assert setup_res.exit_code == 0, setup_res.output

    res2 = runner.invoke(app, ["--vault-dir", str(vault_dir), "status", "--json"])
    assert res2.exit_code == 0
    data2 = json.loads(res2.stdout)
    assert data2["initialized"] is True
    assert data2["format_version"] == 1
    assert data2["rp_id"] == "keyblock.local"


def test_status_corrupted_metadata(vault_dir: Path) -> None:
    vault_path = vault_dir / "vault.kbv"
    vault_path.write_text("{broken json", encoding="utf-8")

    res = runner.invoke(app, ["--vault-dir", str(vault_dir), "status", "--json"])
    assert res.exit_code == 0
    data = json.loads(res.stdout)
    assert data["initialized"] is True
    assert data["format_version"] is None
    assert "error" in data


def test_setup_force_and_yubikey_errors(
    vault_dir: Path, cli_fido2: MockFido2Provider
) -> None:
    res1 = runner.invoke(app, ["--vault-dir", str(vault_dir), "setup"])
    assert res1.exit_code == 0

    # Second setup without --force must fail cleanly.
    res2 = runner.invoke(app, ["--vault-dir", str(vault_dir), "setup"])
    assert res2.exit_code != 0
    assert "already exists" in res2.output

    # --force overwrites.
    res3 = runner.invoke(app, ["--vault-dir", str(vault_dir), "setup", "--force"])
    assert res3.exit_code == 0

    # Simulated YubiKey cancellation fails non-zero.
    cli_fido2.simulate_cancel = True
    res4 = runner.invoke(app, ["--vault-dir", str(vault_dir), "setup", "--force"])
    assert res4.exit_code != 0
    assert "cancel" in res4.output.lower()


def test_create_read_reveal_raw_json_and_silent_overwrite(
    vault_dir: Path,
    tmp_path: Path,
    cli_fido2: MockFido2Provider,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert runner.invoke(app, ["--vault-dir", str(vault_dir), "setup"]).exit_code == 0

    # Empty vault read
    empty_res = runner.invoke(app, ["--vault-dir", str(vault_dir), "read"])
    assert empty_res.exit_code == 0
    assert "empty" in empty_res.stdout.lower()

    cert_file = tmp_path / "client.pem"
    cert_file.write_text(
        "-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----\n",
        encoding="utf-8",
    )

    prompts: list[str] = []

    def _fake_getpass(prompt: str = "") -> str:
        prompts.append(prompt)
        return "s3cr3t-pw!"

    monkeypatch.setattr(getpass, "getpass", _fake_getpass)

    create_res = runner.invoke(
        app,
        [
            "--vault-dir",
            str(vault_dir),
            "create",
            "prod-aws",
            "--attr",
            "region=eu-central-1",
            "--attr",
            "port:number=443",
            "--attr",
            "cookie:session_cookie=sid=xyz==; Path=/",
            "--secret",
            "api_secret",
            "--file",
            f"tls_cert:certificate={cert_file}",
        ],
    )
    assert create_res.exit_code == 0, create_res.output
    assert len(prompts) == 1
    assert "api_secret" in prompts[0]

    # List blocks
    list_res = runner.invoke(app, ["--vault-dir", str(vault_dir), "read"])
    assert list_res.exit_code == 0
    assert "prod-aws" in list_res.stdout

    list_json_res = runner.invoke(app, ["--vault-dir", str(vault_dir), "read", "--json"])
    assert list_json_res.exit_code == 0
    assert json.loads(list_json_res.stdout)["blocks"][0]["name"] == "prod-aws"

    # Read block masked by default
    read_masked = runner.invoke(app, ["--vault-dir", str(vault_dir), "read", "prod-aws"])
    assert read_masked.exit_code == 0
    assert "eu-central-1" in read_masked.stdout
    assert "s3cr3t-pw!" not in read_masked.stdout
    assert "••••••••" in read_masked.stdout

    # Read block with --reveal
    read_revealed = runner.invoke(
        app, ["--vault-dir", str(vault_dir), "read", "prod-aws", "--reveal"]
    )
    assert read_revealed.exit_code == 0
    assert "s3cr3t-pw!" in read_revealed.stdout

    # Read block with --json (unmasked)
    read_json = runner.invoke(
        app, ["--vault-dir", str(vault_dir), "read", "prod-aws", "--json"]
    )
    assert read_json.exit_code == 0
    block_data = json.loads(read_json.stdout)
    attrs_by_name = {a["name"]: a for a in block_data["attributes"]}
    assert attrs_by_name["region"] == {"name": "region", "type": "string", "value": "eu-central-1"}
    assert attrs_by_name["port"] == {"name": "port", "type": "number", "value": "443"}
    assert attrs_by_name["cookie"]["value"] == "sid=xyz==; Path=/"
    assert attrs_by_name["api_secret"]["value"] == "s3cr3t-pw!"
    assert "BEGIN CERTIFICATE" in attrs_by_name["tls_cert"]["value"]

    # Read single attribute with --raw (exact output, no extra newline)
    read_raw = runner.invoke(
        app,
        ["--vault-dir", str(vault_dir), "read", "prod-aws", "--attr", "api_secret", "--raw"],
    )
    assert read_raw.exit_code == 0
    assert read_raw.stdout == "s3cr3t-pw!"

    # Read single attribute with --json
    read_attr_json = runner.invoke(
        app,
        ["--vault-dir", str(vault_dir), "read", "prod-aws", "--attr", "region", "--json"],
    )
    assert read_attr_json.exit_code == 0
    assert json.loads(read_attr_json.stdout)["attribute"]["value"] == "eu-central-1"

    # Silent overwrite on create with same block_name
    overwrite_res = runner.invoke(
        app,
        [
            "--vault-dir",
            str(vault_dir),
            "create",
            "prod-aws",
            "--attr",
            "region=us-east-1",
        ],
    )
    assert overwrite_res.exit_code == 0, overwrite_res.output

    after_overwrite = runner.invoke(
        app, ["--vault-dir", str(vault_dir), "read", "prod-aws", "--json"]
    )
    assert after_overwrite.exit_code == 0
    overwritten = json.loads(after_overwrite.stdout)
    assert len(overwritten["attributes"]) == 1
    assert overwritten["attributes"][0]["value"] == "us-east-1"


def test_edit_and_delete_commands(
    vault_dir: Path,
    tmp_path: Path,
    cli_fido2: MockFido2Provider,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert runner.invoke(app, ["--vault-dir", str(vault_dir), "setup"]).exit_code == 0
    assert (
        runner.invoke(
            app,
            [
                "--vault-dir",
                str(vault_dir),
                "create",
                "svc",
                "--attr",
                "host=old.local",
                "--attr",
                "port:number=8080",
                "--attr",
                "legacy=drop-me",
            ],
        ).exit_code
        == 0
    )

    cookie_file = tmp_path / "cookie.txt"
    cookie_file.write_text("session=abc123", encoding="utf-8")
    monkeypatch.setattr(getpass, "getpass", lambda _prompt="": "new-pass")

    edit_res = runner.invoke(
        app,
        [
            "--vault-dir",
            str(vault_dir),
            "edit",
            "svc",
            "--set",
            "host=new.local",
            "--set-secret",
            "token",
            "--set-file",
            f"cookie:session_cookie={cookie_file}",
            "--delete-attr",
            "legacy",
        ],
    )
    assert edit_res.exit_code == 0, edit_res.output

    read_res = runner.invoke(app, ["--vault-dir", str(vault_dir), "read", "svc", "--json"])
    assert read_res.exit_code == 0
    attrs = {a["name"]: a for a in json.loads(read_res.stdout)["attributes"]}
    assert set(attrs.keys()) == {"host", "port", "token", "cookie"}
    assert attrs["host"]["value"] == "new.local"
    assert attrs["token"]["type"] == "password"
    assert attrs["token"]["value"] == "new-pass"
    assert attrs["cookie"]["type"] == "session_cookie"
    assert attrs["cookie"]["value"] == "session=abc123"

    # Delete a single attribute
    del_attr_res = runner.invoke(
        app, ["--vault-dir", str(vault_dir), "delete", "svc", "--attr", "port"]
    )
    assert del_attr_res.exit_code == 0, del_attr_res.output

    read_after_attr_del = runner.invoke(
        app, ["--vault-dir", str(vault_dir), "read", "svc", "--json"]
    )
    assert "port" not in {
        a["name"] for a in json.loads(read_after_attr_del.stdout)["attributes"]
    }

    # Delete entire block
    del_block_res = runner.invoke(app, ["--vault-dir", str(vault_dir), "delete", "svc"])
    assert del_block_res.exit_code == 0

    missing_res = runner.invoke(app, ["--vault-dir", str(vault_dir), "read", "svc"])
    assert missing_res.exit_code != 0


def test_batch_stdin_single_touch(
    vault_dir: Path, cli_fido2: MockFido2Provider
) -> None:
    assert runner.invoke(app, ["--vault-dir", str(vault_dir), "setup"]).exit_code == 0
    assert (
        runner.invoke(
            app,
            ["--vault-dir", str(vault_dir), "create", "old-blk", "--attr", "k=v"],
        ).exit_code
        == 0
    )

    ops = [
        {
            "op": "upsert",
            "block": "batch-1",
            "attributes": [
                {"name": "url", "type": "string", "value": "https://example.com"},
                {"name": "retries", "type": "number", "value": 5},
                {"name": "pw", "type": "password", "value": "batch-pw"},
            ],
        },
        {
            "op": "upsert",
            "block": "batch-2",
            "attributes": [{"name": "note", "value": "default-type-string"}],
        },
        {"op": "delete", "block": "old-blk"},
    ]

    before_derives = cli_fido2.derive_calls
    batch_res = runner.invoke(
        app,
        ["--vault-dir", str(vault_dir), "batch", "--stdin"],
        input=json.dumps(ops),
    )
    assert batch_res.exit_code == 0, batch_res.output
    # Entire batch applied in a single YubiKey touch.
    assert cli_fido2.derive_calls == before_derives + 1

    list_res = runner.invoke(app, ["--vault-dir", str(vault_dir), "read", "--json"])
    assert list_res.exit_code == 0
    names = [b["name"] for b in json.loads(list_res.stdout)["blocks"]]
    assert names == ["batch-1", "batch-2"]

    b1_res = runner.invoke(app, ["--vault-dir", str(vault_dir), "read", "batch-1", "--json"])
    b1_attrs = {a["name"]: a for a in json.loads(b1_res.stdout)["attributes"]}
    assert b1_attrs["retries"]["value"] == "5"
    assert b1_attrs["pw"]["value"] == "batch-pw"


def test_cli_validation_and_error_exit_codes(
    vault_dir: Path, cli_fido2: MockFido2Provider
) -> None:
    assert runner.invoke(app, ["--vault-dir", str(vault_dir), "setup"]).exit_code == 0
    assert (
        runner.invoke(
            app,
            ["--vault-dir", str(vault_dir), "create", "existing", "--attr", "a=1"],
        ).exit_code
        == 0
    )

    derives_before = cli_fido2.derive_calls

    # Invalid create inputs fail before touching YubiKey
    for bad_args in [
        ["create", "b", "--attr", "missing_equals"],
        ["create", "b", "--attr", "k:bogus_type=1"],
        ["create", "b", "--attr", "n:number=not-a-number"],
        ["create", "b", "--file", "cert:certificate=nonexistent_file.pem"],
        ["read", "--raw"],
        ["read", "--attr", "a"],
        ["read", "existing", "--attr", "a", "--raw", "--json"],
        ["edit", "existing"],
        ["batch"],
    ]:
        res = runner.invoke(app, ["--vault-dir", str(vault_dir), *bad_args])
        assert res.exit_code != 0, f"Expected failure for {bad_args}"

    assert cli_fido2.derive_calls == derives_before

    # Runtime errors on missing block / missing attr
    assert (
        runner.invoke(
            app, ["--vault-dir", str(vault_dir), "read", "no-such-block"]
        ).exit_code
        != 0
    )
    assert (
        runner.invoke(
            app, ["--vault-dir", str(vault_dir), "read", "existing", "--attr", "missing"]
        ).exit_code
        != 0
    )
    assert (
        runner.invoke(
            app,
            ["--vault-dir", str(vault_dir), "edit", "no-such-block", "--set", "a=2"],
        ).exit_code
        != 0
    )
    assert (
        runner.invoke(
            app,
            ["--vault-dir", str(vault_dir), "edit", "existing", "--delete-attr", "missing"],
        ).exit_code
        != 0
    )
    assert (
        runner.invoke(
            app, ["--vault-dir", str(vault_dir), "delete", "no-such-block"]
        ).exit_code
        != 0
    )
    assert (
        runner.invoke(
            app,
            ["--vault-dir", str(vault_dir), "delete", "existing", "--attr", "missing"],
        ).exit_code
        != 0
    )
    assert (
        runner.invoke(
            app,
            ["--vault-dir", str(vault_dir), "batch", "--stdin"],
            input="{not-json",
        ).exit_code
        != 0
    )
    assert (
        runner.invoke(
            app,
            ["--vault-dir", str(vault_dir), "batch", "--stdin"],
            input=json.dumps([{"op": "invalid", "block": "x"}]),
        ).exit_code
        != 0
    )


def test_batch_empty_and_wrong_yubikey_and_python_m_status(
    vault_dir: Path,
    cli_fido2: MockFido2Provider,
    wrong_fido2: MockFido2Provider,
) -> None:
    assert runner.invoke(app, ["--vault-dir", str(vault_dir), "setup"]).exit_code == 0

    # Empty batch exits 0 without touching YubiKey.
    derives_before = cli_fido2.derive_calls
    empty_batch = runner.invoke(
        app,
        ["--vault-dir", str(vault_dir), "batch", "--stdin"],
        input="[]",
    )
    assert empty_batch.exit_code == 0
    assert cli_fido2.derive_calls == derives_before

    # Wrong YubiKey fails authentication cleanly with non-zero exit.
    set_provider_factory(lambda: wrong_fido2)
    wrong_res = runner.invoke(app, ["--vault-dir", str(vault_dir), "read"])
    assert wrong_res.exit_code != 0
    assert "error" in wrong_res.output.lower()

    # Subprocess `python -m keyblock --vault-dir ... status --json` works end-to-end.
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "keyblock",
            "--vault-dir",
            str(vault_dir),
            "status",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["initialized"] is True
