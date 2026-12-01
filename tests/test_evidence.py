import csv
import json
import subprocess
import sys
from pathlib import Path

from evidence_cli.__main__ import main as cli_main
from evidence_core import EvidenceChain, seal_csv, verify_csv


FIELDNAMES = ["flow_id", "src_port", "dst_port", "label", "is_anomaly"]


def _make_rows(count: int) -> list[dict]:
    return [
        {
            "flow_id": str(i),
            "src_port": str(1024 + i),
            "dst_port": "80" if i % 2 == 0 else "443",
            "label": "Normal Traffic" if i % 3 != 0 else "DoS",
            "is_anomaly": "0" if i % 3 != 0 else "1",
        }
        for i in range(count)
    ]


def _write_csv(path: Path, rows: list[dict]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)


def test_unchanged_csv_verifies_with_zero_altered_rows(tmp_path: Path) -> None:
    csv_path = tmp_path / "evidence.csv"
    _write_csv(csv_path, _make_rows(25))

    seal = seal_csv(csv_path, block_size=10)
    result = verify_csv(seal, csv_path)

    assert result["chain_intact"] is True
    assert result["records_checked"] == 25
    assert result["altered_rows"] == []
    assert result["altered_count"] == 0
    assert result["summary"].endswith(".")


def test_changing_three_rows_yields_exact_row_numbers(tmp_path: Path) -> None:
    orig_path = tmp_path / "original.csv"
    tampered_path = tmp_path / "tampered.csv"
    rows = _make_rows(25)
    _write_csv(orig_path, rows)

    seal = seal_csv(orig_path, block_size=10)

    target_rows = [2, 11, 24]
    tampered_rows = [dict(r) for r in rows]
    tampered_rows[2]["label"] = "PortScan"
    tampered_rows[11]["dst_port"] = "8080"
    tampered_rows[24]["is_anomaly"] = "1" if tampered_rows[24]["is_anomaly"] == "0" else "0"
    _write_csv(tampered_path, tampered_rows)

    result = verify_csv(seal, tampered_path)

    assert result["chain_intact"] is True
    assert result["records_checked"] == 25
    assert result["altered_count"] == 3
    assert result["altered_rows"] == target_rows


def test_bundle_round_trips_through_json(tmp_path: Path) -> None:
    csv_path = tmp_path / "flows.csv"
    out_dir = tmp_path / "bundles"
    _write_csv(csv_path, _make_rows(15))

    exit_code = cli_main(["seal", str(csv_path), "--case", "CASE-100", "--out", str(out_dir)])
    assert exit_code == 0

    bundle_path = out_dir / "CASE-100.evbundle"
    assert bundle_path.is_file()

    raw_text = bundle_path.read_text(encoding="utf-8")
    loaded = json.loads(raw_text)
    round_tripped = json.loads(json.dumps(loaded))

    for key in (
        "case_id",
        "created_at",
        "source_filename",
        "row_count",
        "file_sha256",
        "chain",
        "tool_version",
    ):
        assert key in round_tripped

    assert round_tripped["case_id"] == "CASE-100"
    assert round_tripped["source_filename"] == "flows.csv"
    assert round_tripped["row_count"] == 15

    chain = EvidenceChain.from_dict(round_tripped["chain"])
    ok, _ = chain.verify()
    assert ok is True

    result = verify_csv(round_tripped, csv_path)
    assert result["chain_intact"] is True
    assert result["altered_rows"] == []
    assert result["altered_count"] == 0


def test_cli_check_exit_codes_on_untouched_and_tampered_csv(tmp_path: Path) -> None:
    orig_path = tmp_path / "evidence.csv"
    copy_ok_path = tmp_path / "evidence_copy.csv"
    copy_bad_path = tmp_path / "evidence_tampered.csv"
    out_dir = tmp_path / "out"

    rows = _make_rows(20)
    _write_csv(orig_path, rows)
    _write_csv(copy_ok_path, rows)

    tampered_rows = [dict(r) for r in rows]
    tampered_rows[0]["label"] = "Bot"
    tampered_rows[9]["src_port"] = "55555"
    tampered_rows[18]["dst_port"] = "22"
    _write_csv(copy_bad_path, tampered_rows)

    seal_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "evidence_cli",
            "seal",
            str(orig_path),
            "--case",
            "CASE-CLI",
            "--out",
            str(out_dir),
        ],
        capture_output=True,
        text=True,
    )
    assert seal_proc.returncode == 0
    bundle_path = out_dir / "CASE-CLI.evbundle"
    assert bundle_path.is_file()

    ok_proc = subprocess.run(
        [sys.executable, "-m", "evidence_cli", "check", str(bundle_path), str(copy_ok_path)],
        capture_output=True,
        text=True,
    )
    assert ok_proc.returncode == 0
    assert "INTACT" in ok_proc.stdout
    assert "Records checked: 20" in ok_proc.stdout

    bad_proc = subprocess.run(
        [sys.executable, "-m", "evidence_cli", "check", str(bundle_path), str(copy_bad_path)],
        capture_output=True,
        text=True,
    )
    assert bad_proc.returncode == 1
    assert "[0, 9, 18]" in bad_proc.stdout
