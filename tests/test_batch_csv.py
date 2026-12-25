import csv
import json
from unittest.mock import Mock

import dns.exception
import pytest

from osmpulse import cli
from osmpulse.core import engine
from osmpulse.core.batch import MAX_BATCH_DOMAINS, read_domain_list
from osmpulse.core.models import ScanReport
from osmpulse.reporting.render import save_reports, to_csv


@pytest.fixture
def list_file(tmp_path):
    file = tmp_path / "domains.txt"
    file.write_text("\ufeff# Approved list\r\n Example.COM. \r\n\r\nexample.com\nBücher.example\n")
    return file


def test_batch_utf8_comments_normalization_and_stable_deduplication(list_file):
    assert read_domain_list(list_file) == ("example.com", "xn--bcher-kva.example")


@pytest.mark.parametrize(
    ("content", "error"),
    [
        (b"\x81", "UTF-8"),
        (b"".ljust(32769, b"0"), "32 KiB"),
        (b"# none\n", "no domain names"),
        (b"example.com\n*.example.net\n", "line 2"),
        (b"example.com # inline comments unsupported\n", "line 1"),
        (b"https://example.com\n", "line 1"),
        (b"192.0.2.1\n", "line 1"),
        (b"\n".join(f"d{i}.example".encode() for i in range(MAX_BATCH_DOMAINS + 1)), "at most"),
    ],
)
def test_batch_input_failures(list_file, content, error):
    list_file.write_bytes(content)
    with pytest.raises(ValueError, match=error):
        read_domain_list(list_file)


@pytest.mark.parametrize(
    "flag",
    ["--http", "--tls", "--virustotal", "--follow-redirects", "--allow-host", "example.com"],
)
def test_batch_incompatible_options_fail_before_work(monkeypatch, list_file, flag):
    scan = Mock()
    monkeypatch.setattr(cli, "scan_domain", scan)
    args = ["osmpulse", "--domains-file", str(list_file), flag]
    if flag == "--allow-host":
        args += ["example.org"]
    monkeypatch.setattr("sys.argv", args)
    with pytest.raises(SystemExit) as error:
        cli.main()
    assert error.value.code == 2
    scan.assert_not_called()


def test_invalid_batch_input_does_not_scan_first_valid_name(monkeypatch, list_file):
    scan = Mock()
    save = Mock()
    list_file.write_text("example.com\nnot a domain\n")
    monkeypatch.setattr(cli, "scan_domain", scan)
    monkeypatch.setattr(cli, "save_reports", save)
    monkeypatch.setattr("sys.argv", ["osmpulse", "--domains-file", str(list_file)])
    with pytest.raises(SystemExit) as error:
        cli.main()
    assert error.value.code == 2
    scan.assert_not_called()
    save.assert_not_called()


def test_batch_reports_a_dns_failure_then_continues_without_direct_checks(
    monkeypatch, list_file, tmp_path
):
    lookup = Mock(side_effect=[dns.exception.Timeout, {"A": ["192.0.2.1"]}])
    monkeypatch.setattr(engine, "analyze_dns", lookup)
    for name in ("analyze_tls", "analyze_http", "lookup_domain"):
        monkeypatch.setattr(engine, name, Mock(side_effect=AssertionError("unexpected network")))
    monkeypatch.setattr(cli, "show_report", Mock())
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "fake-test-key")
    out = tmp_path / "out"
    monkeypatch.setattr(
        "sys.argv", ["osmpulse", "--domains-file", str(list_file), "--csv", "--out-dir", str(out)]
    )
    cli.main()
    assert [call.args[0] for call in lookup.call_args_list] == [
        "example.com",
        "xn--bcher-kva.example",
    ]
    assert {file.suffix for file in out.iterdir()} == {".json", ".md", ".csv"}
    assert len(list(out.iterdir())) == 6
    report = json.loads(next(out.glob("example_com-*.json")).read_text())
    assert report["errors"] == ["DNS analysis failed: Timeout"]
    assert report["virustotal"]["status"] == "not_evaluated"


def test_csv_and_no_save_cannot_be_combined():
    with pytest.raises(SystemExit) as error:
        cli.build_parser().parse_args(["example.com", "--csv", "--no-save"])
    assert error.value.code == 2


def test_csv_parses_as_summary_with_no_raw_external_content(tmp_path):
    report = ScanReport(
        "example.com",
        "2026-06-01T00:00:00+00:00",
        dns={"A": ["192.0.2.1"], "TXT": ["not-for-the-csv"]},
        errors=["private collection detail"],
    )
    _, _, csv_path = save_reports(report, tmp_path, include_csv=True)
    assert csv_path.stat().st_mode & 0o777 == 0o600
    content = csv_path.read_text()
    [row] = list(csv.DictReader(content.splitlines()))
    assert row["target"] == "example.com"
    assert row["dns_a_count"] == "1"
    assert row["collection_notes_count"] == "1"
    assert row["spf_status"] == "unknown"
    assert "not-for-the-csv" not in content and "private collection detail" not in content


@pytest.mark.parametrize("value", ["=1+2", " +1+2", "-1+2", "@A1", "\t=1+2", "＝1+2"])
def test_csv_summary_neutralizes_potential_formula_cells(value):
    report = ScanReport("example.com", "2026-06-01T00:00:00+00:00", risk_level=value)
    [row] = list(csv.DictReader(to_csv(report).splitlines()))
    assert row["triage_level"] == "'" + value


def test_csv_collision_preserves_existing_file_and_rolls_back_companions(tmp_path):
    report = ScanReport("example.com", "2026-06-01T00:00:00+00:00")
    *_, csv_path = save_reports(report, tmp_path, include_csv=True)
    for path in tmp_path.iterdir():
        if path != csv_path:
            path.unlink()
    original = csv_path.read_bytes()
    with pytest.raises(FileExistsError):
        save_reports(report, tmp_path, include_csv=True)
    assert list(tmp_path.iterdir()) == [csv_path]
    assert csv_path.read_bytes() == original
