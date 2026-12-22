import csv
import io
import json

import httpx
import pytest

from secheaders import bulk, cli

HARDENED = {
    "strict-transport-security": "max-age=31536000",
    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "permissions-policy": "geolocation=()",
}
PARTIAL = {"strict-transport-security": "max-age=31536000", "x-content-type-options": "nosniff"}

SITES = {"good.example": HARDENED, "partial.example": PARTIAL, "bare.example": {}}


def handler(request: httpx.Request) -> httpx.Response:
    if request.url.host == "down.example":
        raise httpx.ConnectError("connection refused", request=request)
    return httpx.Response(200, headers=SITES[request.url.host], text="ok")


@pytest.fixture
def client():
    with httpx.Client(transport=httpx.MockTransport(handler)) as c:
        yield c


@pytest.fixture
def mock_network(monkeypatch, client):
    """Make the CLI's own client use the mock transport."""
    real = httpx.Client
    monkeypatch.setattr(bulk.httpx, "Client", lambda **kw: real(transport=httpx.MockTransport(handler)))


def test_read_targets_skips_comments_blanks_and_duplicates():
    lines = ["# staging\n", "good.example\n", "\n", "bare.example  # no headers yet\n", "GOOD.example\n"]
    assert bulk.read_targets(lines) == ["good.example", "bare.example"]


def test_scan_all_ranks_worst_first_and_keeps_errors_last(client):
    rows = bulk.scan_all(["good.example", "down.example", "bare.example", "partial.example"], client=client)
    assert [r.target for r in rows] == ["bare.example", "partial.example", "good.example", "down.example"]
    assert rows[0].report.grade == "F" and rows[2].report.grade == "A"
    assert rows[-1].report is None and "could not fetch" in rows[-1].error


def test_table_shows_grade_score_and_worst_problems(client):
    rows = bulk.scan_all(["good.example", "bare.example", "down.example"], client=client)
    table = bulk.to_table(rows)
    bare = next(line for line in table.splitlines() if "bare.example" in line)
    assert bare.split()[:2] == ["F", str(rows[0].report.score)]
    assert "Strict-Transport-Security" in bare and "more" in bare
    good = next(line for line in table.splitlines() if "good.example" in line)
    assert good.split()[:2] == ["A", "100"]
    assert table.endswith("3 sites: 1 A, 1 F, 1 could not be scanned")


def test_csv_has_one_row_per_site(client):
    rows = bulk.scan_all(["good.example", "bare.example", "down.example"], client=client)
    records = list(csv.DictReader(io.StringIO(bulk.to_csv(rows))))
    assert [r["target"] for r in records] == ["bare.example", "good.example", "down.example"]
    assert records[0]["grade"] == "F" and "Content-Security-Policy" in records[0]["failing_checks"]
    assert records[1]["score"] == "100" and records[1]["failing_checks"] == ""
    assert records[2]["grade"] == "" and "connection refused" in records[2]["error"]


@pytest.mark.parametrize("payload", ['=HYPERLINK("http://evil")', "+1+1", "-2", "@SUM(A1)"])
def test_csv_cells_cannot_become_formulas(payload):
    rows = [bulk.Row(payload, error="could not fetch")]
    cell = next(csv.DictReader(io.StringIO(bulk.to_csv(rows))))["target"]
    assert cell == "'" + payload


def test_json_lists_every_site(client):
    data = json.loads(bulk.to_json(bulk.scan_all(["good.example", "down.example"], client=client)))
    assert data["summary"] == "2 sites: 1 A, 1 could not be scanned"
    assert data["sites"][0]["grade"] == "A" and data["sites"][0]["results"]
    assert data["sites"][1] == {"target": "down.example", "error": data["sites"][1]["error"]}


def test_cli_list_writes_csv_and_exits_1_on_failures(tmp_path, capsys, mock_network):
    sites = tmp_path / "sites.txt"
    sites.write_text("good.example\nbare.example\n")
    out = tmp_path / "out.csv"
    assert cli.main(["--list", str(sites), "--csv", str(out), "--no-color"]) == cli.EXIT_FINDINGS
    assert "2 sites: 1 A, 1 F" in capsys.readouterr().out
    assert out.read_text().startswith("target,final_url,status,score,grade")


def test_cli_list_exit_codes(tmp_path, mock_network):
    good = tmp_path / "good.txt"
    good.write_text("good.example\n")
    assert cli.main(["--list", str(good)]) == cli.EXIT_OK
    down = tmp_path / "down.txt"
    down.write_text("good.example\ndown.example\n")
    assert cli.main(["--list", str(down)]) == cli.EXIT_ERROR
    empty = tmp_path / "empty.txt"
    empty.write_text("# nothing yet\n")
    assert cli.main(["--list", str(empty)]) == cli.EXIT_ERROR
    assert cli.main(["--list", str(tmp_path / "missing.txt")]) == cli.EXIT_ERROR


def test_cli_list_reads_stdin(monkeypatch, capsys, mock_network):
    monkeypatch.setattr("sys.stdin", io.StringIO("good.example\n"))
    assert cli.main(["--list", "-", "--json"]) == cli.EXIT_OK
    assert json.loads(capsys.readouterr().out)["sites"][0]["grade"] == "A"


@pytest.mark.parametrize("argv", [[], ["good.example", "--list", "x"], ["good.example", "--csv", "out.csv"]])
def test_cli_rejects_bad_combinations(argv):
    with pytest.raises(SystemExit) as e:
        cli.main(argv)
    assert e.value.code == 2
