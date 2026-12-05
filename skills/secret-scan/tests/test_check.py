import json
import subprocess
import sys
from pathlib import Path

import check

SECRET = "example-value"
OTHER = "second-example"
PUBLIC = "public-label"


def test_env_hit_hides_the_value(tmp_path: Path, capsys):
    corpus = tmp_path / "corpus.txt"
    secrets = tmp_path / "values.env"
    corpus.write_text(f"prefix {SECRET} suffix\n", encoding="utf-8")
    secrets.write_text(f"# comment\nSAMPLE_VALUE={SECRET}\nSHORT=ab\nPORT=123456\n", encoding="utf-8")

    code = check.main([str(corpus), str(secrets)])
    out = capsys.readouterr().out

    assert code == 1
    assert "SAMPLE_VALUE" in out
    assert "findings 1" in out
    assert SECRET not in out
    assert "SHORT" not in out
    assert "PORT" not in out


def test_allow_does_not_fail(tmp_path: Path, capsys):
    corpus = tmp_path / "corpus.txt"
    secrets = tmp_path / "public.env"
    corpus.write_text(f"see {PUBLIC}\n", encoding="utf-8")
    secrets.write_text(f"PUBLIC_HOST={PUBLIC}\n", encoding="utf-8")

    code = check.main([str(corpus), "--allow", "public.env:PUBLIC_HOST", str(secrets)])
    out = capsys.readouterr().out

    assert code == 0
    assert "allowed:" in out
    assert "findings 0" in out
    assert PUBLIC not in out


def test_json_key_path(tmp_path: Path, capsys):
    corpus = tmp_path / "corpus.txt"
    secrets = tmp_path / "values.json"
    corpus.write_text(OTHER, encoding="utf-8")
    secrets.write_text(json.dumps({"db": {"sample": OTHER}, "count": 12}), encoding="utf-8")

    code = check.main([str(corpus), str(secrets)])
    out = capsys.readouterr().out

    assert code == 1
    assert "db.sample" in out
    assert OTHER not in out


def test_plain_lines_and_clean_file(tmp_path: Path, capsys):
    corpus = tmp_path / "corpus.txt"
    secrets = tmp_path / "lines.txt"
    corpus.write_text("nothing here\n", encoding="utf-8")
    secrets.write_text(f"# note\n{SECRET}\n", encoding="utf-8")

    code = check.main([str(corpus), str(secrets)])
    out = capsys.readouterr().out

    assert code == 0
    assert "findings 0" in out
    assert SECRET not in out


def test_pem_body_line(tmp_path: Path, capsys):
    corpus = tmp_path / "corpus.txt"
    secrets = tmp_path / "key.pem"
    body = "A" * 40 + "b"
    corpus.write_text(body, encoding="utf-8")
    secrets.write_text(
        "-----BEGIN " + "PRIVATE KEY-----\n" + body + "\n-----END " + "PRIVATE KEY-----\n",
        encoding="utf-8",
    )

    code = check.main([str(corpus), str(secrets)])
    out = capsys.readouterr().out

    assert code == 1
    assert "pem-line-2" in out
    assert body not in out
    assert "PRIVATE KEY" not in out


def test_missing_file_and_empty_file(tmp_path: Path, capsys):
    corpus = tmp_path / "corpus.txt"
    corpus.write_text("x", encoding="utf-8")

    missing = check.main([str(corpus), str(tmp_path / "absent.txt")])
    missing_out = capsys.readouterr().out
    assert missing == 2
    assert "missing:" in missing_out

    empty = tmp_path / "empty.txt"
    empty.write_text("# only a comment\n", encoding="utf-8")
    code = check.main([str(corpus), str(empty)])
    out = capsys.readouterr().out
    assert code == 2
    assert "no values to compare" in out


def test_cli_entrypoint(tmp_path: Path):
    corpus = tmp_path / "corpus.txt"
    secrets = tmp_path / "values.env"
    corpus.write_text("clean\n", encoding="utf-8")
    secrets.write_text(f"SAMPLE_VALUE={SECRET}\n", encoding="utf-8")
    script = Path(check.__file__)
    completed = subprocess.run(
        [sys.executable, str(script), str(corpus), str(secrets)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0
    assert SECRET not in completed.stdout
    assert SECRET not in completed.stderr
