import os
import shutil
import subprocess
from pathlib import Path

SCAN = Path(__file__).resolve().parents[1] / "scripts" / "scan.sh"
SECRET = "example-value"


def _git(repo: Path, *args: str, env: dict | None = None) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, env=env)


def _commit(repo: Path, message: str) -> None:
    subprocess.run(
        [
            "git",
            "-c",
            "user.email=test@example.com",
            "-c",
            "user.name=Tester",
            "commit",
            "-m",
            message,
        ],
        cwd=repo,
        check=True,
    )


def _init_repo(path: Path) -> Path:
    path.mkdir()
    _git(path, "init", "-q")
    (path / "readme.txt").write_text("clean\n", encoding="utf-8")
    _git(path, "add", "readme.txt")
    _commit(path, "init")
    return path


def _run(args: list[str], env: dict | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(SCAN), *args],
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )


def test_help_and_usage():
    help_run = _run(["--help"])
    assert help_run.returncode == 0
    assert "scan.sh" in help_run.stdout

    bad = _run(["--no-such-flag"])
    assert bad.returncode == 2
    assert "unknown argument" in bad.stderr


def test_rejects_a_directory_that_is_not_a_repository(tmp_path: Path):
    plain = tmp_path / "plain"
    plain.mkdir()
    completed = _run([str(plain)])
    assert completed.returncode == 2
    assert "not a git repository" in completed.stderr


def test_refuses_a_tracked_secrets_file_without_printing_it(tmp_path: Path):
    repo = _init_repo(tmp_path / "repo")
    secret = repo / "values.txt"
    secret.write_text(SECRET + "\n", encoding="utf-8")
    _git(repo, "add", "values.txt")

    completed = _run(["--secrets", str(secret), str(repo)])
    combined = completed.stdout + completed.stderr
    assert completed.returncode == 2
    assert "tracked by git" in combined
    assert SECRET not in combined


def test_refuses_an_unignored_secrets_file(tmp_path: Path):
    repo = _init_repo(tmp_path / "repo")
    secret = repo / "values.txt"
    secret.write_text(SECRET + "\n", encoding="utf-8")

    completed = _run(["--secrets", str(secret), str(repo)])
    combined = completed.stdout + completed.stderr
    assert completed.returncode == 2
    assert "not ignored" in combined
    assert SECRET not in combined


def test_missing_gitleaks_exits_before_a_scan(tmp_path: Path):
    repo = _init_repo(tmp_path / "repo")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    os.symlink(shutil.which("git"), bindir / "git")
    env = os.environ.copy()
    env["PATH"] = os.pathsep.join([str(bindir), "/usr/bin", "/bin"])

    completed = _run([str(repo)], env=env)
    assert completed.returncode == 2
    assert "gitleaks is not installed" in completed.stderr


def test_quick_skips_value_comparison_on_a_clean_repo(tmp_path: Path):
    repo = _init_repo(tmp_path / "repo")
    (repo / "note.txt").write_text(SECRET + "\n", encoding="utf-8")
    _git(repo, "add", "note.txt")
    _commit(repo, "note")
    secrets = tmp_path / "values.env"
    secrets.write_text(f"SAMPLE_VALUE={SECRET}\n", encoding="utf-8")

    completed = _run(["--quick", "--secrets", str(secrets), str(repo)])
    combined = completed.stdout + completed.stderr
    assert completed.returncode == 0, combined
    assert "skipped (--quick)" in completed.stdout
    assert SECRET not in combined


def test_value_comparison_reports_a_key_and_hides_the_value(tmp_path: Path):
    repo = _init_repo(tmp_path / "repo")
    (repo / "note.txt").write_text("token " + SECRET + "\n", encoding="utf-8")
    _git(repo, "add", "note.txt")
    _commit(repo, "note")
    secrets = tmp_path / "values.env"
    secrets.write_text(f"SAMPLE_VALUE={SECRET}\n", encoding="utf-8")

    completed = _run(["--secrets", str(secrets), str(repo)])
    combined = completed.stdout + completed.stderr
    assert completed.returncode == 1, combined
    assert "SAMPLE_VALUE" in completed.stdout
    assert SECRET not in combined


def test_gitleaks_finds_a_synthetic_pattern_without_printing_it(tmp_path: Path):
    if shutil.which("gitleaks") is None:
        repo = _init_repo(tmp_path / "unused")
        completed = _run([str(repo)])
        assert completed.returncode == 2
        return

    token = "AKIA" + "WXYZ2347" + "MNPQRS56"
    repo = _init_repo(tmp_path / "repo")
    (repo / "leak.txt").write_text("token=" + token + "\n", encoding="utf-8")
    _git(repo, "add", "leak.txt")
    _commit(repo, "add")

    completed = _run(["--quick", str(repo)])
    combined = completed.stdout + completed.stderr
    assert completed.returncode == 1, combined
    assert "history" in completed.stdout
    assert token not in combined
