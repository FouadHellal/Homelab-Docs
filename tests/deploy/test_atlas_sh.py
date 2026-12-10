"""deploy/atlas.sh against a fake `docker` (records calls; no containers, no network)."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "deploy" / "atlas.sh"
PW = "deploy-ATLASFAKE-pw1"


def _bash() -> str | None:
    if os.name == "nt":
        git_bash = (
            Path(os.environ.get("PROGRAMFILES", r"C:\Program Files")) / "Git" / "bin" / "bash.exe"
        )
        return str(git_bash) if git_bash.is_file() else None  # never WSL's bash.exe
    return shutil.which("bash")


BASH = _bash()
pytestmark = pytest.mark.skipif(BASH is None, reason="needs bash")

FAKE_DOCKER = r"""#!/usr/bin/env bash
# Fake docker: log argv, answer what atlas.sh asks.
printf '%s\n' "$*" >> "$FAKE_LOG"
args="$*"
case "$args" in
  "compose version") exit 0 ;;
  *" pull atlas") exit "${FAKE_PULL_RC:-0}" ;;
  *" atlas user add "*|*" atlas user passwd "*)
      IFS= read -r pw; printf 'stdin-password-length=%s\n' "${#pw}" >> "$FAKE_LOG"; exit 0 ;;
  *" ps -q atlas") echo fakeid; exit 0 ;;
  "inspect -f "*) echo healthy; exit 0 ;;
  *" logs atlas") echo "self-signed HTTPS certificate (SHA-256 AA:BB:CC)"; exit 0 ;;
  "build --no-cache-filter runtime -t atlas:local "*) exit 0 ;;
  *" exec -T atlas atlas --version") echo "atlas 9.9.9-fake"; exit 0 ;;
  *) exit 0 ;;
esac
"""

FAKE_GIT = r"""#!/usr/bin/env bash
printf 'git %s\n' "$*" >> "$FAKE_LOG"
case "$*" in
  *" rev-parse HEAD") echo 0123456789abcdef ;;
  *" pull --ff-only") exit "${FAKE_GIT_RC:-0}" ;;
  *" rev-parse --abbrev-ref --symbolic-full-name @{u}") echo origin/main ;;
  *" log --format=%s origin/main..HEAD") printf '%s' "${FAKE_MINE:-}" ;;
  *" log --format=%s HEAD..origin/main") printf '%s' "${FAKE_THEIRS:-}" ;;
esac
exit 0
"""


def _run(
    tmp_path: Path,
    *args: str,
    stdin: str = "",
    pull_rc: int = 0,
    git_rc: int = 0,
    git_env: dict[str, str] | None = None,
) -> tuple[subprocess.CompletedProcess[str], str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    for name, body in (("docker", FAKE_DOCKER), ("git", FAKE_GIT)):
        fake = bin_dir / name
        fake.write_bytes(body.encode())
        fake.chmod(0o755)
    log = tmp_path / "docker.log"
    env = {
        **os.environ,
        "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}"
        if os.name != "nt"
        else f"{bin_dir.as_posix()}:/usr/bin:/bin:/mingw64/bin",
        "ATLAS_DIR": (tmp_path / "atlas").as_posix(),
        "FAKE_LOG": log.as_posix(),
        "FAKE_PULL_RC": str(pull_rc),
        "FAKE_GIT_RC": str(git_rc),
        **(git_env or {}),
        # Git Bash on Windows puts its own git first on PATH: name the fake explicitly.
        "ATLAS_GIT": (bin_dir / "git").as_posix(),
        "ATLAS_BIN_LINK": (bin_dir / "atlas-link").as_posix(),  # never /usr/local/bin in tests
    }
    env.pop("ATLAS_UPDATE_REEXEC", None)
    assert BASH is not None
    res = subprocess.run(  # noqa: S603 - fixed argv, test-only
        [BASH, SCRIPT.as_posix(), *args],
        input=stdin,
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
        check=False,
    )
    return res, log.read_text(encoding="utf-8") if log.exists() else ""


def test_script_parses() -> None:
    assert BASH is not None
    subprocess.run([BASH, "-n", SCRIPT.as_posix()], check=True, timeout=30)  # noqa: S603


def test_install_pulls_creates_account_and_starts(tmp_path: Path) -> None:
    res, log = _run(tmp_path, "install", stdin=f"admin\n{PW}\n{PW}\n")
    assert res.returncode == 0, res.stdout + res.stderr
    d = tmp_path / "atlas"
    key = (d / "secrets" / "atlas_master_key").read_text(encoding="utf-8").strip()
    assert len(key) >= 60  # 48 random bytes, base64
    assert (d / "secrets" / "mcp_token").stat().st_size >= 40
    env = (d / ".env").read_text(encoding="utf-8")
    assert "ATLAS_MODE=lan" in env
    assert "ATLAS_PORT=8443" in env
    assert "localhost" in env
    assert (d / "docker-compose.yml").is_file()
    assert f"build: {REPO.as_posix()}" in (d / "docker-compose.yml").read_text(
        encoding="utf-8"
    ) or "build:" in (d / "docker-compose.yml").read_text(encoding="utf-8")
    assert " pull atlas" in log
    assert "-t atlas:local" not in log
    assert "atlas user add admin --password-stdin" in log
    assert f"stdin-password-length={len(PW)}" in log
    assert PW not in log  # never on a command line
    assert PW not in res.stdout + res.stderr
    assert " up -d" in log
    assert "https://" in res.stdout
    assert "AA:BB:CC" in res.stdout
    # Re-running keeps the existing key and .env.
    res2, _ = _run(tmp_path, "install", "--no-user")
    assert res2.returncode == 0, res2.stderr
    assert (d / "secrets" / "atlas_master_key").read_text(encoding="utf-8").strip() == key


def test_install_builds_when_pull_fails(tmp_path: Path) -> None:
    res, log = _run(tmp_path, "install", "--no-user", pull_rc=1)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "build --no-cache-filter runtime -t atlas:local" in log
    env = (tmp_path / "atlas" / ".env").read_text(encoding="utf-8")
    assert "ATLAS_IMAGE=atlas" in env
    assert "ATLAS_VERSION=local" in env
    assert "Building locally instead" in res.stderr


def test_user_add_rejects_mismatch_then_accepts(tmp_path: Path) -> None:
    _run(tmp_path, "install", "--no-user")
    res, log = _run(tmp_path, "user", "add", "alice", stdin=f"{PW}\nnope-ATLASFAKE-x\n{PW}\n{PW}\n")
    assert res.returncode == 0, res.stderr
    assert "differ" in res.stderr
    assert "atlas user add alice --password-stdin" in log


def test_bad_user_name_and_unknown_command(tmp_path: Path) -> None:
    res, _ = _run(tmp_path, "user", "add", "Bad Name;rm")
    assert res.returncode != 0
    res, _ = _run(tmp_path, "frobnicate")
    assert res.returncode == 2
    res, _ = _run(tmp_path, "help")
    assert "install" in res.stdout


def test_proxy_mode_adds_override(tmp_path: Path) -> None:
    _run(tmp_path, "install", "--no-user")
    env = tmp_path / "atlas" / ".env"
    env.write_text(
        env.read_text(encoding="utf-8").replace("ATLAS_MODE=lan", "ATLAS_MODE=proxy"),
        encoding="utf-8",
    )
    res, log = _run(tmp_path, "status")
    assert res.returncode == 0, res.stderr
    assert "docker-compose.proxy.yml" in log.splitlines()[-1] or "docker-compose.proxy.yml" in log


def _installed(tmp_path: Path) -> Path:
    res, _ = _run(tmp_path, "install", "--no-user")
    assert res.returncode == 0, res.stdout + res.stderr
    d = tmp_path / "atlas"
    (d / "config" / "annotations" / "mine.yaml").write_text("note: keep me\n", encoding="utf-8")
    (tmp_path / "docker.log").unlink()
    return d


def test_update_pulls_code_backs_up_and_keeps_everything(tmp_path: Path) -> None:
    d = _installed(tmp_path)
    key = (d / "secrets" / "atlas_master_key").read_bytes()
    env = (d / ".env").read_bytes()
    res, log = _run(tmp_path, "update")
    assert res.returncode == 0, res.stdout + res.stderr
    assert "pull --ff-only" in log  # the clone is fast-forwarded first
    assert log.count("pull --ff-only") == 1  # the re-run of the new script does not pull again
    assert " pull atlas" in log
    assert " up -d --force-recreate" in log
    assert " down" not in log  # the data volume is never removed
    assert "code already up to date" in res.stdout
    assert "Ctrl+F5" in res.stdout
    assert "still running atlas 9.9.9-fake" in res.stderr  # same fake image: says so
    backups = list((d / "backups").glob("pre-update-*.tar.gz"))
    assert len(backups) == 1
    assert (d / "secrets" / "atlas_master_key").read_bytes() == key
    assert (d / ".env").read_bytes() == env
    assert (d / "config" / "annotations" / "mine.yaml").read_text(encoding="utf-8") == (
        "note: keep me\n"
    )


def test_update_keeps_only_recent_backups(tmp_path: Path) -> None:
    d = _installed(tmp_path)
    (d / "backups").mkdir()
    for day in range(1, 8):
        (d / "backups" / f"pre-update-2026010{day}-000000.tar.gz").write_bytes(b"x")
    res, _ = _run(tmp_path, "update", "--no-pull")
    assert res.returncode == 0, res.stdout + res.stderr
    names = sorted(p.name for p in (d / "backups").glob("pre-update-*.tar.gz"))
    assert len(names) == 5
    assert "pre-update-20260101-000000.tar.gz" not in names  # oldest go first
    assert not any(n.startswith("pre-update-2026010") for n in names[-1:])  # the new one stays


def test_update_stops_loudly_when_git_pull_fails(tmp_path: Path) -> None:
    # Silently carrying on with the old code looked like "the update did nothing".
    _installed(tmp_path)
    res, log = _run(tmp_path, "update", "--no-backup", git_rc=1)
    assert res.returncode != 0
    assert "git pull failed, so nothing was updated" in res.stderr
    assert "update --no-pull" in res.stderr
    assert " pull atlas" not in log
    assert " up -d" not in log


def test_update_flags_and_not_installed(tmp_path: Path) -> None:
    res, _ = _run(tmp_path, "update")
    assert res.returncode != 0
    assert "run install first" in res.stderr
    _installed(tmp_path)
    res, _ = _run(tmp_path, "update", "--frobnicate")
    assert res.returncode != 0
    res, log = _run(tmp_path, "update", "--no-pull", "--build")
    assert res.returncode == 0, res.stderr
    assert "git " not in log
    assert "build --no-cache-filter runtime -t atlas:local" in log


def test_mcp_runs_inside_the_container_and_prints_nothing_else(tmp_path: Path) -> None:
    _installed(tmp_path)
    res, log = _run(tmp_path, "mcp", "--allow-scan")
    assert res.returncode == 0, res.stderr
    assert res.stdout == ""  # stdout belongs to the MCP protocol
    assert log.splitlines()[-1].endswith("exec -T atlas atlas mcp --allow-scan")
    bad, _ = _run(tmp_path, "mcp", "--http")
    assert bad.returncode != 0
    assert "unknown option --http" in bad.stderr


def test_mcp_allow_refuses_bad_input_and_non_root(tmp_path: Path) -> None:
    _installed(tmp_path)
    for args in (("mcp-allow",), ("mcp-allow", "root"), ("mcp-allow", "Bad;Name"),
                 ("mcp-allow", "alice", "--everything")):  # fmt: skip
        res, _ = _run(tmp_path, *args)
        assert res.returncode != 0, args
    res, _ = _run(tmp_path, "mcp-allow", "alice")
    if getattr(os, "geteuid", lambda: 1)() == 0:  # pragma: no cover - CI runs unprivileged
        pytest.skip("running as root")
    assert res.returncode != 0
    assert "run with sudo" in res.stderr


def test_scripts_are_executable_in_git() -> None:
    """Committed from Windows, the exec bit is easy to lose; then `./deploy/atlas.sh` and the
    `atlas` shortcut fail with "command not found" on every Linux clone."""
    git = shutil.which("git")
    if git is None:
        pytest.skip("needs git")
    res = subprocess.run(  # noqa: S603 - fixed argv, test-only
        [git, "ls-files", "-s", "deploy/atlas.sh", "docs/targets/atlas-probe",
         "docs/targets/atlas-probe-gate"],
        cwd=REPO, capture_output=True, text=True, check=True, timeout=30,
    )  # fmt: skip
    modes = {line.split("\t")[1]: line.split()[0] for line in res.stdout.splitlines()}
    assert modes == dict.fromkeys(
        ("deploy/atlas.sh", "docs/targets/atlas-probe", "docs/targets/atlas-probe-gate"), "100755"
    )


REWRITTEN = {
    "FAKE_MINE": "feat: one\nfix: two",
    "FAKE_THEIRS": "docs: release prep\nfix: two\nfeat: one",
}


def test_update_follows_a_rewritten_upstream_history(tmp_path: Path) -> None:
    # Upstream rewrote its history (same commits, new hashes): pull --ff-only fails, the clone
    # has nothing of its own, so atlas keeps the old history as a branch and resets.
    _installed(tmp_path)
    res, log = _run(tmp_path, "update", "--no-backup", git_rc=1, git_env=REWRITTEN)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "history upstream was rewritten" in res.stdout
    assert "branch atlas-backup-" in log
    assert "reset --hard --quiet origin/main" in log
    assert " pull atlas" in log  # and the update carries on


def test_update_never_drops_commits_made_on_the_server(tmp_path: Path) -> None:
    _installed(tmp_path)
    mine = {"FAKE_MINE": "my local tweak\nfix: two", "FAKE_THEIRS": "fix: two"}
    res, log = _run(tmp_path, "update", "--no-backup", git_rc=1, git_env=mine)
    assert res.returncode != 0
    assert "my local tweak" in res.stderr
    assert "sudo atlas update --reset" in res.stderr
    assert "reset --hard" not in log
    forced, log = _run(tmp_path, "update", "--no-backup", "--reset", git_rc=1, git_env=mine)
    assert forced.returncode == 0, forced.stderr
    assert "branch atlas-backup-" in log  # kept, then reset
    assert "reset --hard --quiet origin/main" in log
