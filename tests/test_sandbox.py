import pytest

from sentinel.redaction import REDACTED, redact
from sentinel.sandbox import ProjectFiles, SandboxError


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "project"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.js").write_text("const _ = require('lodash');\n")
    (root / "src" / "notes.md").write_text("not source\n")
    (root / ".env").write_text("TOKEN=abc\n")
    (root / ".env.local.js").write_text("module.exports = {}\n")
    (root / "secrets.json").write_text("{}\n")
    (root / "package-lock.json").write_text("{}\n")
    (root / "node_modules" / "lodash").mkdir(parents=True)
    (root / "node_modules" / "lodash" / "index.js").write_text("x\n")
    (root / "bin.js").write_bytes(b"\x00\x01")
    (root / "latin1.js").write_bytes("caf\xe9".encode("latin-1"))
    (tmp_path / "outside.js").write_text("outside\n")
    return root


@pytest.mark.parametrize(
    "path",
    [
        "/etc/passwd",
        "../outside.js",
        "src/../../outside.js",
        "src\\app.js",
        "C:/Windows/win.ini",
        "",
        "a\x00.js",
        ".env",
        ".env.local.js",
        "secrets.json",
        "package-lock.json",
        "node_modules/lodash/index.js",
        "src/notes.md",
        "src/missing.js",
        "src",
    ],
)
def test_rejected_paths(project, path):
    with pytest.raises(SandboxError):
        ProjectFiles(project).resolve(path)


def test_allowed_path_reads(project):
    files = ProjectFiles(project)
    rel, real = files.resolve("src/app.js")
    assert rel == "src/app.js"
    assert "lodash" in files.read_text(real)


def test_symlink_escaping_project_rejected(project, tmp_path):
    (project / "src" / "link.js").symlink_to(tmp_path / "outside.js")
    (project / "linkdir").symlink_to(tmp_path, target_is_directory=True)
    files = ProjectFiles(project)
    with pytest.raises(SandboxError, match="outside the project"):
        files.resolve("src/link.js")
    with pytest.raises(SandboxError, match="outside the project"):
        files.resolve("linkdir/outside.js")


def test_symlink_to_sensitive_file_inside_project_rejected(project):
    (project / "src" / "config.js").symlink_to(project / ".env")
    with pytest.raises(SandboxError, match="excluded"):
        ProjectFiles(project).resolve("src/config.js")


def test_binary_and_non_utf8_rejected(project):
    files = ProjectFiles(project)
    with pytest.raises(SandboxError, match="binary"):
        files.read_text(files.resolve("bin.js")[1])
    with pytest.raises(SandboxError, match="UTF-8"):
        files.read_text(files.resolve("latin1.js")[1])


def test_oversized_file_rejected(project, monkeypatch):
    monkeypatch.setattr("sentinel.sandbox.MAX_FILE_BYTES", 5)
    files = ProjectFiles(project)
    with pytest.raises(SandboxError, match="exceeds"):
        files.read_text(files.resolve("src/app.js")[1])


def test_source_files_lists_only_allowed(project, tmp_path):
    (project / "src" / "link.js").symlink_to(tmp_path / "outside.js")
    listed = [rel for rel, _ in ProjectFiles(project).source_files()]
    assert listed == ["bin.js", "latin1.js", "src/app.js"]


# Fake tokens are split into pieces so secret scanners do not flag this file.
@pytest.mark.parametrize(
    "secret",
    [
        "AKIA" + "ABCDEFGHIJKLMNOP",
        "ghp_" + "a" * 36,
        "npm_" + "B" * 36,
        "sk-proj-" + "c" * 30,
        "sk_live_" + "d" * 24,
        "xox" + "b-1234567890-abcdef",
        ".".join(
            [
                "eyJ" + "hbGciOiJIUzI1NiJ9",
                "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0",
                "dozjgNryP4J3jVmNHl0w5N",
            ]
        ),
    ],
)
def test_redacts_known_token_formats(secret):
    assert secret not in redact(f"const k = {secret};")


def test_redacts_assignments_urls_and_private_keys_preserving_lines():
    text = (
        'const apiKey = "hunter2hunter2";\n'
        "password: 'correct horse',\n"
        "db = 'postgres://admin:" + "s3cret@db.local/app'\n"
        "-----BEGIN RSA PRIVATE " + "KEY-----\nMIIEow\nAAAA\n-----END RSA PRIVATE " + "KEY-----\n"
        "const name = 'lodash';\n"
    )
    out = redact(text)
    for secret in ("hunter2hunter2", "correct horse", "s3cret", "MIIEow"):
        assert secret not in out
    assert out.count("\n") == text.count("\n")
    assert out.splitlines()[-1] == "const name = 'lodash';"
    assert REDACTED in out
