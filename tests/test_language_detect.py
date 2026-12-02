import os

from app.core.language_detect import detect_languages, iter_repo_files, language_of


def _write(root, rel, content="x = 1\n"):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)
    return p


def test_language_of():
    assert language_of("a/b/app.py") == "Python"
    assert language_of("x.JSX") == "JavaScript"
    assert language_of("Dockerfile") == "Dockerfile"
    assert language_of("notes.txt") is None


def test_detect_counts_and_skips_noise(tmp_path):
    _write(tmp_path, "app.py", "a\nb\nc\n")
    _write(tmp_path, "src/index.js", "1\n2\n")
    _write(tmp_path, "src/index.min.js", "minified")
    _write(tmp_path, "node_modules/lib/x.js", "dep")
    _write(tmp_path, "vendor/y.php", "dep")
    _write(tmp_path, "config.yml", "a: 1\n")
    _write(tmp_path, "README.md", "# hi")
    stats = detect_languages(tmp_path)
    assert stats.languages == {"Python": 1, "JavaScript": 1, "YAML": 1}
    assert stats.files_scanned == 3
    assert stats.total_lines == 5  # YAML not counted towards LOC
    assert stats.has("Python") and not stats.has("Go")


def test_symlinks_are_not_followed(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    _write(outside, "secret.py")
    repo = tmp_path / "repo"
    repo.mkdir()
    _write(repo, "ok.py")
    os.symlink(outside, repo / "linkdir")
    os.symlink(outside / "secret.py", repo / "linkfile.py")
    names = [p.name for p in iter_repo_files(repo)]
    assert names == ["ok.py"]


def test_file_cap(tmp_path):
    for i in range(10):
        _write(tmp_path, f"f{i}.py")
    assert len(list(iter_repo_files(tmp_path, max_files=4))) == 4
    assert detect_languages(tmp_path, max_files=4).truncated is True
