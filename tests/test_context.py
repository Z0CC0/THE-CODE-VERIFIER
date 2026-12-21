from tcv.context import ProjectContext, build_context


def test_languages_and_imports(ctx):
    assert ctx.languages["python"] == 2
    assert ctx.imports_module("sqlite3")
    assert ctx.imports_module("hashlib")
    assert not ctx.imports_module("sqlalchemy")


def test_requirement_files(ctx):
    assert "requirements.txt" in ctx.requirement_files


def test_excluded_dirs(project):
    (project / "node_modules" / "x").mkdir(parents=True)
    (project / "node_modules" / "x" / "a.js").write_text("1", encoding="utf-8")
    (project / "vendor").mkdir()
    (project / "vendor" / "b.py").write_text("import django", encoding="utf-8")
    ctx = build_context(project, exclude=["vendor/"])
    assert not any(f.startswith(("node_modules", "vendor")) for f in ctx.files)
    assert not ctx.imports_module("django")


def test_syntax_error_falls_back_to_regex(project):
    (project / "broken.py").write_text("import flask\ndef (:\n", encoding="utf-8")
    assert build_context(project).imports_module("flask")


def test_is_test_path():
    assert ProjectContext.is_test_path("tests/test_a.py")
    assert ProjectContext.is_test_path("pkg/test_a.py")
    assert ProjectContext.is_test_path("pkg/a_test.py")
    assert ProjectContext.is_test_path("web/a.spec.ts")
    assert not ProjectContext.is_test_path("src/contest.py")
    assert not ProjectContext.is_test_path("src/testing_utils.py")
    assert not ProjectContext.is_test_path(None)


def test_rel_normalises_paths(ctx):
    assert ctx.rel("./src/db.py") == "src/db.py"
    assert ctx.rel(ctx.root / "src" / "db.py") == "src/db.py"
    assert ctx.rel(None) is None
