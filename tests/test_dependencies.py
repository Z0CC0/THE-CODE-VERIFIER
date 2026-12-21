import json
from datetime import datetime, timezone

from tcv.cli import main
from tcv.context import build_context
from tcv.deps import Dependency, classify_license, collect, parse_requirement, to_cyclonedx, typosquat_of
from tcv.tools.dependencies import _license_findings, online_findings


def test_parse_requirement():
    assert parse_requirement("requests==2.31.0  # c") == ("requests", "2.31.0")
    assert parse_requirement("pandas>=2") == ("pandas", None)
    assert parse_requirement("uvicorn[standard]==0.30.1") == ("uvicorn", "0.30.1")
    assert parse_requirement("-r other.txt") is None and parse_requirement("git+https://x") is None


def test_collect_prefers_lockfile_versions(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests\nnumpy==1.26.4\n", encoding="utf-8")
    (tmp_path / "poetry.lock").write_text('[[package]]\nname = "requests"\nversion = "2.32.3"\n', encoding="utf-8")
    (tmp_path / "package-lock.json").write_text(json.dumps({"packages": {
        "": {}, "node_modules/axios": {"version": "1.7.0", "license": "MIT"},
        "node_modules/@scope/pkg": {"version": "1.0.0", "dev": True}}}), encoding="utf-8")
    (tmp_path / "Cargo.lock").write_text('[[package]]\nname = "app"\nversion = "0.1.0"\n\n'
                                         '[[package]]\nname = "serde"\nversion = "1.0.0"\nsource = "registry"\n',
                                         encoding="utf-8")
    deps = {d.key: d for d in collect(build_context(tmp_path))}
    assert deps[("pypi", "requests")].version == "2.32.3" and deps[("pypi", "requests")].direct
    assert deps[("pypi", "numpy")].version == "1.26.4"
    assert deps[("npm", "axios")].licenses == ["MIT"] and not deps[("npm", "@scope/pkg")].direct
    assert ("cargo", "serde") in deps and ("cargo", "app") not in deps


def test_classify_license():
    assert classify_license(["GPL-3.0-only"]) == ("GPL", "strong")
    assert classify_license(["GNU Lesser General Public License v3 (LGPLv3)"]) == ("LGPL", "weak")
    assert classify_license(["AGPL-3.0"]) == ("AGPL", "strong")
    assert classify_license(["MIT OR GPL-2.0"]) is None
    assert classify_license(["Simplified BSD"]) is None
    assert classify_license(["MIT License"]) is None and classify_license([]) is None


def test_license_findings():
    [f] = _license_findings([Dependency("x", "1", "pypi", "requirements.txt", ["AGPL-3.0"])])
    assert f.rule_id == "license-agpl" and "venduto" in f.message


def test_typosquat():
    assert typosquat_of(Dependency("reqests", None, "pypi", "r")) == "requests"
    assert typosquat_of(Dependency("requests", None, "pypi", "r")) is None
    assert typosquat_of(Dependency("expres", None, "npm", "p")) == "express"


def test_online_findings_with_fake_registry():
    now = datetime(2026, 12, 21, tzinfo=timezone.utc)

    def fetch(url):
        if "oldpkg" in url:
            return {"releases": {"1.0": [{"upload_time_iso_8601": "2019-01-01T00:00:00Z", "yanked": True,
                                          "yanked_reason": "broken"}]}}
        if "registry.npmjs.org" in url:
            return {"deprecated": "use other", "time": {"modified": "2026-01-01T00:00:00Z",
                                                        "1.0": "2025-06-01T00:00:00Z"}}
        return None
    deps = [Dependency("oldpkg", "1.0", "pypi", "requirements.txt"),
            Dependency("leftpad", "1.0", "npm", "package-lock.json"),
            Dependency("unknown", "1.0", "pypi", "requirements.txt")]
    findings, checked = online_findings(deps, now, fetch=fetch)
    assert checked == 2
    assert {f.rule_id for f in findings} == {"yanked-version", "possibly-abandoned", "deprecated-package"}


def test_sbom(project, tmp_path):
    out = tmp_path / "r"
    main(["scan", str(project), "--only", "dependencies", "--out", str(out), "--quiet", "--format", "json,sbom"])
    sbom = json.loads((out / "sbom.cdx.json").read_text(encoding="utf-8"))
    assert sbom["bomFormat"] == "CycloneDX" and sbom["specVersion"] == "1.5"
    names = {c["name"]: c for c in sbom["components"]}
    assert names["numpy"]["version"] == "1.26.4" and names["numpy"]["purl"] == "pkg:pypi/numpy@1.26.4"
    assert "version" not in names["pandas"]
    assert to_cyclonedx([], "p", "0", "t")["components"] == []
