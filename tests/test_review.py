import json

import pytest

from tcv.cli import main
from tcv.models import Category, Finding, Severity, Status
from tcv.review import apply_reviews, load_reviews, store_verdicts, validate_verdicts


def F(fp, **kw):
    base = dict(tool="bandit", rule_id="B608", message="m", severity=Severity.MEDIUM,
                category=Category.SECURITY, path="src/db.py", line=3, fingerprint=fp)
    base.update(kw)
    return Finding(**base)


def test_validate_requires_reason_and_known_verdict():
    with pytest.raises(ValueError, match="reason"):
        validate_verdicts({"reviews": [{"fingerprint": "a", "verdict": "confirmed"}]})
    with pytest.raises(ValueError, match="verdict"):
        validate_verdicts({"reviews": [{"fingerprint": "a", "verdict": "maybe", "reason": "x"}]})
    with pytest.raises(ValueError, match="severity"):
        validate_verdicts({"reviews": [{"fingerprint": "a", "verdict": "confirmed", "reason": "x",
                                        "severity": "huge"}]})
    assert validate_verdicts([{"fingerprint": "a", "verdict": "uncertain", "reason": " x "}])[0]["reason"] == "x"


def test_store_merges_and_apply(tmp_path):
    v = validate_verdicts({"reviews": [
        {"fingerprint": "fp1", "verdict": "false_positive", "reason": "colonne da elenco fisso"},
        {"fingerprint": "fp2", "verdict": "confirmed", "reason": "input esterno", "severity": "high",
         "fix": "usare parametri ?"},
    ]})
    assert store_verdicts(tmp_path, v) == (2, 0)
    assert store_verdicts(tmp_path, v[:1]) == (0, 1)
    reviews = load_reviews(tmp_path)
    a, b, c = F("fp1"), F("fp2"), F("other")
    assert apply_reviews([a, b, c], reviews) == 2
    assert a.status is Status.SUPPRESSED and "elenco fisso" in a.notes[-1]
    assert b.status is Status.ACTIVE and b.severity is Severity.HIGH
    assert b.original_severity is Severity.MEDIUM and any("parametri" in n for n in b.notes)
    assert c.review is None


def test_end_to_end(project, tmp_path):
    out = tmp_path / "r"
    assert main(["scan", str(project), "--only", "supplychain", "--out", str(out), "--quiet",
                 "--format", "json,review"]) == 0
    doc = (out / "review.md").read_text(encoding="utf-8")
    data = json.loads((out / "report.json").read_text(encoding="utf-8"))
    fp = data["findings"][0]["fingerprint"]
    assert f"`{fp}`" in doc and "tcv review apply" in doc

    verdicts = tmp_path / "v.json"
    verdicts.write_text(json.dumps({"reviews": [
        {"fingerprint": fp, "verdict": "false_positive", "reason": "pacchetto bloccato altrove"}]}),
        encoding="utf-8")
    assert main(["review", "apply", str(verdicts), "--project", str(project)]) == 0

    out2 = tmp_path / "r2"
    main(["scan", str(project), "--only", "supplychain", "--out", str(out2), "--quiet",
          "--format", "json,review"])
    data2 = json.loads((out2 / "report.json").read_text(encoding="utf-8"))
    f = next(x for x in data2["findings"] if x["fingerprint"] == fp)
    assert f["status"] == "suppressed" and f["review"]["verdict"] == "false_positive"
    assert data2["summary"]["reviews_applied"] == 1
    assert f"`{fp}`" not in (out2 / "review.md").read_text(encoding="utf-8")


def test_apply_bad_file(tmp_path):
    bad = tmp_path / "v.json"
    bad.write_text("{", encoding="utf-8")
    assert main(["review", "apply", str(bad), "--project", str(tmp_path)]) == 2
