"""Strumenti scaricati da TCV: un finto GitHub, nessuna rete."""

import hashlib
import io
import json
import tarfile
import zipfile

import pytest

from tcv import download
from tcv.comandi import ErroreComando, carica, commit, esegui


def _zip(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)
    return buf.getvalue()


def _tgz(files: dict) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class FintoGitHub:
    def __init__(self, monkeypatch, tool, asset_name, data, digest=None):
        repo = download.CATALOG[tool].repo
        self.url = f"https://github.com/{repo}/releases/download/v9.9.9/{asset_name}"
        self.release = {"tag_name": "v9.9.9", "assets": [
            {"name": "altro.txt", "browser_download_url": "https://github.com/x", "digest": "sha256:00"},
            {"name": asset_name, "browser_download_url": self.url,
             "digest": "sha256:" + (digest or hashlib.sha256(data).hexdigest())}]}
        self.data = data
        self.chiamate = []
        monkeypatch.setattr(download, "_get", self.get)

    def get(self, url, accept="application/octet-stream"):
        self.chiamate.append(url)
        if url.startswith("https://api.github.com/"):
            return json.dumps(self.release).encode()
        assert url == self.url
        return self.data


@pytest.fixture(autouse=True)
def cartella(tmp_path, monkeypatch):
    monkeypatch.setenv("TCV_TOOLS_DIR", str(tmp_path / "strumenti"))
    monkeypatch.setattr(download, "system", lambda: ("windows", "x64"))
    return tmp_path / "strumenti"


def test_zip_installed_and_found_by_which(monkeypatch, cartella):
    data = _zip({"gitleaks.exe": b"MZ", "README.md": b"x"})
    gh = FintoGitHub(monkeypatch, "gitleaks", "gitleaks_9.9.9_windows_x64.zip", data)
    info = download.install("gitleaks")
    assert info["versione"] == "v9.9.9" and info["percorso"].endswith("gitleaks.exe")
    assert gh.chiamate[0] == "https://api.github.com/repos/gitleaks/gitleaks/releases/latest"
    assert download.find("gitleaks") == info["percorso"]
    from tcv.runner import which
    monkeypatch.setattr("shutil.which", lambda *a, **k: None)
    assert which("gitleaks") == info["percorso"]
    assert download.remove("gitleaks") and download.find("gitleaks") is None


def test_tar_with_folder_and_raw_binary(monkeypatch):
    monkeypatch.setattr(download, "system", lambda: ("linux", "x64"))
    data = _tgz({"golangci-lint-9.9.9-linux-amd64/golangci-lint": b"\x7fELF", "golangci-lint-9.9.9-linux-amd64/LICENSE": b""})
    FintoGitHub(monkeypatch, "golangci-lint", "golangci-lint-9.9.9-linux-amd64.tar.gz", data)
    assert download.install("golangci-lint")["percorso"].replace("\\", "/").endswith("linux-amd64/golangci-lint")
    FintoGitHub(monkeypatch, "osv-scanner", "osv-scanner_linux_amd64", b"\x7fELF")
    assert download.install("osv-scanner")["percorso"].endswith("osv-scanner_linux_amd64")


def test_wrong_or_missing_digest_is_refused(monkeypatch, cartella):
    FintoGitHub(monkeypatch, "gitleaks", "gitleaks_9.9.9_windows_x64.zip", _zip({"gitleaks.exe": b"MZ"}), digest="ab" * 32)
    with pytest.raises(download.DownloadError, match="impronta diversa"):
        download.install("gitleaks")
    gh = FintoGitHub(monkeypatch, "trivy", "trivy_9.9.9_windows-64bit.zip", _zip({"trivy.exe": b"MZ"}))
    gh.release["assets"][1]["digest"] = None
    with pytest.raises(download.DownloadError, match="non fornisce l'impronta"):
        download.install("trivy")
    assert not any(p.name.startswith(".") for p in cartella.glob("*"))  # niente cartelle provvisorie rimaste


def test_archive_escaping_its_folder_is_refused(monkeypatch):
    FintoGitHub(monkeypatch, "gitleaks", "gitleaks_9.9.9_windows_x64.zip", _zip({"../../fuori.exe": b"x", "gitleaks.exe": b"MZ"}))
    with pytest.raises(download.DownloadError, match="fuori posto"):
        download.install("gitleaks")


def test_unexpected_url_and_unknown_tool(monkeypatch):
    gh = FintoGitHub(monkeypatch, "hadolint", "hadolint-windows-x86_64.exe", b"MZ")
    gh.release["assets"][1]["browser_download_url"] = "https://example.com/hadolint.exe"
    with pytest.raises(download.DownloadError, match="indirizzo inatteso"):
        download.install("hadolint")
    with pytest.raises(download.DownloadError, match="non e' tra gli strumenti"):
        download.install("bandit")
    monkeypatch.setattr(download, "system", lambda: ("linux", "riscv64"))
    assert not download.available("gitleaks")


def test_command_downloads_only_on_commit(monkeypatch, tmp_path, cartella):
    FintoGitHub(monkeypatch, "gitleaks", "gitleaks_9.9.9_windows_x64.zip", _zip({"gitleaks.exe": b"MZ"}))
    progetto = tmp_path / "p"
    progetto.mkdir()
    ctx = carica(progetto)
    res = esegui(ctx, "strumenti.scarica", {"strumenti": "gitleaks"})
    assert res["text"] == "scaricati strumenti gitleaks=v9.9.9" and download.find("gitleaks") is None
    commit(ctx)
    assert download.find("gitleaks") and not any(p.name.startswith(".") for p in cartella.glob("*"))
    with pytest.raises(ErroreComando, match='strumenti: given "bandit", accepted: .*gitleaks'):
        esegui(carica(progetto), "strumenti.scarica", {"strumenti": "bandit"})


def test_dry_run_leaves_nothing(monkeypatch, tmp_path, cartella, capsys):
    from tcv.comandi_cli import main
    FintoGitHub(monkeypatch, "gitleaks", "gitleaks_9.9.9_windows_x64.zip", _zip({"gitleaks.exe": b"MZ"}))
    (tmp_path / "p").mkdir()
    assert main(["strumenti.scarica", "strumenti=gitleaks", "--dry-run", "--data", str(tmp_path / "p")]) == 0
    assert download.find("gitleaks") is None and list(cartella.glob("*")) == []


def test_java_tools_need_java_and_pick_the_right_launcher(monkeypatch):
    monkeypatch.setattr(download.shutil, "which", lambda name: None)
    assert not download.available("pmd")
    monkeypatch.setattr(download.shutil, "which", lambda name: f"/usr/bin/{name}")
    assert download.available("pmd") and not download.available("phpstan")  # phar: non su Windows
    data = _zip({"pmd-bin-9.9.9/bin/pmd": b"#!/bin/sh", "pmd-bin-9.9.9/bin/pmd.bat": b"@echo off",
                 "pmd-bin-9.9.9/lib/pmd.jar": b"x"})
    FintoGitHub(monkeypatch, "pmd", "pmd-dist-9.9.9-bin.zip", data)
    exe = download.install("pmd")["percorso"]
    import sys
    assert exe.endswith("pmd.bat" if sys.platform.startswith("win") else "pmd")


def test_phar_tools_not_on_windows(monkeypatch):
    monkeypatch.setattr(download.shutil, "which", lambda name: f"/usr/bin/{name}")
    assert not download.available("phpstan")  # system() e' windows in questi collaudi
    monkeypatch.setattr(download, "system", lambda: ("linux", "x64"))
    FintoGitHub(monkeypatch, "phpstan", "phpstan.phar", b"#!/usr/bin/env php")
    assert download.install("phpstan")["percorso"].endswith("phpstan.phar")
    assert download.find("phpstan").endswith("phpstan.phar")


def test_detekt_comes_from_the_newest_release_with_a_digest(monkeypatch):
    """La 1.23 stabile non ha l'impronta: si prende la piu' recente (anche di prova) che ce l'ha."""
    monkeypatch.setattr(download, "system", lambda: ("linux", "x64"))
    monkeypatch.setattr(download.shutil, "which", lambda name: f"/usr/bin/{name}")
    data = b"PK finto jar"
    jar = "detekt-cli-2.0.0-alpha.8-all.jar"
    url = f"https://github.com/detekt/detekt/releases/download/v2.0.0-alpha.8/{jar}"
    elenco = [{"tag_name": "v2.0.0-alpha.8", "prerelease": True, "assets": [
        {"name": jar, "browser_download_url": url, "digest": "sha256:" + hashlib.sha256(data).hexdigest()}]},
        {"tag_name": "v1.23.8", "assets": [{"name": "detekt-cli-1.23.8-all.jar", "browser_download_url": "x"}]}]
    chiesti = []

    def get(u, accept="application/octet-stream"):
        chiesti.append(u)
        return json.dumps(elenco).encode() if u.startswith("https://api.github.com/") else data
    monkeypatch.setattr(download, "_get", get)
    info = download.install("detekt")
    assert info["versione"] == "v2.0.0-alpha.8" and info["percorso"].endswith(jar)
    assert chiesti[0] == "https://api.github.com/repos/detekt/detekt/releases?per_page=10"
    assert download.find("detekt").endswith(jar)


def test_swiftlint_is_downloaded_on_windows(monkeypatch):
    """SwiftLint pubblica per Windows SwiftLint.amd64.zip (con l'impronta): TCV lo scarica come gli altri."""
    assert download.available("swiftlint")  # system() e' windows in questi collaudi
    FintoGitHub(monkeypatch, "swiftlint", "SwiftLint.amd64.zip", _zip({"swiftlint.exe": b"MZ"}))
    assert download.install("swiftlint")["percorso"].endswith("swiftlint.exe")
    monkeypatch.setattr(download, "system", lambda: ("windows", "arm64"))
    assert download.CATALOG["swiftlint"].assets[download.system()] == r"SwiftLint\.arm64\.zip"


def test_cppcheck_msi_is_extracted_not_installed(monkeypatch):
    """Su Windows cppcheck c'e' solo come .msi: TCV ne estrae i file (msiexec /a) e trova cppcheck.exe."""
    chiamate = []

    def finto_msi(data, dest):
        chiamate.append(data)
        (dest / "PFiles" / "Cppcheck").mkdir(parents=True)
        (dest / "PFiles" / "Cppcheck" / "cppcheck.exe").write_bytes(b"MZ")
        (dest / "PFiles" / "Cppcheck" / "cfg").mkdir()
    monkeypatch.setattr(download, "_estrai_msi", finto_msi)
    FintoGitHub(monkeypatch, "cppcheck", "cppcheck-9.9.9-x64-Setup.msi", b"MSI finto")
    exe = download.install("cppcheck")["percorso"]
    assert chiamate == [b"MSI finto"] and exe.replace("\\", "/").endswith("PFiles/Cppcheck/cppcheck.exe")
    monkeypatch.setattr(download, "system", lambda: ("linux", "x64"))
    assert not download.available("cppcheck")  # su Linux e macOS: apt o brew
