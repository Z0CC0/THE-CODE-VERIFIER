"""How much THE CODE VERIFIER weighs: the numbers of the README table.

    python scripts/footprint.py engine            one full check of the reference project
    python scripts/footprint.py engine --source <folder with src/tcv>   the same check, with another version
    python scripts/footprint.py window <pid> [seconds]                  a window that is already open (Windows)

Always the same way, so that two versions can be compared: same computer, same reference project (TCV itself at
v1.2.0, without the window: compiling it would download libraries and measure the network), an empty cache, the
analysis tools already installed (TCV_TOOLS_READONLY_DIR may point at them). Memory and processor time of a check
include every program TCV starts: on Windows they all live in one job object, and the system does the sum.
"""

from __future__ import annotations

import ctypes
import json
import os
import subprocess  # tcv: ignore[B404] fixed arguments, no shell
import sys
import tarfile
import tempfile
import time
from ctypes import wintypes
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REFERENCE = "v1.2.0"
MB = 1024 * 1024


class _Basic(ctypes.Structure):
    _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD), ("SchedulingClass", wintypes.DWORD)]


class _Extended(ctypes.Structure):
    _fields_ = [("Basic", _Basic), ("IoInfo", ctypes.c_uint64 * 6), ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t)]


class _Accounting(ctypes.Structure):
    _fields_ = [("TotalUserTime", ctypes.c_int64), ("TotalKernelTime", ctypes.c_int64),
                ("ThisPeriodUser", ctypes.c_int64), ("ThisPeriodKernel", ctypes.c_int64),
                ("PageFaults", wintypes.DWORD), ("TotalProcesses", wintypes.DWORD),
                ("ActiveProcesses", wintypes.DWORD), ("Terminated", wintypes.DWORD)]


def _job():
    """This process, and everything it starts from now on, in one job object."""
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateJobObjectW.restype = k.GetCurrentProcess.restype = wintypes.HANDLE
    k.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    k.QueryInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                                            ctypes.c_void_p]
    job = k.CreateJobObjectW(None, None)
    if not job or not k.AssignProcessToJobObject(job, k.GetCurrentProcess()):
        raise ctypes.WinError(ctypes.get_last_error())

    def query(kind: int, into):
        if not k.QueryInformationJobObject(job, kind, ctypes.byref(into), ctypes.sizeof(into), None):
            raise ctypes.WinError(ctypes.get_last_error())
        return into
    return lambda: (query(9, _Extended()).PeakJobMemoryUsed, query(1, _Accounting()))


def reference(into: Path) -> Path:
    """The reference project, taken out of this repository's own history."""
    tar = into / "reference.tar"
    # tcv: ignore[B603,B607] git with fixed arguments
    subprocess.run(["git", "-C", str(ROOT), "archive", "-o", str(tar), REFERENCE, "--", ".",
                    ":(exclude)finestra"], check=True)
    with tarfile.open(tar) as t:
        t.extractall(into / "reference", filter="data")
    tar.unlink()
    return into / "reference"


def engine(source: Path) -> dict:
    read = _job()
    with tempfile.TemporaryDirectory(prefix="tcv-footprint-", ignore_cleanup_errors=True) as tmp:
        project = reference(Path(tmp))
        env = dict(os.environ, PYTHONPATH=str(source / "src"), TCV_HOME=str(Path(tmp) / "home"), PYTHONUTF8="1")
        tcv = [sys.executable, "-m", "tcv", "scan"]
        # tcv: ignore[B603] this Python, fixed arguments
        known = subprocess.run([*tcv, "--help"], env=env, capture_output=True, text=True, check=True).stdout
        history = ["--no-history"] if "--no-history" in known else []  # the first versions did not have it
        before = read()[1]
        start = time.perf_counter()
        # tcv: ignore[B603] this Python, fixed arguments
        run = subprocess.run([*tcv, str(project), *history, "--out", str(Path(tmp) / "report")], env=env,
                             capture_output=True, check=False)
        seconds = time.perf_counter() - start
        peak, after = read()
        report = json.loads((Path(tmp) / "report" / "report.json").read_text(encoding="utf-8"))
    cpu = (after.TotalUserTime + after.TotalKernelTime - before.TotalUserTime - before.TotalKernelTime) / 1e7
    return {"version": report.get("version"), "exit": run.returncode, "seconds": round(seconds, 1),
            "ram_peak_mb": round(peak / MB), "cpu_seconds": round(cpu, 1),
            "cpu_percent_of_the_pc": round(100 * cpu / seconds / (os.cpu_count() or 1), 1),
            "programs_started": after.TotalProcesses - before.TotalProcesses}


WINDOW = r"""
$id = {pid}; $cores = [Environment]::ProcessorCount
$p = Get-Process -Id $id; $t0 = $p.TotalProcessorTime.TotalSeconds; $c = [Diagnostics.Stopwatch]::StartNew()
$gpu = @(); $ram = @(); $vram = @()
while ($c.Elapsed.TotalSeconds -lt {seconds}) {{
  $gpu += (Get-CimInstance Win32_PerfFormattedData_GPUPerformanceCounters_GPUEngine -Filter "Name LIKE 'pid_$($id)_%'" |
    Measure-Object UtilizationPercentage -Sum).Sum
  $vram += (Get-CimInstance Win32_PerfFormattedData_GPUPerformanceCounters_GPUProcessMemory -Filter "Name LIKE 'pid_$($id)_%'" |
    Measure-Object DedicatedUsage -Sum).Sum
  $ram += (Get-CimInstance Win32_PerfFormattedData_PerfProc_Process -Filter "IDProcess=$id").WorkingSetPrivate
  Start-Sleep -Milliseconds 500 }}
$p.Refresh(); $cpu = 100 * ($p.TotalProcessorTime.TotalSeconds - $t0) / $c.Elapsed.TotalSeconds / $cores
@{{ seconds = [math]::Round($c.Elapsed.TotalSeconds, 1); cpu_percent_of_the_pc = [math]::Round($cpu, 2)
  ram_mb = [math]::Round(($ram | Measure-Object -Average).Average / 1MB, 1)
  ram_peak_mb = [math]::Round(($ram | Measure-Object -Maximum).Maximum / 1MB, 1)
  gpu_percent = [math]::Round(($gpu | Measure-Object -Average).Average, 1)
  gpu_memory_mb = [math]::Round(($vram | Measure-Object -Average).Average / 1MB, 1)
  disk_mb = [math]::Round((Get-Item $p.Path).Length / 1MB, 1) }} | ConvertTo-Json -Compress
"""


def window(pid: int, seconds: int) -> dict:
    script = WINDOW.format(pid=pid, seconds=seconds)
    # tcv: ignore[B603,B607] PowerShell with the fixed script above and two whole numbers
    out = subprocess.run(["powershell", "-NoProfile", "-Command", script], capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def main(argv: list[str]) -> int:
    if sys.platform != "win32" or not argv or argv[0] not in ("engine", "window"):
        print(__doc__)
        return 2
    if argv[0] == "window":
        print(json.dumps(window(int(argv[1]), int(argv[2]) if len(argv) > 2 else 20)))
        return 0
    source = Path(argv[argv.index("--source") + 1]) if "--source" in argv else ROOT
    print(json.dumps(engine(source.resolve())))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
