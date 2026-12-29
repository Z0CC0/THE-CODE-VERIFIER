import os

from fastapi import FastAPI, HTTPException

app = FastAPI()

FORBIDDEN = (";", "&", "|", ">", "<")


def check_ref(ref: str) -> bool:
    return not any(ch in ref for ch in FORBIDDEN)


@app.get("/repo/log")
def repo_log(ref: str = "main"):
    if not check_ref(ref):
        raise HTTPException(status_code=400, detail="bad ref")
    stream = os.popen(f"git -C /srv/repo log --oneline -n 20 {ref}")
    lines = stream.read().splitlines()
    return {"ref": ref, "commits": lines}
