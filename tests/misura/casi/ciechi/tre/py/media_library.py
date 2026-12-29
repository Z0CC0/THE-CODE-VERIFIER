from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import FileResponse

app = FastAPI()


class MediaLibrary:
    def __init__(self, root: str):
        self.root = Path(root).resolve()

    def locate(self, name: str) -> Path:
        candidate = (self.root / name).resolve()
        if not candidate.is_relative_to(self.root) or not candidate.is_file():
            raise HTTPException(status_code=404, detail="media not found")
        return candidate

    def names(self) -> list[str]:
        return sorted(p.name for p in self.root.iterdir() if p.is_file())


def get_library() -> MediaLibrary:
    return MediaLibrary("/srv/media")


@app.get("/media")
def index(library: MediaLibrary = Depends(get_library)):
    return library.names()


@app.get("/media/file")
def download(name: str, library: MediaLibrary = Depends(get_library)):
    path = library.locate(name)
    return FileResponse(path, filename=path.name, media_type="application/octet-stream")
