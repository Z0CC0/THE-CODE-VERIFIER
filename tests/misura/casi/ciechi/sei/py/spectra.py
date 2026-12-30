"""Upload and peak picking for spectrometer runs."""
import io

import numpy as np
from fastapi import FastAPI, File, HTTPException, UploadFile

app = FastAPI()

MAX_SIZE = 20 * 1024 * 1024


class Spectrum:
    def __init__(self, wavelengths: np.ndarray, intensity: np.ndarray):
        self.wavelengths = wavelengths
        self.intensity = intensity

    @classmethod
    def from_file(cls, content: bytes) -> "Spectrum":
        # instrument files have mixed columns (numbers and operator notes)
        rows = np.load(io.BytesIO(content), allow_pickle=True)
        return cls(rows[:, 0].astype(float), rows[:, 1].astype(float))

    def peaks(self, threshold: float) -> list[dict]:
        top = self.intensity.max()
        indexes = np.flatnonzero(self.intensity >= threshold * top)
        return [
            {"nm": float(self.wavelengths[i]), "intensity": float(self.intensity[i])}
            for i in indexes[:200]
        ]


@app.post("/spectra/peaks")
async def find_peaks(file: UploadFile = File(...), threshold: float = 0.8):
    content = await file.read(MAX_SIZE + 1)
    if len(content) > MAX_SIZE:
        raise HTTPException(413, "File too large")
    spectrum = Spectrum.from_file(content)
    return {"points": len(spectrum.wavelengths), "peaks": spectrum.peaks(threshold)}
