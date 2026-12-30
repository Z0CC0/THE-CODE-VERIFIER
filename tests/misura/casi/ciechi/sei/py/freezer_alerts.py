"""Sensor registration and test delivery of the alert callback."""
from datetime import datetime, timezone

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(title="Cold room sensors")


class Sensor(BaseModel):
    name: str
    threshold: float
    callback_url: str


sensors: dict[int, Sensor] = {}


async def send_alert(sensor: Sensor, temperature: float) -> httpx.Response:
    payload = {
        "sensor": sensor.name,
        "temperature": temperature,
        "time": datetime.now(timezone.utc).isoformat(),
    }
    async with httpx.AsyncClient(timeout=5) as client:
        return await client.post(sensor.callback_url, json=payload)


@app.post("/sensors", status_code=201)
async def register(sensor: Sensor) -> dict:
    sensor_id = len(sensors) + 1
    sensors[sensor_id] = sensor
    return {"id": sensor_id}


@app.post("/sensors/{sensor_id}/test")
async def test_callback(sensor_id: int) -> dict:
    sensor = sensors.get(sensor_id)
    if sensor is None:
        raise HTTPException(404, "Unknown sensor")
    try:
        response = await send_alert(sensor, sensor.threshold + 1)
    except httpx.HTTPError as exc:
        raise HTTPException(502, f"Alert not delivered: {type(exc).__name__}")
    return {"status": response.status_code, "body": response.text[:500]}
