import os
from contextlib import closing

import psycopg2
import psycopg2.extras
from fastapi import FastAPI, HTTPException

app = FastAPI()

SORTABLE = {"name", "city", "created_at"}


def load_customers(city: str, sort: str, order: str) -> list[dict]:
    sql = (
        "SELECT id, name, city, created_at FROM customers "
        f"WHERE city = %s ORDER BY {sort} {order} LIMIT 100"
    )
    with closing(psycopg2.connect(os.environ["DATABASE_URL"])) as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(sql, (city,))
            return cur.fetchall()


@app.get("/reports/customers")
def customers(city: str, sort: str = "name", order: str = "asc"):
    if sort not in SORTABLE:
        raise HTTPException(status_code=400, detail="unknown sort field")
    return {"city": city, "customers": load_customers(city, sort, order)}
