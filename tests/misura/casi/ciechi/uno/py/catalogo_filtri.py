from enum import Enum

import sqlite3
from fastapi import Depends, FastAPI, Query

app = FastAPI()


class SortField(str, Enum):
    name = "name"
    price = "price"
    stock = "stock"


class Direction(str, Enum):
    asc = "asc"
    desc = "desc"


def get_db():
    conn = sqlite3.connect("catalog.db")
    try:
        yield conn
    finally:
        conn.close()


@app.get("/products")
def list_products(
    sort: SortField = SortField.name,
    direction: Direction = Direction.asc,
    limit: int = Query(20, ge=1, le=100),
    conn: sqlite3.Connection = Depends(get_db),
):
    sql = f"SELECT sku, name, price FROM products ORDER BY {sort.value} {direction.value} LIMIT {limit}"
    return [{"sku": s, "name": n, "price": p} for s, n, p in conn.execute(sql)]
