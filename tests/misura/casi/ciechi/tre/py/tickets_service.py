import sqlite3
from contextlib import closing
from enum import Enum

from fastapi import FastAPI, Query

app = FastAPI(title="Tickets")


class TicketSort(str, Enum):
    created = "created_at"
    priority = "priority"
    subject = "subject"


class Direction(str, Enum):
    asc = "ASC"
    desc = "DESC"


def list_tickets(assignee: str, sort: TicketSort, direction: Direction, limit: int):
    statement = (
        "SELECT id, subject, priority, created_at FROM tickets WHERE assignee = ? "
        f"ORDER BY {sort.value} {direction.value} LIMIT {limit}"
    )
    with closing(sqlite3.connect("support.db")) as conn:
        conn.row_factory = sqlite3.Row
        return [dict(row) for row in conn.execute(statement, (assignee,))]


@app.get("/tickets")
def tickets(
    assignee: str,
    sort: TicketSort = TicketSort.created,
    direction: Direction = Direction.desc,
    limit: int = Query(default=50, ge=1, le=200),
):
    return list_tickets(assignee, sort, direction, limit)
