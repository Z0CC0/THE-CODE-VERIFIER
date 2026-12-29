from functools import wraps

import psycopg2
from flask import Blueprint, abort, current_app, g, jsonify, request

reports = Blueprint("reports", __name__)


def requires_year(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        try:
            year = int(request.args.get("year", ""))
        except ValueError:
            abort(400, "year must be a number")
        if not 2000 <= year <= 2100:
            abort(400, "year out of range")
        g.year = year
        return view(*args, **kwargs)

    return wrapper


@reports.get("/reports/sales")
@requires_year
def sales_by_month():
    sql = (
        "SELECT date_part('month', sold_at) AS m, sum(total) "
        f"FROM sales WHERE date_part('year', sold_at) = {g.year} "
        "GROUP BY m ORDER BY m"
    )
    conn = psycopg2.connect(current_app.config["DATABASE_URL"])
    with conn, conn.cursor() as cur:
        cur.execute(sql)
        rows = cur.fetchall()
    conn.close()
    return jsonify([{"month": int(m), "total": float(t)} for m, t in rows])
