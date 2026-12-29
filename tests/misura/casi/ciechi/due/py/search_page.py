from flask import Blueprint, render_template_string, request

search = Blueprint("search", __name__)

PAGE = """<!doctype html>
<title>Search</title>
<form method="get">
  <input name="q" value="{{ q }}">
  <button>Go</button>
</form>
{% if q %}<p>Showing results for <strong>{{ q }}</strong></p>{% endif %}
<ul>
{% for item in items %}<li>{{ item }}</li>{% endfor %}
</ul>
"""

CATALOG = ["Desk lamp", "Office chair", "Standing desk", "Monitor arm"]


@search.get("/search")
def search_page():
    q = request.args.get("q", "")
    items = [name for name in CATALOG if q.lower() in name.lower()]
    return render_template_string(PAGE, q=q, items=items)
