from html import escape

from fastapi import FastAPI
from fastapi.responses import HTMLResponse

app = FastAPI()

LAYOUT = """<!doctype html>
<html>
<head>
<title>Profile</title>
<script>
function greet(name) {{ document.title = 'Hello ' + name; }}
</script>
</head>
<body>{card}</body>
</html>"""


def profile_card(name: str, role: str) -> str:
    safe_name = escape(name)
    return (
        '<div class="card">'
        f"<h2>{safe_name}</h2><p>{escape(role)}</p>"
        f"<button onclick=\"greet('{safe_name}')\">Say hello</button>"
        "</div>"
    )


@app.get("/profile", response_class=HTMLResponse)
def profile(name: str, role: str = "member"):
    return LAYOUT.format(card=profile_card(name, role))
