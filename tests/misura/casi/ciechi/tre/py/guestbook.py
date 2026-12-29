from datetime import date

from flask import Flask, redirect, request, url_for

app = Flask(__name__)
entries = []

PAGE = """<!doctype html>
<html>
<head><title>Guestbook</title></head>
<body>
<h1>Guestbook</h1>
<ul>{items}</ul>
<form method="post">
  <input name="author"> <textarea name="text"></textarea>
  <button>Sign</button>
</form>
</body>
</html>"""


def render_entry(entry):
    return f"<li>{entry['day']} <b>{entry['author']}</b>: {entry['text']}</li>"


@app.get("/guestbook")
def show():
    return PAGE.replace("{items}", "".join(render_entry(e) for e in entries))


@app.post("/guestbook")
def sign():
    entries.append(
        {
            "author": request.form.get("author", "Anonymous"),
            "text": request.form.get("text", ""),
            "day": date.today().isoformat(),
        }
    )
    return redirect(url_for("show"))
