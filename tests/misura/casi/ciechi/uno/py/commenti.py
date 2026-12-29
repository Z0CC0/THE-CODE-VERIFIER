import html

from fastapi import FastAPI, Form
from fastapi.responses import HTMLResponse

app = FastAPI()


@app.post("/comments/preview", response_class=HTMLResponse)
def preview_comment(author: str = Form(...), body: str = Form(...)):
    safe_body = html.escape(body).replace("\n", "<br>")
    return HTMLResponse(
        "<article class='comment'>"
        f"<header>{author} wrote:</header>"
        f"<p>{safe_body}</p>"
        "</article>"
    )
