import re
from html import escape

from fastapi import FastAPI, Response

app = FastAPI()

HEX_COLOR = re.compile(r"#[0-9a-fA-F]{6}")
DEFAULT_COLOR = "#4c9a2a"

BADGE = """<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="20">
<rect width="{width}" height="20" fill="{color}"/>
<text x="6" y="14" fill="#fff" font-size="11">{label}: {count}</text>
</svg>"""


def pick_color(value: str) -> str:
    return value if HEX_COLOR.fullmatch(value) else DEFAULT_COLOR


@app.get("/badge.svg")
def badge(label: str, count: int = 0, color: str = DEFAULT_COLOR):
    label = label[:40]
    svg = BADGE.format(
        width=40 + 7 * (len(label) + len(str(count))),
        color=pick_color(color),
        label=escape(label),
        count=count,
    )
    return Response(content=svg, media_type="image/svg+xml")
