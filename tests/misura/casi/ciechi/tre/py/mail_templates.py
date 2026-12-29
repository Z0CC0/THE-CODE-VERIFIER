from datetime import date

from fastapi import FastAPI
from jinja2 import Template
from pydantic import BaseModel

app = FastAPI()


class PreviewRequest(BaseModel):
    subject: str
    body: str
    customer: str = "Alex"


class MailComposer:
    def __init__(self, sender: str):
        self.context = {"sender": sender, "today": date.today()}

    def _fill(self, text: str, extra: dict) -> str:
        return Template(text).render(**self.context, **extra)

    def compose(self, request: PreviewRequest) -> dict:
        extra = {"customer": request.customer}
        return {
            "subject": self._fill(request.subject, extra),
            "body": self._fill(request.body, extra),
        }


composer = MailComposer(sender="newsletter@example.com")


@app.post("/mail/preview")
def preview(request: PreviewRequest):
    return composer.compose(request)
