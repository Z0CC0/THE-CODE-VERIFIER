import html

from fastapi import APIRouter, Form
from fastapi.responses import HTMLResponse

router = APIRouter()


@router.post("/iscrizione", response_class=HTMLResponse)
def iscrizione(nome: str = Form(...), email: str = Form(...)):
    nome_pulito = html.escape(nome.strip())
    email_pulita = email.strip().lower()
    return f"""
    <html>
      <body>
        <h1>Grazie {nome_pulito}!</h1>
        <p>Ti abbiamo inviato una conferma a <b>{email_pulita}</b>.</p>
      </body>
    </html>
    """
