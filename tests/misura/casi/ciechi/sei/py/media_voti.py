"""Viste del registro: media pesata secondo la formula scelta dal docente."""
import ast

from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from django.shortcuts import get_object_or_404
from django.views.decorators.http import require_GET

from registro.models import Pagella

ELEMENTI = (
    ast.Expression, ast.BinOp, ast.UnaryOp, ast.USub,
    ast.Add, ast.Sub, ast.Mult, ast.Div,
    ast.Constant, ast.Name, ast.Load,
)
LUNGHEZZA_MASSIMA = 120


def prepara(formula, variabili):
    if len(formula) > LUNGHEZZA_MASSIMA:
        raise ValueError("formula troppo lunga")
    albero = ast.parse(formula.strip(), mode="eval")
    for nodo in ast.walk(albero):
        if not isinstance(nodo, ELEMENTI):
            raise ValueError("elemento non previsto")
        if isinstance(nodo, ast.Name) and nodo.id not in variabili:
            raise ValueError("variabile sconosciuta")
        if isinstance(nodo, ast.Constant) and type(nodo.value) not in (int, float):
            raise ValueError("sono ammessi solo numeri")
    return compile(albero, "<media>", "eval")


def media(formula, voti):
    codice = prepara(formula, voti)
    return round(float(eval(codice, {"__builtins__": {}}, dict(voti))), 2)


@login_required
@require_GET
def anteprima_media(request, pagella_id):
    pagella = get_object_or_404(Pagella, pk=pagella_id, docente=request.user)
    voti = {
        "scritto": float(pagella.scritto),
        "orale": float(pagella.orale),
        "pratico": float(pagella.pratico),
    }
    formula = request.GET.get("formula", "(scritto + orale + pratico) / 3")
    try:
        valore = media(formula, voti)
    except (SyntaxError, ValueError, ArithmeticError, RecursionError, MemoryError):
        return JsonResponse({"errore": "formula non valida"}, status=400)
    return JsonResponse({"pagella": pagella.pk, "media": valore})
