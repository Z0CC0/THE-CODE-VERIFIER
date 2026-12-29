from django.contrib.auth.models import User
from django.http import JsonResponse


def cerca(request):
    nome = request.GET.get("nome", "")
    trovati = User.objects.raw("SELECT * FROM auth_user WHERE username LIKE %s", [f"%{nome}%"])
    return JsonResponse({"utenti": [u.username for u in trovati]})
