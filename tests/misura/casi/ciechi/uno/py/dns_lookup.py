import shlex
import subprocess

from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt


@csrf_exempt
def lookup(request):
    dominio = request.POST.get("domain", "")
    tipo = request.POST.get("type", "A")
    if not dominio:
        return JsonResponse({"error": "domain required"}, status=400)

    comando = "dig +short -t %s %s" % (tipo, shlex.quote(dominio))
    try:
        output = subprocess.check_output(comando, shell=True, timeout=10, text=True)
    except subprocess.CalledProcessError:
        return JsonResponse({"error": "lookup failed"}, status=502)
    return JsonResponse({"records": output.split()})
