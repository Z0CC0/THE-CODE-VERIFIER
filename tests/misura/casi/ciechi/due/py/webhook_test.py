import requests
from django.http import JsonResponse
from django.urls import path
from django.views.decorators.http import require_POST

ALLOWED_PREFIX = "https://hooks.example.com"


@require_POST
def test_webhook(request):
    target = request.POST.get("url", "")
    if not target.startswith(ALLOWED_PREFIX):
        return JsonResponse({"error": "unsupported webhook target"}, status=400)

    try:
        reply = requests.post(target, json={"event": "ping"}, timeout=5)
    except requests.RequestException as exc:
        return JsonResponse({"error": str(exc)}, status=502)
    return JsonResponse({"status": reply.status_code, "body": reply.text[:200]})


urlpatterns = [path("webhooks/test/", test_webhook)]
