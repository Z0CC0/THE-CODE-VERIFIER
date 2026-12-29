import re

from django.http import HttpResponse
from django.template import Context, Template
from django.urls import path
from django.utils.safestring import mark_safe
from django.views.decorators.http import require_POST

SCRIPT_TAG = re.compile(r"<\s*/?\s*script[^>]*>", re.IGNORECASE)

PREVIEW = Template('<div class="preview">{{ body }}</div>')


@require_POST
def preview_comment(request):
    raw = request.POST.get("comment", "")
    cleaned = SCRIPT_TAG.sub("", raw).replace("\n", "<br>")
    return HttpResponse(PREVIEW.render(Context({"body": mark_safe(cleaned)})))


urlpatterns = [path("comments/preview/", preview_comment)]
