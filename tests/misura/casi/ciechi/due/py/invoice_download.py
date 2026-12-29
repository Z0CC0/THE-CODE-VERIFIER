import os

from django.http import FileResponse, Http404
from django.urls import path

INVOICE_DIR = "/var/app/invoices"


def _find_entry(wanted):
    with os.scandir(INVOICE_DIR) as entries:
        for entry in entries:
            if entry.name == wanted and entry.is_file(follow_symlinks=False):
                return entry
    return None


def download_invoice(request):
    entry = _find_entry(request.GET.get("file", ""))
    if entry is None:
        raise Http404("no such invoice")
    return FileResponse(open(entry.path, "rb"), as_attachment=True, filename=entry.name)


urlpatterns = [path("invoices/download/", download_invoice)]
