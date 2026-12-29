from django.http import HttpResponse
from django.urls import path
from django.utils.html import escape
from django.views import View

ARTICLES = [
    {"slug": "install", "title": "Installing the client"},
    {"slug": "upgrade", "title": "Upgrading from version 2"},
    {"slug": "backup", "title": "Backup & restore"},
]


class ResultsPage:
    def __init__(self, query, results):
        self.query = query
        self.results = results

    def heading(self):
        return f"<h1>{len(self.results)} results for {self.query}</h1>"

    def render(self):
        items = "".join(
            f'<li><a href="/help/{a["slug"]}">{escape(a["title"])}</a></li>'
            for a in self.results
        )
        return f"<!doctype html><html><body>{self.heading()}<ul>{items}</ul></body></html>"


class SearchView(View):
    def get(self, request):
        query = request.GET.get("q", "")
        results = [a for a in ARTICLES if query.lower() in a["title"].lower()]
        return HttpResponse(ResultsPage(query, results).render())


urlpatterns = [path("search/", SearchView.as_view())]
