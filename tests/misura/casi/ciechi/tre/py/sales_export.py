from django import forms
from django.db import connection
from django.http import JsonResponse
from django.urls import path
from django.views.decorators.http import require_GET


class SalesForm(forms.Form):
    start = forms.DateField()
    end = forms.DateField()
    group_by = forms.ChoiceField(
        choices=[("region", "Region"), ("product", "Product"), ("seller", "Seller")]
    )


def totals(group_by, start, end):
    query = (
        f"SELECT {group_by}, SUM(amount) FROM sales "
        f"WHERE sold_on BETWEEN %s AND %s GROUP BY {group_by} ORDER BY 2 DESC"
    )
    with connection.cursor() as cursor:
        cursor.execute(query, [start, end])
        return cursor.fetchall()


@require_GET
def sales_totals(request):
    form = SalesForm(request.GET)
    if not form.is_valid():
        return JsonResponse({"errors": form.errors}, status=400)
    data = form.cleaned_data
    rows = totals(data["group_by"], data["start"], data["end"])
    return JsonResponse({"rows": [{"key": key, "total": total} for key, total in rows]})


urlpatterns = [path("sales/totals/", sales_totals)]
