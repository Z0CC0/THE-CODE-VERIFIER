import re

from django.db import connection
from django.http import HttpResponseBadRequest, JsonResponse
from django.urls import path
from django.views.decorators.http import require_GET

WAREHOUSE_ID = re.compile(r"\d+")


def fetch_stock(warehouse_id):
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT sku, quantity FROM stock_item "
            "WHERE quantity > 0 AND warehouse_id = " + warehouse_id
        )
        return [{"sku": sku, "quantity": qty} for sku, qty in cursor.fetchall()]


@require_GET
def stock_list(request):
    warehouse_id = request.GET.get("warehouse", "")
    if not WAREHOUSE_ID.match(warehouse_id):
        return HttpResponseBadRequest("warehouse must be a number")
    return JsonResponse({"items": fetch_stock(warehouse_id)})


urlpatterns = [
    path("stock/", stock_list, name="stock-list"),
]
