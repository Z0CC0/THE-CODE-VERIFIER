from django.db import models
from django.http import JsonResponse
from django.urls import path


class Customer(models.Model):
    name = models.CharField(max_length=120)
    email = models.EmailField()
    tenant_id = models.IntegerField()

    class Meta:
        app_label = "crm"


def search_customers(request):
    term = request.GET.get("q", "").strip()
    if len(term) < 2:
        return JsonResponse({"results": []})

    query = (
        "SELECT id, name, email, tenant_id FROM crm_customer "
        "WHERE tenant_id = %s AND name ILIKE '%%" + term + "%%'"
    )
    rows = Customer.objects.raw(query, [request.user.profile.tenant_id])
    return JsonResponse({"results": [{"id": c.id, "name": c.name} for c in rows]})


urlpatterns = [path("customers/search/", search_customers)]
