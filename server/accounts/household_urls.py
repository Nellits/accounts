from django.urls import path

from . import household_views

urlpatterns = [
    path("", household_views.household, name="household"),
]
