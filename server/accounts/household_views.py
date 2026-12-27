from uuid import UUID

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied, ValidationError
from django.http import HttpResponseBadRequest
from django.shortcuts import redirect, render
from django.views.decorators.http import require_http_methods

from .household import MANAGERS, membership_for, set_finance_access, set_purchase_link, set_role
from .models import HouseholdMember


def _change(request):
    action = request.POST.get("action")
    value = request.POST.get("value")
    if action == "purchase_link" and value in ("on", "off"):
        set_purchase_link(request.user, value == "on")
        return "Purchase linking updated."

    target = UUID(request.POST.get("user_id", ""))
    if action == "role" and value in (HouseholdMember.OWNER, HouseholdMember.MEMBER):
        set_role(request.user, target, value)
        return "Household role updated."
    if action == "finance" and value in ("on", "off"):
        set_finance_access(request.user, target, value == "on")
        return "Finance access updated."
    raise ValueError("Unknown household action")


@login_required
@require_http_methods(["GET", "POST"])
def household(request):
    actor = membership_for(request.user)
    if actor is None:
        raise PermissionDenied
    owner = actor.role in MANAGERS
    if request.method == "POST":
        if not owner or request.POST.get("household_id") != str(actor.household_id):
            raise PermissionDenied
        try:
            confirmation = _change(request)
        except ValueError:
            return HttpResponseBadRequest("Invalid household request.")
        except ValidationError as error:
            for message in error.messages:
                messages.error(request, message)
        else:
            messages.success(request, confirmation)
        return redirect("household")

    household = actor.household
    members = household.members.select_related("user").prefetch_related("user__groups").order_by("user__email")
    people = []
    for member in members:
        groups = {group.name for group in member.user.groups.all()}
        people.append({
            "member": member,
            "finance": "finance" in groups,
            "inventory": "inventory" in groups,
        })
    return render(request, "household.html", {
        "heading": "Household settings",
        "household": household,
        "people": people,
        "owner": owner,
        "partner": actor.role == HouseholdMember.PARTNER,
        "finance_enabled": "finance" in settings.CLIENTS,
    })
