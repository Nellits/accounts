"""One-time enrollment for a reserved household owner, without a mail server."""
from datetime import timedelta
from hashlib import sha256

from django import forms
from django.conf import settings
from django.contrib.auth import login
from django.contrib.auth.models import Group
from django.db import IntegrityError, transaction
from django.db.models import Q
from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_http_methods

from .forms import RegisterForm
from .models import HouseholdMember, User


def reserved_email(code, email=None):
    material = code if email is None else code + "\0" + email.strip().lower()
    digest = sha256(material.encode()).hexdigest()
    return f"{digest}@enrollment.invalid"


class ActivationForm(RegisterForm):
    code = forms.CharField(
        label="One-time invitation code", max_length=128,
        widget=forms.PasswordInput(attrs={"autocomplete": "off"}),
    )
    field_order = ["code", "email", "password1", "password2"]

    def clean_email(self):
        email = super().clean_email()
        if email.endswith(".invalid"):
            raise forms.ValidationError("Enter your sign-in email.")
        return email


@sensitive_post_parameters("code", "password1", "password2")
@require_http_methods(["GET", "POST"])
def activate(request):
    if request.user.is_authenticated:
        return redirect("/")
    form = ActivationForm(request.POST if request.method == "POST" else None)
    if request.method == "POST" and form.is_valid():
        try:
            with transaction.atomic():
                user = User.objects.select_for_update().filter(
                    Q(email=reserved_email(form.cleaned_data["code"]), household_membership__role=HouseholdMember.OWNER)
                    | Q(email=reserved_email(form.cleaned_data["code"], form.cleaned_data["email"]),
                        household_membership__role=HouseholdMember.PARTNER),
                    is_active=False, is_staff=False, is_superuser=False,
                    date_joined__gte=timezone.now() - timedelta(hours=24),
                ).first()
                if user is None or user.has_usable_password() or user.groups.exists():
                    form.add_error("code", "This invitation is invalid or expired.")
                else:
                    user.email = form.cleaned_data["email"]
                    user.set_password(form.cleaned_data["password1"])
                    user.is_active = True
                    user.save()
                    user.groups.set(Group.objects.filter(name__in=settings.DEFAULT_SIGNUP_APPS))
                    user.groups.add(Group.objects.get(name="finance"))
        except IntegrityError:
            form.add_error("email", "An account with this email already exists.")
        else:
            if not form.errors:
                login(request, user)
                return redirect("/")
    return render(request, "account_form.html", {
        "form": form, "heading": "Activate your household", "action": "Activate account",
    })
