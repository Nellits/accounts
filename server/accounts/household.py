"""Shared household access. Only the caller's own household is addressable."""

from django.conf import settings
from django.contrib.auth.models import Group
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction

from .models import Household, HouseholdMember

MANAGERS = (HouseholdMember.OWNER, HouseholdMember.PARTNER)


def membership_for(user):
    if not getattr(user, "is_authenticated", False) or not user.pk:
        return None
    return (
        HouseholdMember.objects.select_related("household", "user")
        .filter(user_id=user.pk, user__is_active=True)
        .first()
    )


def can_link_purchases(user):
    """A feature grant only. Finance and Inventory still authorize their own objects."""
    required = {"finance", "inventory"}
    if (not required.issubset(settings.CLIENTS) or not required.issubset(settings.PERMISSIONS_KEYS)
            or not getattr(user, "is_authenticated", False)):
        return False
    return HouseholdMember.objects.filter(
        user_id=user.pk,
        user__is_active=True,
        household__purchase_link_enabled=True,
        user__groups__name="finance",
    ).filter(user__groups__name="inventory").exists()


def _locked_household(actor):
    member = membership_for(actor)
    if not member or member.role not in MANAGERS:
        raise PermissionDenied
    # Serialize changes on a common row, then check the actor again after waiting.
    home = Household.objects.select_for_update().filter(pk=member.household_id).first()
    if not home or not home.members.filter(
        user_id=actor.pk, role__in=MANAGERS, user__is_active=True
    ).exists():
        raise PermissionDenied
    return home


def _target(home, user_id):
    member = home.members.select_related("user").filter(user_id=user_id).first()
    if not member:
        raise PermissionDenied
    return member


def _keep_owner(member):
    if member.role in MANAGERS and not member.household.members.filter(
        role__in=MANAGERS, user__is_active=True
    ).exclude(pk=member.pk).exists():
        raise ValidationError("Keep at least one active household owner.")


@transaction.atomic
def set_role(actor, user_id, role):
    member = _target(_locked_household(actor), user_id)
    if role == HouseholdMember.PARTNER or member.role == HouseholdMember.PARTNER:
        if membership_for(actor).role != HouseholdMember.PARTNER:
            raise PermissionDenied
    if role not in (*MANAGERS, HouseholdMember.MEMBER):
        raise ValidationError("Choose partner, owner or member.")
    if role == HouseholdMember.MEMBER:
        _keep_owner(member)
    elif not member.user.is_active:
        raise ValidationError("Only active members can become owners.")
    member.role = role
    member.save(update_fields=["role"])


@transaction.atomic
def set_purchase_link(actor, enabled):
    home = _locked_household(actor)
    if not isinstance(enabled, bool):
        raise ValidationError("Choose whether to allow purchase linking.")
    home.purchase_link_enabled = enabled
    home.save(update_fields=["purchase_link_enabled"])


def _finance_group():
    group = Group.objects.filter(name="finance").first()
    if not group or "finance" not in settings.CLIENTS:
        raise ValidationError("Configure the Finance client and sync clients first.")
    return group


@transaction.atomic
def set_finance_access(actor, user_id, enabled):
    member = _target(_locked_household(actor), user_id)
    if not isinstance(enabled, bool):
        raise ValidationError("Choose whether to allow Finance access.")
    if enabled:
        if not member.user.is_active:
            raise ValidationError("Only active members can receive Finance access.")
        member.user.groups.add(_finance_group())
    else:
        # Keep revocation available if the client is disabled.
        member.user.groups.remove(*Group.objects.filter(name="finance"))


@transaction.atomic
def remove_member(actor, user_id):
    member = _target(_locked_household(actor), user_id)
    _keep_owner(member)
    member.user.groups.remove(*Group.objects.filter(name="finance"))
    member.delete()
