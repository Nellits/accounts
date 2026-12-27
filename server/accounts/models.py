import uuid

from django.contrib.auth.base_user import BaseUserManager
from django.contrib.auth.models import AbstractUser
from django.db import models


class AccountManager(BaseUserManager):
    def get_by_natural_key(self, username):
        return self.get(email=username.strip().lower())

    def create_user(self, email, password=None, **fields):
        if not email:
            raise ValueError("An email address is required")
        user = self.model(email=email, **fields)
        user.set_password(password)
        user.save(using=self._db)
        return user

    def create_superuser(self, email, password, **fields):
        fields.update(is_superuser=True, is_staff=True)
        return self.create_user(email, password, **fields)


class User(AbstractUser):
    # This UUID is the stable OIDC subject. The shared directory owns the
    # application-facing Nellits UUID, as it did for the previous issuer.
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    username = None
    email = models.EmailField(unique=True)
    USERNAME_FIELD = "email"
    REQUIRED_FIELDS = []
    objects = AccountManager()

    def save(self, *args, **kwargs):
        self.email = self.email.strip().lower()
        super().save(*args, **kwargs)


class Attempt(models.Model):
    key = models.CharField(max_length=64, primary_key=True)
    count = models.PositiveIntegerField(default=1)
    expires = models.DateTimeField(db_index=True)


class Household(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=120)
    purchase_link_enabled = models.BooleanField(default=False)

    def __str__(self):
        return self.name


class HouseholdMember(models.Model):
    PARTNER = "partner"
    OWNER = "owner"
    MEMBER = "member"

    household = models.ForeignKey(Household, on_delete=models.CASCADE, related_name="members")
    user = models.OneToOneField(User, on_delete=models.PROTECT, related_name="household_membership")
    role = models.CharField(
        max_length=7, choices=[(PARTNER, "Partner"), (OWNER, "Owner"), (MEMBER, "Member")], default=MEMBER
    )

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=models.Q(role__in=("owner", "member", "partner")), name="valid_household_role"
            ),
        ]


class ConnectorClient(models.Model):
    """Public OAuth clients are deliberately separate from first-party OIDC apps."""
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=80)
    redirects = models.JSONField()
    created_at = models.DateTimeField(auto_now_add=True)


class ConnectorGrant(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    member = models.ForeignKey(HouseholdMember, on_delete=models.CASCADE)
    subject = models.UUIDField()
    household = models.UUIDField()
    client = models.ForeignKey(ConnectorClient, on_delete=models.CASCADE)
    redirect = models.CharField(max_length=512)
    permissions = models.JSONField()
    challenge = models.CharField(max_length=43)
    created_at = models.DateTimeField(auto_now_add=True)
    expires = models.DateTimeField(db_index=True)
    revoked = models.DateTimeField(null=True)
    version = models.PositiveIntegerField(default=1)


class ConnectorCredential(models.Model):
    digest = models.CharField(max_length=64, primary_key=True)
    grant = models.ForeignKey(ConnectorGrant, on_delete=models.CASCADE)
    kind = models.CharField(max_length=8)
    expires = models.DateTimeField(db_index=True)
    consumed = models.BooleanField(default=False)


class AppSession(models.Model):
    """Per-client OIDC reference. Django session deletion invalidates every reference."""

    sid = models.CharField(max_length=43, primary_key=True)
    app = models.CharField(max_length=64)
    session = models.ForeignKey("sessions.Session", on_delete=models.CASCADE)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["session", "app"], name="unique_web_session_app"),
        ]
