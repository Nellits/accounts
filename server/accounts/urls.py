from django.conf import settings
from django.contrib import admin
from django.contrib.auth import views as auth
from django.urls import include, path
from oauth2_provider import views as oidc

from . import activation, mcp, permissions, views, web_sessions

# Preserve the issuer and endpoints already cached by the four app clients.
oidc_patterns = [
    path(".well-known/openid-configuration", oidc.ConnectDiscoveryInfoView.as_view(),
         name="oidc-connect-discovery-info"),
    path("protocol/openid-connect/auth", views.Authorize.as_view(), name="authorize"),
    path("protocol/openid-connect/token", oidc.TokenView.as_view(), name="token"),
    path("protocol/openid-connect/certs", oidc.JwksInfoView.as_view(), name="jwks-info"),
    path("protocol/openid-connect/userinfo", oidc.UserInfoView.as_view(), name="user-info"),
    path("protocol/openid-connect/logout", oidc.RPInitiatedLogoutView.as_view(), name="rp-initiated-logout"),
    path("protocol/openid-connect/revoke", oidc.RevokeTokenView.as_view(), name="revoke-token"),
]

urlpatterns = [
    path("api/session/check", web_sessions.check),
    path(".well-known/oauth-authorization-server", mcp.metadata),
    path("mcp/register", mcp.register),
    path("mcp/authorize", mcp.authorize),
    path("mcp/token", mcp.token),
    path("mcp/revoke", mcp.revoke),
    path("api/mcp/introspect", mcp.introspect),
    path("connections/", mcp.connections, name="connections"),
    path("api/household/context", permissions.context),
    path("household/", include("accounts.household_urls")),
    path(settings.OIDC_PATH.lstrip("/") + "/", include((oidc_patterns, "oauth2_provider"))),
    path("health/ready", views.ready),
    path("", views.home, name="home"),
    path("login/", views.SignIn.as_view(), name="login"),
    path("activate/", activation.activate, name="activate"),
    path("register/", views.register, name="register"),
    path("logout/", auth.LogoutView.as_view(), name="logout"),
    path("change-password/", auth.PasswordChangeView.as_view(
        template_name="account_form.html",
        extra_context={"heading": "Change password", "action": "Save password"},
    ), name="password_change"),
    path("password-changed/", auth.PasswordChangeDoneView.as_view(
        template_name="notice.html", extra_context={"heading": "Password changed"},
    ), name="password_change_done"),
    path("admin/", admin.site.urls),
]

if settings.EMAIL_HOST and settings.DEFAULT_FROM_EMAIL:
    urlpatterns += [
        path("forgot-password/", auth.PasswordResetView.as_view(
            template_name="account_form.html", email_template_name="reset_email.txt",
            subject_template_name="reset_subject.txt",
            extra_context={"heading": "Reset password", "action": "Send reset link"},
        ), name="password_reset"),
        path("check-email/", auth.PasswordResetDoneView.as_view(
            template_name="notice.html", extra_context={
                "heading": "Check your email",
                "message": "If that email has a Nellits account, a reset link is on its way.",
            },
        ), name="password_reset_done"),
        path("reset/<uidb64>/<token>/", auth.PasswordResetConfirmView.as_view(
            template_name="account_form.html",
            extra_context={"heading": "Choose a new password", "action": "Save password"},
        ), name="password_reset_confirm"),
        path("password-reset/", auth.PasswordResetCompleteView.as_view(
            template_name="notice.html", extra_context={"heading": "Password reset"},
        ), name="password_reset_complete"),
    ]
