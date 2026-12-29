from time import time
from urllib.parse import parse_qs, urlsplit

from django.conf import settings
from django.contrib.auth import login
from django.contrib.auth.decorators import login_required
from django.contrib.auth.views import LoginView
from django.db import IntegrityError, connection
from django.http import HttpResponseBadRequest, JsonResponse
from django.shortcuts import redirect, render
from django.utils.crypto import constant_time_compare, salted_hmac
from django.views.csrf import csrf_failure as reject_csrf
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_http_methods
from oauth2_provider.views import AuthorizationView

from .forms import RegisterForm, SignInForm
from .household import membership_for
from .web_sessions import bind_session, may_use

AUTHORIZE_PATH = settings.OIDC_PATH + "/protocol/openid-connect/auth"


def ready(request):
    with connection.cursor() as cursor:
        cursor.execute("SELECT 1")
    return JsonResponse({"status": "ok"})


def destination(request):
    target = request.POST.get("next") or request.GET.get("next", "")
    if target in ("/household/", "/connections/"):
        return target
    if target.startswith((AUTHORIZE_PATH + "?", "/mcp/authorize?")) and "\\" not in target and "#" not in target:
        return target
    return "/"


def form_context(request):
    target = destination(request)
    params = parse_qs(urlsplit(target).query)
    client = settings.CLIENTS.get(params.get("client_id", [""])[0])
    return {
        "next": target,
        "app_name": client["name"] if client else "",
        "reset_available": bool(settings.EMAIL_HOST and settings.DEFAULT_FROM_EMAIL),
    }


def login_fingerprint(request):
    # Bind the retry to the masked form token and the validated local destination.
    token = request.POST.get("csrfmiddlewaretoken", "")
    return salted_hmac("accounts.login.retry", token + "\0" + destination(request),
                       algorithm="sha256").hexdigest() if token else ""


def csrf_failure(request, reason=""):
    # Login rotates the CSRF cookie. A second submit can interrupt the first
    # redirect. Discard the POST and only resume the already approved GET.
    if (request.path == settings.LOGIN_URL and request.method == "POST"
            and request.is_secure() and request.headers.get("Origin") == settings.ACCOUNTS_ORIGIN
            and request.user.is_authenticated and request.session.get("login_retry_until", 0) > time()
            and request.session.get("login_fingerprint")
            and constant_time_compare(request.session["login_fingerprint"], login_fingerprint(request))):
        response = redirect(destination(request))
        response.status_code = 303
        response["Cache-Control"] = "no-store"
        return response
    return reject_csrf(request, reason=reason)


class SignIn(LoginView):
    template_name = "account_form.html"
    authentication_form = SignInForm
    extra_context = {"heading": "Sign in", "action": "Sign in", "signin": True}
    redirect_authenticated_user = True

    def form_valid(self, form):
        response = super().form_valid(form)
        self.request.session["login_fingerprint"] = login_fingerprint(self.request)
        self.request.session["login_retry_until"] = time() + 30
        return response

    def get_redirect_url(self):
        return destination(self.request)


@sensitive_post_parameters("password1", "password2")
@require_http_methods(["GET", "POST"])
def register(request):
    if request.user.is_authenticated:
        return redirect(destination(request))
    form = RegisterForm(request.POST if request.method == "POST" else None)
    if request.method == "POST" and form.is_valid():
        try:
            user = form.save()
        except IntegrityError:
            if not form._meta.model.objects.filter(email=form.cleaned_data["email"]).exists():
                raise
            form.add_error("email", "An account with this email already exists.")
        else:
            login(request, user)
            return redirect(destination(request))
    return render(request, "account_form.html", {
        "form": form, "heading": "Create your account", "action": "Create account", "register": True,
    })


@login_required
def home(request):
    memberships = set(request.user.groups.values_list("name", flat=True))
    household_member = membership_for(request.user)
    if household_member is None:
        memberships.discard("finance")
    apps = [app for slug, app in settings.CLIENTS.items() if slug in memberships]
    return render(request, "home.html", {
        "apps": apps, "household_member": household_member,
    })


class Authorize(AuthorizationView):
    # Only configured first-party clients can start sign-in.
    http_method_names = ["get"]

    def create_authorization_response(self, request, scopes, credentials, allow):
        # Credentials override URL parameters in oauthlib. Only the signed-in
        # browser's Accounts session may be bound to this code.
        credentials["accounts_sid"] = bind_session(request, credentials["client_id"])
        return super().create_authorization_response(request, scopes, credentials, allow)

    def dispatch(self, request, *args, **kwargs):
        client_id = request.GET.get("client_id")
        app = settings.CLIENTS.get(client_id)
        if (not app or request.GET.get("redirect_uri") != app["origin"] + "/api/session/callback"
                or request.GET.get("response_type") != "code"
                or request.GET.get("code_challenge_method") != "S256"
                or not request.GET.get("code_challenge")
                or "openid" not in request.GET.get("scope", "").split()):
            return HttpResponseBadRequest("Start sign-in again from your Nellits app.")
        if request.user.is_authenticated and not may_use(request.user, client_id):
            return render(request, "notice.html", {
                "heading": "Access unavailable", "message": f"Your account has no access to {app['name']}."
            }, status=403)
        return super().dispatch(request, *args, **kwargs)
