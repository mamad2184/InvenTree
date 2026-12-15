"""Various Views which provide extra functionality over base Django Views.

In particular these views provide base functionality for rendering Django forms
as JSON objects and passing them to modal forms (using jQuery / bootstrap).
"""

from urllib.parse import quote

from django.conf import settings
from django.http import HttpResponse
from django.views.generic import RedirectView

from oauth2_provider.models import AccessToken

from InvenTree.helpers import pui_url


class AccountLoginRedirectView(RedirectView):
    """Redirect ``/accounts/login/`` into the SPA, keeping the ``next`` target.

    The target is recovered by LoggedIn.tsx after login; only relative
    in-app paths are forwarded, to prevent open redirects.
    """

    permanent = False

    def get_redirect_url(self, *args, **kwargs):
        """Return the URL to redirect to."""
        next_url = self.request.GET.get('next', '')

        if next_url.startswith('/') and not next_url.startswith('//'):
            parts = next_url.strip('/').split('/')
            if len(parts) == 2 and parts[0] == 'build' and parts[1].isdigit():
                next_url = f'/manufacturing/build-order/{parts[1]}/'
            return f'{pui_url("logged-in/")}?next={quote(next_url, safe="")}'

        return f'/{settings.FRONTEND_URL_BASE}'


def auth_request(request):
    """Authenticate requests made by the reverse proxy for protected media."""
    if request.user.is_authenticated and request.user.is_active:
        return HttpResponse(status=200)

    # Preserve support for InvenTree API tokens on this endpoint. The auth-check
    # path bypasses AuthRequiredMiddleware so OAuth tokens can be checked here.
    from InvenTree.middleware import get_api_token, get_token_from_request

    if token := get_api_token(request):
        if token.user.is_active:
            return HttpResponse(status=200)

    raw_token = get_token_from_request(request)
    auth_header = request.headers.get('Authorization', '').split()
    if raw_token and len(auth_header) == 2 and auth_header[0].lower() == 'bearer':
        access_token = (
            AccessToken.objects.select_related('user').filter(token=raw_token).first()
        )
        if access_token and access_token.is_valid():
            # A valid OAuth token without the required scope (or for an inactive
            # user) is authenticated but not authorized to access protected media.
            if (
                access_token.user
                and access_token.user.is_active
                and access_token.is_valid(scopes=['g:read'])
            ):
                return HttpResponse(status=200)
            return HttpResponse(status=403)

    # Missing, unknown, expired, or invalid credentials are unauthenticated.
    return HttpResponse(status=401)
