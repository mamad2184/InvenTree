"""Unit tests for the main web views."""

import os
import re
from datetime import timedelta

from django.test import override_settings
from django.utils import timezone
from django.urls import reverse

from oauth2_provider.models import AccessToken, Application

from InvenTree.unit_test import InvenTreeTestCase
from users.models import ApiToken


class ViewTests(InvenTreeTestCase):
    """Tests for various top-level views."""

    username = 'test_user'
    password = 'test_pass'

    def test_auth_request_accepts_oauth_read_scope(self):
        """The media auth subrequest accepts OAuth tokens with the global read scope."""
        application = Application.objects.create(
            name='Media test application',
            client_type=Application.CLIENT_CONFIDENTIAL,
            authorization_grant_type=Application.GRANT_AUTHORIZATION_CODE,
        )

        def make_token(scope, user=None, token_value='media-oauth-token'):
            return AccessToken.objects.create(
                user=user or self.user,
                application=application,
                token=token_value,
                expires=timezone.now() + timedelta(hours=1),
                scope=scope,
            )

        self.client.logout()

        # OAuth tokens without the required scope must not access media.
        make_token('openid', token_value='media-no-scope')
        response = self.client.get(
            reverse('auth-check'),
            HTTP_AUTHORIZATION='Bearer media-no-scope',
        )
        self.assertEqual(response.status_code, 403)

        # The global read scope grants access to protected media.
        make_token('openid g:read', token_value='media-read-scope')
        response = self.client.get(
            reverse('auth-check'),
            HTTP_AUTHORIZATION='Bearer media-read-scope',
        )
        self.assertEqual(response.status_code, 200)

        # Expired and unknown OAuth tokens must be rejected.
        make_token('openid g:read', token_value='media-invalid-token')
        AccessToken.objects.filter(token='media-invalid-token').update(
            expires=timezone.now() - timedelta(hours=1)
        )
        response = self.client.get(
            reverse('auth-check'),
            HTTP_AUTHORIZATION='Bearer media-invalid-token',
        )
        self.assertEqual(response.status_code, 403)

        response = self.client.get(
            reverse('auth-check'),
            HTTP_AUTHORIZATION='Bearer unknown-oauth-token',
        )
        self.assertEqual(response.status_code, 403)

        # Existing InvenTree API tokens must continue to access protected media.
        api_token = ApiToken.objects.create(user=self.user, name='Media test token')
        response = self.client.get(
            reverse('auth-check'),
            HTTP_AUTHORIZATION=f'Token {api_token.token}',
        )
        self.assertEqual(response.status_code, 200)

        # Unknown and revoked InvenTree API tokens must be rejected.
        response = self.client.get(
            reverse('auth-check'),
            HTTP_AUTHORIZATION='Token invalid-api-token',
        )
        self.assertEqual(response.status_code, 403)

        api_token.revoked = True
        api_token.save(update_fields=['revoked'])
        response = self.client.get(
            reverse('auth-check'),
            HTTP_AUTHORIZATION=f'Token {api_token.token}',
        )
        self.assertEqual(response.status_code, 403)

        # Inactive users must not retain media access through OAuth.
        inactive_user = type(self.user).objects.create_user(
            username='inactive-oauth-user', password='password', is_active=False
        )
        make_token('openid g:read', user=inactive_user, token_value='media-inactive-user')
        response = self.client.get(
            reverse('auth-check'),
            HTTP_AUTHORIZATION='Bearer media-inactive-user',
        )
        self.assertEqual(response.status_code, 403)

    @override_settings(
        SITE_URL='http://testserver', CSRF_TRUSTED_ORIGINS=['http://testserver']
    )
    def test_api_doc(self):
        """Test that the api-doc view renders a usable Redoc page.

        A 200 response alone is not sufficient - the page is a thin HTML shell
        which loads Redoc from a CDN and points it at the schema endpoint.
        Ref: https://github.com/inventree/InvenTree/issues/13200
        """
        api_url = os.path.join(reverse('index'), 'api-doc') + '/'

        response = self.client.get(api_url)
        self.assertEqual(response.status_code, 200)

        html = response.content.decode()
        schema_url = reverse('schema')

        # The page must point Redoc at our schema endpoint
        self.assertIn(schema_url, html)

        # Find the Redoc bundle which is loaded by the page
        scripts = re.findall(r'<script([^>]*)\ssrc="([^"]+)"', html)
        redoc_scripts = [(attrs, src) for attrs, src in scripts if 'redoc' in src]
        self.assertEqual(len(redoc_scripts), 1, 'Redoc script not found in api-doc')

        attrs, src = redoc_scripts[0]

        # The Redoc version must be pinned - '@latest' can (and did) change under us
        match = re.search(r'redoc@(\d+)(?:\.\d+)*/', src)
        assert match is not None
        self.assertIsNotNone(
            match, f'Redoc distribution must be pinned to a version: {src}'
        )

        # Redoc >= 3 is ES-module only and cannot be loaded via a classic <script>
        if int(match.group(1)) >= 3:
            self.assertIn(
                'type="module"',
                attrs,
                f'Redoc {match.group(1)}.x must be loaded as an ES module: {src}',
            )

        # The schema which Redoc loads must contain generated API data
        response = self.client.get(schema_url, HTTP_ACCEPT='application/json')
        self.assertEqual(response.status_code, 200)

        schema = response.json()
        self.assertTrue(schema['openapi'].startswith('3.'))
        self.assertEqual(schema['info']['title'], 'InvenTree API')
        self.assertIn('/api/part/', schema['paths'])
        self.assertIn('/api/stock/', schema['paths'])
        self.assertGreater(len(schema['paths']), 100)

    @override_settings(
        SITE_URL='http://testserver', CSRF_TRUSTED_ORIGINS=['http://testserver']
    )
    def test_index_redirect(self):
        """Top-level URL should redirect to "index" page."""
        response = self.client.get('/')

        self.assertEqual(response.status_code, 302)

    def get_index_page(self):
        """Retrieve the index page (used for subsequent unit tests)."""
        response = self.client.get('/index/')

        self.assertEqual(response.status_code, 200)

        return str(response.content.decode())

    def test_url_login(self):
        """Test logging in via arguments."""
        # Log out
        self.client.logout()
        response = self.client.get('/index/')
        self.assertEqual(response.status_code, 302)

        # Try login with url
        response = self.client.get(
            f'/accounts/login/?next=/&login={self.username}&password={self.password}'
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, '/web/logged-in/?next=%2F')

    def test_account_login_redirect(self):
        """Test that the login redirect preserves the 'next' parameter."""
        self.client.logout()

        # AuthRequiredMiddleware -> /accounts/login/?next=<requested path>
        response = self.client.get('/part/42/')
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, '/accounts/login/?next=/part/42/')

        # -> SPA /logged-in, with the target (and any query string) kept
        response = self.client.get(response.url)
        self.assertEqual(response.url, '/web/logged-in/?next=%2Fpart%2F42%2F')

        response = self.client.get('/accounts/login/?next=/part/42/?search=abc')
        self.assertEqual(
            response.url, '/web/logged-in/?next=%2Fpart%2F42%2F%3Fsearch%3Dabc'
        )

        # Old build order links are remapped to their SPA route
        for legacy in ['/build/42/', '/build/42']:
            response = self.client.get(f'/accounts/login/?next={legacy}')
            self.assertEqual(
                response.url,
                '/web/logged-in/?next=%2Fmanufacturing%2Fbuild-order%2F42%2F',
                f'next={legacy} was not remapped',
            )

        # Absolute URLs must not be forwarded (open redirect prevention);
        # fall back to the plain frontend redirect
        for unsafe in [
            'https://example.org/evil/',
            '//example.org/evil/',
            'http://example.org/evil/',
        ]:
            response = self.client.get(f'/accounts/login/?next={unsafe}')
            self.assertEqual(response.url, '/web', f'next={unsafe} must not be kept')

        # No next parameter at all
        response = self.client.get(reverse('account_login'))
        self.assertEqual(response.url, '/web')
