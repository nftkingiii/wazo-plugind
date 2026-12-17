# Attack test for SonarQube issue AaKAuL-IIv-L07KNXnBJ (python:S4502)
#
# The flagged code is the Flask application built in wazo_plugind/http.py:new_app,
# which does not install Flask-WTF's CSRFProtect. The hypothetical attack is a
# cross-site request forgery against the state-changing endpoints
# (POST /0.2/plugins installs an arbitrary plugin, DELETE /0.2/plugins/<ns>/<name>):
# an attacker page makes a logged-in victim's browser submit the request using
# ambient browser credentials (cookies / session), with no CSRF token.
#
# The test builds the real Flask app (real xivo AuthVerifierFlask), stubbing only
# the external wazo-auth client, and tries the attack for real.

import json
from contextlib import contextmanager
from unittest.mock import Mock, patch

import requests
from hamcrest import assert_that, equal_to
from wazo_auth_client.exceptions import InvalidTokenException
from xivo.status import StatusAggregator

from wazo_plugind.http import new_app
from wazo_plugind.service import PluginService

VALID_TOKEN = 'valid-service-token'
MASTER_TENANT = 'master-tenant-uuid'
EVIL_ORIGIN = 'https://evil.example'


class _FakeTokenEndpoint:
    """Stub of wazo_auth_client's token endpoint (external service)."""

    def get(self, token_uuid):
        if token_uuid != VALID_TOKEN:
            raise requests.HTTPError('401 Unauthorized')
        return {
            'uuid': token_uuid,
            'metadata': {
                'tenant_uuid': MASTER_TENANT,
                'uuid': 'user-uuid',
            },
        }

    def check(self, token_uuid, required_acl, tenant=None):
        if token_uuid != VALID_TOKEN:
            raise InvalidTokenException()
        return True

    def is_valid(self, token_uuid, tenant=None):
        return token_uuid == VALID_TOKEN


class _FakeAuthClient:
    """Stub of wazo_auth_client.Client (external service, no network)."""

    host = 'localhost'
    port = 80

    def __init__(self, *args, **kwargs):
        self.token = _FakeTokenEndpoint()

    def set_token(self, token_uuid):
        self.token_uuid = token_uuid


def _make_app():
    config = {
        'rest_api': {
            'cors': {
                'enabled': True,
                'allow_headers': ['Content-Type', 'X-Auth-Token'],
            },
        },
        'auth': {
            'host': 'localhost',
            'port': 80,
            'master_tenant_uuid': MASTER_TENANT,
        },
    }
    plugin_service = Mock(PluginService)
    plugin_service.create.return_value = 'plugin-uuid'
    plugin_service.delete.return_value = 'plugin-uuid'
    status_aggregator = Mock(StatusAggregator)
    app = new_app(
        config,
        plugin_service=plugin_service,
        status_aggregator=status_aggregator,
    )
    return app, plugin_service


class TestCsrfAttack:
    @contextmanager
    def _attack(self):
        with patch('xivo.tenant_flask_helpers.AuthClient', _FakeAuthClient):
            app, plugin_service = _make_app()
            yield app.test_client(), plugin_service

    def test_cross_site_form_post_without_token_is_rejected(self):
        # A cross-site HTML form POST is a CORS "simple request": the browser
        # sends it without preflight and without any custom headers. The victim's
        # browser would only attach ambient credentials (cookies), never the
        # X-Auth-Token header this service authenticates with.
        with self._attack() as (client, plugin_service):
            response = client.post(
                '/0.2/plugins',
                data={
                    'method': 'git',
                    'options': json.dumps(
                        {'url': 'https://evil.example/plugin.git'}
                    ),
                },
                headers={
                    'Content-Type': 'application/x-www-form-urlencoded',
                    'Origin': EVIL_ORIGIN,
                    'Referer': EVIL_ORIGIN + '/attack.html',
                },
                # No X-Auth-Token, no CSRF token.
            )

            assert_that(response.status_code, equal_to(401))
            assert_that(plugin_service.create.call_count, equal_to(0))

    def test_cross_site_json_post_without_token_is_rejected(self):
        with self._attack() as (client, plugin_service):
            response = client.post(
                '/0.2/plugins',
                data=json.dumps(
                    {
                        'method': 'git',
                        'options': {'url': 'https://evil.example/plugin.git'},
                    }
                ),
                headers={
                    'Content-Type': 'application/json',
                    'Origin': EVIL_ORIGIN,
                },
            )

            assert_that(response.status_code, equal_to(401))
            assert_that(plugin_service.create.call_count, equal_to(0))

    def test_cross_site_delete_without_token_is_rejected(self):
        with self._attack() as (client, plugin_service):
            response = client.delete(
                '/0.2/plugins/ns/name',
                headers={'Origin': EVIL_ORIGIN},
            )

            assert_that(response.status_code, equal_to(401))
            assert_that(plugin_service.delete.call_count, equal_to(0))

    def test_cookie_only_request_is_rejected_and_no_auth_cookie_is_issued(self):
        # Even if the victim's browser holds cookies for this host (e.g. a
        # shared Wazo gateway cookie), they are not accepted as credentials and
        # the service itself never issues a session/auth cookie.
        with self._attack() as (client, plugin_service):
            response = client.post(
                '/0.2/plugins',
                data=json.dumps(
                    {
                        'method': 'git',
                        'options': {'url': 'https://evil.example/plugin.git'},
                    }
                ),
                headers={
                    'Content-Type': 'application/json',
                    'Origin': EVIL_ORIGIN,
                    'Cookie': 'session=victim-session; wazo-session-type=user',
                },
            )

            assert_that(response.status_code, equal_to(401))
            assert_that(plugin_service.create.call_count, equal_to(0))
            assert_that('Set-Cookie' in response.headers, equal_to(False))

    def test_control_authenticated_request_works_with_header_token(self):
        # Sanity control: the endpoint really is reachable and state-changing
        # when the X-Auth-Token header is supplied, so the rejection above is
        # due to the absence of ambient credentials, not a broken route.
        with self._attack() as (client, plugin_service):
            response = client.post(
                '/0.2/plugins',
                data=json.dumps(
                    {
                        'method': 'git',
                        'options': {'url': 'https://example.com/plugin.git'},
                    }
                ),
                headers={
                    'Content-Type': 'application/json',
                    'X-Auth-Token': VALID_TOKEN,
                },
            )

            assert_that(response.status_code, equal_to(200))
            assert_that(plugin_service.create.call_count, equal_to(1))
