"""Opt-in HTTPS relay client. The relay never decides whether to import."""

from time import time

from client.application.context import LoginContext
from client.crypto.serialization import decode_base64, encode_base64
from client.device._recovery_endpoint import RecoveryEndpoint
from client.device._recovery_wire import MAX_WIRE, RecoveryTerms, digest, require
from client.device._transfer import Delivery, verify_packet
from client.recovery.errors import AuthorizationRequiredError
from client.recovery.models import BackupConfig
from client.transport.http_client import HttpClient


_MAX = BackupConfig().max_backup_bytes
_LIMIT = 4 * ((_MAX + 2) // 3) + 3 * MAX_WIRE + 1024


class RecoveryRelay:
    def __init__(self, http, login, endpoint):
        require(type(http) is HttpClient and type(login) is LoginContext and type(endpoint) is RecoveryEndpoint
                and login.stamp == endpoint.context and http._base_url == login.scope.server_url
                and http._base_url.startswith("https://"))
        self._http, self._login, self._endpoint = http, login, endpoint

    def _guard(self, terms):
        e = self._endpoint
        e.check()
        require(type(terms) is RecoveryTerms and terms.scope == self._login.scope
                and terms.source == e.source and terms.target == e.target and terms.server_id == e.server_id
                and terms.source_device == e.authority.source_device and terms.target_device == e.target_device
                and terms.authority_id == e.authority.authority_id and terms.issued <= time() < terms.expires)

    async def _call(self, terms, method, body=None):
        self._guard(terms)
        result = await self._http.request(method, "/recovery/transfers/" + terms.grant_id,
                                          token=self._login.access_token, json_body=body,
                                          max_response_bytes=_LIMIT if method == "GET" else 1024)
        self._guard(terms)
        return result

    def _validate(self, terms, delivery):
        e = self._endpoint
        require(type(delivery) is Delivery and type(delivery.packet) is bytes and 0 < len(delivery.packet) <= MAX_WIRE
                and type(delivery.snapshot) is bytes and 0 < len(delivery.snapshot) <= _MAX
                and digest(delivery.snapshot) == terms.backup_digest)
        terms.verify_grant(delivery.grant, e.target_key, e.source_key)
        verify_packet(e, terms, delivery)

    async def send(self, terms, delivery):
        require(self._endpoint.is_source)
        self._guard(terms)
        self._validate(terms, delivery)
        body = {name: encode_base64(getattr(delivery, name)) for name in ("grant", "packet", "snapshot")}
        require(await self._call(terms, "POST", body) == {"ref": digest(delivery.grant)})

    async def receive(self, terms):
        require(not self._endpoint.is_source)
        data = await self._call(terms, "GET")
        try:
            require(type(data) is dict and set(data) == {"grant", "packet", "snapshot"})
            delivery = Delivery(**{name: decode_base64(value) for name, value in data.items()})
            self._validate(terms, delivery)
            return delivery
        except Exception:
            raise AuthorizationRequiredError("Invalid relay delivery") from None

    async def cancel(self, terms):
        require(await self._call(terms, "DELETE") is None)
