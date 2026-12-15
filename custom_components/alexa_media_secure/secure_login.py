"""Apply enrollment-only policy to the current upstream Alexa client."""

from dataclasses import replace
import time

import aiohttp
from alexapy import (
    AlexaLogin,
    AlexapyConnectionError,
    AlexapyLoginError,
    AuthTerminalError,
    AuthTransientError,
    DeviceCredentials,
    TokenManager as UpstreamTokenManager,
)
from alexapy.secureauth import _TOKEN_FORM_BASE, ALLOWED_DOMAINS


class SecureAuthTerminalError(AuthTerminalError, AlexapyLoginError):
    """A device registration needs interactive reauthentication."""


class SecureAuthTransientError(AuthTransientError, AlexapyConnectionError):
    """A registration remains usable after a retryable failure."""


class TokenManager(UpstreamTokenManager):
    """Keep upstream cookie/enrollment behavior and retain token rotation."""

    def __init__(self, credentials, on_rotation=None):
        if credentials.domain not in ALLOWED_DOMAINS:
            raise SecureAuthTerminalError("Unsupported Amazon marketplace")
        super().__init__(credentials)
        self._on_rotation = on_rotation

    async def async_refresh_access_token(self, session):
        async with self._refresh_lock:
            try:
                async with session.post(
                    f"https://api.{self.credentials.domain}/auth/token",
                    data=dict(
                        _TOKEN_FORM_BASE,
                        source_token=self.credentials.refresh_token,
                        requested_token_type="access_token",  # nosec B106: protocol token type, not a credential
                        source_token_type="refresh_token",
                    ),
                    allow_redirects=False,
                ) as response:
                    status = response.status
                    body = await response.json(content_type=None)
            except (aiohttp.ClientError, TimeoutError, ValueError) as err:
                raise SecureAuthTransientError(
                    "Alexa token refresh interrupted"
                ) from err
            if not isinstance(body, dict):
                raise SecureAuthTransientError("Malformed Alexa token response")
            error = body.get("error")
            if status in (400, 401) and error in (
                "invalid_grant",
                "invalid_token",
                "unauthorized_client",
            ):
                raise SecureAuthTerminalError("Amazon revoked the device registration")
            if status != 200 or not isinstance(body.get("access_token"), str):
                raise SecureAuthTransientError(f"Alexa token refresh HTTP {status}")
            token = body.get("refresh_token")
            if (
                isinstance(token, str)
                and token
                and token != self.credentials.refresh_token
            ):
                self.credentials = replace(self.credentials, refresh_token=token)
                if self._on_rotation is not None:
                    await self._on_rotation(self.credentials)
            try:
                self.expires_at = time.time() + int(body.get("expires_in", 0))
            except (TypeError, ValueError) as err:
                raise SecureAuthTransientError("Invalid Alexa token expiry") from err
            self.access_token = body["access_token"]
            return self.access_token


class SecureAlexaLogin(AlexaLogin):
    """Never use primary credentials, saved cookies, or scraping fallback."""

    def __init__(self, *, credentials=None, credential_store=None, **kwargs):
        kwargs.update(
            password="", otp_secret="", debug=False
        )  # nosec B106: empty primary credentials by design
        if credentials is not None and credentials.serial:
            kwargs["uuid"] = credentials.serial
        super().__init__(**kwargs)
        self._secure_state = {"credentials": credentials}
        self._credential_store = credential_store

    async def load_cookie(self, cookies_txt=""):
        return None

    async def save_cookiefile(self):
        return

    async def _login_with_credentials(self, data):
        raise SecureAuthTerminalError("Interactive Amazon enrollment required")

    async def login(self, cookies=None, data=None):
        if not self.refresh_token:
            raise SecureAuthTerminalError("Interactive Amazon enrollment required")
        async with self._form_lock, self._oauth_lock:
            if not await self._try_login(refresh=True):
                raise SecureAuthTransientError("Alexa session validation will retry")

    async def refresh_access_token(self):
        credentials = self._secure_state["credentials"] or DeviceCredentials(
            refresh_token=self.refresh_token,
            mac_dms=self.mac_dms or {},
            serial=self.uuid,
            domain=self.url,
        )
        self.refresh_token = credentials.refresh_token

        async def save_rotation(rotated):
            self._secure_state["credentials"] = rotated
            if self._credential_store is not None:
                stored = await self._credential_store.async_load()
                await self._credential_store.async_save(
                    rotated.as_dict(),
                    pending_validation=bool(
                        stored and stored.get("pending_validation")
                    ),
                )
            self.refresh_token = rotated.refresh_token

        manager = TokenManager(credentials, save_rotation)
        self.access_token = await manager.async_refresh_access_token(self._session)
        self.refresh_token = manager.credentials.refresh_token
        self.expires_in = manager.expires_at
        return True
