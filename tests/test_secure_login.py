"""Regressions for the token-only policy on the current upstream client."""

import asyncio
from copy import copy
from unittest.mock import AsyncMock, MagicMock

from alexapy import DeviceCredentials
import pytest

from custom_components.alexa_media_secure.secure_login import (
    SecureAlexaLogin,
    SecureAuthTerminalError,
    SecureAuthTransientError,
    TokenManager,
)

ORIGINAL = "original-refresh"
ROTATED = "rotated"
NEXT_ACCESS = "next"
ACCESS = "access"
ADP = "dummy-adp"
PRIMARY = "NEVER-STORE"
IGNORED = "ignored"
DUMMY = "dummy"
SHORT_ACCESS = "a"


def response_session(status, body):
    response = MagicMock(status=status)
    response.json = AsyncMock(return_value=body)
    context = MagicMock()
    context.__aenter__ = AsyncMock(return_value=response)
    context.__aexit__ = AsyncMock(return_value=False)
    return MagicMock(post=MagicMock(return_value=context))


def credentials():
    return DeviceCredentials(
        refresh_token=ORIGINAL,  # nosec B106: dummy test credentials
        mac_dms={"adp_token": ADP},  # nosec B105: dummy test credentials
        serial="SERIAL",
        customer_id="amzn1.account.TEST",
        domain="amazon.com",
    )


def login(tmp_path, store=None):
    return SecureAlexaLogin(
        url="amazon.com",
        email="user@example.com",
        password=PRIMARY,  # nosec B106: dummy test credentials
        otp_secret=PRIMARY,
        debug=True,
        credentials=credentials(),
        credential_store=store,
        oauth={"refresh_token": ORIGINAL},  # nosec B105: dummy test credentials
        outputpath=lambda name: str(tmp_path / name),
    )


@pytest.mark.asyncio
async def test_never_reads_or_writes_cookies_or_primary_credentials(tmp_path):
    client = login(tmp_path)
    client._login_with_credentials = AsyncMock(side_effect=AssertionError("scraping"))
    client._try_login = AsyncMock(return_value=True)
    assert client.password == ""  # nosec B105: dummy test credentials
    assert client._totp is None
    assert client._debug is False
    assert await client.load_cookie("ignored cookie import") is None
    await client.login()
    await client.save_cookiefile()
    await client.reset()
    await client.save_cookiefile()
    await client.close()
    client._login_with_credentials.assert_not_awaited()
    client._try_login.assert_awaited_once_with(refresh=True)
    assert list(tmp_path.rglob("*")) == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "body", "error"),
    [
        (400, {"error": "invalid_grant"}, SecureAuthTerminalError),
        (401, {"error": "invalid_token"}, SecureAuthTerminalError),
        (429, {"error": "throttled"}, SecureAuthTransientError),
        (503, {}, SecureAuthTransientError),
        (200, [], SecureAuthTransientError),
        (
            200,
            {"access_token": SHORT_ACCESS, "expires_in": "bad"},
            SecureAuthTransientError,
        ),  # nosec B105: dummy test credentials
    ],
)
async def test_refresh_failure_classification(status, body, error):
    manager = TokenManager(credentials())
    with pytest.raises(error):
        await manager.async_refresh_access_token(response_session(status, body))


@pytest.mark.asyncio
async def test_rotation_survives_failed_transaction_validation(tmp_path):
    store = AsyncMock()
    store.async_load.return_value = {"pending_validation": True}
    client = login(tmp_path, store)
    session = response_session(
        200,
        {
            "access_token": ACCESS,
            "refresh_token": ROTATED,
            "expires_in": 3600,
        },  # nosec B105: dummy test credentials
    )

    async def transaction(**kwargs):
        candidate = copy(client)
        candidate._session = session
        await candidate.refresh_access_token()
        store.async_save.assert_awaited_once()
        return False  # subsequent upstream cookie/identity validation fails

    client._try_login = AsyncMock(side_effect=transaction)
    with pytest.raises(SecureAuthTransientError):
        await client.login()
    assert store.async_save.call_args.args[0]["refresh_token"] == ROTATED
    assert store.async_save.call_args.kwargs["pending_validation"] is True
    assert (
        client._secure_state["credentials"].refresh_token == ROTATED
    )  # nosec B105: dummy test credentials
    candidate = copy(client)
    candidate._session = response_session(
        200,
        {
            "access_token": NEXT_ACCESS,
            "expires_in": 3600,
        },  # nosec B105: dummy test credentials
    )
    await candidate.refresh_access_token()
    assert candidate._session.post.call_args.kwargs["data"]["source_token"] == ROTATED
    await client.close()


@pytest.mark.asyncio
async def test_errors_do_not_expose_amazon_response_secrets(caplog):
    manager = TokenManager(credentials())
    session = response_session(
        401, {"error": "invalid_grant", "error_description": "SECRET-REFRESH-TOKEN"}
    )
    with pytest.raises(SecureAuthTerminalError) as caught:
        await manager.async_refresh_access_token(session)
    assert "SECRET-REFRESH-TOKEN" not in str(caught.value) + caplog.text


def test_marketplace_rejected_before_network():
    with pytest.raises(SecureAuthTerminalError):
        TokenManager(
            DeviceCredentials(refresh_token=DUMMY, domain="evil.example")
        )  # nosec B106: dummy test credentials


@pytest.mark.asyncio
async def test_real_upstream_transaction_completes_without_nested_lock(
    tmp_path, monkeypatch
):
    from custom_components.alexa_media_secure import AlexaLogin as RuntimeLogin

    assert RuntimeLogin is SecureAlexaLogin
    client = login(tmp_path)
    monkeypatch.setattr(
        SecureAlexaLogin, "refresh_access_token", AsyncMock(return_value=True)
    )
    monkeypatch.setattr(
        SecureAlexaLogin, "exchange_token_for_cookies", AsyncMock(return_value=True)
    )
    monkeypatch.setattr(
        SecureAlexaLogin,
        "_validate_cookie_identity",
        AsyncMock(return_value={"id": "customer"}),
    )
    monkeypatch.setattr(SecureAlexaLogin, "_api_csrf", MagicMock(return_value="csrf"))
    monkeypatch.setattr(
        SecureAlexaLogin, "_has_api_cookies", MagicMock(return_value=True)
    )
    await asyncio.wait_for(client.login(), timeout=0.2)
    assert client.status["login_successful"] is True
    await client.reset()
    assert client.refresh_token == ORIGINAL  # nosec B105: dummy test credentials
    assert (
        client._secure_state["credentials"].refresh_token == ORIGINAL
    )  # nosec B105: dummy test credentials
    await client.close()
    assert list(tmp_path.rglob("*")) == []


@pytest.mark.asyncio
async def test_missing_token_and_direct_scraping_are_rejected(tmp_path):
    client = login(tmp_path)
    client.refresh_token = None
    with pytest.raises(SecureAuthTerminalError):
        await client.login()
    with pytest.raises(SecureAuthTerminalError):
        await client._login_with_credentials(
            {"password": IGNORED}
        )  # nosec B105: dummy test credentials
    await client.close()


@pytest.mark.asyncio
async def test_network_interruption_is_retryable():
    manager = TokenManager(credentials())
    session = MagicMock(post=MagicMock(side_effect=TimeoutError))
    with pytest.raises(SecureAuthTransientError):
        await manager.async_refresh_access_token(session)
