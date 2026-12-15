"""Exercise secure setup and reauth failures through Home Assistant."""

from unittest.mock import AsyncMock, MagicMock, patch

from homeassistant.config_entries import ConfigEntryState
import pytest
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.alexa_media_secure.const import DOMAIN
from custom_components.alexa_media_secure.secure_login import (
    SecureAuthTerminalError,
    SecureAuthTransientError,
)
from custom_components.alexa_media_secure.secure_store import SecureCredentialStore

AUTH_VALUE = "dummy-refresh"


@pytest.fixture(autouse=True)
def custom_integrations(enable_custom_integrations):
    yield


def payload():
    return {
        "refresh_token": AUTH_VALUE,  # nosec B105: dummy test credentials
        "mac_dms": {},
        "serial": "SERIAL",
        "customer_id": "amzn1.account.TEST",
        "domain": "amazon.com",
    }


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("failure", "expected"),
    [
        (None, ConfigEntryState.LOADED),
        (SecureAuthTerminalError("revoked"), ConfigEntryState.SETUP_ERROR),
        (SecureAuthTransientError("network"), ConfigEntryState.SETUP_RETRY),
    ],
)
async def test_secure_setup_uses_store_and_classifies_failures(hass, failure, expected):
    entry = MockConfigEntry(
        domain=DOMAIN,
        version=2,
        minor_version=1,
        unique_id="amzn1.account.TEST",
        data={
            "email": "user@example.com",
            "url": "amazon.com",
            "secure_enrollment": True,
        },
    )
    entry.add_to_hass(hass)
    store = SecureCredentialStore(hass, entry.entry_id)
    await store.async_save(payload())
    client = MagicMock()
    client.status = {"login_successful": True}
    client.load_cookie = AsyncMock(return_value=None)
    client.save_cookiefile = AsyncMock()
    client.close = AsyncMock()
    client.login = AsyncMock(side_effect=failure)
    client.close = AsyncMock()
    setup = AsyncMock()
    with (
        patch(
            "custom_components.alexa_media_secure.AlexaLogin", return_value=client
        ) as factory,
        patch("custom_components.alexa_media_secure.setup_alexa", setup),
        patch(
            "custom_components.alexa_media_secure.calculate_uuid",
            AsyncMock(return_value={"uuid": "uuid", "index": 0}),
        ),
    ):
        await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()
    assert entry.state is expected
    assert (
        factory.call_args.kwargs["credentials"].refresh_token == AUTH_VALUE
    )  # nosec B105: dummy test credentials
    assert factory.call_args.kwargs["password"] == ""
    assert not {"oauth", "password", "otp_secret"}.intersection(entry.data)
    if failure is None:
        setup.assert_awaited_once()
    else:
        setup.assert_not_awaited()
    assert (entry.version, entry.minor_version) == (2, 1)


@pytest.mark.asyncio
async def test_provisional_store_handoff_survives_flow_completion(hass):
    entry = MockConfigEntry(
        domain=DOMAIN,
        version=2,
        minor_version=1,
        unique_id="amzn1.account.TEST",
        data={
            "email": "user@example.com",
            "url": "amazon.com",
            "secure_enrollment": True,
            "enrollment_id": "provisional",
        },
    )
    entry.add_to_hass(hass)
    provisional = SecureCredentialStore(hass, "provisional")
    await provisional.async_save(payload())
    client = MagicMock(status={"login_successful": True})
    client.load_cookie = AsyncMock(return_value=None)
    client.save_cookiefile = AsyncMock()
    client.close = AsyncMock()
    client.login = AsyncMock()
    with (
        patch("custom_components.alexa_media_secure.AlexaLogin", return_value=client),
        patch("custom_components.alexa_media_secure.setup_alexa", AsyncMock()),
        patch(
            "custom_components.alexa_media_secure.calculate_uuid",
            AsyncMock(return_value={"uuid": "uuid", "index": 0}),
        ),
    ):
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()
    stored = await SecureCredentialStore(hass, entry.entry_id).async_load()
    assert stored["refresh_token"] == AUTH_VALUE
    assert await SecureCredentialStore(hass, "provisional").async_load() is None
    assert "enrollment_id" not in entry.data
