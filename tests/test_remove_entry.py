"""Tests for secure-entry teardown (best-effort deregister + store delete)."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from custom_components.alexa_media_secure import async_remove_entry
from custom_components.alexa_media_secure.const import CONF_SECURE

AUTH_VALUE = "r"
PENDING_VALUE = "dummy"


def _secure_entry():
    entry = MagicMock()
    entry.entry_id = "entry123"
    entry.data = {"email": "user@example.com", CONF_SECURE: True}
    return entry


@pytest.mark.asyncio
async def test_remove_deregisters_and_deletes_store():
    hass = MagicMock()
    store = AsyncMock()
    store.async_load = AsyncMock(
        return_value={
            "refresh_token": AUTH_VALUE,
            "mac_dms": {"k": "v"},
            "serial": "S",
        }  # nosec B105: dummy test credentials
    )
    manager = AsyncMock()
    with (
        patch(
            "custom_components.alexa_media_secure.SecureCredentialStore",
            return_value=store,
        ),
        patch(
            "custom_components.alexa_media_secure.TokenManager", return_value=manager
        ),
        patch("custom_components.alexa_media_secure.DeviceCredentials"),
    ):
        assert await async_remove_entry(hass, _secure_entry()) is True

    manager.async_refresh_access_token.assert_awaited_once()
    manager.async_deregister.assert_awaited_once()
    store.async_remove.assert_awaited_once()


@pytest.mark.asyncio
async def test_remove_survives_deregister_failure():
    hass = MagicMock()
    store = AsyncMock()
    store.async_load = AsyncMock(
        return_value={"refresh_token": AUTH_VALUE}
    )  # nosec B105: dummy test credentials
    manager = AsyncMock()
    manager.async_refresh_access_token = AsyncMock(side_effect=RuntimeError("boom"))
    with (
        patch(
            "custom_components.alexa_media_secure.SecureCredentialStore",
            return_value=store,
        ),
        patch(
            "custom_components.alexa_media_secure.TokenManager", return_value=manager
        ),
        patch("custom_components.alexa_media_secure.DeviceCredentials"),
    ):
        # Amazon failure must never block removal.
        assert await async_remove_entry(hass, _secure_entry()) is True
    store.async_remove.assert_awaited_once()


@pytest.mark.asyncio
async def test_remove_without_stored_creds_still_deletes_store():
    hass = MagicMock()
    store = AsyncMock()
    store.async_load = AsyncMock(return_value=None)
    with patch(
        "custom_components.alexa_media_secure.SecureCredentialStore", return_value=store
    ):
        assert await async_remove_entry(hass, _secure_entry()) is True
    store.async_remove.assert_awaited_once()


@pytest.mark.asyncio
async def test_remove_before_setup_also_deletes_provisional_store():
    hass = MagicMock()
    entry = _secure_entry()
    entry.data["enrollment_id"] = "pending"
    primary = AsyncMock()
    primary.async_load.return_value = None
    provisional = AsyncMock()
    provisional.async_load.return_value = {
        "refresh_token": PENDING_VALUE,
        "domain": "amazon.com",
        "serial": "S",
    }
    manager = AsyncMock()
    with (
        patch(
            "custom_components.alexa_media_secure.SecureCredentialStore",
            side_effect=[primary, provisional],
        ),
        patch(
            "custom_components.alexa_media_secure.TokenManager", return_value=manager
        ),
    ):
        assert await async_remove_entry(hass, entry)
    manager.async_deregister.assert_awaited_once()
    primary.async_remove.assert_awaited_once()
    provisional.async_remove.assert_awaited_once()
