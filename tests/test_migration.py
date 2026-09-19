"""Tests for the lazy, non-destructive secure-schema migration."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from custom_components.alexa_media import _cleanup_legacy_secrets, async_migrate_entry
from custom_components.alexa_media.const import CONF_OAUTH, CONF_SECURE


def _entry(version=1, data=None):
    entry = MagicMock()
    entry.version = version
    entry.entry_id = "entry123"
    entry.data = data if data is not None else {}
    return entry


@pytest.mark.asyncio
async def test_migrate_copies_tokens_and_keeps_legacy():
    hass = MagicMock()
    hass.config_entries.async_update_entry = MagicMock()
    entry = _entry(
        data={
            "email": "user@example.com",
            "url": "amazon.com",
            "password": "secret",
            "otp_secret": "SEED",
            CONF_OAUTH: {"refresh_token": "r", "mac_dms": {"k": "v"}},
        }
    )
    store = AsyncMock()
    with patch(
        "custom_components.alexa_media.SecureCredentialStore", return_value=store
    ):
        assert await async_migrate_entry(hass, entry) is True

    # Tokens copied to the protected store, flagged pending until validated.
    save_kwargs = store.async_save.call_args.kwargs
    assert save_kwargs["pending_validation"] is True
    # Entry marked secure and version bumped, but legacy secrets NOT yet removed.
    update_kwargs = hass.config_entries.async_update_entry.call_args.kwargs
    assert update_kwargs["data"][CONF_SECURE] is True
    assert update_kwargs["version"] == 3
    assert update_kwargs["data"]["password"] == "secret"


@pytest.mark.asyncio
async def test_migrate_without_token_marks_secure_for_reauth():
    hass = MagicMock()
    hass.config_entries.async_update_entry = MagicMock()
    entry = _entry(data={"email": "user@example.com", "url": "amazon.com"})
    assert await async_migrate_entry(hass, entry) is True
    update_kwargs = hass.config_entries.async_update_entry.call_args.kwargs
    assert update_kwargs["data"][CONF_SECURE] is True
    assert update_kwargs["version"] == 3


@pytest.mark.asyncio
async def test_migrate_v2_to_v3():
    hass = MagicMock()
    hass.config_entries.async_update_entry = MagicMock()
    entry = _entry(version=2, data={"email": "user@example.com", "url": "amazon.com", CONF_SECURE: True})
    assert await async_migrate_entry(hass, entry) is True
    update_kwargs = hass.config_entries.async_update_entry.call_args.kwargs
    assert update_kwargs["version"] == 3
    assert update_kwargs["data"]["credential_ref"] == "entry123"


@pytest.mark.asyncio
async def test_migrate_noop_when_current_version():
    hass = MagicMock()
    hass.config_entries.async_update_entry = MagicMock()
    entry = _entry(version=3)
    assert await async_migrate_entry(hass, entry) is True
    hass.config_entries.async_update_entry.assert_not_called()


@pytest.mark.asyncio
async def test_cleanup_removes_legacy_secrets():
    hass = MagicMock()
    hass.config_entries.async_update_entry = MagicMock()
    hass.config.path = MagicMock(return_value="/nonexistent/cookie.pickle")
    entry = _entry(
        data={
            "email": "user@example.com",
            "url": "amazon.com",
            "password": "secret",
            "otp_secret": "SEED",
            CONF_OAUTH: {"refresh_token": "r"},
            CONF_SECURE: True,
        }
    )
    with patch("custom_components.alexa_media.os.path.exists", return_value=False):
        await _cleanup_legacy_secrets(hass, entry)
    new_data = hass.config_entries.async_update_entry.call_args.kwargs["data"]
    assert "password" not in new_data
    assert "otp_secret" not in new_data
    assert CONF_OAUTH not in new_data
    assert new_data[CONF_SECURE] is True


@pytest.mark.asyncio
async def test_cleanup_deletes_modern_and_legacy_cookie_files(tmp_path):
    """Cleanup must remove the versioned-JSON .cookies file, not just pickles."""
    storage = tmp_path / ".storage"
    storage.mkdir()
    # alexapy names the file with its own hardcoded prefix, not the domain.
    modern = storage / "alexa_media.user@example.com.cookies"
    legacy = storage / "alexa_media.user@example.com.pickle"
    for path in (modern, legacy):
        path.write_text("x")

    hass = MagicMock()
    hass.config.path = lambda name: str(tmp_path / name)
    entry = _entry(version=2, data={"email": "user@example.com"})

    await _cleanup_legacy_secrets(hass, entry)

    assert not modern.exists()
    assert not legacy.exists()
