"""Lifecycle tests for secure enrollment, SecureAlexaLogin, and logging protection."""

import asyncio
import json
import logging
import os
from pathlib import Path
import stat
import sys
from unittest.mock import AsyncMock, MagicMock, patch

from alexapy import (
    AuthTerminalError,
    AuthTransientError,
    DeviceCredentials,
    EnrollmentError,
)
import pytest

from homeassistant.const import CONF_EMAIL, CONF_URL

from homeassistant.core import CoreState

from custom_components.alexa_media.config_flow import AlexaMediaFlowHandler
from custom_components.alexa_media.const import (
    BINDING_ACCOUNT_ID,
    CONF_ACCOUNT_BINDING,
    CONF_ACCOUNT_ID,
    CONF_CREDENTIAL_REF,
    CONF_DEBUG,
    CONF_PASTE_URL,
    CONF_SECURE,
    DOMAIN,
)
from custom_components.alexa_media.helpers import (
    _ALEXAPY_LOG_FILTER,
    SecureAlexaLogin,
    install_alexapy_logging_guard,
)
from custom_components.alexa_media.secure_store import (
    CredentialStorageError,
    SecureCredentialStore,
)

MAP_URL = (
    "https://www.amazon.com/ap/maplanding?"
    "openid.oa2.authorization_code=ANcode123&openid.mode=id_res"
)


def _mock_credentials(
    customer_id="amzn1.account.TEST12345",
    refresh_token="test_refresh_token",
    serial="SERIAL999",
):
    creds = MagicMock(spec=DeviceCredentials)
    creds.customer_id = customer_id
    creds.refresh_token = refresh_token
    creds.serial = serial
    creds.domain = "amazon.com"
    creds.mac_dms = {"mac": "00:11:22:33:44:55"}
    creds.as_dict.return_value = {
        "refresh_token": refresh_token,
        "mac_dms": {"mac": "00:11:22:33:44:55"},
        "serial": serial,
        "customer_id": customer_id,
        "domain": "amazon.com",
    }
    return creds


@pytest.mark.asyncio
async def test_secure_alexa_login_adapter_behavior(tmp_path):
    """Test that SecureAlexaLogin adapter never writes cookies and preserves fallback files."""
    cookie_dir = tmp_path / "storage"
    cookie_dir.mkdir()
    cookie_file = cookie_dir / "alexa_media.test@example.com.cookies"
    cookie_file.write_text("dummy fallback cookie")

    login = SecureAlexaLogin(
        url="amazon.com",
        email="test@example.com",
        outputpath=lambda p: str(tmp_path / p),
        oauth={"refresh_token": "rt", "mac_dms": {}},
        serial="DEVICE_SERIAL_123",
    )

    # 1. Serial and DeviceID properly bound
    assert login.uuid == "DEVICE_SERIAL_123"
    assert login.deviceid == "DEVICE_SERIAL_123".encode().hex() + "23413249564c5635564d32573831"

    # 2. save_cookiefile is a no-op
    await login.save_cookiefile()
    assert not (tmp_path / ".storage" / "alexa_media.test@example.com.cookies").exists()

    # 3. load_cookie returns empty dict
    loaded = await login.load_cookie()
    assert loaded == {}

    # 4. reset does not delete the fallback cookie file
    login._cookiefile = [str(cookie_file)]
    await login.reset()
    assert cookie_file.exists()

    await login.close()


def test_alexapy_logging_guard_filters_debug_and_sanitizes():
    """Test that logging guard suppresses debug logs from auth modules and sanitizes warnings."""
    install_alexapy_logging_guard()

    # DEBUG logs from alexalogin or alexahttp2 must be suppressed
    record_debug = logging.LogRecord(
        name="alexapy.alexalogin",
        level=logging.DEBUG,
        pathname="",
        lineno=0,
        msg="Set-Cookie: sensitive_cookie_value=123",
        args=(),
        exc_info=None,
    )
    assert _ALEXAPY_LOG_FILTER.filter(record_debug) is False

    # WARNING logs must be allowed, but sensitive tokens should be scrubbed
    record_warn = logging.LogRecord(
        name="alexapy.alexalogin",
        level=logging.WARNING,
        pathname="",
        lineno=0,
        msg="Authentication warning: refresh_token: At-123456 failed",
        args=(),
        exc_info=None,
    )
    assert _ALEXAPY_LOG_FILTER.filter(record_warn) is True
    assert "refresh_token=<REDACTED>" in record_warn.msg
    assert "At-123456" not in record_warn.msg


@pytest.mark.asyncio
async def test_secure_store_real_filesystem_durability(tmp_path):
    """Test SecureCredentialStore physical file verification and permissions."""
    class FakeHass:
        state = CoreState.running
        is_stopping = False
        data = {}

        def __init__(self):
            self.config = MagicMock()
            self.config.config_dir = str(tmp_path)
            self.config.path = lambda *args: str(tmp_path.joinpath(*args))

        async def async_add_executor_job(self, target, *args):
            return target(*args)

    hass = FakeHass()
    ref = "testref12345"
    store = SecureCredentialStore(hass, ref)

    creds = {
        "refresh_token": "token_abc",
        "mac_dms": {"device": "dms"},
        "serial": "SER123",
        "customer_id": "CUST999",
        "domain": "amazon.com",
    }

    # 1. Save and physical verification
    await store.async_save(creds, pending_validation=True)
    payload = await store.async_load()
    assert payload["refresh_token"] == "token_abc"
    assert payload["pending_validation"] is True
    assert "revision" in payload

    # 2. Verify physical file on disk
    file_path = Path(store._store.path)
    assert file_path.is_file()
    content = json.loads(file_path.read_text(encoding="utf-8"))
    assert content["data"]["refresh_token"] == "token_abc"
    assert content["data"]["revision"] == payload["revision"]

    # 3. Mark validated
    await store.async_mark_validated(customer_id="CUST999")
    payload2 = await store.async_load()
    assert payload2["pending_validation"] is False
    assert payload2["revision"] != payload["revision"]

    # 4. Deletion cleans physical file
    await store.async_remove()
    assert not file_path.exists()


@pytest.mark.asyncio
async def test_config_flow_transient_retry_does_not_reregister():
    """Test that a transient verification timeout preserves credentials and allows retry without re-registering."""
    flow = AlexaMediaFlowHandler()
    flow.hass = MagicMock()
    flow.hass.is_stopping = False
    flow.context = {}
    flow.config.update({"email": "user@example.com", "url": "amazon.com"})
    flow.async_set_unique_id = AsyncMock()
    flow._abort_if_unique_id_configured = MagicMock()

    mock_entry = MagicMock()
    mock_entry.entry_id = "test_entry_id"
    flow.async_create_entry = MagicMock(
        side_effect=lambda title, data: {
            "type": "create_entry",
            "title": title,
            "data": data,
            "result": mock_entry,
        }
    )

    enrollment = MagicMock()
    enrollment.parse_redirect_url.return_value = "AUTH_CODE_XYZ"
    creds = _mock_credentials()
    enrollment.async_register = AsyncMock(return_value=creds)
    flow._enrollment = enrollment

    # Simulate TokenManager: first call raises AuthTransientError, second call succeeds
    mock_tm = MagicMock()
    mock_tm.async_refresh_access_token = AsyncMock(
        side_effect=[AuthTransientError("Network timeout connecting to Amazon"), None]
    )
    mock_tm.async_exchange_cookies = AsyncMock()

    mock_store = AsyncMock()

    with patch(
        "custom_components.alexa_media.config_flow.TokenManager",
        return_value=mock_tm,
    ), patch(
        "custom_components.alexa_media.config_flow.SecureCredentialStore",
        return_value=mock_store,
    ):
        # 1. First attempt: paste URL
        result = await flow.async_step_paste({CONF_PASTE_URL: MAP_URL})

        # Registration was called once
        assert enrollment.async_register.await_count == 1
        # Verification failed with transient error -> presents verify step form with try_again
        assert result["type"] == "form"
        assert result["step_id"] == "verify"
        assert result["errors"]["base"] == "try_again"

        # 2. Retry verification by submitting empty form to verify step
        result2 = await flow.async_step_verify({})

        # Registration was NOT called a second time (authorization code not reused)
        assert enrollment.async_register.await_count == 1
        # Entry created
        assert result2["type"] == "create_entry"
        data = result2["data"]
        assert data[CONF_SECURE] is True
        assert CONF_CREDENTIAL_REF in data
        assert data[CONF_ACCOUNT_ID] == creds.customer_id
        assert "password" not in data
        assert "refresh_token" not in data
