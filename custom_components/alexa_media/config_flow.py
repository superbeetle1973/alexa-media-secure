"""
Alexa Config Flow.

SPDX-License-Identifier: Apache-2.0

Secure enrollment (RFC #3523): the user authenticates on Amazon's own login
page in their browser (paste-URL flow, no proxy) and pastes the resulting
redirect URL back. Only the minimized device credentials are persisted, and
they live in a dedicated protected store — never the password or a TOTP seed.
"""

import asyncio
from collections import OrderedDict
import logging
from typing import Any, Optional
from uuid import uuid4

import aiohttp
from alexapy import (
    AuthTerminalError,
    AuthTransientError,
    DeviceCredentials,
    EnrollmentError,
    EnrollmentFlow,
    TokenManager,
    hide_email,
    obfuscate,
)
from awesomeversion import AwesomeVersion
from homeassistant import config_entries
from homeassistant.const import (
    CONF_EMAIL,
    CONF_SCAN_INTERVAL,
    CONF_URL,
    __version__ as HAVERSION,
)
from homeassistant.core import callback
from homeassistant.data_entry_flow import FlowResult
import voluptuous as vol

from .const import (
    BINDING_ACCOUNT_ID,
    CONF_ACCOUNT_BINDING,
    CONF_ACCOUNT_ID,
    CONF_CREDENTIAL_REF,
    CONF_DEBUG,
    CONF_EXCLUDE_DEVICES,
    CONF_EXTENDED_ENTITY_DISCOVERY,
    CONF_INCLUDE_DEVICES,
    CONF_LEGACY_EMAILS,
    CONF_OAUTH,
    CONF_PASTE_URL,
    CONF_PUBLIC_URL,
    CONF_QUEUE_DELAY,
    CONF_RETIRED_CREDENTIAL_REFS,
    CONF_SECURE,
    DATA_ALEXAMEDIA,
    DATA_SECURE_AUTH,
    DEFAULT_DEBUG,
    DEFAULT_EXTENDED_ENTITY_DISCOVERY,
    DEFAULT_PUBLIC_URL,
    DEFAULT_QUEUE_DELAY,
    DEFAULT_SCAN_INTERVAL,
    DEREGISTER_TIMEOUT,
    DOMAIN,
    ENROLLMENT_REQUEST_TIMEOUT,
)
from .helpers import install_alexapy_logging_guard
from .secure_store import CredentialStorageError, SecureCredentialStore

_LOGGER = logging.getLogger(__name__)

CONFIG_VERSION = 3


@callback
def configured_instances(hass):
    """Return a set of configured Alexa Media instances."""
    return {entry.title for entry in hass.config_entries.async_entries(DOMAIN)}


@callback
def in_progress_instances(hass):
    """Return a set of in-progress Alexa Media flows."""
    return {
        entry["flow_id"]
        for entry in hass.config_entries.flow.async_progress()
        if entry["handler"] == DOMAIN
    }


@config_entries.HANDLERS.register(DOMAIN)
class AlexaMediaFlowHandler(config_entries.ConfigFlow):
    """Handle an Alexa Media config flow.

    Enrollment is a credential-minimizing flow: collect the account
    label and region, then have the user log in on Amazon's own page and paste
    back the redirect URL. The password and any MFA are handled entirely by
    Amazon; nothing but the derived device credentials is ever stored.
    """

    VERSION = CONFIG_VERSION
    CONNECTION_CLASS = config_entries.CONN_CLASS_CLOUD_POLL

    def __init__(self):
        """Initialize the config flow."""
        self.config: OrderedDict = OrderedDict()
        self._enrollment: Optional[EnrollmentFlow] = None
        self._flow_completed: bool = False
        self._pending_credentials: Optional[DeviceCredentials] = None
        self._credentials_validated: bool = False
        self._credential_ref: Optional[str] = None
        self._removed: bool = False

    async def async_step_user(self, user_input=None):
        """Step 1: collect the account label + region, then show the login URL."""
        install_alexapy_logging_guard()
        self._save_user_input_to_config(user_input=user_input)
        reauth = bool(self.config.get("reauth"))
        if not user_input or not self.config.get(CONF_EMAIL):
            return self.async_show_form(
                step_id="user",
                data_schema=vol.Schema(self._user_schema()),
                description_placeholders={"message": "REAUTH" if reauth else ""},
            )
        try:
            self._enrollment = EnrollmentFlow(domain=self.config[CONF_URL])
        except EnrollmentError as err:
            _LOGGER.debug("Rejected domain %s: %s", self.config.get(CONF_URL), err)
            return self.async_show_form(
                step_id="user",
                data_schema=vol.Schema(self._user_schema()),
                errors={"base": "invalid_domain"},
                description_placeholders={"message": "REAUTH" if reauth else ""},
            )
        return self.async_show_form(
            step_id="paste",
            data_schema=vol.Schema({vol.Required(CONF_PASTE_URL): str}),
            description_placeholders={
                "url": self._enrollment.oauth_url,
                "email": self.config[CONF_EMAIL],
            },
        )

    async def async_step_paste(self, user_input=None):
        """Step 2: accept the pasted maplanding URL and register the device."""
        if self._pending_credentials is not None:
            return await self.async_step_verify(user_input)

        if self._enrollment is None:
            return await self.async_step_user()

        if not user_input or not user_input.get(CONF_PASTE_URL):
            return self._paste_form("paste_required")

        try:
            code = self._enrollment.parse_redirect_url(user_input[CONF_PASTE_URL])
        except EnrollmentError as err:
            _LOGGER.debug("Paste-URL rejected: %s", err)
            return self._paste_form("paste_invalid")

        try:
            async with asyncio.timeout(ENROLLMENT_REQUEST_TIMEOUT):
                async with aiohttp.ClientSession() as session:
                    creds = await self._enrollment.async_register(session, code)
        except (EnrollmentError, TimeoutError, aiohttp.ClientError) as err:
            _LOGGER.debug("Device registration failed: %s", err)
            return self._paste_form("register_failed")

        if self._removed:
            # Flow was cancelled while awaiting registration
            self._schedule_unused_registration_cleanup(creds)
            return self.async_abort(reason="flow_cancelled")

        if not creds.customer_id:
            _LOGGER.debug("Registration returned no account id; rejecting")
            return self._paste_form("register_failed")

        self._pending_credentials = creds
        # Automatically proceed to verification
        return await self.async_step_verify({})

    async def async_step_verify(self, user_input=None):
        """Step 3: verify credentials against Amazon before persisting."""
        if self._pending_credentials is None:
            return await self.async_step_user()

        if user_input is None:
            return self._verify_form()

        if not self._credentials_validated:
            try:
                async with asyncio.timeout(ENROLLMENT_REQUEST_TIMEOUT):
                    async with aiohttp.ClientSession() as session:
                        manager = TokenManager(self._pending_credentials)
                        await manager.async_refresh_access_token(session)
                        await manager.async_exchange_cookies(session)
            except (AuthTransientError, TimeoutError, aiohttp.ClientError) as err:
                _LOGGER.debug("Transient error validating new credentials: %s", err)
                return self._verify_form("try_again")
            except AuthTerminalError as err:
                _LOGGER.debug("New credentials rejected on validation: %s", err)
                self._pending_credentials = None
                self._credentials_validated = False
                return self._paste_form("register_failed")

            self._credentials_validated = True

        try:
            return await self._finish_secure_enrollment(self._pending_credentials)
        except CredentialStorageError as err:
            _LOGGER.error("Credential storage failed: %s", err)
            return self._verify_form("storage_failed")

    async def _finish_secure_enrollment(self, creds: DeviceCredentials) -> FlowResult:
        """Persist verified device credentials and create/update the config entry."""
        email = self.config[CONF_EMAIL]
        url = self.config[CONF_URL]
        existing_entry = self._reauth_entry()

        if existing_entry:
            existing_data = (
                existing_entry.data
                if isinstance(getattr(existing_entry, "data", None), dict)
                else {}
            )
            old_email = existing_data.get(CONF_EMAIL, email)
            expected_id = (
                existing_data.get(CONF_ACCOUNT_ID)
                or existing_entry.unique_id
            )
            is_bound = (
                existing_data.get(CONF_ACCOUNT_BINDING) == BINDING_ACCOUNT_ID
                or bool(existing_data.get(CONF_ACCOUNT_ID))
                or (
                    existing_entry.unique_id
                    and existing_entry.unique_id != f"{old_email} - {url}"
                )
            )
            if is_bound:
                if hasattr(self, "_abort_if_unique_id_mismatch"):
                    self._abort_if_unique_id_mismatch(reason="wrong_account")
                if expected_id and creds.customer_id != expected_id:
                    return self.async_abort(reason="wrong_account")

            # Check collisions against other entries
            for other in self.hass.config_entries.async_entries(DOMAIN):
                other_data = (
                    other.data
                    if isinstance(getattr(other, "data", None), dict)
                    else {}
                )
                if other.entry_id != existing_entry.entry_id and (
                    other.unique_id == creds.customer_id
                    or other_data.get(CONF_ACCOUNT_ID) == creds.customer_id
                ):
                    return self.async_abort(reason="already_configured")
        else:
            # New entry collision check
            for other in self.hass.config_entries.async_entries(DOMAIN):
                if (
                    other.unique_id == creds.customer_id
                    or other.data.get(CONF_ACCOUNT_ID) == creds.customer_id
                ):
                    return self.async_abort(reason="already_configured")

        # Allocate credential reference
        if self._credential_ref is None:
            self._credential_ref = uuid4().hex

        # Save and verify credentials before completing flow
        store = SecureCredentialStore(self.hass, self._credential_ref)
        await store.async_save(
            creds.as_dict(),
            pending_validation=False,
            owner_entry_id=existing_entry.entry_id if existing_entry else None,
        )

        entry_data = self._nonsecret_entry_data()
        retired_refs = []
        legacy_emails = []

        if existing_entry:
            old_email = existing_data.get(CONF_EMAIL, email)
            raw_retired = existing_data.get(CONF_RETIRED_CREDENTIAL_REFS)
            retired_refs = (
                [r for r in raw_retired if isinstance(r, str)]
                if isinstance(raw_retired, (list, tuple))
                else []
            )
            old_ref = existing_data.get(CONF_CREDENTIAL_REF)
            if isinstance(old_ref, str) and old_ref != self._credential_ref:
                retired_refs.append(old_ref)

            existing_emails = set()
            raw_emails = existing_data.get(CONF_LEGACY_EMAILS)
            if isinstance(raw_emails, (list, set, tuple)):
                for em in raw_emails:
                    if isinstance(em, str):
                        existing_emails.add(em)
            if isinstance(old_email, str):
                existing_emails.add(old_email)
            if isinstance(email, str):
                existing_emails.add(email)
            legacy_emails = sorted(existing_emails)

            # Upstream PR #3556: email change handling
            if old_email != email:
                accounts = self.hass.data.get(DATA_ALEXAMEDIA, {}).get("accounts", {})
                target_account = accounts.get(email)
                if target_account is not None:
                    target_entry = target_account.get("config_entry")
                    if (
                        target_entry is None
                        or target_entry.entry_id != existing_entry.entry_id
                    ):
                        return self.async_abort(reason="already_configured")

                # Unload old runtime before updating entry
                await self.hass.config_entries.async_unload(existing_entry.entry_id)

            entry_data.update(
                {
                    CONF_SECURE: True,
                    CONF_CREDENTIAL_REF: self._credential_ref,
                    CONF_RETIRED_CREDENTIAL_REFS: retired_refs,
                    CONF_ACCOUNT_ID: creds.customer_id,
                    CONF_ACCOUNT_BINDING: BINDING_ACCOUNT_ID,
                    CONF_LEGACY_EMAILS: legacy_emails,
                }
            )

            self.hass.config_entries.async_update_entry(
                existing_entry,
                data=entry_data,
                title=f"{email} - {url}",
                unique_id=creds.customer_id,
            )
            self._flow_completed = True
            await self.hass.config_entries.async_reload(existing_entry.entry_id)
            _LOGGER.debug("Secure reauth successful for %s", hide_email(email))
            return self.async_abort(reason="reauth_successful")

        # New entry
        entry_data.update(
            {
                CONF_SECURE: True,
                CONF_CREDENTIAL_REF: self._credential_ref,
                CONF_RETIRED_CREDENTIAL_REFS: [],
                CONF_ACCOUNT_ID: creds.customer_id,
                CONF_ACCOUNT_BINDING: BINDING_ACCOUNT_ID,
                CONF_LEGACY_EMAILS: [email],
            }
        )

        await self.async_set_unique_id(creds.customer_id)
        result = self.async_create_entry(
            title=f"{email} - {url}",
            data=entry_data,
        )
        self._flow_completed = True
        return result

    def _nonsecret_entry_data(self) -> dict[str, Any]:
        """Construct an allowlisted non-secret dictionary of configuration settings."""
        cfg = self.config
        return {
            CONF_EMAIL: cfg.get(CONF_EMAIL, ""),
            CONF_URL: cfg.get(CONF_URL, "amazon.com"),
            CONF_DEBUG: cfg.get(CONF_DEBUG, DEFAULT_DEBUG),
            CONF_INCLUDE_DEVICES: cfg.get(CONF_INCLUDE_DEVICES, ""),
            CONF_EXCLUDE_DEVICES: cfg.get(CONF_EXCLUDE_DEVICES, ""),
            CONF_SCAN_INTERVAL: cfg.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL),
            CONF_QUEUE_DELAY: cfg.get(CONF_QUEUE_DELAY, DEFAULT_QUEUE_DELAY),
            CONF_PUBLIC_URL: cfg.get(CONF_PUBLIC_URL, DEFAULT_PUBLIC_URL),
            CONF_EXTENDED_ENTITY_DISCOVERY: cfg.get(
                CONF_EXTENDED_ENTITY_DISCOVERY, DEFAULT_EXTENDED_ENTITY_DISCOVERY
            ),
        }

    async def async_step_reauth(self, user_input=None):
        """Handle reauth: re-enroll interactively via the paste-URL flow."""
        self._save_user_input_to_config(user_input)
        self.config["reauth"] = True
        self._enrollment = None
        self._pending_credentials = None
        self._credentials_validated = False
        _LOGGER.debug("Creating reauth form with %s", obfuscate(self.config))
        return await self.async_step_user()

    def _reauth_entry(self):
        """Return the entry being reauthenticated, if any."""
        if self.source != config_entries.SOURCE_REAUTH:
            return None
        get_entry = getattr(self, "_get_reauth_entry", None)
        if callable(get_entry):
            try:
                return get_entry()
            except Exception:  # noqa: BLE001
                return None
        entry_id = self.context.get("entry_id")
        if entry_id:
            return self.hass.config_entries.async_get_entry(entry_id)
        return None

    def _paste_form(self, error_key: str) -> FlowResult:
        return self.async_show_form(
            step_id="paste",
            data_schema=vol.Schema({vol.Required(CONF_PASTE_URL): str}),
            errors={"base": error_key},
            description_placeholders={
                "url": self._enrollment.oauth_url if self._enrollment else "",
                "email": self.config.get(CONF_EMAIL, ""),
            },
        )

    def _verify_form(self, error_key: Optional[str] = None) -> FlowResult:
        errors = {"base": error_key} if error_key else None
        return self.async_show_form(
            step_id="verify",
            data_schema=vol.Schema({}),
            errors=errors,
            description_placeholders={
                "email": self.config.get(CONF_EMAIL, ""),
            },
        )

    def _user_schema(self) -> OrderedDict:
        cfg = self.config
        return OrderedDict(
            [
                (vol.Required(CONF_EMAIL, default=cfg.get(CONF_EMAIL, "")), str),
                (vol.Required(CONF_URL, default=cfg.get(CONF_URL, "amazon.com")), str),
                (
                    vol.Optional(
                        CONF_INCLUDE_DEVICES,
                        default=cfg.get(CONF_INCLUDE_DEVICES, ""),
                    ),
                    str,
                ),
                (
                    vol.Optional(
                        CONF_EXCLUDE_DEVICES,
                        default=cfg.get(CONF_EXCLUDE_DEVICES, ""),
                    ),
                    str,
                ),
                (
                    vol.Optional(
                        CONF_SCAN_INTERVAL,
                        default=cfg.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL),
                    ),
                    int,
                ),
                (
                    vol.Optional(
                        CONF_QUEUE_DELAY,
                        default=cfg.get(CONF_QUEUE_DELAY, DEFAULT_QUEUE_DELAY),
                    ),
                    float,
                ),
                (
                    vol.Optional(
                        CONF_EXTENDED_ENTITY_DISCOVERY,
                        default=cfg.get(
                            CONF_EXTENDED_ENTITY_DISCOVERY,
                            DEFAULT_EXTENDED_ENTITY_DISCOVERY,
                        ),
                    ),
                    bool,
                ),
                (
                    vol.Optional(
                        CONF_DEBUG, default=cfg.get(CONF_DEBUG, DEFAULT_DEBUG)
                    ),
                    bool,
                ),
            ]
        )

    def _save_user_input_to_config(self, user_input=None) -> None:
        """Fold submitted form values into self.config."""
        if user_input is None:
            return
        for key in (
            CONF_EMAIL,
            CONF_URL,
            CONF_INCLUDE_DEVICES,
            CONF_EXCLUDE_DEVICES,
            CONF_QUEUE_DELAY,
            CONF_EXTENDED_ENTITY_DISCOVERY,
            CONF_DEBUG,
        ):
            if key in user_input:
                value = user_input[key]
                if key == CONF_URL:
                    value = "".join(str(value).split()).lower()
                self.config[key] = value
        if CONF_SCAN_INTERVAL in user_input:
            value = user_input[CONF_SCAN_INTERVAL]
            self.config[CONF_SCAN_INTERVAL] = (
                value.total_seconds() if hasattr(value, "total_seconds") else value
            )
        if CONF_PUBLIC_URL in user_input:
            public_url = user_input[CONF_PUBLIC_URL]
            if public_url and not public_url.endswith("/"):
                public_url = public_url + "/"
            self.config[CONF_PUBLIC_URL] = public_url

    @callback
    def async_remove(self) -> None:
        """Notification that the flow has been removed/aborted."""
        self._removed = True
        if not self._flow_completed:
            # Clean up uncommitted credential file and deregister unused credentials
            ref = self._credential_ref
            creds = self._pending_credentials
            self._pending_credentials = None
            self._credentials_validated = False
            self._enrollment = None
            if (ref or creds) and self.hass and not self.hass.is_stopping:
                self.hass.async_create_task(
                    self._async_cleanup_uncommitted_flow(ref, creds),
                    f"alexa_media_cleanup_flow_{self.flow_id}",
                    eager_start=True,
                )
        super().async_remove()

    async def _async_cleanup_uncommitted_flow(
        self, ref: Optional[str], creds: Optional[DeviceCredentials]
    ) -> None:
        """Clean up uncommitted credential file and attempt deregistration."""
        if ref:
            try:
                store = SecureCredentialStore(self.hass, ref)
                await store.async_remove()
            except Exception as err:
                _LOGGER.debug("Error cleaning up uncommitted store %s: %s", ref, err)

        if creds:
            try:
                async with asyncio.timeout(DEREGISTER_TIMEOUT):
                    async with aiohttp.ClientSession() as session:
                        manager = TokenManager(creds)
                        await manager.async_deregister(session)
            except Exception as err:
                _LOGGER.debug("Error deregistering unused flow credentials: %s", err)

    def _schedule_unused_registration_cleanup(self, creds: DeviceCredentials) -> None:
        if self.hass and not self.hass.is_stopping:
            self.hass.async_create_task(
                self._async_cleanup_uncommitted_flow(None, creds),
                f"alexa_media_cleanup_deregister_{self.flow_id}",
                eager_start=True,
            )

    @staticmethod
    @callback
    def async_get_options_flow(
        config_entry: config_entries.ConfigEntry,
    ) -> config_entries.OptionsFlow:
        """Get the options flow for this handler."""
        return OptionsFlowHandler(config_entry)


class OptionsFlowHandler(config_entries.OptionsFlow):
    """Handle an options flow for Alexa Media."""

    def __init__(self, config_entry: config_entries.ConfigEntry) -> None:
        """Initialize options flow."""
        self.config = OrderedDict()
        if AwesomeVersion(HAVERSION) < "2024.12":
            self.config_entry = config_entry

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """Manage the options."""
        self.options_schema = OrderedDict(
            [
                (
                    vol.Optional(
                        CONF_PUBLIC_URL,
                        default=self.config_entry.data.get(
                            CONF_PUBLIC_URL, DEFAULT_PUBLIC_URL
                        ),
                    ),
                    str,
                ),
                (
                    vol.Optional(
                        CONF_INCLUDE_DEVICES,
                        default=self.config_entry.data.get(CONF_INCLUDE_DEVICES, ""),
                    ),
                    str,
                ),
                (
                    vol.Optional(
                        CONF_EXCLUDE_DEVICES,
                        default=self.config_entry.data.get(CONF_EXCLUDE_DEVICES, ""),
                    ),
                    str,
                ),
                (
                    vol.Optional(
                        CONF_SCAN_INTERVAL,
                        default=self.config_entry.data.get(CONF_SCAN_INTERVAL, 120),
                    ),
                    int,
                ),
                (
                    vol.Optional(
                        CONF_QUEUE_DELAY,
                        default=self.config_entry.data.get(
                            CONF_QUEUE_DELAY, DEFAULT_QUEUE_DELAY
                        ),
                    ),
                    float,
                ),
                (
                    vol.Optional(
                        CONF_EXTENDED_ENTITY_DISCOVERY,
                        default=self.config_entry.data.get(
                            CONF_EXTENDED_ENTITY_DISCOVERY,
                            DEFAULT_EXTENDED_ENTITY_DISCOVERY,
                        ),
                    ),
                    bool,
                ),
                (
                    vol.Optional(
                        CONF_DEBUG,
                        default=self.config_entry.data.get(CONF_DEBUG, DEFAULT_DEBUG),
                    ),
                    bool,
                ),
            ]
        )

        if user_input is not None:
            # Preserve identity/credential-linkage fields
            data = dict(self.config_entry.data)
            for key in (
                CONF_URL,
                CONF_EMAIL,
                CONF_SECURE,
                CONF_CREDENTIAL_REF,
                CONF_RETIRED_CREDENTIAL_REFS,
                CONF_ACCOUNT_ID,
                CONF_ACCOUNT_BINDING,
                CONF_LEGACY_EMAILS,
                CONF_OAUTH,
            ):
                if key in self.config_entry.data:
                    data[key] = self.config_entry.data[key]

            # Update options fields in data
            for key in (
                CONF_PUBLIC_URL,
                CONF_INCLUDE_DEVICES,
                CONF_EXCLUDE_DEVICES,
                CONF_SCAN_INTERVAL,
                CONF_QUEUE_DELAY,
                CONF_EXTENDED_ENTITY_DISCOVERY,
                CONF_DEBUG,
            ):
                if key in user_input:
                    data[key] = user_input[key]

            if (
                CONF_PUBLIC_URL in data
                and data[CONF_PUBLIC_URL]
                and not data[CONF_PUBLIC_URL].endswith("/")
            ):
                data[CONF_PUBLIC_URL] = data[CONF_PUBLIC_URL] + "/"
            if CONF_INCLUDE_DEVICES in data and isinstance(data[CONF_INCLUDE_DEVICES], str):
                data[CONF_INCLUDE_DEVICES] = data[CONF_INCLUDE_DEVICES].strip()
            if CONF_EXCLUDE_DEVICES in data and isinstance(data[CONF_EXCLUDE_DEVICES], str):
                data[CONF_EXCLUDE_DEVICES] = data[CONF_EXCLUDE_DEVICES].strip()

            self.hass.config_entries.async_update_entry(
                self.config_entry, data=data, options=self.config_entry.options
            )
            return self.async_create_entry(title="", data={})

        return self.async_show_form(
            step_id="init",
            data_schema=vol.Schema(self.options_schema),
            description_placeholders={"message": ""},
        )
