"""
Alexa Config Flow.

SPDX-License-Identifier: Apache-2.0

Secure enrollment (RFC #3523): the user authenticates on Amazon's own login
page in their browser (paste-URL flow, no proxy) and pastes the resulting
redirect URL back. Only the minimized device credentials are persisted, and
they live in a dedicated protected store — never the password or a TOTP seed.

For more details about this platform, please refer to the documentation at
https://community.home-assistant.io/t/echo-devices-alexa-as-media-player-testers-needed/58639
"""

from collections import OrderedDict
import logging
from typing import Any
from uuid import uuid4

import aiohttp
from alexapy import (
    AuthTerminalError,
    AuthTransientError,
    EnrollmentError,
    EnrollmentFlow,
    obfuscate,
)
from homeassistant import config_entries
from homeassistant.const import CONF_EMAIL, CONF_SCAN_INTERVAL, CONF_URL
from homeassistant.core import callback
from homeassistant.data_entry_flow import FlowResult
import voluptuous as vol

from .const import (
    CONF_DEBUG,
    CONF_EXCLUDE_DEVICES,
    CONF_EXTENDED_ENTITY_DISCOVERY,
    CONF_INCLUDE_DEVICES,
    CONF_OAUTH,
    CONF_PASTE_URL,
    CONF_PUBLIC_URL,
    CONF_QUEUE_DELAY,
    CONF_SECURE,
    CONFIG_ENTRY_OPTION_KEYS,
    DEFAULT_DEBUG,
    DEFAULT_EXTENDED_ENTITY_DISCOVERY,
    DEFAULT_PUBLIC_URL,
    DEFAULT_QUEUE_DELAY,
    DEFAULT_SCAN_INTERVAL,
    DOMAIN,
)
from .helpers import config_entry_config, config_entry_option
from .secure_login import TokenManager
from .secure_store import SecureCredentialStore

_LOGGER = logging.getLogger(__name__)

CONFIG_VERSION = 2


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

    Enrollment is a two-step, credential-minimizing flow: collect the account
    label and region, then have the user log in on Amazon's own page and paste
    back the redirect URL. The password and any MFA are handled entirely by
    Amazon; nothing but the derived device credentials is ever stored.
    """

    VERSION = CONFIG_VERSION
    MINOR_VERSION = 1

    CONNECTION_CLASS = config_entries.CONN_CLASS_CLOUD_POLL

    def __init__(self):
        """Initialize the config flow."""
        self.config: OrderedDict = OrderedDict()
        self._enrollment: EnrollmentFlow | None = None

    async def async_step_user(self, user_input=None):
        """Step 1: collect the account label + region, then show the login URL.

        No password or TOTP seed is entered here or stored. See
        https://github.com/superbeetle1973/alexa-auth-redesign
        """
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
            async with aiohttp.ClientSession() as session:
                creds = await self._enrollment.async_register(session, code)
        except EnrollmentError as err:
            _LOGGER.debug("Device registration failed: %s", err)
            return self._paste_form("register_failed")
        # Account binding is mandatory: without a stable Amazon account id we
        # cannot enforce the reauth mismatch / duplicate guards.
        if not creds.customer_id:
            _LOGGER.debug("Registration returned no account id; rejecting")
            return self._paste_form("register_failed")
        # Validate the freshly minted credentials with the full runtime round
        # trip (access-token refresh + cookie mint) before persisting anything,
        # so a bad registration cannot overwrite a working store (reauth) or
        # create a dead entry.
        try:
            async with aiohttp.ClientSession() as session:
                manager = TokenManager(creds)
                await manager.async_refresh_access_token(session)
                await manager.async_exchange_cookies(session)
        except AuthTerminalError as err:
            _LOGGER.debug("New credentials rejected on validation: %s", err)
            return self._paste_form("register_failed")
        except AuthTransientError as err:
            _LOGGER.debug("Transient error validating new credentials: %s", err)
            return self._paste_form("try_again")
        return await self._finish_secure_enrollment(manager.credentials)

    async def _finish_secure_enrollment(self, creds) -> FlowResult:
        """Persist only the durable device credentials — no password/seed.

        Binds the config entry to the Amazon account id returned by the
        exchange so a reauth can never silently rebind to a different account.
        """
        existing_entry = self._reauth_entry()
        if existing_entry is not None:
            self.config = OrderedDict(
                {**config_entry_config(existing_entry), **self.config}
            )
        email = self.config[CONF_EMAIL]
        url = self.config[CONF_URL]

        await self.async_set_unique_id(creds.customer_id)
        if existing_entry:
            # A legacy (pre-secure) entry is keyed by "<email> - <region>", not
            # the Amazon account id. Binding it to the account id for the first
            # time is expected; only reject when an already-account-bound entry
            # is being reauthenticated against a different account.
            existing_uid = existing_entry.unique_id or ""
            if existing_uid.startswith("amzn1.account"):
                self._abort_if_unique_id_mismatch(reason="wrong_account")
            else:
                # Rebinding a legacy entry must not collide with a different
                # entry that already owns this account id.
                for other in self.hass.config_entries.async_entries(DOMAIN):
                    if (
                        other.entry_id != existing_entry.entry_id
                        and other.unique_id == creds.customer_id
                    ):
                        return self.async_abort(reason="already_configured")
        else:
            self._abort_if_unique_id_configured()
            for other in self.hass.config_entries.async_entries(DOMAIN):
                if (
                    not (other.unique_id or "").startswith("amzn1.account")
                    and other.data.get(CONF_EMAIL, "").casefold() == email.casefold()
                    and other.data.get(CONF_URL) == url
                ):
                    return self.async_abort(reason="already_configured")

        # The config entry never holds secrets; the minimized device credentials
        # go to the dedicated protected store.
        self.config[CONF_SECURE] = True
        self.config.pop(CONF_OAUTH, None)
        self.config.pop("reauth", None)
        self.config.setdefault(CONF_DEBUG, DEFAULT_DEBUG)
        self.config.setdefault(CONF_INCLUDE_DEVICES, "")
        self.config.setdefault(CONF_EXCLUDE_DEVICES, "")
        self.config.setdefault(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL)
        self.config.setdefault(CONF_QUEUE_DELAY, DEFAULT_QUEUE_DELAY)
        self.config.setdefault(CONF_PUBLIC_URL, DEFAULT_PUBLIC_URL)
        self.config.setdefault(
            CONF_EXTENDED_ENTITY_DISCOVERY, DEFAULT_EXTENDED_ENTITY_DISCOVERY
        )
        self._enrollment = None

        settings = {
            key: self.config.pop(key)
            for key in CONFIG_ENTRY_OPTION_KEYS
            if key in self.config
        }
        self.config.pop("password", None)
        self.config.pop("otp_secret", None)
        if existing_entry:
            store = SecureCredentialStore(self.hass, existing_entry.entry_id)
            await store.async_save(creds.as_dict(), pending_validation=False)
            self.hass.config_entries.async_update_entry(
                existing_entry,
                data={
                    key: value
                    for key, value in {**existing_entry.data, **self.config}.items()
                    if key
                    not in (
                        "password",
                        "otp_secret",
                        CONF_OAUTH,
                        *CONFIG_ENTRY_OPTION_KEYS,
                    )
                },
                options={
                    key: value
                    for key, value in {**existing_entry.options, **settings}.items()
                    if key not in ("password", "otp_secret", CONF_OAUTH)
                },
                unique_id=creds.customer_id,
            )
            await self.hass.config_entries.async_reload(existing_entry.entry_id)
            return self.async_abort(reason="reauth_successful")

        # Persist before HA assigns an entry ID; the nonsecret reference makes
        # the handoff survive a restart between flow completion and setup.
        enrollment_id = uuid4().hex
        store = SecureCredentialStore(self.hass, enrollment_id)
        await store.async_save(creds.as_dict(), pending_validation=False)
        self.config["enrollment_id"] = enrollment_id
        try:
            return self.async_create_entry(
                title=f"{email} - {url}", data=self.config, options=settings
            )
        except Exception:
            await store.async_remove()
            raise

    async def async_step_reauth(self, user_input=None):
        """Handle reauth: re-enroll interactively via the paste-URL flow.

        A dead refresh token cannot be recovered unattended — it requires a
        person to log in through Amazon again (the design's product contract),
        so route straight to the secure enrollment form.
        """
        self._save_user_input_to_config(user_input)
        entry = self._reauth_entry()
        if entry is not None:
            self._save_user_input_to_config(config_entry_config(entry))
        self.config["reauth"] = True
        self._enrollment = None
        _LOGGER.debug("Creating reauth form with %s", obfuscate(self.config))
        return await self.async_step_user()

    def _reauth_entry(self):
        """Return the entry being reauthenticated, if any."""
        if self.source != config_entries.SOURCE_REAUTH:
            return None
        return self._get_reauth_entry()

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

    def _user_schema(self) -> OrderedDict:
        cfg = self.config
        return OrderedDict(
            [
                (vol.Required(CONF_EMAIL, default=cfg.get(CONF_EMAIL, "")), str),
                (vol.Required(CONF_URL, default=cfg.get(CONF_URL, "amazon.com")), str),
                (
                    vol.Optional(
                        CONF_PUBLIC_URL,
                        default=cfg.get(CONF_PUBLIC_URL, DEFAULT_PUBLIC_URL),
                    ),
                    str,
                ),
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
                    # Strip whitespace introduced by mobile keyboards/paste
                    # (upstream #3524) and normalize case, so the domain matches
                    # secureauth's exact-match marketplace allowlist.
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

    @staticmethod
    @callback
    def async_get_options_flow(
        config_entry: config_entries.ConfigEntry,
    ) -> config_entries.OptionsFlow:
        """Get the options flow for this handler."""
        return OptionsFlowHandler(config_entry)


class OptionsFlowHandler(config_entries.OptionsFlow):
    """Handle a option flow for Alexa Media."""

    def __init__(self, config_entry: config_entries.ConfigEntry) -> None:
        """Initialize options flow."""
        self.config = OrderedDict()

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """Manage the options"""

        self.options_schema = OrderedDict(
            [
                (
                    vol.Optional(
                        CONF_PUBLIC_URL,
                        default=config_entry_option(
                            self.config_entry, CONF_PUBLIC_URL, DEFAULT_PUBLIC_URL
                        ),
                    ),
                    str,
                ),
                (
                    vol.Optional(
                        CONF_INCLUDE_DEVICES,
                        default=config_entry_option(
                            self.config_entry, CONF_INCLUDE_DEVICES, ""
                        ),
                    ),
                    str,
                ),
                (
                    vol.Optional(
                        CONF_EXCLUDE_DEVICES,
                        default=config_entry_option(
                            self.config_entry, CONF_EXCLUDE_DEVICES, ""
                        ),
                    ),
                    str,
                ),
                (
                    vol.Optional(
                        CONF_SCAN_INTERVAL,
                        default=config_entry_option(
                            self.config_entry, CONF_SCAN_INTERVAL, 120
                        ),
                    ),
                    int,
                ),
                (
                    vol.Optional(
                        CONF_QUEUE_DELAY,
                        default=config_entry_option(
                            self.config_entry, CONF_QUEUE_DELAY, DEFAULT_QUEUE_DELAY
                        ),
                    ),
                    float,
                ),
                (
                    vol.Optional(
                        CONF_EXTENDED_ENTITY_DISCOVERY,
                        default=config_entry_option(
                            self.config_entry,
                            CONF_EXTENDED_ENTITY_DISCOVERY,
                            DEFAULT_EXTENDED_ENTITY_DISCOVERY,
                        ),
                    ),
                    bool,
                ),
                (
                    vol.Optional(
                        CONF_DEBUG,
                        default=config_entry_option(
                            self.config_entry, CONF_DEBUG, DEFAULT_DEBUG
                        ),
                    ),
                    bool,
                ),
            ]
        )

        if user_input is not None:
            # Options belong in ConfigEntry.options. Credentials and the Amazon
            # region stay in ConfigEntry.data and are not touched here.
            if user_input.get(CONF_PUBLIC_URL) and not user_input[
                CONF_PUBLIC_URL
            ].endswith("/"):
                user_input[CONF_PUBLIC_URL] = f"{user_input[CONF_PUBLIC_URL]}/"
            if CONF_INCLUDE_DEVICES in user_input:
                user_input[CONF_INCLUDE_DEVICES] = user_input[
                    CONF_INCLUDE_DEVICES
                ].strip()
            if CONF_EXCLUDE_DEVICES in user_input:
                user_input[CONF_EXCLUDE_DEVICES] = user_input[
                    CONF_EXCLUDE_DEVICES
                ].strip()

            # The options-flow manager writes the returned data to
            # ConfigEntry.options once the flow finishes.
            return self.async_create_entry(title="", data=user_input)

        return self.async_show_form(
            step_id="init",
            data_schema=vol.Schema(self.options_schema),
            description_placeholders={"message": ""},
        )
