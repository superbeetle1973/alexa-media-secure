"""Protected at-rest storage for minimized device credentials.

SPDX-License-Identifier: Apache-2.0

The auth redesign (RFC #3523) persists only the durable device credentials the
runtime derives everything else from: the device ``refresh_token``, ``mac_dms``,
the device ``serial``, and the bound Amazon account identifier. They live in a
dedicated ``Store(private=True, atomic_writes=True)`` file rather than the shared
config entry so they are excluded from casual config sharing and diagnostics.

This is file-permission hygiene, not host-compromise protection: ``.storage`` is
included in Home Assistant backups, and anyone who can read the filesystem can
read these credentials.
"""

from __future__ import annotations

import asyncio
from copy import deepcopy
from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any
from uuid import uuid4

from homeassistant.core import HomeAssistant
from homeassistant.helpers.storage import Store

from .const import DATA_SECURE_AUTH, DOMAIN

_LOGGER = logging.getLogger(__name__)

STORAGE_VERSION = 2
_STORAGE_KEY_TMPL = f"{DOMAIN}.secure_credentials.{{reference}}"

# Allowed reference pattern: letters, digits, underscores, dashes (e.g. hex UUID or entry_id)
_VALID_REF_RE = re.compile(r"^[a-zA-Z0-9_\-]+$")

# Keys of the minimized credential set persisted to the protected store.
CREDENTIAL_KEYS = ("refresh_token", "mac_dms", "serial", "customer_id", "domain")


class CredentialStorageError(Exception):
    """Raised when credential storage cannot be saved, verified, or loaded."""


def _get_store_lock(hass: HomeAssistant, reference: str) -> asyncio.Lock:
    """Get or create the shared asyncio.Lock for a specific credential reference."""
    auth_data = hass.data.setdefault(DATA_SECURE_AUTH, {})
    locks = auth_data.setdefault("locks", {})
    if reference not in locks:
        locks[reference] = asyncio.Lock()
    return locks[reference]


def _verify_file(path: Path, expected_envelope: dict[str, Any], expected_revision: str) -> None:
    """Verify physical file on disk matches expected envelope and revision.

    Runs in executor.
    """
    if not path.exists():
        raise CredentialStorageError(f"Credential file {path} does not exist after write")

    file_stat = os.lstat(path)
    if stat.S_ISLNK(file_stat.st_mode):
        raise CredentialStorageError(f"Credential file {path} is a symlink")
    if not stat.S_ISREG(file_stat.st_mode):
        raise CredentialStorageError(f"Credential file {path} is not a regular file")

    # On POSIX, inspect permissions and tighten if needed
    if sys.platform != "win32":
        mode = stat.S_IMODE(file_stat.st_mode)
        if mode != 0o600:
            try:
                os.chmod(path, 0o600)
                file_stat = os.stat(path)
                mode = stat.S_IMODE(file_stat.st_mode)
            except OSError as err:
                _LOGGER.debug("Could not chmod 0600 on credential file: %s", err)

        # Fatal error if file remains group-writable or other-writable
        if mode & 0o022 != 0:
            raise CredentialStorageError(
                f"Insecure permissions on credential file {path}: mode {oct(mode)} is writable by others"
            )

    try:
        with open(path, "r", encoding="utf-8") as f:
            actual = json.load(f)
    except Exception as err:
        raise CredentialStorageError(f"Failed to read/parse written credential file {path}: {err}") from err

    actual_data = actual.get("data", {})
    actual_rev = actual_data.get("revision")
    if actual_rev != expected_revision:
        raise CredentialStorageError(
            f"Credential file revision mismatch (expected {expected_revision}, got {actual_rev})"
        )

    # Verify required keys match
    expected_data = expected_envelope.get("data", {})
    for key in CREDENTIAL_KEYS:
        if actual_data.get(key) != expected_data.get(key):
            raise CredentialStorageError(f"Credential field {key} does not match expected value")


class SecureCredentialStore:
    """Wrapper around a private HA Store for one Amazon account credentials.

    Uses an opaque credential reference (e.g. UUID) so config entries do not store
    plaintext secrets.
    """

    def __init__(self, hass: HomeAssistant, reference: str) -> None:
        if not reference or not _VALID_REF_RE.match(reference):
            raise ValueError(f"Invalid credential reference: {reference!r}")
        self.hass = hass
        self.reference = reference
        self._store: Store = Store(
            hass,
            STORAGE_VERSION,
            _STORAGE_KEY_TMPL.format(reference=reference),
            private=True,
            atomic_writes=True,
        )
        self._data: dict[str, Any] | None = None

    async def async_load(self) -> dict[str, Any] | None:
        """Load the stored credential payload, or None if nothing is stored."""
        if self._data is not None:
            return self._data

        raw = await self._store.async_load()
        if raw is None:
            return None

        # raw is either v1 (dict without revision) or v2 (dict with revision/created_at)
        self._data = raw
        return self._data

    async def async_save(
        self,
        credentials: dict[str, Any],
        *,
        pending_validation: bool = False,
        owner_entry_id: str | None = None,
    ) -> None:
        """Persist the minimized credential set atomically and verify physical write."""
        if getattr(self.hass, "is_stopping", None) is True:
            raise CredentialStorageError("Home Assistant is stopping; credential write rejected")

        payload = {key: credentials.get(key) for key in CREDENTIAL_KEYS}
        payload["pending_validation"] = pending_validation
        payload["owner_entry_id"] = owner_entry_id
        payload["created_at"] = datetime.now(timezone.utc).isoformat()
        revision = uuid4().hex
        payload["revision"] = revision

        envelope = {
            "version": self._store.version,
            "minor_version": self._store.minor_version,
            "key": self._store.key,
            "data": payload,
        }

        lock = _get_store_lock(self.hass, self.reference)
        async with lock:
            try:
                await self._store.async_save(payload)
                store_path = Path(self._store.path) if isinstance(getattr(self._store, "path", None), (str, Path)) else None
                if store_path and hasattr(self.hass, "async_add_executor_job"):
                    res = self.hass.async_add_executor_job(
                        _verify_file, store_path, envelope, revision
                    )
                    if hasattr(res, "__await__"):
                        await res
            except CredentialStorageError:
                self._data = None
                raise
            except Exception as err:
                self._data = None
                raise CredentialStorageError(
                    f"Unexpected error saving/verifying credentials: {err}"
                ) from err

            self._data = deepcopy(payload)

    async def async_mark_validated(self, customer_id: str | None = None) -> None:
        """Clear the pending-validation flag and lock in customer_id after successful login."""
        data = await self.async_load()
        if not data or data.get("pending_validation") is False:
            return

        updated = dict(data)
        updated["pending_validation"] = False
        if customer_id:
            updated["customer_id"] = customer_id

        await self.async_save(
            updated,
            pending_validation=False,
            owner_entry_id=updated.get("owner_entry_id"),
        )

    async def async_remove(self) -> None:
        """Delete the protected store file with physical existence check."""
        lock = _get_store_lock(self.hass, self.reference)
        async with lock:
            try:
                await self._store.async_remove()
            except Exception as err:
                _LOGGER.warning("Error calling async_remove on store: %s", err)

            store_path = Path(self._store.path) if isinstance(getattr(self._store, "path", None), (str, Path)) else None

            def _unlink_if_exists(path: Path) -> None:
                if path and path.exists():
                    try:
                        path.unlink()
                    except OSError as e:
                        _LOGGER.warning("Could not unlink %s: %s", path, e)

            if store_path:
                if hasattr(self.hass, "async_add_executor_job"):
                    res = self.hass.async_add_executor_job(_unlink_if_exists, store_path)
                    if hasattr(res, "__await__"):
                        await res
                    else:
                        _unlink_if_exists(store_path)
                else:
                    _unlink_if_exists(store_path)

            self._data = None

    @property
    def key(self) -> str:
        """Storage key, exposed for diagnostics/tests."""
        return self._store.key
