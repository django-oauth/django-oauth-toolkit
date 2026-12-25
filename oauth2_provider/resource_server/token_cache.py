"""Loading the access token behind a presented bearer, optionally through Django's cache.

:func:`load_access_token` is what every protected request goes through. With
``RESOURCE_SERVER_TOKEN_LOOKUP_CACHE_SECONDS`` set, the rows it reads (the token, its
application and its user) are kept in the default Django cache for that long, so
repeated requests with the same token do not query the database.

* Entries are keyed by the token's SHA-256 checksum, see :func:`_cache_key`, and hold
  neither the token nor the application's ``client_secret`` nor the user's ``password``.
  On an instance built from an entry those are deferred fields, read from the database
  if something asks for them.
* Only the lookup is cached. The caller still checks expiry, scopes, audience and
  ``Application.is_usable()`` on every request.
* Saving or deleting an access token drops its entry, see :func:`_invalidate`.

The receivers are connected by ``DOTConfig.ready()``, which imports this module.
"""

import hashlib
import logging
from collections.abc import Collection
from typing import Any

from django.core.cache import cache
from django.db import models, transaction
from django.db.models.fields.files import FieldFile
from django.db.models.signals import post_save, pre_delete, pre_save
from django.dispatch import receiver
from django.utils import timezone
from django.utils.crypto import salted_hmac

from oauth2_provider.models import AbstractAccessToken, get_access_token_model
from oauth2_provider.settings import oauth2_settings


log = logging.getLogger(__name__)

TOKEN_CACHE_PREFIX = "oauth2_provider:access_token:"

# Stored in place of an entry when a token changes. A request that read the row just before
# the change would otherwise put it back in the cache just after; entries are written with
# cache.add(), which does nothing while this marker is there. It only has to outlive such a
# request, and lookups of that token go to the database in the meantime.
BLOCKED = "blocked"
BLOCKED_SECONDS = 10

# Columns that are never written to the cache.
TOKEN_OMITTED_FIELDS = ("token",)
RELATED_OMITTED_FIELDS = {"application": ("client_secret",), "user": ("password",)}


def load_access_token(token: str) -> AbstractAccessToken | None:
    """The stored access token for the bearer *token*, or ``None``; its validity is not checked."""
    checksum = hashlib.sha256(token.encode("utf-8")).hexdigest()
    cache_seconds = _cache_seconds()
    if not cache_seconds:
        return _query_access_token(checksum)

    key = _cache_key(checksum)
    try:
        entry = cache.get(key)
        if entry is not None and entry != BLOCKED:
            return _from_entry(entry)
    except Exception:
        # The cache is only an optimization: without it, authenticate from the database.
        log.exception("Could not read an access token from the cache")
        return _query_access_token(checksum)

    access_token = _query_access_token(checksum)
    if access_token is not None and entry is None and not access_token.is_expired():
        remaining = (access_token.expires - timezone.now()).total_seconds()
        timeout = int(min(cache_seconds, remaining))
        # Backends disagree on what a timeout below one second means, so do not store then.
        if timeout >= 1:
            try:
                cache.add(key, _to_entry(access_token), timeout=timeout)
            except Exception:
                log.exception("Could not write an access token to the cache")
    return access_token


def _cache_seconds() -> int:
    """The configured lifetime of an entry; 0 when the cache is off."""
    return max(oauth2_settings.RESOURCE_SERVER_TOKEN_LOOKUP_CACHE_SECONDS or 0, 0)


def _cache_key(checksum: str) -> str:
    """The key of the entry for *checksum*, specific to this project through its ``SECRET_KEY``.

    An authorization server and a resource server receive the same tokens and may share a
    cache, but an entry refers to rows, such as the user, of one project's database only.
    """
    return TOKEN_CACHE_PREFIX + salted_hmac(TOKEN_CACHE_PREFIX, checksum, algorithm="sha256").hexdigest()


def _query_access_token(checksum: str) -> AbstractAccessToken | None:
    tokens = get_access_token_model().objects.select_related("application", "user")
    return tokens.filter(token_checksum=checksum).first()


def _to_entry(access_token: AbstractAccessToken) -> dict[str, Any]:
    entry = {"token": _dump(access_token, TOKEN_OMITTED_FIELDS)}
    for name, omitted in RELATED_OMITTED_FIELDS.items():
        related = getattr(access_token, name)
        if related is not None:
            entry[name] = _dump(related, omitted)
    return entry


def _from_entry(entry: dict[str, Any]) -> AbstractAccessToken:
    access_token = _load(get_access_token_model(), entry["token"])
    for name in RELATED_OMITTED_FIELDS:
        if name in entry:
            field = access_token._meta.get_field(name)
            field.set_cached_value(access_token, _load(field.remote_field.model, entry[name]))
    return access_token


def _dump(instance: models.Model, omitted: Collection[str]) -> tuple[str | None, dict[str, Any]]:
    """The database alias and loaded column values of *instance*, without the *omitted* columns."""
    values = {}
    for field in instance._meta.concrete_fields:
        if field.attname in instance.__dict__ and field.attname not in omitted:
            value = instance.__dict__[field.attname]
            # A FieldFile refers back to its instance, which would put the omitted columns
            # in the cache after all. The column value is the file's name.
            values[field.attname] = value.name if isinstance(value, FieldFile) else value
    return instance._state.db, values


def _load(model: type[models.Model], dumped: tuple[str | None, dict[str, Any]]) -> models.Model:
    """Rebuild an instance the way a queryset does; columns missing from *dumped* are deferred."""
    if not isinstance(dumped, tuple):
        # A serializer such as JSON returns lists, and also strings in place of dates.
        raise TypeError("The cache does not preserve Python types; use one that pickles its values")
    db, values = dumped
    names = [field.attname for field in model._meta.concrete_fields if field.attname in values]
    return model.from_db(db, names, [values[name] for name in names])


def _stored_checksum(model: type[models.Model], pk: Any, using: str) -> str | None:
    row = model._base_manager.using(using).filter(pk=pk)
    return row.values_list("token_checksum", flat=True).first()


def _invalidate(checksum: str | None, using: str) -> None:
    """Drop the entry for *checksum* now, and again once the current transaction commits.

    Until the commit, other connections still read the old row and may cache it again.
    """
    if not checksum:
        return
    key = _cache_key(checksum)

    def block() -> None:
        try:
            cache.set(key, BLOCKED, timeout=BLOCKED_SECONDS)
        except Exception:
            # The token is changed in the database whether or not the cache can be reached;
            # an entry that could not be dropped goes when its lifetime ends.
            log.exception("Could not drop an access token from the cache")

    block()
    if transaction.get_connection(using).in_atomic_block:
        transaction.on_commit(block, using=using)


@receiver(pre_save, sender=oauth2_settings.ACCESS_TOKEN_MODEL)
def drop_replaced_token(sender: type, instance: models.Model, using: str, **kwargs: Any) -> None:
    """Drop the entry under the checksum in the database, which this save may replace.

    Without refresh token rotation, a refresh writes the new token to the same row; the old
    token must stop working even though no row was deleted.
    """
    if _cache_seconds() and instance.pk is not None:
        _invalidate(_stored_checksum(sender, instance.pk, using), using)


@receiver(post_save, sender=oauth2_settings.ACCESS_TOKEN_MODEL)
def drop_saved_token(sender: type, instance: models.Model, created: bool, using: str, **kwargs: Any) -> None:
    """Drop the entry of a changed token. A new one has none, as unknown tokens are not cached."""
    if _cache_seconds() and not created:
        _invalidate(instance.token_checksum, using)


@receiver(pre_delete, sender=oauth2_settings.ACCESS_TOKEN_MODEL)
def drop_deleted_token(sender: type, instance: models.Model, using: str, **kwargs: Any) -> None:
    """Drop the entry of a token being deleted, whether directly, in bulk or by a cascade.

    Django sends this inside the transaction of the delete, so the entry is dropped again
    once that commits.
    """
    if _cache_seconds():
        # The checksum is not loaded when the queryset being deleted deferred it.
        checksum = instance.__dict__.get("token_checksum") or _stored_checksum(sender, instance.pk, using)
        _invalidate(checksum, using)
