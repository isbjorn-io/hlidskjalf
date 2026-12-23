# SPDX-License-Identifier: Apache-2.0
"""Errors meant for the user.

The template and its parameters stay separate, so that a user interface can
translate the template before filling it in.
"""

from hlidskjalf_core.text import Text


class HlidError(Exception):
    def __init__(self, template: str, **params: object) -> None:
        self.template = template
        self.params = params
        super().__init__(str(Text(template, **params)))


class GitLabError(HlidError):
    """GitLab could not be asked."""


class WorkspaceError(HlidError):
    """A workspace folder or one of its files cannot be used."""


class InventoryError(HlidError):
    """The inventory cannot be read or changed."""


class SecretsUnavailable(HlidError):
    """The desktop keyring is missing, locked or refused the request."""


class StorageError(HlidError):
    """The local database cannot be used."""


class CveError(HlidError):
    """Vulnerabilities cannot be determined."""


class ChangeError(HlidError):
    """An update cannot be planned."""


class CollectError(HlidError):
    """Servers cannot be queried at all."""


class ClusterError(HlidError):
    """A cluster cannot be queried. `kind` says why, for example "refused"."""

    def __init__(self, template: str, *, kind: str = "", **params: object) -> None:
        super().__init__(template, **params)
        self.kind = kind


class LlmError(HlidError):
    """The LLM cannot be asked, or did not answer."""
