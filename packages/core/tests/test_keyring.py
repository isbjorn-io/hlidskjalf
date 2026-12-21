# SPDX-License-Identifier: Apache-2.0
"""Against a real keyring. Only on request, so it never touches the developer's own one.

Run through tests/with-keyring.sh, which starts a private D-Bus session.
"""

import os

import pytest
from hlidskjalf_core.errors import SecretsUnavailable
from hlidskjalf_core.secrets import SecretServiceStore

needs_keyring = pytest.mark.skipif(
    not os.environ.get("HLID_TEST_KEYRING"), reason="HLID_TEST_KEYRING is not set"
)


@needs_keyring
def test_round_trip():
    store = SecretServiceStore()
    assert store.names("ws1") == set()
    store.set("ws1", "sudo", "alt")
    store.set("ws1", "sudo", "pä$$ wort\n")
    store.set("ws1", "token", "t")
    store.set("ws2", "sudo", "anderes")
    assert store.names("ws1") == {"sudo", "token"}
    assert store.get("ws1", "sudo") == "pä$$ wort\n"
    assert store.get("ws1", "fehlt") is None
    store.delete("ws1", "sudo")
    store.delete("ws1", "fehlt")
    assert store.names("ws1") == {"token"}
    assert store.get("ws2", "sudo") == "anderes"


def test_no_keyring_is_a_clear_error(monkeypatch, tmp_path):
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", f"unix:path={tmp_path}/nothing")
    with pytest.raises(SecretsUnavailable):
        SecretServiceStore().names("ws1")
