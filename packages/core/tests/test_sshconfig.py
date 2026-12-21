# SPDX-License-Identifier: Apache-2.0
from hlidskjalf_core import sshconfig


def test_aliases(tmp_path):
    (tmp_path / "config.d").mkdir()
    (tmp_path / "config").write_text(
        "# Host kommentar\n"
        "Include config.d/*.conf\n"
        'Host web1 "web2"\n  HostName 10.0.0.1\n'
        "host=db1\n"
        "Host *.intern !x bastion\n"
        "Host *\n"
        "Match host foo\n"
        "  HostKeyAlias bar\n"
        "Host web1 # doppelt\n"
        "Include config\n"  # includes itself
    )
    (tmp_path / "config.d" / "a.conf").write_text("Host extern\n")
    assert sshconfig.aliases(tmp_path / "config") == ["extern", "web1", "web2", "db1", "bastion"]


def test_no_config(tmp_path):
    assert sshconfig.aliases(tmp_path / "missing") == []
