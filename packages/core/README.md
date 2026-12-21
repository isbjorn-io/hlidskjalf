# hlidskjalf-core

Library behind Hlidskjalf: collection, CVE matching and assessment.

It must not import Qt or Ansible. Qt would tie it to a desktop, and Ansible is GPLv3, while this package is Apache 2.0. Ansible is only ever started as a separate program. `tests/test_boundaries.py` enforces this.
