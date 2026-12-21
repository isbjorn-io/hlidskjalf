# SPDX-License-Identifier: GPL-3.0-only
import os

# Tests must neither need a display nor open windows on the developer's desktop.
os.environ["QT_QPA_PLATFORM"] = "offscreen"
