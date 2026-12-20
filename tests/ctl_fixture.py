"""Provide the native controller command to temporary stack checkouts."""

import os
import subprocess
from pathlib import Path


def prepare_ctl(root, checkout):
    if os.environ.get("OREM_CTL_BIN") and Path(os.environ["OREM_CTL_BIN"]).is_file():
        return
    binary = checkout / ("oremctl.exe" if os.name == "nt" else "oremctl")
    subprocess.run(["go", "-C", str(root / "apps"), "build", "-o", str(binary), "./cmd/oremctl"], check=True)
    os.environ["OREM_CTL_BIN"] = binary.as_posix()
