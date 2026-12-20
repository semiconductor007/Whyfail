"""Verify the distribution metadata and public CLI entry point after uv build."""

import tarfile
import zipfile
from email.parser import BytesParser
from importlib.metadata import version
from pathlib import Path

release = version("whyfail-dev")
root = Path("dist")
with zipfile.ZipFile(root / f"whyfail_dev-{release}-py3-none-any.whl") as wheel:
    folder = f"whyfail_dev-{release}.dist-info/"
    metadata = BytesParser().parsebytes(wheel.read(folder + "METADATA"))
    assert metadata["Name"] == "whyfail-dev" and metadata["Version"] == release
    assert metadata["Requires-Python"] == ">=3.10"
    assert "mcp" in metadata.get_all("Provides-Extra")
    assert (
        "whyfail = whyfail.cli:main" in wheel.read(folder + "entry_points.txt").decode()
    )
    assert "whyfail/core/snapshots.py" in wheel.namelist()
with tarfile.open(root / f"whyfail_dev-{release}.tar.gz") as archive:
    paths = archive.getnames()
    assert any(path.endswith("/skills/whyfail-triage/SKILL.md") for path in paths)
    assert not any(
        Path(path).name.startswith(("NEON_REVIEW", "WHYFAIL_")) for path in paths
    )
print("Verified", release)
