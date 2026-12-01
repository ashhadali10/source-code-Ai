"""Print the requirements that only Windows needs (e.g. pywin32; sys_platform == "win32").

`pip download --platform win_amd64` run on Linux evaluates environment markers for Linux, so those
dependencies are silently skipped. This reads every downloaded wheel's METADATA and evaluates the
markers as Windows / CPython 3.12 would; the build downloads what is missing until nothing is.
usage: python win_extra_deps.py <wheel-dir>
"""
import sys
import zipfile
from pathlib import Path

from pip._vendor.packaging.markers import Marker
from pip._vendor.packaging.requirements import Requirement
from pip._vendor.packaging.utils import canonicalize_name

WINDOWS = {"sys_platform": "win32", "platform_system": "Windows", "os_name": "nt",
           "platform_machine": "AMD64", "python_version": "3.12", "python_full_version": "3.12.0",
           "implementation_name": "cpython", "platform_python_implementation": "CPython", "extra": ""}

wheel_dir = Path(sys.argv[1])
have = {canonicalize_name(w.name.split("-")[0]) for w in wheel_dir.glob("*.whl")}
missing = set()
for whl in wheel_dir.glob("*.whl"):
    with zipfile.ZipFile(whl) as zf:
        meta = next(n for n in zf.namelist() if n.endswith(".dist-info/METADATA"))
        for line in zf.read(meta).decode("utf-8", "replace").splitlines():
            if not line.startswith("Requires-Dist:"):
                continue
            req = Requirement(line.split(":", 1)[1].strip())
            if req.marker is not None and not req.marker.evaluate(WINDOWS):
                continue
            if canonicalize_name(req.name) not in have:
                missing.add(str(req.name) + str(req.specifier))
print("\n".join(sorted(missing)))
