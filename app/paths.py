"""APP is the installed program (read only). DATA and REPORTS belong to the person and survive upgrades and removal."""
import ctypes, os, sys, uuid
from pathlib import Path

APP = Path(__file__).resolve().parent
WINDOWS = sys.platform == "win32"

def documents():
    if not WINDOWS:
        return Path.home() / "Documents"
    # ask Windows, because Documents is often redirected to OneDrive
    guid = (ctypes.c_byte * 16).from_buffer_copy(uuid.UUID("FDD39AD0-238F-46AF-ADB4-6C85480369C7").bytes_le)
    out = ctypes.c_wchar_p()
    if ctypes.windll.shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(out)):
        return Path.home() / "Documents"
    path = Path(out.value)
    ctypes.windll.ole32.CoTaskMemFree(out)
    return path

DATA = Path(os.environ.get("FAHS_DATA") or Path(os.environ.get("LOCALAPPDATA") or Path.home() / ".local/share") / "FareeqFahs")
REPORTS = Path(os.environ.get("FAHS_REPORTS") or documents() / "تقارير فريق الفحص")
DATA.mkdir(parents=True, exist_ok=True)
