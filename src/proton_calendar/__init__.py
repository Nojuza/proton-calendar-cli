# Monkey-patch imghdr for Python 3.13+ (removed from stdlib, pgpy still imports it)
import sys
import types

if sys.version_info >= (3, 13):
    if "imghdr" not in sys.modules:
        _imghdr = types.ModuleType("imghdr")
        _imghdr.what = lambda *a, **kw: None
        sys.modules["imghdr"] = _imghdr
