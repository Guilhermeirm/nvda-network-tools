import sys
import stubs
import importlib
import networkTools
from networkToolsLib import settingsPanel as sp
d = sp.factory_defaults()
print(d)
assert d["commandLog"] is True and d["monitorAutoStart"] is False
assert d["speedtestDefaultSize"] == "medium" and d["monitorInterval"] == 10 and d["dnsTestOneSamples"] == 10
assert "selectedInterface" not in d
spec = sys.modules["config"].conf.spec["networkTools"]
assert set(d) == set(spec) - {"selectedInterface"}
print("OK")
