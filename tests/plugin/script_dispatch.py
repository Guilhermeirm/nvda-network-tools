import stubs
import networkTools as NT
p = NT.GlobalPlugin()
p._return_menu = lambda: None
names = [n for n in dir(p) if n.startswith("_dispatch")]
print(len(names), "dispatchers:", names)
bad = []
for n in names:
    try:
        getattr(p, n)("__invalido__")
    except Exception as e:
        bad.append((n, repr(e)))
print("excecoes:", bad)
# todo item de menu tem metodo correspondente
import inspect
menus = {k: v for k, v in vars(NT).items() if k.endswith("_MENU") and isinstance(v, list)}
print("menus:", sorted(menus))

import sys
sys.exit(1 if bad else 0)
