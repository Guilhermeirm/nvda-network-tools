# -*- coding: utf-8 -*-
# Roda os scripts de tests/plugin, que simulam o NVDA (stubs de wx, gui, ui,
# config...) para exercitar o plugin de verdade: menus e despacho, Monitor
# (com o laco real), listas, firewall, DNS, configuracoes. Cada script e
# independente e roda em um processo proprio (o plugin guarda estado global).
# O Monitor leva cerca de 20 s. Rodar tudo:
#
#     python -m unittest discover -s tests -v

import os
import re
import subprocess
import sys
import unittest

AQUI = os.path.dirname(os.path.abspath(__file__))
PASTA = os.path.join(AQUI, "plugin")
FALHA_RX = re.compile(r"^\s*(\[FALHA\]|FALHA(?!S)\b)", re.M)


def _roda(nome, tempo=170):
	env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8")
	return subprocess.run([sys.executable, nome], cwd=PASTA, env=env, capture_output=True,
		text=True, encoding="utf-8", errors="replace", timeout=tempo)


class PluginScripts(unittest.TestCase):
	pass


def _cria(nome):
	def teste(self):
		r = _roda(nome)
		saida = (r.stdout or "") + (r.stderr or "")
		falhas = [l for l in saida.splitlines() if FALHA_RX.match(l)]
		self.assertEqual(r.returncode, 0, "saida do script:\n" + saida[-3000:])
		self.assertEqual(falhas, [], "\n".join(falhas))
	return teste


for _arq in sorted(os.listdir(PASTA)):
	if _arq.startswith("script_") and _arq.endswith(".py"):
		setattr(PluginScripts, "test_" + _arq[7:-3], _cria(_arq))


if __name__ == "__main__":
	unittest.main()
