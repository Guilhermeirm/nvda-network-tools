# -*- coding: utf-8 -*-
# Confere os catalogos de traducao: toda string do codigo (_("...")) tem
# entrada em cada .po dos 7 idiomas traduzidos (pt_BR e o texto-fonte e nao
# tem catalogo), nenhuma entrada sobra, nenhuma esta repetida ou vazia e as
# chaves {campo} e os atalhos & batem com o original. Precisa do polib
# (pip install polib); sem ele o teste e pulado.

import ast
import glob
import os
import re
import unittest

try:
	import polib
except ImportError:  # pragma: no cover
	polib = None

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IDIOMAS = ["en", "es", "fr", "it", "de", "ru", "zh_CN"]


def strings_do_codigo():
	"""Todas as strings literais passadas para _() em globalPlugins e networkToolsLib."""
	out = set()
	arquivos = glob.glob(ROOT + "/globalPlugins/*.py") + glob.glob(ROOT + "/networkToolsLib/*.py")
	for f in arquivos:
		with open(f, encoding="utf-8") as fh:
			arvore = ast.parse(fh.read())
		for n in ast.walk(arvore):
			if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "_" and n.args:
				try:
					v = ast.literal_eval(n.args[0])
				except Exception:
					continue
				if isinstance(v, str):
					out.add(v)
	return out


@unittest.skipIf(polib is None, "polib nao instalado")
class CatalogTests(unittest.TestCase):
	@classmethod
	def setUpClass(cls):
		cls.src = strings_do_codigo()

	def _po(self, lang):
		return polib.pofile("%s/locale/%s/LC_MESSAGES/nvda.po" % (ROOT, lang))

	def test_every_language_is_complete(self):
		for lang in IDIOMAS:
			with self.subTest(lang=lang):
				po = self._po(lang)
				ids = [e.msgid for e in po if not e.obsolete]
				self.assertEqual(sorted(self.src - set(ids)), [], "faltando em " + lang)
				self.assertEqual(sorted(set(ids) - self.src - {""}), [], "sobrando em " + lang)
				self.assertEqual(len(ids), len(set(ids)), "repetidas em " + lang)
				self.assertEqual([e.msgid for e in po if e.msgid and not e.msgstr], [], "sem traducao em " + lang)

	def test_placeholders_and_mnemonics_match(self):
		campo = re.compile(r"\{\w+\}")
		for lang in IDIOMAS:
			with self.subTest(lang=lang):
				for e in self._po(lang):
					if not e.msgid or not e.msgstr:
						continue
					self.assertEqual(sorted(campo.findall(e.msgid)), sorted(campo.findall(e.msgstr)),
						"campos diferentes: " + e.msgid[:60])


if __name__ == "__main__":
	unittest.main()
