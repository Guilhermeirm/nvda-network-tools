# -*- coding: utf-8 -*-
# Testes unitarios do Network Tools que rodam FORA do NVDA (so Python
# padrao, sem wx/gui): logica pura e parsers, com a saida dos comandos do
# Windows simulada. Rodar a partir da raiz do complemento:
#
#     python -m unittest discover -s tests -v
#
# Nao cobrem a interface (dialogos wx) nem chamadas reais ao Windows - isso
# continua sendo testado a mao numa maquina real (ver CLAUDE.md).

import os
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
	sys.path.insert(0, ROOT)

from networkToolsLib import netinfo as net  # noqa: E402
from networkToolsLib import firewall as fw  # noqa: E402
from networkToolsLib import sysutils as su  # noqa: E402
from networkToolsLib import pshell as psh  # noqa: E402


class GeoParseTests(unittest.TestCase):
	def test_url_is_https_without_key(self):
		self.assertTrue(net.GEO_URL.startswith("https://"))
		self.assertNotIn("key", net.GEO_URL.lower())

	def test_language_follows_nvda(self):
		f = net.geo_lang
		for entrada, esperado in [("pt_BR", "pt-BR"), ("pt", "pt-BR"), ("zh_CN", "zh-CN"), ("es", "es"),
				("es_ES", "es"), ("en", "en"), ("en_GB", "en"), ("fr", "fr"), ("de", "de"), ("ru", "ru"),
				("it", "en"), ("zh_TW", "en"), ("", "en"), (None, "en")]:
			self.assertEqual(f(entrada), esperado, entrada)
		self.assertIn("lang=pt-BR", net.GEO_URL.format(ip="8.8.8.8", lang=f("pt_BR")))

	def test_success(self):
		d = net.parse_geo('{"success": true, "ip": "8.8.8.8", "country": "Estados Unidos", "region": "Califórnia",'
			' "city": "Mountain View", "timezone": {"id": "America/Los_Angeles"},'
			' "connection": {"asn": 15169, "org": "Google LLC", "isp": "Google LLC"}}')
		self.assertTrue(d["ok"])
		self.assertEqual((d["ip"], d["country"], d["timezone"], d["asn"], d["org"], d["isp"]),
			("8.8.8.8", "Estados Unidos", "America/Los_Angeles", "AS15169", "Google LLC", "Google LLC"))

	def test_refused_ip(self):
		d = net.parse_geo('{"success": false, "message": "Reserved range"}')
		self.assertEqual(d, {"ok": False, "message": "Reserved range"})
		self.assertFalse(net.parse_geo('{"ip": "x"}')["ok"])

	def test_missing_fields_and_garbage(self):
		d = net.parse_geo('{"success": true, "ip": "1.1.1.1"}')
		self.assertTrue(d["ok"])
		self.assertIsNone(d["asn"]); self.assertIsNone(d["city"]); self.assertIsNone(d["timezone"])
		for lixo in ("", "<html>", "[]", "null", None):
			self.assertIsNone(net.parse_geo(lixo), repr(lixo))


class HostFromTextTests(unittest.TestCase):
	def test_extracts_host(self):
		f = net.host_from_text
		for entrada, esperado in [
				("https://www.gov.br/pt-br", "www.gov.br"),
				("http://user:pw@exemplo.com:8080/a?b=1#c", "exemplo.com"),
				("www.gov.br/pt-br", "www.gov.br"),
				("exemplo.com:443", "exemplo.com"),
				("  google.com  ", "google.com"),
				("8.8.8.8", "8.8.8.8"),
				("::1", "::1"),
				("2001:db8::1", "2001:db8::1"),
				("[2001:db8::1]:443", "2001:db8::1"),
				("https://[2001:db8::1]/x", "2001:db8::1"),
				("", "")]:
			self.assertEqual(f(entrada), esperado, entrada)


class IPv4Tests(unittest.TestCase):
	def test_is_ipv4_valid(self):
		for ip in ("0.0.0.0", "8.8.8.8", "192.168.1.1", "255.255.255.255", " 10.0.0.1 "):
			self.assertTrue(net.is_ipv4(ip), ip)

	def test_is_ipv4_invalid(self):
		for ip in ("", "1", "127.1", "1.2.3", "1.2.3.4.5", "256.1.1.1", "1.2.3.-4",
				"a.b.c.d", "8.8.8.08", "::1", None):
			self.assertFalse(net.is_ipv4(ip), repr(ip))

	def test_contiguous_masks(self):
		cases = {
			"255.255.255.0": 24, "255.255.0.0": 16, "255.0.0.0": 8,
			"255.255.255.252": 30, "255.255.254.0": 23, "255.255.252.0": 22,
			"0.0.0.0": 0, "255.255.255.255": 32,
		}
		for mask, prefix in cases.items():
			n = net.ipv4_network("192.168.4.77", mask)
			self.assertIsNotNone(n, mask)
			self.assertEqual(n.prefixlen, prefix, mask)

	def test_prefix_forms(self):
		self.assertEqual(net.ipv4_network("10.1.2.3", "/16").prefixlen, 16)
		self.assertEqual(net.ipv4_network("10.1.2.3", "16").prefixlen, 16)

	def test_non_contiguous_masks_rejected(self):
		for mask in ("255.0.255.0", "255.255.0.255", "0.255.255.255", "255.255.255.1", "128.0.0.128"):
			self.assertIsNone(net.ipv4_network("10.0.0.1", mask), mask)

	def test_invalid_values_rejected(self):
		self.assertIsNone(net.ipv4_network("999.1.1.1", "255.255.255.0"))
		self.assertIsNone(net.ipv4_network("10.0.0.1", "abc"))
		self.assertIsNone(net.ipv4_network("10.0.0.1", ""))
		self.assertIsNone(net.ipv4_network("10.0.0.1", None))

	def test_network_address(self):
		n = net.ipv4_network("192.168.1.77", "255.255.255.0")
		self.assertEqual(str(n), "192.168.1.0/24")

	def test_dns_list_validation(self):
		with tempfile.TemporaryDirectory() as d:
			p = os.path.join(d, "dns.txt")
			self.assertEqual(net.save_dns_list(p, "8.8.8.8\n1.1.1.1\n"), (True, None))
			self.assertEqual(net.load_dns_list(p), ["8.8.8.8", "1.1.1.1"])
			for ruim in ("1.2.3", "127.1", "300.1.1.1", "dns.google"):
				ok, msg = net.save_dns_list(p, ruim)
				self.assertFalse(ok, ruim)
				self.assertTrue(msg)
			ok, msg = net.save_dns_list(p, "8.8.8.8\n8.8.8.8")
			self.assertFalse(ok)
			# nada foi gravado pelas tentativas que falharam
			self.assertEqual(net.load_dns_list(p), ["8.8.8.8", "1.1.1.1"])

	def test_dns_list_ignores_invalid_lines_when_loading(self):
		with tempfile.TemporaryDirectory() as d:
			p = os.path.join(d, "dns.txt")
			with open(p, "w", encoding="utf-8") as f:
				f.write("8.8.8.8\n\nlixo\n1.2.3\n9.9.9.9\n")
			self.assertEqual(net.load_dns_list(p), ["8.8.8.8", "9.9.9.9"])


class LatencyStatsTests(unittest.TestCase):
	def test_basic(self):
		st = net.latency_stats([10, 20, 30, 40], 4)
		self.assertEqual(st["avg"], 25)
		self.assertEqual(st["min"], 10)
		self.assertEqual(st["max"], 40)
		self.assertEqual(st["loss"], 0)
		self.assertEqual(st["recv"], 4)
		self.assertEqual(st["jitter"], 10.0)
		self.assertAlmostEqual(st["std"], 12.9, places=1)

	def test_jitter_is_mean_abs_difference_of_consecutive(self):
		st = net.latency_stats([10, 12, 11, 40], 4)
		# |12-10|, |11-12|, |40-11| = 2, 1, 29 -> media 10.67
		self.assertEqual(st["jitter"], 10.7)

	def test_packet_loss(self):
		self.assertEqual(net.latency_stats([10, 10, 10], 4)["loss"], 25)
		self.assertEqual(net.latency_stats([10], 4)["loss"], 75)
		self.assertEqual(net.latency_stats([10, 10], 3)["loss"], 33)

	def test_no_replies(self):
		st = net.latency_stats([], 4)
		self.assertEqual(st["loss"], 100)
		self.assertEqual(st["recv"], 0)
		self.assertIsNone(st["avg"])
		self.assertEqual(st["status"], "unstable")

	def test_single_reply_has_zero_jitter_and_std(self):
		st = net.latency_stats([42], 1)
		self.assertEqual((st["jitter"], st["std"], st["avg"], st["min"], st["max"]), (0, 0.0, 42, 42, 42))

	def test_constant_latency(self):
		st = net.latency_stats([5, 5, 5, 5], 4)
		self.assertEqual((st["jitter"], st["std"]), (0.0, 0.0))

	def test_status_thresholds(self):
		self.assertEqual(net.latency_stats([10, 10, 10, 10], 4)["status"], "excellent")
		self.assertEqual(net.latency_stats([10, 35, 10, 35], 4)["status"], "stable")   # jitter 25
		self.assertEqual(net.latency_stats([10, 80, 10, 80], 4)["status"], "unstable")  # jitter 70
		# qualquer perda ja e instavel, mesmo com latencia perfeita
		self.assertEqual(net.latency_stats([10, 10, 10], 4)["status"], "unstable")

	def test_float_times_are_rounded(self):
		st = net.latency_stats([10.4, 10.6], 2)
		self.assertEqual(st["avg"], 10)
		self.assertEqual((st["min"], st["max"]), (10, 11))

	def test_ping_parse_uses_same_stats(self):
		saida = (
			"Pinging 8.8.8.8 with 32 bytes of data:\n"
			"Reply from 8.8.8.8: bytes=32 time=10ms TTL=117\n"
			"Reply from 8.8.8.8: bytes=32 time=20ms TTL=117\n"
			"Reply from 8.8.8.8: bytes=32 time=30ms TTL=117\n"
			"Request timed out.\n\n"
			"Ping statistics for 8.8.8.8:\n"
			"    Packets: Sent = 4, Received = 3, Lost = 1 (25% loss),\n")
		with mock.patch.object(net, "run", return_value=(True, saida)):
			r = net.ping_parse("8.8.8.8", count=4)
		self.assertEqual((r["avg"], r["min"], r["max"], r["loss"], r["recv"], r["sent"]), (20, 10, 30, 25, 3, 4))
		self.assertEqual(r["jitter"], 10.0)
		self.assertEqual(r["ttl"], 117)
		self.assertEqual(r["status"], "unstable")

	def test_ping_parse_portuguese_output(self):
		saida = (
			"Disparando 8.8.8.8 com 32 bytes de dados:\n"
			"Resposta de 8.8.8.8: bytes=32 tempo=12ms TTL=118\n"
			"Resposta de 8.8.8.8: bytes=32 tempo=14ms TTL=118\n\n"
			"Estatísticas do Ping para 8.8.8.8:\n"
			"    Pacotes: Enviados = 2, Recebidos = 2, Perdidos = 0 (0% de perda),\n")
		with mock.patch.object(net, "run", return_value=(True, saida)):
			r = net.ping_parse("8.8.8.8", count=2)
		self.assertEqual((r["avg"], r["loss"], r["sent"], r["recv"]), (13, 0, 2, 2))
		self.assertEqual(r["status"], "excellent")

	def test_ping_parse_all_lost(self):
		with mock.patch.object(net, "run", return_value=(True, "Request timed out.\n" * 4)):
			r = net.ping_parse("10.255.255.1", count=4)
		self.assertEqual((r["avg"], r["loss"], r["recv"]), (None, 100, 0))


class IPv6VerdictTests(unittest.TestCase):
	def test_working(self):
		self.assertEqual(net.ipv6_verdict(True, "2001:db8::1", "fe80::1", True), "working")

	def test_active_ipv6_but_no_internet(self):
		self.assertEqual(net.ipv6_verdict(False, "2001:db8::1", "fe80::1", True), "no_internet")
		self.assertEqual(net.ipv6_verdict(False, "2001:db8::1", "fe80::1", False), "no_internet")

	def test_protocol_disabled_on_adapter(self):
		self.assertEqual(net.ipv6_verdict(False, None, None, False), "disabled")
		self.assertEqual(net.ipv6_verdict(False, None, None, True), "disabled")

	def test_router_does_not_deliver_prefix(self):
		self.assertEqual(net.ipv6_verdict(False, None, "fe80::1", True), "router_no_ipv6")

	def test_provider_without_ipv6(self):
		self.assertEqual(net.ipv6_verdict(False, None, "fe80::1", False), "provider_no_ipv6")

	def test_unknown_adapter_is_not_called_disabled(self):
		self.assertEqual(net.ipv6_verdict(False, None, None, False, adaptador_conhecido=False), "provider_no_ipv6")
		self.assertEqual(net.ipv6_verdict(False, None, None, True, adaptador_conhecido=False), "router_no_ipv6")


ARP_EN = """
Interface: 192.168.1.50 --- 0x4
  Internet Address      Physical Address      Type
  192.168.1.1           aa-bb-cc-dd-ee-01     dynamic
  192.168.1.20          12-22-33-44-55-66     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
  239.255.255.250       01-00-5e-7f-ff-fa     static
"""

ARP_PT = """
Interface: 192.168.0.10 --- 0x5
  Endereço IP           Endereço Físico       Tipo
  192.168.0.1           00-1a-2b-3c-4d-5e     dinâmico
  192.168.0.77          de-ad-be-ef-00-01     estático
"""


class ArpTests(unittest.TestCase):
	def _table(self, saida, nativa=None):
		with mock.patch.object(net, "arp_table_native", return_value=nativa), \
				mock.patch.object(net, "run", return_value=(True, saida)):
			return net.arp_table()

	def test_english_output_filters_broadcast_and_multicast(self):
		t = self._table(ARP_EN)
		self.assertEqual(t, {"192.168.1.1": "aa:bb:cc:dd:ee:01", "192.168.1.20": "12:22:33:44:55:66"})

	def test_portuguese_output(self):
		t = self._table(ARP_PT)
		self.assertEqual(t["192.168.0.1"], "00:1a:2b:3c:4d:5e")
		self.assertEqual(t["192.168.0.77"], "de:ad:be:ef:00:01")

	def test_native_and_text_are_merged(self):
		t = self._table(ARP_EN, nativa={"192.168.1.99": "aa:aa:aa:aa:aa:99"})
		self.assertIn("192.168.1.99", t)
		self.assertIn("192.168.1.1", t)

	def test_native_value_wins_for_same_ip(self):
		t = self._table(ARP_EN, nativa={"192.168.1.1": "02:00:00:00:00:01"})
		self.assertEqual(t["192.168.1.1"], "02:00:00:00:00:01")

	def test_command_failure_falls_back_to_native(self):
		with mock.patch.object(net, "arp_table_native", return_value={"10.0.0.2": "02:aa:bb:cc:dd:ee"}), \
				mock.patch.object(net, "run", return_value=(False, "")):
			self.assertEqual(net.arp_table(), {"10.0.0.2": "02:aa:bb:cc:dd:ee"})


NETSTAT = """
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:80             0.0.0.0:0              LISTENING       4
  TCP    0.0.0.0:445            0.0.0.0:0              ESCUCHANDO      4
  TCP    [::]:80                [::]:0                 LISTENING       4
  TCP    127.0.0.1:5000         0.0.0.0:0              ECOUTE          1234
  TCP    192.168.1.50:50321     142.250.1.1:443        ESTABLISHED     999
  UDP    0.0.0.0:5353           *:*                                    1234
  UDP    [::]:5353              *:*                                    1234
  UDP    127.0.0.1:1900         *:*                                    777
"""


class ListeningPortsTests(unittest.TestCase):
	def test_listening_ports_any_language(self):
		with mock.patch.object(fw, "run", return_value=(True, NETSTAT)), \
				mock.patch.object(fw, "_mapa_pid_processo", return_value={4: "System", 1234: "app.exe"}):
			r = fw.list_listening_ports()
		chaves = [(i["protocolo"], i["porta"]) for i in r]
		# ESTABLISHED nao entra; IPv4+IPv6 do mesmo (proto, porta, pid) viram um so
		self.assertEqual(chaves, [("TCP", 80), ("TCP", 445), ("UDP", 1900), ("TCP", 5000), ("UDP", 5353)])
		por = {(i["protocolo"], i["porta"]): i for i in r}
		self.assertEqual(por[("TCP", 80)]["processo"], "System")
		self.assertEqual(por[("TCP", 5000)]["pid"], 1234)
		self.assertEqual(por[("UDP", 1900)]["processo"], "?")

	def test_empty_or_failed(self):
		with mock.patch.object(fw, "run", return_value=(False, "")):
			self.assertEqual(fw.list_listening_ports(), [])
		with mock.patch.object(fw, "run", return_value=(True, "   \n")):
			self.assertEqual(fw.list_listening_ports(), [])


RULES_EN = """
Rule Name:                            Web Server
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            In
Profiles:                             Domain,Private,Public
Grouping:                             
LocalIP:                              Any
RemoteIP:                             Any
Protocol:                             TCP
LocalPort:                            80,443
RemotePort:                           Any
Edge traversal:                       No
Action:                               Allow

Rule Name:                            Blocked Telnet
----------------------------------------------------------------------
Enabled:                              No
Direction:                            In
Profiles:                             Any
Grouping:                             
LocalIP:                              Any
RemoteIP:                             Any
Protocol:                             TCP
LocalPort:                            23
RemotePort:                           Any
Edge traversal:                       No
Action:                               Block

Rule Name:                            Core Networking - ICMP
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            In
Profiles:                             Any
Grouping:                             Core Networking
LocalIP:                              Any
RemoteIP:                             Any
Protocol:                             ICMPv4
Type                     Code
8                        Any
Edge traversal:                       No
Action:                               Allow
"""

RULES_PT = """
Nome da Regra:                        Servidor Web
----------------------------------------------------------------------
Habilitado:                           Sim
Direção:                              Entrada
Perfis:                               Domínio,Particular,Público
Agrupamento:                          
IP local:                             Qualquer
IP remoto:                            Qualquer
Protocolo:                            TCP
Porta local:                          8080
Porta remota:                         Qualquer
Passagem de borda:                    Não
Ação:                                 Permitir
"""


class FirewallRulesTests(unittest.TestCase):
	def _rules(self, saida):
		with mock.patch.object(fw, "run", return_value=(True, saida)):
			return fw.list_firewall_rules("in")

	def test_english_rules(self):
		r = self._rules(RULES_EN)
		self.assertEqual([x["nome"] for x in r], ["Web Server", "Blocked Telnet", "Core Networking - ICMP"])
		self.assertEqual([x["ativa"] for x in r], [True, False, True])
		self.assertEqual(r[0]["protocol"], "TCP")
		self.assertEqual(r[0]["localport"], "80,443")
		self.assertEqual(r[0]["action"], "Allow")
		self.assertEqual(r[1]["action"], "Block")

	def test_portuguese_rule(self):
		r = self._rules(RULES_PT)
		self.assertEqual(len(r), 1)
		self.assertEqual(r[0]["nome"], "Servidor Web")
		self.assertTrue(r[0]["ativa"])
		self.assertEqual(r[0]["localport"], "8080")
		self.assertEqual(r[0]["action"], "Permitir")

	def test_listed_rules_without_own_are_only_the_active_ones(self):
		with mock.patch.object(fw, "run", return_value=(True, RULES_EN)):
			self.assertEqual([x["nome"] for x in fw.list_listed_rules("in", set())], ["Web Server", "Core Networking - ICMP"])

	def test_listed_rules_keep_disabled_own_rules(self):
		with mock.patch.object(fw, "run", return_value=(True, RULES_EN)):
			r = fw.list_listed_rules("in", {fw._chave_regra("Blocked Telnet", "in")})
		self.assertEqual([x["nome"] for x in r], ["Web Server", "Blocked Telnet", "Core Networking - ICMP"])

	def test_failure_returns_empty(self):
		with mock.patch.object(fw, "run", return_value=(False, "")):
			self.assertEqual(fw.list_firewall_rules("in"), [])
		with mock.patch.object(fw, "run", return_value=(True, "")):
			self.assertEqual(fw.list_firewall_rules("out"), [])

	def test_port_matching(self):
		self.assertTrue(fw._porta_bate_localport("80,443", 443))
		self.assertTrue(fw._porta_bate_localport("1000-2000", 1500))
		self.assertFalse(fw._porta_bate_localport("1000-2000", 2001))
		self.assertFalse(fw._porta_bate_localport("23", 80))

	def test_find_matching_active_rule(self):
		with mock.patch.object(fw, "run", return_value=(True, RULES_EN)):
			achou = fw.find_matching_active_rule("TCP", 443, "in")
			nao = fw.find_matching_active_rule("TCP", 23, "in")   # existe, mas desativada/Block
		self.assertEqual((achou[0]["nome"], achou[1]), ("Web Server", True))
		self.assertEqual(nao, (None, False))

	def test_profiles_state_english_and_spanish(self):
		en = ("Domain Profile Settings: \n----------------------------------------------------------------------\n"
			"State                                 ON\n\n"
			"Private Profile Settings: \n----------------------------------------------------------------------\n"
			"State                                 OFF\n")
		es = ("Configuración del perfil de dominio:\n----------------------------------------------------------------------\n"
			"Estado                                ACTIVADO\n\n"
			"Configuración del perfil privado:\n----------------------------------------------------------------------\n"
			"Estado                                OFF\n")
		with mock.patch.object(fw, "run", return_value=(True, en)):
			r = fw.firewall_profiles_state()
		self.assertEqual([p["ligado"] for p in r], [True, False])
		with mock.patch.object(fw, "run", return_value=(True, "")):
			self.assertEqual(fw.firewall_profiles_state(), [])
		with mock.patch.object(fw, "run", return_value=(True, es)):
			r = fw.firewall_profiles_state()
		self.assertEqual(len(r), 2)
		self.assertFalse(r[1]["ligado"])

	def test_normalizar_portas(self):
		self.assertTrue(fw.normalizar_portas("80, 443"))


class FirewallServiceTests(unittest.TestCase):
	def _state(self, rc, out):
		with mock.patch.object(fw, "run_rc", return_value=(rc, out)):
			return fw.service_state()

	def test_running(self):
		out = "SERVICE_NAME: MpsSvc\n        TYPE               : 20  WIN32_SHARE_PROCESS\n        STATE              : 4  RUNNING\n"
		self.assertEqual(self._state(0, out), "running")

	def test_stopped_localized_labels(self):
		out = "NOME_DO_SERVIÇO: MpsSvc\n        TIPO               : 20  WIN32_SHARE_PROCESS\n        ESTADO             : 1  STOPPED\n"
		self.assertEqual(self._state(0, out), "stopped")

	def test_pending(self):
		self.assertEqual(self._state(0, "        STATE              : 2  START_PENDING\n"), "pending")

	def test_missing_and_denied_by_exit_code(self):
		self.assertEqual(self._state(1060, "qualquer texto"), "missing")
		self.assertEqual(self._state(5, "Acesso negado"), "denied")

	def test_unknown_is_none_never_assumed_stopped(self):
		self.assertIsNone(self._state(0, "texto inesperado"))
		self.assertIsNone(self._state(None, "Tempo esgotado."))


class HttpFailureTests(unittest.TestCase):
	def test_categories(self):
		c = net.classify_http_failure
		self.assertEqual(c("HTTPError: HTTP Error 407: Proxy Authentication Required"), "proxy")
		self.assertEqual(c("URLError: <urlopen error Tunnel connection failed: 403 Forbidden>"), "proxy")
		self.assertEqual(c("URLError: <urlopen error [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed>"), "ssl")
		self.assertEqual(c("SSLError: handshake failure"), "ssl")
		self.assertEqual(c("HTTPError: HTTP Error 403: Forbidden"), "blocked")
		self.assertEqual(c("ConnectionResetError: [WinError 10054] An existing connection was forcibly closed"), "blocked")
		self.assertEqual(c("URLError: <urlopen error [WinError 10061] No connection could be made>"), "blocked")
		self.assertEqual(c("URLError: <urlopen error [Errno 11001] getaddrinfo failed>"), "dns")
		self.assertEqual(c("TimeoutError: timed out"), "timeout")
		self.assertIsNone(c("ValueError: algo diferente"))
		self.assertIsNone(c(None))
		self.assertIsNone(c(""))

	def test_explanations(self):
		self.assertTrue(net.explain_http_failure("HTTP Error 407"))
		self.assertEqual(net.classify_http_failure(
			"URLError: <urlopen error [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: "
			"self-signed certificate in certificate chain (_ssl.c:1032)>"), "ssl")
		self.assertEqual(net.explain_http_failure("ValueError: x"), "")


class PowerShellFailureTests(unittest.TestCase):
	def setUp(self):
		psh._available_cache = None
		psh._unavailable_since = 0.0
		psh._failure_kind = None

	def tearDown(self):
		self.setUp()

	def test_missing(self):
		with mock.patch.object(psh.subprocess, "run", side_effect=FileNotFoundError):
			self.assertFalse(psh.powershell_available())
		self.assertEqual(psh.failure_kind(), "missing")

	def test_blocked_by_access_denied(self):
		with mock.patch.object(psh.subprocess, "run", side_effect=PermissionError):
			self.assertFalse(psh.powershell_available())
		self.assertEqual(psh.failure_kind(), "blocked")

	def test_blocked_by_execution_policy_marker(self):
		r = mock.Mock(returncode=1, stderr=b"FullyQualifiedErrorId : UnauthorizedAccess", stdout=b"")
		with mock.patch.object(psh.subprocess, "run", return_value=r):
			self.assertFalse(psh.powershell_available())
		self.assertEqual(psh.failure_kind(), "blocked")

	def test_timeout(self):
		with mock.patch.object(psh.subprocess, "run", side_effect=psh.subprocess.TimeoutExpired("powershell", 30)):
			self.assertFalse(psh.powershell_available())
		self.assertEqual(psh.failure_kind(), "timeout")

	def test_available_clears_failure(self):
		r = mock.Mock(returncode=0, stderr=b"", stdout=b"1")
		with mock.patch.object(psh.subprocess, "run", return_value=r):
			self.assertTrue(psh.powershell_available())
		self.assertIsNone(psh.failure_kind())


class ProgressTests(unittest.TestCase):
	def test_announces_by_bands_not_per_item(self):
		falas = []
		p = su.Progress(100, announce=falas.append, min_announce_interval=0)
		for _ in range(100):
			p.tick()
		self.assertEqual(falas, [25, 50, 75])   # 100% nao e anunciado aqui

	def test_skipped_bands_collapse_into_one_announcement(self):
		falas = []
		p = su.Progress(100, announce=falas.append, min_announce_interval=0)
		p.tick(60)
		self.assertEqual(falas, [60])
		p.tick(5)
		self.assertEqual(falas, [60])           # ainda dentro da faixa 50-75
		p.tick(10)
		self.assertEqual(falas, [60, 75])

	def test_min_interval_limits_speech(self):
		falas = []
		p = su.Progress(100, announce=falas.append, min_announce_interval=3600)
		for _ in range(100):
			p.tick()
		self.assertEqual(falas, [])

	def test_beeps_are_rate_limited(self):
		bips = []
		p = su.Progress(1000, beep=bips.append, min_beep_interval=3600)
		for _ in range(1000):
			p.tick()
		self.assertEqual(len(bips), 1)

	def test_cancel(self):
		p = su.Progress(10)
		self.assertFalse(p.cancelled)
		p.cancel()
		self.assertTrue(p.cancelled)
		self.assertTrue(p.cancel_event.is_set())

	def test_callback_errors_do_not_break_the_task(self):
		def ruim(_):
			raise RuntimeError("falha")
		p = su.Progress(4, announce=ruim, beep=ruim, pct_step=25, min_announce_interval=0, min_beep_interval=0)
		for _ in range(4):
			p.tick()
		self.assertEqual(p.done, 4)

	def test_periodic_beeps_stop_on_finish(self):
		bips = []
		p = su.Progress(0, beep=bips.append)
		p.start_beeps(interval=0.02)
		time.sleep(0.15)
		p.finish()
		n = len(bips)
		self.assertGreaterEqual(n, 2)
		time.sleep(0.1)
		self.assertLessEqual(len(bips) - n, 1)

	def test_tick_beeps_can_be_turned_off(self):
		bips = []
		p = su.Progress(100, beep=bips.append, min_beep_interval=0, tick_beeps=False)
		for _ in range(100):
			p.tick()
		self.assertEqual(bips, [])

	def test_byte_progress_announces_like_items(self):
		falas = []
		p = su.Progress(1000, announce=falas.append, min_announce_interval=0)
		for _ in range(10):
			p.tick(100)
		self.assertTrue(falas and falas[0] >= 25)

	def test_percent_with_zero_total(self):
		self.assertEqual(su.Progress(0).percent(), 0)

	def test_thread_safe_counting(self):
		p = su.Progress(4000)
		ts = [threading.Thread(target=lambda: [p.tick() for _ in range(1000)]) for _ in range(4)]
		[t.start() for t in ts]
		[t.join() for t in ts]
		self.assertEqual(p.done, 4000)


class SpeedtestCancelTests(unittest.TestCase):
	def test_cancel_before_upload_and_download(self):
		ev = threading.Event()
		ev.set()
		self.assertEqual(net._speedtest_upload_mbps(cancel=ev), (None, "cancelado"))

	def test_stage_callbacks_in_order(self):
		etapas = []
		ev = threading.Event()
		ev.set()
		with mock.patch.object(net, "speedtest_meta", return_value={"ip": None, "error": "x"}), \
				mock.patch.object(net, "_packet_loss_test", return_value={}):
			r = net.internet_speed_test(cancel=ev, on_stage=etapas.append)
		self.assertEqual(etapas, ["latency", "download", "upload"])
		self.assertTrue(r["cancelled"])


class SpeedtestProgressTests(unittest.TestCase):
	def test_download_and_upload_report_bytes(self):
		class FakeResp:
			def __init__(self, n): self.n = n
			def read(self, k=-1):
				if k is None or k < 0:
					return b""
				d = min(k, self.n); self.n -= d
				return b"x" * d
			def __enter__(self): return self
			def __exit__(self, *a): return False
		p = su.Progress(30000)
		with mock.patch.object(net.urllib.request, "urlopen", side_effect=lambda req, timeout=0: FakeResp(20000)):
			mbps, err = net._speedtest_download_mbps(num_bytes=20000, progress=p)
		self.assertIsNone(err)
		self.assertEqual(p.done, 20000)
		with mock.patch.object(net.urllib.request, "urlopen", side_effect=lambda req, timeout=0: FakeResp(0)):
			net._speedtest_upload_mbps(num_bytes=10000, progress=p)
		self.assertEqual(p.done, 30000)


class RegexLanguageTests(unittest.TestCase):
	def test_ping_summary_is_structural(self):
		from networkToolsLib import regexes as rx
		for linha in ("Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),",
				"Pacotes: Enviados = 4, Recebidos = 3, Perdidos = 1 (25% de perda),",
				"Paquets : envoyés = 4, reçus = 4, perdus = 0 (perte 0%),"):
			self.assertIsNotNone(rx.RX_PING_SUMMARY.search(linha), linha)

	def test_open_network_auth_detection(self):
		from networkToolsLib import regexes as rx
		for auth in ("Abierta", "Open", "Aberta", "Ouverte", "Offen", "Aperta", "Открытая", "开放"):
			self.assertIsNotNone(rx.RX_AUTH_ABERTA.search(auth), auth)
		for auth in ("WPA2-Personal", "WPA3-Personal", "WPA2-Enterprise", "?"):
			self.assertIsNone(rx.RX_AUTH_ABERTA.search(auth), auth)


class WindowStatsTests(unittest.TestCase):
	def test_window_filters_by_time(self):
		amostras = [(100, 500.0), (900, 10.0), (950, 30.0), (990, 20.0)]
		st = net.window_stats(amostras, 1000, 300)
		self.assertEqual(st["n"], 3)
		self.assertEqual(st["median"], 20.0)
		self.assertEqual(st["max"], 30.0)
		self.assertEqual(st["max_t"], 950)
		self.assertEqual(st["min_t"], 900)

	def test_zero_window_is_everything(self):
		amostras = [(1, 5.0), (2, 7.0)]
		self.assertEqual(net.window_stats(amostras, 1000, 0)["n"], 2)

	def test_empty_and_single(self):
		self.assertIsNone(net.window_stats([], 1000, 60))
		self.assertIsNone(net.window_stats([(1, 5.0)], 1000, 60))
		st = net.window_stats([(990, 5.0)], 1000, 60)
		self.assertEqual((st["n"], st["jitter"], st["std"], st["p95"]), (1, 0.0, 0.0, 5.0))

	def test_p95_nearest_rank(self):
		amostras = [(i, float(i)) for i in range(1, 101)]
		self.assertEqual(net.window_stats(amostras, 1000, 0)["p95"], 95.0)
		self.assertEqual(net.window_stats(amostras, 1000, 0)["jitter"], 1.0)


class MenuItemsTests(unittest.TestCase):
	def test_ids_are_unique_and_stable(self):
		from networkToolsLib import menuitems
		ids = [i for i, _label in menuitems.MAIN_MENU]
		self.assertEqual(len(ids), len(set(ids)))
		for esperado in ("ip_info", "ping", "monitor", "firewall", "static_ip", "wifi"):
			self.assertIn(esperado, ids)


if __name__ == "__main__":
	unittest.main()
