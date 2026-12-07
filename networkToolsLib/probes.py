# -*- coding: UTF-8 -*-
# Network Tools - sondas do Monitor de Conexao, em paralelo.
#
# Cada ciclo do Monitor precisa responder a perguntas INDEPENDENTES:
#   - o roteador responde? (ICMP)
#   - o servidor DNS configurado responde de verdade? (consulta validada)
#   - existe caminho ate a internet? (enderecos publicos conhecidos)
# Medir em sequencia somava os tempos limite (no pior caso ~6 s so de
# sondas, antes de qualquer aviso). Em paralelo o veredito sai no tempo da
# sonda MAIS LENTA - e no caso normal, tudo responde em milissegundos.
#
# O teste "tem internet?" NAO usa o DNS do adaptador (que em casa e o
# proprio roteador, e pode responder de cache com a internet fora): ele
# sonda enderecos publicos por ICMP e por TCP/443, e basta UM responder.
# Varios enderecos de operadores diferentes, para que o bloqueio de um
# deles (acontece em algumas redes e paises) nao vire um falso "sem
# internet".

import socket
import threading
import time

from . import netinfo as net
from . import regexes as rx
from . import sysutils as su

INET_ICMP_ALVOS = ("1.1.1.1", "8.8.8.8", "9.9.9.9")
# TCP: 443 e 80 (redes que so liberam web "classica"), de operadores
# diferentes, mais um alvo IPv6 (redes so IPv6/NAT64 nao alcancam os IPv4;
# em redes sem IPv6 essa sonda falha na hora e nao atrasa o veredito).
INET_TCP_ALVOS = (
	("1.1.1.1", 443), ("8.8.8.8", 443), ("9.9.9.9", 443),
	("1.1.1.1", 80), ("2606:4700:4700::1111", 443),
)

# Tempos limite (segundos) - o veredito de falha sai em, no maximo, o maior
# deles. Uma consulta DNS perdida e repetida uma vez antes de ser dada
# como "sem resposta".
GW_TIMEOUT_MS = 1000
DNS_TIMEOUT = 1.2
DNS_ATTEMPTS = 2
TCP_TIMEOUT = 2.0
PRAZO_TOTAL = 4.0


def _sonda_gateway(gateway, res):
	"""ICMP nativo no roteador; ping.exe so se a API nativa nao existir."""
	try:
		if su.icmp_available():
			rtt = su.icmp_ping_dedicated(gateway, timeout_ms=GW_TIMEOUT_MS)
			res["gw_ok"] = rtt is not None
			res["gw_ms"] = float(rtt) if rtt is not None else None
		else:
			rc, saida = su.run_rc(["ping", "-n", "1", "-w", str(GW_TIMEOUT_MS), gateway], timeout=3)
			res["gw_ok"] = (rc == 0)
			if res["gw_ok"]:
				m = rx.RX_PING_AVG.search(saida)
				res["gw_ms"] = float(m.group(1)) if m else None
	except Exception:
		su.log.debugWarning("Network Tools: gateway probe failed", exc_info=True)
		res["gw_ok"] = False


def _sonda_dns(alvo, res):
	try:
		res["dns"] = net.dns_query(alvo, "example.com", timeout=DNS_TIMEOUT, attempts=DNS_ATTEMPTS)
	except Exception:
		su.log.debugWarning("Network Tools: DNS probe failed", exc_info=True)
		res["dns"] = {"ok": False, "rtt_ms": None, "rcode": None, "answers": 0, "reason": "timeout"}


def run_probes(target, gateway, internet=True):
	"""Roda as sondas em paralelo e devolve:

	  gw_ok / gw_ms     roteador respondeu ao ICMP (None se nao ha roteador)
	  dns               dict de net.dns_query() para o servidor `target`
	  inet_ok / inet_ms algum endereco publico respondeu (True/False; None
	                    se `internet` for False)

	A espera pelo DNS e pelo roteador e completa; a da internet termina
	assim que a PRIMEIRA sonda externa responde."""
	res = {"gw_ok": None, "gw_ms": None, "dns": None, "inet_ok": None, "inet_ms": None}
	# Valores iniciais quando a sonda EXISTE: se a thread nao terminar
	# dentro do prazo, o resultado e "falhou", nunca None - None quer dizer
	# "nao ha roteador/servidor para testar" e e outra situacao.
	if gateway:
		res["gw_ok"] = False
	if target:
		res["dns"] = {"ok": False, "rtt_ms": None, "rcode": None, "answers": 0, "reason": "timeout"}
	essenciais = []  # roteador e DNS: o ciclo espera pelas duas
	externas = []    # internet: o ciclo para de esperar na primeira que responder

	if gateway:
		essenciais.append(threading.Thread(target=_sonda_gateway, args=(gateway, res), daemon=True))
	if target:
		essenciais.append(threading.Thread(target=_sonda_dns, args=(target, res), daemon=True))

	decidido = threading.Event()  # alguem respondeu, ou todas as externas terminaram
	trava = threading.Lock()
	restantes = [0]

	def terminou_uma():
		with trava:
			restantes[0] -= 1
			if restantes[0] <= 0:
				decidido.set()

	def achou(ms):
		with trava:
			if res["inet_ok"] is not True:
				res["inet_ok"] = True
				res["inet_ms"] = float(ms) if ms is not None else None
		decidido.set()

	def sonda_icmp(ip):
		try:
			rtt = su.icmp_ping_dedicated(ip, timeout_ms=GW_TIMEOUT_MS)
			if rtt is not None:
				achou(rtt)
		except Exception:
			su.log.debugWarning("Network Tools: internet ICMP probe failed", exc_info=True)
		finally:
			terminou_uma()

	def sonda_tcp(ip, porta):
		try:
			inicio = time.perf_counter()
			with socket.create_connection((ip, porta), timeout=TCP_TIMEOUT):
				achou((time.perf_counter() - inicio) * 1000)
		except OSError:
			pass
		except Exception:
			su.log.debugWarning("Network Tools: internet TCP probe failed", exc_info=True)
		finally:
			terminou_uma()

	if internet:
		if su.icmp_available():
			externas += [threading.Thread(target=sonda_icmp, args=(ip,), daemon=True) for ip in INET_ICMP_ALVOS]
		externas += [threading.Thread(target=sonda_tcp, args=(ip, p), daemon=True) for ip, p in INET_TCP_ALVOS]
		restantes[0] = len(externas)
		res["inet_ok"] = False  # vira True assim que alguma responder

	for t in essenciais + externas:
		t.start()

	limite = time.monotonic() + PRAZO_TOTAL
	for t in essenciais:
		t.join(timeout=max(0.0, limite - time.monotonic()))
	if internet:
		decidido.wait(timeout=max(0.0, limite - time.monotonic()))
	with trava:
		return dict(res)
