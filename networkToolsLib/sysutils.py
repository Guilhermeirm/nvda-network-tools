# -*- coding: utf-8 -*-
# Utilitarios de baixo nivel: execucao de comandos do sistema, chamadas
# HTTP, disparo de threads em segundo plano e pequenas funcoes de
# formatacao. Nao depende de wx/gui/ui do NVDA - so biblioteca padrao -
# entao pode ser testado isoladamente sem o NVDA rodando.

import os
import collections
import threading
import time
import subprocess
import ctypes
import ctypes.wintypes
import socket
import struct
import urllib.request

# Log do NVDA (logHandler) - e o que o usuario/desenvolvedor le no
# "Ver log" do NVDA ao investigar um problema no campo. Fora do NVDA
# (testes isolados) cai para o modulo logging padrao, com a mesma
# interface minima usada aqui (debug/debugWarning/info/warning/error).
try:
	from logHandler import log
except Exception:
	import logging as _logging

	class _LogReserva:
		def __init__(self):
			self._l = _logging.getLogger("networkTools")

		def debug(self, *a, **k):
			self._l.debug(*a, **k)

		def debugWarning(self, *a, **k):
			self._l.debug(*a, **k)

		def info(self, *a, **k):
			self._l.info(*a, **k)

		def warning(self, *a, **k):
			self._l.warning(*a, **k)

		def error(self, *a, **k):
			self._l.error(*a, **k)

	log = _LogReserva()

# A documentacao oficial da NVDA e explicita: initTranslation() deve ser
# chamado "no topo de CADA modulo Python" do addon, nao uma vez so no
# arquivo principal (globalPlugins/networkTools.py) - cada modulo
# precisa da propria chamada pra ter _() de verdade. Uma tentativa
# anterior de resolver isso capturando uma copia do builtin (_ = _) se
# provou incorreta na pratica (confirmado ao vivo pelo usuario, num
# problema parecido no painel de Configuracoes) - initTranslation() e o
# jeito certo e documentado.
try:
	import addonHandler
	addonHandler.initTranslation()
except Exception:
	# Cobre teste isolado deste modulo fora da NVDA - addonHandler nao
	# existe ou nao acha o addon a partir daqui.
	def _(texto):
		return texto


def is_admin():
	try:
		return bool(ctypes.windll.shell32.IsUserAnAdmin())
	except Exception:
		return False


class _Overlapped(ctypes.Structure):
	_fields_ = [
		("Internal", ctypes.c_size_t),
		("InternalHigh", ctypes.c_size_t),
		("Offset", ctypes.c_ulong),
		("OffsetHigh", ctypes.c_ulong),
		("hEvent", ctypes.c_void_p),
	]


_ERROR_IO_PENDING = 997
_WAIT_OBJECT_0 = 0
_WAIT_TIMEOUT = 0x102

_net_libs = None


def _libs_notificacao():
	"""kernel32/iphlpapi PROPRIOS deste modulo (ctypes.WinDLL cria objetos
	novos): definir argtypes/restype em ctypes.windll.kernel32 mexeria nas
	funcoes compartilhadas com o NVDA e com outros complementos."""
	global _net_libs
	if _net_libs is None:
		k32 = ctypes.WinDLL("kernel32")
		k32.CreateEventW.restype = ctypes.c_void_p
		k32.CreateEventW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_wchar_p]
		k32.WaitForSingleObject.restype = ctypes.c_ulong
		k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
		k32.CloseHandle.argtypes = [ctypes.c_void_p]
		iph = ctypes.WinDLL("iphlpapi")
		iph.NotifyAddrChange.restype = ctypes.c_ulong
		iph.NotifyAddrChange.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
		iph.CancelIPChangeNotify.restype = ctypes.c_int
		iph.CancelIPChangeNotify.argtypes = [ctypes.c_void_p]
		_net_libs = (k32, iph)
	return _net_libs


def wait_for_network_change(should_stop=None, poll_ms=1000):
	"""Espera o Windows reportar uma mudanca de endereco de rede (adaptador
	conectado/desconectado, IP mudou, trocou de rede Wi-Fi etc.) - via
	NotifyAddrChange() da iphlpapi.dll, a MESMA API que o proprio Windows
	usa internamente pra isso (chamada nativa direta, sem PowerShell/.NET
	e sem sondagem em loop).

	should_stop (opcional): callable sem argumentos. Com ele, a espera e
	feita de forma ASSINCRONA (evento + WaitForSingleObject em fatias de
	poll_ms) e, quando should_stop() vira True, a notificacao pendente e
	cancelada (CancelIPChangeNotify) e a funcao retorna False - assim a
	thread vigia termina logo depois que o Monitor e desligado, em vez de
	ficar bloqueada ate a proxima mudanca de rede e acumular threads a
	cada liga/desliga. Sem should_stop, bloqueia como antes.

	Devolve True quando uma mudanca de rede foi detectada; False se a
	chamada falhar ou should_stop() pedir para parar (quem chama deve
	tratar False como "essa forma de deteccao nao esta disponivel/foi
	encerrada" e usar so a sondagem periodica de reserva)."""
	if should_stop is None:
		try:
			ret = ctypes.windll.iphlpapi.NotifyAddrChange(None, None)
			if ret != 0:
				log.debugWarning("Network Tools: NotifyAddrChange returned %s", ret)
			return ret == 0
		except Exception:
			log.debugWarning("Network Tools: NotifyAddrChange failed", exc_info=True)
			return False
	evento = None
	k32 = None
	try:
		k32, iph = _libs_notificacao()
		evento = k32.CreateEventW(None, 1, 0, None)
		if not evento:
			return False
		ov = _Overlapped()
		ov.hEvent = evento
		handle = ctypes.c_void_p()
		ret = iph.NotifyAddrChange(ctypes.byref(handle), ctypes.byref(ov))
		if ret not in (0, _ERROR_IO_PENDING):
			log.debugWarning("Network Tools: NotifyAddrChange returned %s", ret)
			return False
		while True:
			w = k32.WaitForSingleObject(evento, poll_ms)
			if w == _WAIT_OBJECT_0:
				return True
			if w != _WAIT_TIMEOUT:
				return False
			if should_stop():
				iph.CancelIPChangeNotify(ctypes.byref(ov))
				return False
	except Exception:
		log.debugWarning("Network Tools: NotifyAddrChange failed", exc_info=True)
		return False
	finally:
		if evento and k32 is not None:
			try:
				k32.CloseHandle(evento)
			except Exception:
				pass


# --- Ping ICMP nativo (sem spawnar processo) ---
#
# ping.exe ja e rapido de abrir (nativo do Windows, nao precisa de
# runtime nenhum) - mas AINDA ASSIM tem o custo de CreateProcess a cada
# chamada, que pesa quando o Monitor de Conexao chama isso a cada poucos
# segundos, indefinidamente. IcmpSendEcho (iphlpapi.dll) faz o mesmo
# ping ICMP como uma chamada de FUNCAO dentro do proprio processo do
# NVDA - sem processo novo nenhum, ordens de magnitude mais rapido que
# CreateProcess. PowerShell NAO resolveria isso: o custo de inicializar
# o runtime .NET a cada chamada (5-10s, ver get_ip_config() acima) e
# muito maior que o de abrir o ping.exe nativo que estamos tentando
# evitar - trocaria um problema pequeno por um bem maior.
#
# So funciona com IPv4 (socket.inet_aton so aceita esse formato) - o
# gateway de uma rede domestica/corporativa e praticamente sempre IPv4,
# entao isso cobre o caso de uso real do Monitor sem complicar com IPv6.

class _IpOptionInformation(ctypes.Structure):
	_fields_ = [
		("Ttl", ctypes.c_ubyte),
		("Tos", ctypes.c_ubyte),
		("Flags", ctypes.c_ubyte),
		("OptionsSize", ctypes.c_ubyte),
		("OptionsData", ctypes.c_void_p),
	]


class _IcmpEchoReply(ctypes.Structure):
	_fields_ = [
		("Address", ctypes.c_ulong),
		("Status", ctypes.c_ulong),
		("RoundTripTime", ctypes.c_ulong),
		("DataSize", ctypes.c_ushort),
		("Reserved", ctypes.c_ushort),
		("Data", ctypes.c_void_p),
		("Options", _IpOptionInformation),
	]


_icmp_handle = None
_icmp_unavailable = False

# CRITICO: sem declarar restype/argtypes explicitos, o ctypes assume por
# padrao que toda funcao devolve um inteiro de 32 bits (c_int) - mas
# IcmpCreateFile devolve um HANDLE, que e do tamanho de um PONTEIRO
# (64 bits num processo 64-bit, e o NVDA moderno roda como 64-bit). Sem
# essa declaracao, o valor do handle sai TRUNCADO/CORROMPIDO na volta da
# chamada, e todo IcmpSendEcho subsequente falha silenciosamente (handle
# invalido) - sem erro nenhum visivel, so "sem resposta" o tempo todo,
# mesmo pingando um roteador que esta obviamente de pe. Erro classico de
# ctypes em Windows 64-bit, facil de nao perceber porque nao da excecao
# nenhuma, so devolve dado errado.
#
# Isolado num try/except a parte (nao dentro de icmp_available()) porque
# isto roda na IMPORTACAO do modulo - em qualquer sistema que nao seja
# Windows, ctypes.windll nem existe (AttributeError na hora), e o modulo
# inteiro deixaria de importar. icmp_available()/icmp_ping() abaixo so
# usam essas funcoes se elas existirem de verdade.
try:
	_IcmpCreateFile = ctypes.windll.iphlpapi.IcmpCreateFile
	_IcmpCreateFile.restype = ctypes.wintypes.HANDLE
	_IcmpCreateFile.argtypes = []

	_IcmpSendEcho = ctypes.windll.iphlpapi.IcmpSendEcho
	_IcmpSendEcho.restype = ctypes.wintypes.DWORD
	_IcmpSendEcho.argtypes = [
		ctypes.wintypes.HANDLE,   # IcmpHandle
		ctypes.wintypes.ULONG,    # DestinationAddress (IPAddr)
		ctypes.c_void_p,          # RequestData
		ctypes.wintypes.WORD,     # RequestSize
		ctypes.c_void_p,          # RequestOptions
		ctypes.c_void_p,          # ReplyBuffer
		ctypes.wintypes.DWORD,    # ReplySize
		ctypes.wintypes.DWORD,    # Timeout
	]

	_IcmpCloseHandle = ctypes.windll.iphlpapi.IcmpCloseHandle
	_IcmpCloseHandle.restype = ctypes.wintypes.BOOL
	_IcmpCloseHandle.argtypes = [ctypes.wintypes.HANDLE]
except (AttributeError, OSError):
	_IcmpCreateFile = None
	_IcmpSendEcho = None
	_IcmpCloseHandle = None


def icmp_available():
	"""True se a API ICMP nativa (IcmpCreateFile/IcmpSendEcho) esta
	disponivel neste processo. Tenta criar o handle na primeira chamada
	e guarda o resultado (sucesso ou falha) para as chamadas seguintes -
	assim quem chama pode decidir ANTES se vai usar icmp_ping() ou cair
	direto pro ping.exe de sempre, sem precisar tentar e falhar toda
	vez."""
	global _icmp_handle, _icmp_unavailable
	if _icmp_unavailable:
		return False
	if _icmp_handle is not None:
		return True
	if _IcmpCreateFile is None:
		_icmp_unavailable = True
		return False
	try:
		handle = _IcmpCreateFile()
		# INVALID_HANDLE_VALUE e -1 reinterpretado como HANDLE (todos os
		# bits em 1) - com restype correto, o ctypes ja devolve isso como
		# um ponteiro nulo/invalido reconhecivel, entao basta checar
		# "nao e verdadeiro" (0/None) em vez de comparar magic numbers de
		# 32 bits que nao fariam sentido pra um HANDLE de 64 bits.
		if not handle:
			_icmp_unavailable = True
			return False
		_icmp_handle = handle
		return True
	except Exception:
		_icmp_unavailable = True
		return False


def _echo(handle, host, timeout_ms):
	"""Um IcmpSendEcho num handle ja criado. Devolve a latencia (int, ms)
	ou None se nao respondeu. Pode levantar excecao (quem chama trata)."""
	dest = struct.unpack("<L", socket.inet_aton(host))[0]
	request_data = b"NetworkToolsPing"
	reply_size = ctypes.sizeof(_IcmpEchoReply) + len(request_data) + 8
	reply_buffer = ctypes.create_string_buffer(reply_size)
	ret = _IcmpSendEcho(
		handle, dest, request_data, len(request_data),
		None, reply_buffer, reply_size, timeout_ms)
	if ret == 0:
		return None
	reply = _IcmpEchoReply.from_buffer(reply_buffer)
	if reply.Status != 0:  # IP_SUCCESS == 0
		return None
	return int(reply.RoundTripTime)


def icmp_ping(host, timeout_ms=1000):
	"""Ping ICMP unico contra um host IPv4, via IcmpSendEcho - sem
	spawnar processo nenhum (ver comentario do modulo acima). Reaproveita
	um unico handle ICMP entre chamadas (criado por icmp_available() na
	primeira vez, nunca fechado explicitamente - o Windows libera sozinho
	quando o processo do NVDA termina).

	Devolve a latencia em ms (int) se respondeu dentro do timeout, ou
	None se falhou por qualquer motivo (API indisponivel, host invalido/
	nao-IPv4, sem resposta, etc.) - quem chama trata None uniformemente
	como "sem resposta", sem precisar saber o motivo exato."""
	if not icmp_available():
		return None
	try:
		return _echo(_icmp_handle, host, timeout_ms)
	except Exception:
		log.debugWarning("Network Tools: IcmpSendEcho call failed", exc_info=True)
		return None


def icmp_ping_dedicated(host, timeout_ms=1000):
	"""Igual a icmp_ping, mas com um handle ICMP PROPRIO, criado e fechado
	na propria chamada. E para quando varias threads pingam ao mesmo tempo
	(sondas em paralelo do Monitor): assim nenhuma depende de o handle
	compartilhado aceitar chamadas simultaneas. Se nao der para criar um
	handle proprio, cai no icmp_ping comum."""
	if not icmp_available() or _IcmpCloseHandle is None:
		return icmp_ping(host, timeout_ms)
	handle = None
	try:
		handle = _IcmpCreateFile()
		if not handle:
			return icmp_ping(host, timeout_ms)
		return _echo(handle, host, timeout_ms)
	except Exception:
		log.debugWarning("Network Tools: dedicated IcmpSendEcho call failed", exc_info=True)
		return None
	finally:
		if handle:
			try:
				_IcmpCloseHandle(handle)
			except Exception:
				pass


class _MibIpNetRow(ctypes.Structure):
	_fields_ = [
		("dwIndex", ctypes.c_ulong),
		("dwPhysAddrLen", ctypes.c_ulong),
		("bPhysAddr", ctypes.c_ubyte * 8),
		("dwAddr", ctypes.c_ulong),
		("dwType", ctypes.c_ulong),
	]


try:
	_GetIpNetTable = ctypes.windll.iphlpapi.GetIpNetTable
	_GetIpNetTable.restype = ctypes.wintypes.DWORD
	_GetIpNetTable.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.wintypes.ULONG), ctypes.wintypes.BOOL]

	_SendARP = ctypes.windll.iphlpapi.SendARP
	_SendARP.restype = ctypes.wintypes.DWORD
	_SendARP.argtypes = [
		ctypes.wintypes.ULONG, ctypes.wintypes.ULONG,
		ctypes.c_void_p, ctypes.POINTER(ctypes.wintypes.ULONG),
	]
except (AttributeError, OSError):
	_GetIpNetTable = None
	_SendARP = None


def arp_table_native():
	"""Le a tabela ARP local direto via GetIpNetTable (iphlpapi.dll) -
	sem spawnar "arp -a" como subprocesso nem fazer parsing de texto
	(que, apesar de ja ser locale-independente hoje, ainda paga o custo
	de abrir um processo). Devolve dict IP -> MAC ("aa:bb:cc:dd:ee:ff"),
	ou None se a API nao estiver disponivel nesse Windows - quem chama
	deve cair pro "arp -a" de sempre nesse caso."""
	if _GetIpNetTable is None:
		return None
	try:
		size = ctypes.wintypes.ULONG(0)
		ret = _GetIpNetTable(None, ctypes.byref(size), False)
		if ret not in (0, 122):  # 122 = ERROR_INSUFFICIENT_BUFFER, esperado aqui
			return None
		buf = ctypes.create_string_buffer(size.value)
		ret = _GetIpNetTable(buf, ctypes.byref(size), False)
		if ret != 0:
			return None
		# MIB_IPNETTABLE comeca com dwNumEntries (DWORD), seguido do
		# array de MIB_IPNETROW - le a contagem primeiro pra saber
		# quantas linhas existem antes de reinterpretar o resto do
		# buffer como o array de structs.
		num_entries = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ulong))[0]
		rows = (_MibIpNetRow * num_entries).from_buffer(buf, ctypes.sizeof(ctypes.c_ulong))
		tabela = {}
		for row in rows:
			if row.dwPhysAddrLen != 6:
				continue
			if row.dwType == 2:  # MIB_IPNET_TYPE_INVALID: entrada expirada/inutilizavel
				continue
			mac_bytes = bytes(row.bPhysAddr[:6])
			if mac_bytes == b"\x00\x00\x00\x00\x00\x00":
				continue
			ip = socket.inet_ntoa(struct.pack("<L", row.dwAddr))
			tabela[ip] = ":".join(f"{b:02x}" for b in mac_bytes)
		return tabela
	except Exception:
		return None


def send_arp(dest_ip, timeout=0.5):
	"""Manda um pedido ARP ATIVO pra um IPv4 especifico e devolve o MAC
	de resposta ("aa:bb:cc:dd:ee:ff") se o aparelho responder, ou None
	se nao responder/erro. Nativo via SendARP (iphlpapi.dll) - a mesma
	informacao que uma ferramenta tipo scapy daria, sem precisar dela
	nem do driver de captura de pacotes que ela normalmente exige no
	Windows. So funciona dentro da mesma sub-rede local (ARP nao
	atravessa roteador) - e exatamente o caso de uso da Varredura de
	Dispositivos, que ja so varre a rede local.

	Praticamente todo aparelho numa LAN PRECISA responder ARP pra
	conseguir se comunicar (e como o IP vira endereco fisico na camada
	2), entao isto encontra aparelhos que bloqueiam ICMP (ping) mas
	ainda assim estao conectados.

	IMPORTANTE sobre timeout: SendARP NAO tem nenhum parametro de tempo
	limite - quem decide quanto esperar por uma resposta e a resolucao
	ARP interna do Windows sozinha, e para um IP que nao existe isso
	pode levar bem mais que qualquer timeout razoavel (numa varredura de
	rede inteira, a maioria dos enderecos NAO tem aparelho, entao esse
	caso "sem resposta" e o que mais pesa no tempo total). Por isso a
	chamada de verdade roda numa thread separada, e so esperamos por ela
	ATE "timeout" segundos - se nao responder a tempo, desistimos e
	devolvemos None mesmo que a chamada nativa continue rodando sozinha
	em segundo plano (thread daemon - nao trava o encerramento do NVDA,
	so fica ali ate a resolucao ARP do Windows desistir por conta
	propria, sem que ninguem mais espere por ela)."""
	if _SendARP is None:
		return None
	resultado = {}
	def _worker():
		try:
			dest = struct.unpack("<L", socket.inet_aton(dest_ip))[0]
			mac_buf = (ctypes.c_ubyte * 6)()
			mac_len = ctypes.wintypes.ULONG(6)
			ret = _SendARP(dest, 0, mac_buf, ctypes.byref(mac_len))
			if ret != 0:  # NO_ERROR
				return
			mac_bytes = bytes(mac_buf)
			if mac_bytes == b"\x00\x00\x00\x00\x00\x00":
				return
			resultado["mac"] = ":".join(f"{b:02x}" for b in mac_bytes)
		except Exception:
			pass
	t = threading.Thread(target=_worker, daemon=True)
	t.start()
	t.join(timeout=timeout)
	return resultado.get("mac")


def _console_codepage():
	# Descobre a pagina de codigo OEM REAL que o Windows usa para a saida
	# de programas de console (netsh, ipconfig, getmac etc.) quando nao
	# ha console visivel (nosso caso, com CREATE_NO_WINDOW). E a mesma
	# API que os proprios programas de console consultam internamente.
	try:
		cp = ctypes.windll.kernel32.GetOEMCP()
		if cp:
			return f"cp{cp}"
	except Exception:
		pass
	return None


def decode_console_bytes(raw):
	# Alguns comandos (ex.: "netsh interface ip show config") devolvem
	# UTF-8 mesmo quando o console usa outra pagina de codigo (OEM);
	# outros (ex.: "ipconfig", "tracert") usam a pagina de codigo OEM do
	# sistema. "utf-8" em modo estrito e um bom teste: só terá sucesso se
	# os bytes realmente formarem UTF-8 valido (ao contrario de "cp850",
	# que quase nunca falha e por isso nao serve como teste). Por isso ele
	# vem primeiro, com a pagina de codigo OEM real (via GetOEMCP) logo
	# depois como reserva.
	if not raw:
		return ""
	encodings = ["utf-8"]
	real_cp = _console_codepage()
	if real_cp and real_cp not in encodings:
		encodings.append(real_cp)
	for enc in ("cp850", "cp1252", "latin-1"):
		if enc not in encodings:
			encodings.append(enc)
	for enc in encodings:
		try:
			return raw.decode(enc)
		except Exception:
			continue
	return raw.decode("utf-8", errors="replace")


# --- Estado dos adaptadores pela API nativa do Windows -------------------
#
# GetAdaptersAddresses (iphlpapi) devolve, para cada adaptador, o nome
# amigavel (o mesmo que o netsh mostra), o tipo (Ethernet, Wi-Fi...) e o
# estado operacional - em milissegundos e sem depender do idioma do
# Windows, ao contrario de interpretar o texto do netsh. Aqui so sao lidos
# os campos do INICIO da estrutura IP_ADAPTER_ADDRESSES_LH (ate
# ReceiveLinkSpeed): campos de tras nao influenciam os offsets dos de
# frente. ULONG = c_uint32 de proposito (ctypes.c_ulong tem 8 bytes fora
# do Windows), para o layout bater com o do Windows em 32 e 64 bits.
_IF_TYPE_WIFI = 71       # IF_TYPE_IEEE80211
_IF_TYPE_ETHERNET = 6    # IF_TYPE_ETHERNET_CSMACD
_GAA_FLAGS_MINIMO = 0x1 | 0x2 | 0x4 | 0x8  # sem unicast/anycast/multicast/DNS: so o essencial
_ERROR_BUFFER_OVERFLOW = 111
_OPER_UP = 1
_OPER_FORA = (2, 5, 6, 7)  # Down, Dormant, NotPresent, LowerLayerDown


class _IpAdapterAddresses(ctypes.Structure):
	pass


_IpAdapterAddresses._fields_ = [
	("Length", ctypes.c_uint32),
	("IfIndex", ctypes.c_uint32),
	("Next", ctypes.POINTER(_IpAdapterAddresses)),
	("AdapterName", ctypes.c_char_p),
	("FirstUnicastAddress", ctypes.c_void_p),
	("FirstAnycastAddress", ctypes.c_void_p),
	("FirstMulticastAddress", ctypes.c_void_p),
	("FirstDnsServerAddress", ctypes.c_void_p),
	("DnsSuffix", ctypes.c_wchar_p),
	("Description", ctypes.c_wchar_p),
	("FriendlyName", ctypes.c_wchar_p),
	("PhysicalAddress", ctypes.c_ubyte * 8),
	("PhysicalAddressLength", ctypes.c_uint32),
	("Flags", ctypes.c_uint32),
	("Mtu", ctypes.c_uint32),
	("IfType", ctypes.c_uint32),
	("OperStatus", ctypes.c_uint32),
	("Ipv6IfIndex", ctypes.c_uint32),
	("ZoneIndices", ctypes.c_uint32 * 16),
	("FirstPrefix", ctypes.c_void_p),
	("TransmitLinkSpeed", ctypes.c_uint64),
	("ReceiveLinkSpeed", ctypes.c_uint64),
]

try:
	_GetAdaptersAddresses = ctypes.windll.iphlpapi.GetAdaptersAddresses
	_GetAdaptersAddresses.restype = ctypes.c_uint32
	_GetAdaptersAddresses.argtypes = [
		ctypes.c_uint32,                     # Family (AF_UNSPEC = 0)
		ctypes.c_uint32,                     # Flags
		ctypes.c_void_p,                     # Reserved
		ctypes.c_void_p,                     # AdapterAddresses (buffer)
		ctypes.POINTER(ctypes.c_uint32),     # SizePointer
	]
except (AttributeError, OSError):
	_GetAdaptersAddresses = None


_native_desativado = False


def native_adapters():
	"""Lista os adaptadores pela API nativa: [{"name", "if_index",
	"if_type", "oper"}...]. Devolve None se a API nao estiver disponivel ou
	se algo nao bater com o esperado (nesse caso quem chama usa o metodo
	por texto de sempre - nunca se confia em dado de aparencia duvidosa)."""
	global _native_desativado
	if _GetAdaptersAddresses is None or _native_desativado:
		return None
	try:
		tamanho = ctypes.c_uint32(16384)
		buf = None
		for _ in range(4):
			buf = ctypes.create_string_buffer(tamanho.value)
			ret = _GetAdaptersAddresses(0, _GAA_FLAGS_MINIMO, None, buf, ctypes.byref(tamanho))
			if ret == _ERROR_BUFFER_OVERFLOW:
				continue
			break
		else:
			return None
		if ret != 0:
			log.debugWarning("Network Tools: GetAdaptersAddresses returned %s", ret)
			return None
		lista = []
		atual = ctypes.cast(buf, ctypes.POINTER(_IpAdapterAddresses))
		while atual:
			a = atual.contents
			# Conferencias de sanidade: se o layout nao for o esperado, os
			# valores saem sem sentido - melhor desistir do que mentir.
			if a.Length < ctypes.sizeof(_IpAdapterAddresses) or not (1 <= a.OperStatus <= 7):
				log.warning("Network Tools: unexpected adapter structure (Length=%s, OperStatus=%s); "
					"native adapter state disabled", a.Length, a.OperStatus)
				_native_desativado = True
				return None
			lista.append({
				"name": a.FriendlyName or "",
				"if_index": a.IfIndex,
				"if_type": a.IfType,
				"oper": a.OperStatus,
			})
			atual = a.Next
		return lista
	except Exception:
		log.debugWarning("Network Tools: native adapter listing failed", exc_info=True)
		return None


def native_adapter_info(iface_name):
	"""Estado nativo de UM adaptador, procurado pelo nome amigavel (sem
	diferenciar maiusculas): {"state": "up"|"down"|None, "kind": "wifi"|
	"cabo"|"outro"} ou None se nao foi possivel saber (API indisponivel, ou
	o adaptador nao aparece na lista - ex.: desabilitado; nesse caso quem
	chama confirma pelo metodo por texto antes de afirmar qualquer coisa)."""
	if not iface_name:
		return None
	lista = native_adapters()
	if not lista:
		return None
	alvo = iface_name.strip().casefold()
	for a in lista:
		if a["name"].strip().casefold() == alvo:
			if a["oper"] == _OPER_UP:
				estado = "up"
			elif a["oper"] in _OPER_FORA:
				estado = "down"
			else:
				estado = None
			tipo = a["if_type"]
			kind = "wifi" if tipo == _IF_TYPE_WIFI else ("cabo" if tipo == _IF_TYPE_ETHERNET else "outro")
			return {"state": estado, "kind": kind}
	return None


# --- Estado da tela / suspensao (espera moderna) ---------------------------
#
# Em notebooks com "espera moderna" o Windows APAGA A TELA e derruba o
# Wi-Fi alguns segundos ANTES de congelar os programas (nos logs de testes
# reais: Wi-Fi fora, e o computador so dormiu ~6 s depois). Para o Monitor
# nao anunciar como "Wi-Fi desligado" o que e o sistema indo dormir, ele
# precisa saber disso o quanto antes. Aqui o addon se registra, por
# callback (sem janela), em varias notificacoes de energia do Windows
# (powrprof.dll): estado da tela, monitor ligado, tela da sessao, tampa e
# suspender/retomar. Basta UMA delas funcionar neste computador. Cada
# registro e cada evento vao para o log do NVDA (nivel INFO), para que
# seja possivel ver exatamente o que o Windows entrega e em que ordem.
_PBT_POWERSETTINGCHANGE = 0x8013
_PBT_APMSUSPEND = 0x4
_PBT_APMRESUMESUSPEND = 0x7
_PBT_APMRESUMEAUTOMATIC = 0x12
_DEVICE_NOTIFY_CALLBACK = 2


class _Guid(ctypes.Structure):
	_fields_ = [
		("Data1", ctypes.c_uint32),
		("Data2", ctypes.c_uint16),
		("Data3", ctypes.c_uint16),
		("Data4", ctypes.c_ubyte * 8),
	]


def _guid(texto):
	import uuid
	return _Guid.from_buffer_copy(uuid.UUID(texto).bytes_le)


# Todas valem 0 = apagada/fechada e outro valor = ligada/aberta.
_GUID_CONSOLE_DISPLAY_STATE = _guid("6FE69556-704A-47A0-8F24-C28D84FD0F1E")
_GUID_MONITOR_POWER_ON = _guid("02731015-4510-4526-99E6-E5A17EBD1AEA")
_GUID_SESSION_DISPLAY_STATUS = _guid("2B84C20E-AD23-4DDF-93DB-05FFBD7EFCA5")
_GUID_LIDSWITCH_STATE_CHANGE = _guid("BA3E0F4D-B817-4094-A2D1-D56379E6A0F3")
_SINAIS_ENERGIA = (
	("console", _GUID_CONSOLE_DISPLAY_STATE),
	("monitor", _GUID_MONITOR_POWER_ON),
	("sessao", _GUID_SESSION_DISPLAY_STATUS),
	("tampa", _GUID_LIDSWITCH_STATE_CHANGE),
)


class _PowerBroadcastSetting(ctypes.Structure):
	# POWERBROADCAST_SETTING: o dado de verdade (DataLength bytes) vem logo
	# depois; aqui so os 4 bytes de um DWORD, que e o que estes sinais usam.
	_fields_ = [
		("PowerSetting", _Guid),
		("DataLength", ctypes.c_uint32),
		("Data", ctypes.c_ubyte * 4),
	]


class _DeviceNotifySubscribeParameters(ctypes.Structure):
	_fields_ = [
		("Callback", ctypes.c_void_p),
		("Context", ctypes.c_void_p),
	]


try:
	_DEVICE_NOTIFY_CALLBACK_ROUTINE = ctypes.WINFUNCTYPE(
		ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p)
except AttributeError:
	_DEVICE_NOTIFY_CALLBACK_ROUTINE = None


def _powrprof(nome, argtypes):
	"""Funcao da powrprof.dll com prototipo definido, ou None se nao existir."""
	try:
		f = getattr(ctypes.windll.powrprof, nome)
		f.restype = ctypes.c_uint32
		f.argtypes = argtypes
		return f
	except (AttributeError, OSError):
		return None


_PowerSettingRegisterNotification = _powrprof(
	"PowerSettingRegisterNotification",
	[ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p])
_PowerSettingUnregisterNotification = _powrprof(
	"PowerSettingUnregisterNotification", [ctypes.c_void_p])
_PowerRegisterSuspendResumeNotification = _powrprof(
	"PowerRegisterSuspendResumeNotification",
	[ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p])
_PowerUnregisterSuspendResumeNotification = _powrprof(
	"PowerUnregisterSuspendResumeNotification", [ctypes.c_void_p])


class PowerEvents:
	"""Acompanha tela/tampa/suspensao. Atributos (so leitura para quem usa):

	  display_on        False se QUALQUER sinal diz tela apagada/tampa fechada,
	                    True se algum diz ligada e nenhum diz apagada, None se
	                    nenhum sinal chegou (o Windows nao entregou nada).
	  last_display_off_ts / last_display_on_ts  relogio de parede do ultimo
	                    apagar / acender.
	  suspended         True entre o aviso de "vou suspender" e o de retomada.
	  last_suspend_ts / last_resume_ts          idem, para suspender/retomar.
	  events_seen       quantos eventos de energia ja chegaram.

	Quem quiser ser acordado quando algo muda registra um threading.Event
	com add_listener()."""

	def __init__(self):
		self.display_on = None
		self.last_display_off_ts = 0.0
		self.last_display_on_ts = 0.0
		self.suspended = False
		self.last_suspend_ts = 0.0
		self.last_resume_ts = 0.0
		self.events_seen = 0
		self.registered = []
		self._sinais = {}
		self._listeners = []
		self._handles = []   # (funcao_de_cancelar, handle)
		self._keep = []      # callbacks e parametros: precisam viver enquanto registrados
		self._trava = threading.Lock()

	def add_listener(self, evento):
		with self._trava:
			if evento not in self._listeners:
				self._listeners.append(evento)

	def remove_listener(self, evento):
		with self._trava:
			if evento in self._listeners:
				self._listeners.remove(evento)

	def _registrar(self, funcao_registro, argumentos_antes, callback):
		"""Registra um callback; devolve (codigo_de_retorno, handle)."""
		params = _DeviceNotifySubscribeParameters(
			ctypes.cast(callback, ctypes.c_void_p).value, None)
		handle = ctypes.c_void_p()
		ret = funcao_registro(*argumentos_antes, ctypes.addressof(params), ctypes.addressof(handle))
		self._keep.append((callback, params))
		return ret, handle

	def start(self):
		"""Registra as notificacoes (idempotente). Devolve True se ao menos
		uma ficou ativa. O resultado de cada registro vai para o log."""
		with self._trava:
			if self._handles:
				return True
			if _DEVICE_NOTIFY_CALLBACK_ROUTINE is None:
				return False
			falhas = {}
			try:
				if _PowerSettingRegisterNotification is not None:
					cb = _DEVICE_NOTIFY_CALLBACK_ROUTINE(self._on_event)
					for nome, guid in _SINAIS_ENERGIA:
						ret, handle = self._registrar(
							_PowerSettingRegisterNotification,
							(ctypes.addressof(guid), _DEVICE_NOTIFY_CALLBACK), cb)
						if ret == 0 and handle.value:
							self._handles.append((_PowerSettingUnregisterNotification, handle))
							self.registered.append(nome)
						else:
							falhas[nome] = ret
				if _PowerRegisterSuspendResumeNotification is not None:
					cb2 = _DEVICE_NOTIFY_CALLBACK_ROUTINE(self._on_suspend_event)
					ret, handle = self._registrar(
						_PowerRegisterSuspendResumeNotification, (_DEVICE_NOTIFY_CALLBACK,), cb2)
					if ret == 0 and handle.value:
						self._handles.append((_PowerUnregisterSuspendResumeNotification, handle))
						self.registered.append("suspensao")
					else:
						falhas["suspensao"] = ret
			except Exception:
				log.warning("Network Tools: power notification registration failed", exc_info=True)
			if _PowerSettingRegisterNotification is None and _PowerRegisterSuspendResumeNotification is None:
				log.info("Network Tools: power notification APIs not available")
			else:
				log.info("Network Tools: power notifications registered=%s failed=%s",
					self.registered, falhas or "none")
			return bool(self._handles)

	def stop(self):
		with self._trava:
			handles, self._handles = self._handles, []
			keep, self._keep = self._keep, []
			self._listeners = []
			self.registered = []
		for cancelar, handle in handles:
			if cancelar is not None:
				try:
					cancelar(handle)
				except Exception:
					log.debugWarning("Network Tools: power notification unregister failed", exc_info=True)
		del keep

	def _acordar(self):
		with self._trava:
			ouvintes = list(self._listeners)
		for ev in ouvintes:
			ev.set()

	def _on_event(self, contexto, tipo, setting):
		"""Callback de configuracao de energia (thread do sistema). NUNCA
		pode levantar excecao: qualquer erro aqui vira log e retorno 0."""
		try:
			self.events_seen += 1
			if tipo != _PBT_POWERSETTINGCHANGE or not setting:
				return 0
			dado = ctypes.cast(setting, ctypes.POINTER(_PowerBroadcastSetting)).contents
			if dado.DataLength < 4:
				return 0
			guid = bytes(dado.PowerSetting)
			nome = next((n for n, g in _SINAIS_ENERGIA if bytes(g) == guid), None)
			if nome is None:
				return 0
			ligada = int.from_bytes(bytes(dado.Data), "little") != 0
			agora = time.time()
			with self._trava:
				self._sinais[nome] = ligada
				if not ligada:
					self.display_on = False
					self.last_display_off_ts = agora
				elif all(self._sinais.values()):
					self.display_on = True
					self.last_display_on_ts = agora
			log.info("Network Tools: power signal '%s' = %s (display_on=%s)", nome,
				"on" if ligada else "OFF", self.display_on)
			self._acordar()
		except Exception:
			try:
				log.debugWarning("Network Tools: power event handler failed", exc_info=True)
			except Exception:
				pass
		return 0

	def _on_suspend_event(self, contexto, tipo, setting):
		"""Callback de suspender/retomar. Mesmas regras: nunca levanta."""
		try:
			self.events_seen += 1
			agora = time.time()
			if tipo == _PBT_APMSUSPEND:
				self.suspended = True
				self.last_suspend_ts = agora
				log.info("Network Tools: system is suspending")
			elif tipo in (_PBT_APMRESUMESUSPEND, _PBT_APMRESUMEAUTOMATIC):
				self.suspended = False
				self.last_resume_ts = agora
				log.info("Network Tools: system resumed (event %s)", tipo)
			else:
				return 0
			self._acordar()
		except Exception:
			try:
				log.debugWarning("Network Tools: suspend event handler failed", exc_info=True)
			except Exception:
				pass
		return 0


power = PowerEvents()


# --- Estado do radio Wi-Fi (WLAN API do Windows) ---------------------------
#
# Quando o USUARIO desliga o Wi-Fi (painel rapido, tecla de aviao), o radio
# fica "desligado por software"; ja quando o adaptador cai por perda de
# sinal ou porque o computador esta indo dormir, o radio continua ligado.
# E exatamente a pergunta que o Monitor precisa responder para decidir se
# anuncia na hora ou espera. A WLAN API responde isso sem depender do
# idioma do Windows. Estruturas (wlanapi.h): WLAN_INTERFACE_INFO_LIST
# {DWORD n; DWORD indice; WLAN_INTERFACE_INFO[n]}, cada item com 532 bytes
# (GUID 16 + WCHAR[256] 512... + estado 4); WLAN_RADIO_STATE {DWORD n;
# {DWORD fase, DWORD software, DWORD hardware}[n]} com 12 bytes por fase;
# estado do radio: 0 desconhecido, 1 ligado, 2 desligado.
_WLAN_CLIENT_VERSION = 2
_WLAN_INTF_OPCODE_RADIO_STATE = 4
_WLAN_INTERFACE_INFO_TAMANHO = 16 + 512 + 4
_RADIO_LIGADO = 1
_RADIO_DESLIGADO = 2


def _wlanapi(nome, argtypes):
	try:
		f = getattr(ctypes.windll.wlanapi, nome)
		f.restype = ctypes.c_uint32
		f.argtypes = argtypes
		return f
	except (AttributeError, OSError):
		return None


_WlanOpenHandle = _wlanapi("WlanOpenHandle", [
	ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p])
_WlanCloseHandle = _wlanapi("WlanCloseHandle", [ctypes.c_void_p, ctypes.c_void_p])
_WlanEnumInterfaces = _wlanapi("WlanEnumInterfaces", [
	ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p])
_WlanQueryInterface = _wlanapi("WlanQueryInterface", [
	ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p,
	ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p])
try:
	_WlanFreeMemory = ctypes.windll.wlanapi.WlanFreeMemory
	_WlanFreeMemory.restype = None
	_WlanFreeMemory.argtypes = [ctypes.c_void_p]
except (AttributeError, OSError):
	_WlanFreeMemory = None


def wifi_radio_off():
	"""True se algum radio Wi-Fi esta DESLIGADO (por software, como quando o
	usuario desliga o Wi-Fi, ou por hardware); False se todos os radios
	consultados estao ligados; None se nao foi possivel saber (sem a API,
	servico WLAN parado, nenhum adaptador Wi-Fi, dados com aparencia
	invalida). Nunca levanta excecao."""
	if None in (_WlanOpenHandle, _WlanCloseHandle, _WlanEnumInterfaces, _WlanQueryInterface, _WlanFreeMemory):
		return None
	handle = ctypes.c_void_p()
	try:
		versao = ctypes.c_uint32()
		if _WlanOpenHandle(_WLAN_CLIENT_VERSION, None, ctypes.addressof(versao), ctypes.addressof(handle)) != 0:
			return None
		try:
			lista = ctypes.c_void_p()
			if _WlanEnumInterfaces(handle, None, ctypes.addressof(lista)) != 0 or not lista.value:
				return None
			try:
				n = ctypes.c_uint32.from_address(lista.value).value
				if not (1 <= n <= 16):
					return None
				algum_desligado = False
				algum_lido = False
				for i in range(n):
					guid_addr = lista.value + 8 + i * _WLAN_INTERFACE_INFO_TAMANHO
					dados = ctypes.c_void_p()
					tamanho = ctypes.c_uint32()
					tipo = ctypes.c_uint32()
					ret = _WlanQueryInterface(
						handle, guid_addr, _WLAN_INTF_OPCODE_RADIO_STATE, None,
						ctypes.addressof(tamanho), ctypes.addressof(dados), ctypes.addressof(tipo))
					if ret != 0 or not dados.value:
						continue
					try:
						fases = ctypes.c_uint32.from_address(dados.value).value
						if not (1 <= fases <= 64) or tamanho.value < 4 + 12 * fases:
							continue
						for j in range(fases):
							base = dados.value + 4 + 12 * j
							software = ctypes.c_uint32.from_address(base + 4).value
							hardware = ctypes.c_uint32.from_address(base + 8).value
							if software > 2 or hardware > 2:
								return None  # estrutura com cara de invalida: nao confiar
							if software == _RADIO_DESLIGADO or hardware == _RADIO_DESLIGADO:
								algum_desligado = True
							if software != 0 or hardware != 0:
								algum_lido = True
					finally:
						_WlanFreeMemory(dados)
				if algum_desligado:
					return True
				return False if algum_lido else None
			finally:
				_WlanFreeMemory(lista)
		finally:
			_WlanCloseHandle(handle, None)
	except Exception:
		log.debugWarning("Network Tools: Wi-Fi radio state query failed", exc_info=True)
		return None


def unbiased_seconds():
	"""Segundos que o sistema passou ACORDADO desde o boot (nao conta o
	tempo em suspensao nem em hibernacao - QueryUnbiasedInterruptTime).
	Comparado com o relogio de parede, revela que o computador dormiu
	entre duas leituras, mesmo que por poucos segundos: o relogio de
	parede avanca durante o sono e este contador nao. Devolve None se a
	API nao estiver disponivel (ex.: fora do Windows)."""
	try:
		v = ctypes.c_ulonglong(0)
		if ctypes.windll.kernel32.QueryUnbiasedInterruptTime(ctypes.byref(v)):
			return v.value / 10000000.0
	except Exception:
		pass
	return None


def _nome_comando(args):
	"""Nome curto do comando para o log (executavel + subcomandos, sem
	argumentos do tipo chave=valor, que podem conter nomes de rede)."""
	try:
		return " ".join(str(a) for a in list(args)[:4] if "=" not in str(a))
	except Exception:
		return "?"


_SYS_EXE_CACHE = {}


def sys_exe(nome):
	"""Caminho completo de um executavel do Windows (ping, netsh, ipconfig,
	powershell...) dentro de %SystemRoot%\\System32. Chamar pelo nome puro
	faz o CreateProcess procurar tambem no diretorio atual e nos da PATH
	do usuario; o caminho completo elimina essa ambiguidade e deixa o
	comportamento previsivel. Se nao der pra resolver (fora do Windows, ou
	o arquivo nao existe), devolve o proprio nome, que e o comportamento
	de sempre."""
	if nome in _SYS_EXE_CACHE:
		return _SYS_EXE_CACHE[nome]
	res = nome
	try:
		if not os.path.dirname(nome):
			raiz = os.environ.get("SystemRoot") or os.environ.get("windir")
			if raiz:
				base = nome if nome.lower().endswith(".exe") else nome + ".exe"
				if base.lower() == "powershell.exe":
					cand = os.path.join(raiz, "System32", "WindowsPowerShell", "v1.0", base)
				else:
					cand = os.path.join(raiz, "System32", base)
				if os.path.isfile(cand):
					res = cand
	except Exception:
		res = nome
	_SYS_EXE_CACHE[nome] = res
	return res


def popen_kwargs():
	"""Argumentos comuns a todo subprocesso do complemento: sem janela de
	console e com a entrada padrao ligada a NUL. O NVDA nao tem console;
	sem stdin valido, alguns comandos falham com "handle invalido"."""
	return {
		"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0),
		"stdin": subprocess.DEVNULL,
	}


# ---------------------------------------------------------------------------
# Registro de comandos
# ---------------------------------------------------------------------------
# Tudo o que o complemento executa (comandos do sistema, consultas HTTP,
# ping/varredura nativos) fica anotado aqui, SO EM MEMORIA, para a tela
# "Registro de Comandos": o tecnico ve exatamente o que rodou, copia o
# comando e confere a resposta do Windows. Nada vai para o disco sem o
# usuario pedir. Um comando repetido (ex.: as consultas periodicas do
# Monitor) nao gera uma linha por execucao: atualiza a mesma linha e soma
# ao contador. A resposta do comando que le a senha do Wi-Fi nunca e guardada.

_LOG_MAX = 200
_RESP_MAX = 4000
_cmd_log = collections.OrderedDict()
_cmd_log_lock = threading.Lock()
# O plugin copia aqui a opcao das configuracoes (config.conf).
command_log_enabled = True

# De quem e cada comando: "usuario" (algo que a pessoa acionou - item de
# menu, atalho, acao de uma lista) ou "addon" (o complemento fazendo por
# conta propria - preparar o menu, o Monitor de Conexao). O padrao e
# "usuario"; os trechos que rodam sozinhos se declaram com como_addon().
# A marca e por thread, e run_bg() a repassa para a thread que cria.
ORIGEM_USUARIO = "usuario"
ORIGEM_ADDON = "addon"
_origem_ctx = threading.local()


def origem_atual():
	return getattr(_origem_ctx, "o", ORIGEM_USUARIO)


class como_addon:
	"""with como_addon(): os comandos executados dentro do bloco (nesta
	thread e nas criadas por run_bg) entram na aba do complemento."""

	def __enter__(self):
		self._ant = origem_atual()
		_origem_ctx.o = ORIGEM_ADDON
		return self

	def __exit__(self, *exc):
		_origem_ctx.o = self._ant
		return False


def _cmdline(args):
	"""O comando como o usuario o digitaria (sem o caminho completo de
	System32 que sys_exe acrescenta)."""
	try:
		return subprocess.list2cmdline([str(a) for a in args])
	except Exception:
		return " ".join(str(a) for a in args)


def log_command(comando, rc=None, saida="", ms=0, elevado=False, oculto=False):
	"""Anota uma execucao. Nunca levanta excecao: o registro e acessorio e
	jamais pode quebrar o comando que ele descreve."""
	if not command_log_enabled:
		return
	try:
		reg = {
			"cmd": str(comando), "rc": rc, "ms": int(ms), "elev": bool(elevado),
			"oculto": bool(oculto), "out": "" if oculto else str(saida or "")[:_RESP_MAX],
			"t": time.time(), "n": 1, "orig": origem_atual(),
		}
		chave = (reg["cmd"], reg["elev"], reg["orig"])
		with _cmd_log_lock:
			antigo = _cmd_log.pop(chave, None)
			if antigo:
				reg["n"] = antigo["n"] + 1
			_cmd_log[chave] = reg
			# O limite vale para cada origem: o Monitor, que roda o tempo
			# todo, nunca empurra os comandos do usuario para fora.
			mesma = [k for k in _cmd_log if k[2] == reg["orig"]]
			for k in mesma[:max(0, len(mesma) - _LOG_MAX)]:
				del _cmd_log[k]
	except Exception:
		log.debugWarning("Network Tools: could not record the command", exc_info=True)


def command_log(origem=None):
	"""Copia do registro, do mais antigo para o mais recente. Com `origem`
	("usuario" ou "addon") devolve so os comandos dessa origem."""
	with _cmd_log_lock:
		return [dict(r) for r in _cmd_log.values() if origem is None or r["orig"] == origem]


def clear_command_log(origem=None):
	with _cmd_log_lock:
		if origem is None:
			_cmd_log.clear()
		else:
			for k in [k for k in _cmd_log if k[2] == origem]:
				del _cmd_log[k]


def _exec_raw(args, timeout):
	"""Roda o comando (executavel resolvido por sys_exe) e devolve
	(returncode, texto). Em caso de erro de saida (returncode != 0) com
	texto em stdout E em stderr, junta os dois, para a mensagem real do
	erro nao se perder. Levanta as excecoes do subprocess."""
	args = list(args)
	if args and isinstance(args[0], str):
		args[0] = sys_exe(args[0])
	p = subprocess.run(args, capture_output=True, timeout=timeout, **popen_kwargs())
	if p.returncode != 0 and p.stdout and p.stderr:
		raw = p.stdout + b"\r\n" + p.stderr
	else:
		raw = p.stdout or p.stderr
	return p.returncode, decode_console_bytes(raw)


def _exec(args, timeout):
	"""_exec_raw + anotacao no registro de comandos."""
	t0 = time.monotonic()
	try:
		rc, txt = _exec_raw(args, timeout)
	except subprocess.TimeoutExpired:
		log_command(_cmdline(args), None, _("Tempo esgotado."), (time.monotonic() - t0) * 1000)
		raise
	except Exception as e:
		log_command(_cmdline(args), None, str(e), (time.monotonic() - t0) * 1000)
		raise
	# key=clear faz o netsh mostrar a SENHA do Wi-Fi: a resposta nao e guardada.
	sensivel = any(isinstance(a, str) and a.lower() == "key=clear" for a in args)
	log_command(_cmdline(args), rc, txt, (time.monotonic() - t0) * 1000, oculto=sensivel)
	return rc, txt


def run(args, timeout=30, quiet=False):
	"""Roda um comando. Devolve (ok, texto), onde ok significa so "o
	processo rodou e terminou no prazo" - NAO "o comando teve sucesso":
	varios comandos de diagnostico (ping, nslookup, arp) usam codigo de
	saida diferente de zero para resultados normais, e o texto deles e
	interpretado por quem chama. Para acoes que mudam o sistema, use
	run_rc() e confira o codigo de saida.

	quiet=True nao anota no registro de comandos - para um comando
	repetido dezenas de vezes com argumentos diferentes (um ping por
	endereco da varredura), que afogaria o registro."""
	try:
		_rc, txt = (_exec_raw if quiet else _exec)(args, timeout)
		return True, txt
	except subprocess.TimeoutExpired:
		log.debugWarning("Network Tools: command timed out after %ss: %s", timeout, _nome_comando(args))
		# translators: erro ao expirar o tempo de um comando do sistema
		return False, _("Tempo esgotado.")
	except Exception as e:
		log.debugWarning("Network Tools: command failed: %s", _nome_comando(args), exc_info=True)
		return False, str(e)


# ---------------------------------------------------------------------------
# Elevacao sob demanda (UAC)
# ---------------------------------------------------------------------------
# Em vez de exigir o NVDA inteiro rodando como Administrador, os comandos que
# mudam o sistema (run_rc(..., admin=True)) sao executados elevados so quando
# o NVDA NAO esta elevado: o Windows mostra o pedido de permissao (UAC) e o
# usuario confirma. Ja elevado, nada muda - o comando roda direto, como antes.
#
# Seguranca: o comando segue DENTRO da linha de comando do processo elevado
# (-EncodedCommand), nunca num arquivo temporario que outro processo pudesse
# trocar antes da execucao. Cada argumento entra como literal entre aspas
# simples. O unico arquivo temporario e o de SAIDA (resultado devolvido ao
# NVDA): nome aleatorio, aberto com CreateNew (falha se alguem o criou antes).

# Chamado (sem argumentos, de uma thread de fundo) logo antes do pedido de
# permissao. O plugin define isto para avisar o usuario por voz; fora do
# NVDA (testes) fica None.
elevation_notice = None

_ERROR_CANCELLED = 1223
_SEE_MASK_NOCLOSEPROCESS = 0x00000040
_SEE_MASK_NOASYNC = 0x00000100
_COINIT_APARTMENTTHREADED = 0x2
_SW_HIDE = 0
_WAIT_OBJECT_0 = 0


class _SHELLEXECUTEINFOW(ctypes.Structure):
	_fields_ = [
		("cbSize", ctypes.wintypes.DWORD),
		("fMask", ctypes.c_ulong),
		("hwnd", ctypes.wintypes.HWND),
		("lpVerb", ctypes.wintypes.LPCWSTR),
		("lpFile", ctypes.wintypes.LPCWSTR),
		("lpParameters", ctypes.wintypes.LPCWSTR),
		("lpDirectory", ctypes.wintypes.LPCWSTR),
		("nShow", ctypes.c_int),
		("hInstApp", ctypes.wintypes.HINSTANCE),
		("lpIDList", ctypes.c_void_p),
		("lpClass", ctypes.wintypes.LPCWSTR),
		("hkeyClass", ctypes.wintypes.HKEY),
		("dwHotKey", ctypes.wintypes.DWORD),
		("hIcon", ctypes.wintypes.HANDLE),
		("hProcess", ctypes.wintypes.HANDLE),
	]


def _ps_literal(valor):
	"""Texto como literal entre aspas simples do PowerShell. Alem da aspa
	simples comum, o PowerShell trata as aspas tipograficas (U+2018, U+2019,
	U+201A, U+201B) como aspas simples tambem - todas sao dobradas."""
	v = str(valor)
	for ch in "'\u2018\u2019\u201a\u201b":
		v = v.replace(ch, ch * 2)
	return "'" + v + "'"


def _script_elevado(comandos, parar_no_erro, caminho_saida):
	"""Script do PowerShell que roda cada comando (lista de argumentos, o
	primeiro e o executavel), junta (codigo de saida, texto) de cada um e
	grava tudo, em JSON, em caminho_saida."""
	linhas = ["$r = New-Object System.Collections.ArrayList", "do {"]
	for args in comandos:
		a = list(args)
		if a and isinstance(a[0], str):
			a[0] = sys_exe(a[0])
		linhas.append("$o = (& " + " ".join(_ps_literal(x) for x in a) + " | Out-String); $c = $LASTEXITCODE")
		linhas.append("[void]$r.Add(@{rc=$c; out=$o})")
		if parar_no_erro:
			linhas.append("if ($c -ne 0) { break }")
	linhas.append("} while ($false)")
	linhas.append("$j = ConvertTo-Json -InputObject @($r) -Compress -Depth 3")
	linhas.append("$fs = [System.IO.File]::Open(%s, 'CreateNew', 'Write', 'None')" % _ps_literal(caminho_saida))
	linhas.append("$b = [System.Text.Encoding]::UTF8.GetBytes($j); $fs.Write($b, 0, $b.Length); $fs.Close()")
	return "\n".join(linhas)


def _run_elevated_raw(comandos, timeout, parar_no_erro=False):
	"""Roda os comandos num unico processo PowerShell ELEVADO (um so pedido
	de permissao para todos). Devolve a lista de (returncode, texto), um por
	comando executado (menos que o total se parar_no_erro interrompeu). Se
	nao deu para obter o resultado (pedido recusado, timeout, falha), devolve
	[(None, mensagem)]."""
	import base64
	import json
	import tempfile
	import uuid
	saida = os.path.join(tempfile.gettempdir(), "nt_" + uuid.uuid4().hex + ".json")
	try:
		script = _script_elevado(comandos, parar_no_erro, saida)
		params = "-NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand " + \
			base64.b64encode(script.encode("utf-16-le")).decode("ascii")
		k32 = ctypes.WinDLL("kernel32", use_last_error=True)
		sh32 = ctypes.WinDLL("shell32", use_last_error=True)
		sh32.ShellExecuteExW.argtypes = [ctypes.POINTER(_SHELLEXECUTEINFOW)]
		sh32.ShellExecuteExW.restype = ctypes.wintypes.BOOL
		k32.WaitForSingleObject.argtypes = [ctypes.wintypes.HANDLE, ctypes.wintypes.DWORD]
		k32.WaitForSingleObject.restype = ctypes.wintypes.DWORD
		k32.CloseHandle.argtypes = [ctypes.wintypes.HANDLE]
		k32.CloseHandle.restype = ctypes.wintypes.BOOL
		info = _SHELLEXECUTEINFOW()
		info.cbSize = ctypes.sizeof(_SHELLEXECUTEINFOW)
		# NOASYNC: o ShellExecuteEx termina o trabalho nesta thread de fundo
		# (sem laco de mensagens) em vez de delegar para outra thread.
		info.fMask = _SEE_MASK_NOCLOSEPROCESS | _SEE_MASK_NOASYNC
		info.lpVerb = "runas"
		info.lpFile = sys_exe("powershell")
		info.lpParameters = params
		info.nShow = _SW_HIDE
		if elevation_notice:
			try:
				elevation_notice()
			except Exception:
				log.debugWarning("Network Tools: elevation notice failed", exc_info=True)
		# O ShellExecuteEx pede COM inicializado na thread que chama.
		ole32 = ctypes.WinDLL("ole32")
		ole32.CoInitializeEx.argtypes = [ctypes.c_void_p, ctypes.wintypes.DWORD]
		ole32.CoInitializeEx.restype = ctypes.c_long
		com_ok = ole32.CoInitializeEx(None, _COINIT_APARTMENTTHREADED) in (0, 1)
		try:
			iniciou = sh32.ShellExecuteExW(ctypes.byref(info))
			erro = ctypes.get_last_error()
		finally:
			if com_ok:
				ole32.CoUninitialize()
		if not iniciou:
			if erro == _ERROR_CANCELLED:
				# translators: o usuario recusou (ou nao respondeu a) o pedido de permissao de Administrador do Windows
				return [(None, _("Pedido de Administrador cancelado."))]
			log.debugWarning("Network Tools: ShellExecuteEx runas failed with error %s", erro)
			# translators: falha ao pedir permissao de Administrador ao Windows; {n} e o codigo do erro
			return [(None, _("Não foi possível pedir Administrador ao Windows (erro {n}).").format(n=erro))]
		h = info.hProcess
		try:
			if k32.WaitForSingleObject(h, int(timeout * 1000) + 20000) != _WAIT_OBJECT_0:
				return [(None, _("Tempo esgotado."))]
		finally:
			if h:
				k32.CloseHandle(h)
		try:
			with open(saida, "r", encoding="utf-8-sig") as f:
				dados = json.load(f)
		except (OSError, ValueError):
			dados = []
		resultados = []
		for d in dados if isinstance(dados, list) else []:
			rc = d.get("rc") if isinstance(d, dict) else None
			txt = (d.get("out") or "").strip() if isinstance(d, dict) else ""
			resultados.append((rc if isinstance(rc, int) else None, txt))
		if not resultados:
			# translators: o processo elevado terminou sem devolver o resultado dos comandos
			return [(None, _("O comando elevado não devolveu resultado."))]
		return resultados
	except Exception as e:
		log.debugWarning("Network Tools: elevated run failed", exc_info=True)
		return [(None, str(e))]
	finally:
		try:
			os.remove(saida)
		except OSError:
			pass


def _run_elevated(comandos, timeout, parar_no_erro=False):
	"""_run_elevated_raw + anotacao no registro de comandos (um registro
	por comando, marcado como elevado)."""
	t0 = time.monotonic()
	res = _run_elevated_raw(comandos, timeout, parar_no_erro)
	ms = (time.monotonic() - t0) * 1000
	try:
		if len(res) == 1 and res[0][0] is None and len(comandos) >= 1:
			# Falha geral (pedido recusado, timeout...): vale para todos.
			for args in comandos:
				log_command(_cmdline(args), None, res[0][1], ms, elevado=True)
		else:
			for args, (rc, txt) in zip(comandos, res):
				log_command(_cmdline(args), rc, txt, ms, elevado=True,
					oculto=any(isinstance(a, str) and a.lower() == "key=clear" for a in args))
	except Exception:
		log.debugWarning("Network Tools: could not record the elevated command", exc_info=True)
	return res


def run_rc_multi(comandos, timeout=30, admin=False, stop_on_error=False):
	"""Roda varios comandos em sequencia e devolve a lista de (rc, texto).
	Com admin=True e o NVDA sem elevacao, todos rodam num UNICO processo
	elevado (um so pedido de permissao). stop_on_error interrompe no
	primeiro comando com codigo de saida diferente de zero."""
	if admin and not is_admin():
		return _run_elevated(comandos, timeout, stop_on_error)
	resultados = []
	for args in comandos:
		rc, txt = run_rc(args, timeout)
		resultados.append((rc, txt))
		if stop_on_error and rc != 0:
			break
	return resultados


def run_rc(args, timeout=30, admin=False):
	"""Como run(), mas devolve tambem o codigo de saida (returncode) do
	processo, em vez de so True/False. Usado onde precisamos confirmar se um
	comando teve sucesso de verdade de forma INDEPENDENTE DE IDIOMA: o netsh
	imprime mensagens de confirmacao traduzidas (ex.: "Ok." em ingles,
	"Aceptar." em espanhol), entao procurar essas palavras no texto de saida
	nao e confiavel. O codigo de saida do proprio processo (0 = sucesso) e
	o unico sinal que nao muda com o idioma do Windows.
	Devolve (returncode_ou_None, texto_de_saida). returncode e None se o
	comando nem chegou a rodar (timeout ou erro do proprio Python).

	admin=True marca um comando que muda o sistema e exige Administrador:
	com o NVDA sem elevacao, ele roda elevado (pedido de permissao do
	Windows - ver _run_elevated); ja elevado, roda direto."""
	if admin and not is_admin():
		return _run_elevated([args], timeout)[0]
	try:
		return _exec(args, timeout)
	except subprocess.TimeoutExpired:
		log.debugWarning("Network Tools: command timed out after %ss: %s", timeout, _nome_comando(args))
		return None, _("Tempo esgotado.")
	except Exception as e:
		log.debugWarning("Network Tools: command failed: %s", _nome_comando(args), exc_info=True)
		return None, str(e)


class Progress:
	"""Acompanhamento de uma tarefa longa (varredura, teste de velocidade)
	para quem usa leitor de tela: avisos falados POUCOS e espacados (em
	faixas de porcentagem, com intervalo minimo entre eles - nunca uma
	fala por item, o que inundaria a fila de fala do NVDA), mais um bip
	curto e discreto de vez em quando (tom que sobe com o progresso) e um
	sinal de cancelamento (threading.Event) que a tarefa consulta. Nao
	conhece wx/ui/tones: quem usa passa as funcoes `announce(pct)` e
	`beep(pct)` (ver globalPlugins/networkTools.py).
	"""

	def __init__(self, total=0, announce=None, beep=None, pct_step=25,
			min_announce_interval=4.0, min_beep_interval=2.0, tick_beeps=True):
		self.total = max(int(total), 0)
		self.done = 0
		self.cancel_event = threading.Event()
		self._announce = announce
		self._beep = beep
		self._pct_step = max(int(pct_step), 1)
		self._min_announce = float(min_announce_interval)
		self._min_beep = float(min_beep_interval)
		# tick_beeps=False: o bip vem so de start_beeps() (periodico), nao a cada tick.
		self._tick_beeps = tick_beeps
		self._next_pct = self._pct_step
		self._last_announce = time.monotonic()
		# -inf: o primeiro bip sai sempre, mesmo logo apos ligar o computador
		# (time.monotonic() pequeno).
		self._last_beep = float("-inf")
		self._lock = threading.Lock()
		self._ticker = None
		self._ticker_stop = threading.Event()

	@property
	def cancelled(self):
		return self.cancel_event.is_set()

	def cancel(self):
		self.cancel_event.set()

	def percent(self):
		if not self.total:
			return 0
		return min(100, int(self.done * 100 / self.total))

	def tick(self, n=1):
		"""Conta n itens concluidos e, se for hora, avisa/da o bip."""
		with self._lock:
			self.done += n
			pct = self.percent()
			agora = time.monotonic()
			falar = None
			bipar = None
			if self._beep and self._tick_beeps and agora - self._last_beep >= self._min_beep:
				self._last_beep = agora
				bipar = pct
			# So avisa quando passa da proxima faixa E ja passou o
			# intervalo minimo; faixas puladas viram UM aviso so (o da
			# porcentagem atual), nunca varios de uma vez. 100% nao e
			# avisado aqui (o resultado final ja fala).
			if (self._announce and pct >= self._next_pct and pct < 100
					and agora - self._last_announce >= self._min_announce):
				falar = pct
				self._next_pct = (pct // self._pct_step + 1) * self._pct_step
				self._last_announce = agora
		if bipar is not None:
			self._safe(self._beep, bipar)
		if falar is not None:
			self._safe(self._announce, falar)

	def start_beeps(self, interval=3.0):
		"""Para tarefas sem contagem de itens: bip periodico em thread
		propria ate finish()."""
		if not self._beep or self._ticker is not None:
			return
		def _loop():
			while not self._ticker_stop.wait(interval):
				self._safe(self._beep, self.percent())
		self._ticker = threading.Thread(target=_loop, daemon=True)
		self._ticker.start()

	def finish(self):
		self._ticker_stop.set()

	@staticmethod
	def _safe(fn, *args):
		try:
			fn(*args)
		except Exception:
			log.debugWarning("Network Tools: progress callback failed", exc_info=True)


# Chamado (sem argumentos) quando uma tarefa em segundo plano termina com
# excecao. O plugin define isto para avisar o usuario por voz; fora do
# NVDA (testes) fica None e so o log registra.
worker_error_handler = None


def run_bg(fn):
	"""Dispara fn() em uma thread daemon separada. Uma excecao nao tratada
	dentro de fn() deixaria o usuario do leitor de tela em silencio total
	depois do "aguarde": aqui ela vai para o log do NVDA e o
	worker_error_handler (se houver) avisa por voz."""
	origem = origem_atual()
	def _guard():
		_origem_ctx.o = origem
		try:
			fn()
		except Exception:
			log.error("Network Tools: background task failed", exc_info=True)
			h = worker_error_handler
			if h is not None:
				try:
					h()
				except Exception:
					log.debugWarning("Network Tools: worker_error_handler failed", exc_info=True)
	threading.Thread(target=_guard, daemon=True).start()


def run_async(args, cb, timeout=30):
	def _w():
		ok, out = run(args, timeout)
		cb(ok, out)
	run_bg(_w)


def run_rc_async(args, cb, timeout=30, admin=False):
	"""Como run_async(), mas entrega cb(returncode, texto) - ver run_rc()."""
	def _w():
		rc, out = run_rc(args, timeout, admin)
		cb(rc, out)
	run_bg(_w)


def http(url, timeout=10):
	"""Requisicao GET simples. Usado pelas funcoes que consultam servicos
	publicos de leitura (geolocalizacao de IP, teste de velocidade) - nada
	no complemento precisa mais de POST desde que o teste de porta externo
	(canyouseeme.org) foi substituido por um teste local."""
	t0 = time.monotonic()
	try:
		req = urllib.request.Request(
			url, headers={"User-Agent": "Mozilla/5.0 NVDA-NetworkTools/9"}
		)
		with urllib.request.urlopen(req, timeout=timeout) as r:
			corpo = r.read().decode("utf-8", errors="replace")
			log_command("HTTP GET " + url, getattr(r, "status", 200), "%d characters" % len(corpo),
				(time.monotonic() - t0) * 1000)
			return True, corpo
	except Exception as e:
		log.debugWarning("Network Tools: HTTP request failed: %s", url, exc_info=True)
		log_command("HTTP GET " + url, None, str(e), (time.monotonic() - t0) * 1000)
		return False, str(e)


def http_async(url, cb, timeout=10):
	def _w():
		ok, body = http(url, timeout)
		cb(ok, body)
	run_bg(_w)


def fmt(*pairs):
	return "\n".join(f"{k}: {v}" for k, v in pairs if v)


def format_speed(bps):
	mbps = bps / 1_000_000
	if mbps >= 1000:
		gbps = mbps / 1000
		return f"{gbps:.0f} Gbps" if gbps == int(gbps) else f"{gbps:.1f} Gbps"
	return f"{int(round(mbps))} Mbps"
