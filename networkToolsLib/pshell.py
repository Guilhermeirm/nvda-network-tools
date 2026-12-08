# -*- coding: utf-8 -*-
# Funcoes que dependem do PowerShell - isoladas neste modulo DE PROPOSITO,
# em vez de misturadas com netinfo.py. O resto do complemento usa so
# netsh/ipconfig/ping/tracert/etc nativos, que respondem quase
# instantaneamente porque ja fazem parte do processo do Windows. O
# PowerShell tem um custo de inicializacao de alguns segundos (precisa
# subir o runtime .NET) e pode estar bloqueado por politica de grupo em
# ambientes corporativos/escolares - por isso so entra aqui, em
# funcionalidades que genuinamente ganham algo que o netsh nao oferece
# (saida estruturada em JSON com nomes de campo sempre em ingles,
# independente do idioma do Windows; cmdlets sem equivalente nativo tao
# rico). Sempre com powershell_available() checado antes, e um aviso
# claro pro usuario quando nao estiver disponivel - nunca travando nem
# falhando silenciosamente.

import json
import subprocess
import threading
import time

from .sysutils import log, sys_exe, popen_kwargs, run_rc, log_command

# Cache do resultado de powershell_available(). Um "sim" vale pela sessao
# inteira do NVDA (o teste custa os mesmos poucos segundos de inicializacao
# que estamos tentando poupar). Um "nao" so vale por _RETRY_SECONDS: um
# unico timeout na primeira chamada (maquina lenta, antivirus varrendo o
# powershell.exe) nao pode desligar o recurso ate reiniciar o NVDA.
_available_cache = None
_unavailable_since = 0.0
_RETRY_SECONDS = 60.0
_PROBE_TIMEOUT = 30
_probe_lock = threading.Lock()
# Motivo da ultima falha do teste de disponibilidade: "missing" (executavel
# nao existe), "blocked" (politica de execucao/AppLocker/Group Policy ou
# acesso negado ao iniciar o processo), "timeout" (nao respondeu a tempo -
# maquina lenta, antivirus varrendo) ou "failed" (outro erro). Detectado por
# TIPO de excecao e por identificadores de erro do proprio PowerShell
# ("UnauthorizedAccess", "PSSecurityException"), que nao sao traduzidos -
# nao por frases do idioma do Windows.
_failure_kind = None
_BLOCK_MARKERS = (b"unauthorizedaccess", b"pssecurityexception", b"executionpolicy",
	b"applocker", b"constrainedlanguage")

# Forca a saida em UTF-8: o PowerShell 5.1 escreve no stdout redirecionado
# usando a pagina de codigo OEM do console, e nomes de adaptador com
# acento ("Conexao local", "Conexion de area local") chegariam corrompidos.
_UTF8_PREFIX = "try{[Console]::OutputEncoding=[System.Text.Encoding]::UTF8}catch{}; "


def _powershell_args(command):
	return [sys_exe("powershell"), "-NoProfile", "-NonInteractive", "-Command", command]


def powershell_available():
	"""Testa se o PowerShell responde neste computador. False tanto se
	o executavel nao existe quanto se a politica de execucao/Group
	Policy bloqueia scripts - quem chama nao precisa (nem consegue)
	distinguir os dois casos, so sabe que essa funcionalidade nao vai
	funcionar aqui e deve avisar o usuario com clareza em vez de travar.
	O resultado positivo fica em cache; o negativo e reavaliado depois de
	_RETRY_SECONDS."""
	global _available_cache, _unavailable_since, _failure_kind
	with _probe_lock:
		if _available_cache is True:
			return True
		if _available_cache is False and time.monotonic() - _unavailable_since < _RETRY_SECONDS:
			return False
		try:
			r = subprocess.run(
				_powershell_args("1"),
				capture_output=True, timeout=_PROBE_TIMEOUT, **popen_kwargs())
			_available_cache = (r.returncode == 0)
			if not _available_cache:
				bruto = ((r.stderr or b"") + (r.stdout or b"")).lower().replace(b" ", b"")
				_failure_kind = "blocked" if any(m in bruto for m in _BLOCK_MARKERS) else "failed"
		except FileNotFoundError:
			_available_cache = False
			_failure_kind = "missing"
		except PermissionError:
			_available_cache = False
			_failure_kind = "blocked"
		except subprocess.TimeoutExpired:
			_available_cache = False
			_failure_kind = "timeout"
		except Exception:
			_available_cache = False
			_failure_kind = "failed"
		if _available_cache:
			_failure_kind = None
		else:
			_unavailable_since = time.monotonic()
		return _available_cache


def failure_kind():
	"""Por que o PowerShell nao esta disponivel ("missing", "blocked",
	"timeout", "failed") ou None se esta disponivel / ainda nao testado.
	Serve so para escolher a mensagem falada mais util para a pessoa."""
	return _failure_kind


def _ps_escape(value):
	"""Escapa um valor pra uso seguro dentro de uma string de aspas
	simples do PowerShell (dobra cada aspa simples - convencao padrao do
	proprio PowerShell pra isso). Usado em todo valor vindo de fora
	(nome de interface, host digitado pelo usuario) antes de entrar num
	comando montado como texto."""
	return str(value).replace("'", "''")


def _run_json(command, timeout=20):
	"""Roda um comando/pipeline do PowerShell que termina em
	"| ConvertTo-Json -Depth 4" e devolve o resultado ja parseado (dict
	ou list). Devolve None se o PowerShell nao estiver disponivel, o
	comando falhar, ou a saida nao for JSON valido - quem chama trata
	None uniformemente como "essa informacao nao pode ser obtida agora",
	sem precisar saber o motivo exato (nao disponivel? sem permissao?
	adaptador nao encontrado? tudo vira a mesma orientacao pro usuario:
	tentar de novo ou usar as ferramentas nativas de sempre)."""
	if not powershell_available():
		return None
	t0 = time.monotonic()
	try:
		r = subprocess.run(
			_powershell_args(_UTF8_PREFIX + command),
			capture_output=True, timeout=timeout, **popen_kwargs())
		log_command("powershell -Command " + command[:400], r.returncode,
			r.stdout.decode("utf-8-sig", errors="replace"), (time.monotonic() - t0) * 1000)
		if r.returncode != 0:
			return None
		# A saida e forcada para UTF-8 por _UTF8_PREFIX; utf-8-sig tolera um
		# BOM eventual e errors=replace evita quebrar a leitura inteira.
		out = r.stdout.decode("utf-8-sig", errors="replace").strip()
		if not out:
			return None
		return json.loads(out)
	except Exception:
		log.debugWarning("Network Tools: PowerShell query failed", exc_info=True)
		return None


def adapter_rich_diagnostics(iface):
	"""Diagnostico avancado de UM adaptador via PowerShell, combinando
	tres cmdlets que juntos dao acesso a informacao que o netsh
	simplesmente nao expoe: MTU e metrica de rota (Get-NetIPInterface) e
	contadores de erro/descarte de pacotes (Get-NetAdapterStatistics),
	junto com a configuracao de IP basica (Get-NetIPConfiguration) para
	contexto. Devolve um dict ou None (PowerShell indisponivel, comando
	falhou, ou adaptador nao encontrado).

	DNSServers vem como LISTA (nao mais uma string ja unida) porque o
	Windows devolve os servidores DNS misturando IPv4 e IPv6 sem ordem
	semantica nenhuma (ex.: um link-local IPv6 aparecendo entre dois
	IPv4) - quem chama decide como ordenar/formatar pra exibicao (ver
	_psh_adapter em globalPlugins/networkTools.py)."""
	alias = _ps_escape(iface)
	cmd = (
		f"$cfg = Get-NetIPConfiguration -InterfaceAlias '{alias}' -ErrorAction SilentlyContinue; "
		f"$ipIf = Get-NetIPInterface -InterfaceAlias '{alias}' -AddressFamily IPv4 -ErrorAction SilentlyContinue; "
		f"$stats = Get-NetAdapterStatistics -Name '{alias}' -ErrorAction SilentlyContinue; "
		"[PSCustomObject]@{"
		"InterfaceAlias=$cfg.InterfaceAlias;"
		"InterfaceDescription=$cfg.InterfaceDescription;"
		"IPv4Address=($cfg.IPv4Address.IPAddress -join ', ');"
		"IPv4Gateway=$cfg.IPv4DefaultGateway.NextHop;"
		"DNSServers=@($cfg.DNSServer.ServerAddresses);"
		"Mtu=$ipIf.NlMtu;"
		"InterfaceMetric=$ipIf.InterfaceMetric;"
		"ConnectionState=[string]$ipIf.ConnectionState;"
		"ReceivedBytes=$stats.ReceivedBytes;"
		"SentBytes=$stats.SentBytes;"
		"OutboundDiscardedPackets=$stats.OutboundDiscardedPackets;"
		"OutboundPacketErrors=$stats.OutboundPacketErrors;"
		"ReceivedDiscardedPackets=$stats.ReceivedDiscardedPackets;"
		"ReceivedPacketErrors=$stats.ReceivedPacketErrors"
		"} | ConvertTo-Json -Depth 4"
	)
	dados = _run_json(cmd)
	if not isinstance(dados, dict) or not dados.get("InterfaceAlias"):
		return None
	return dados


def _normaliza_lista(dados):
	"""ConvertTo-Json devolve um dict (e nao uma lista) quando o pipeline
	tem um unico objeto - uniformiza para lista de dicts."""
	if isinstance(dados, dict):
		return [dados]
	if isinstance(dados, list):
		return [d for d in dados if isinstance(d, dict)]
	return []


def ipv6_bindings():
	"""Estado do protocolo IPv6 (componente ms_tcpip6) em cada adaptador:
	lista de dicts {Name, Status, Enabled}. So adaptadores que tem esse
	componente. Devolve None se o PowerShell nao estiver disponivel ou a
	consulta falhar. Windows desativa o IPv6 por adaptador (a caixa
	"Protocolo IP versao 6" nas propriedades da conexao); com ele
	desligado o adaptador nem chega a ter endereco link-local."""
	cmd = (
		"Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object { "
		"$b = Get-NetAdapterBinding -Name $_.Name -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue; "
		"if ($b) { [PSCustomObject]@{Name=$_.Name; Status=[string]$_.Status; Enabled=[bool]$b.Enabled} } "
		"} | ConvertTo-Json -Depth 3"
	)
	dados = _run_json(cmd, timeout=30)
	if dados is None:
		return None
	return [d for d in _normaliza_lista(dados) if d.get("Name")]


def set_ipv6_enabled(nome, ativar):
	"""Liga (ativar=True) ou desliga o IPv6 no adaptador `nome`. Exige
	Administrador: com o NVDA sem elevacao, roda elevado (pedido de
	permissao do Windows - ver sysutils.run_rc). Devolve (ok, saida): saida
	e o texto de erro do PowerShell quando falha."""
	if not powershell_available():
		return False, ""
	cmd = "%s-NetAdapterBinding -Name '%s' -ComponentID ms_tcpip6 -ErrorAction Stop" % (
		"Enable" if ativar else "Disable", _ps_escape(nome))
	rc, saida = run_rc(
		["powershell", "-NoProfile", "-NonInteractive", "-Command", _UTF8_PREFIX + cmd],
		timeout=40, admin=True)
	return rc == 0, (saida or "").strip()
