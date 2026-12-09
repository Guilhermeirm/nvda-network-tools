# -*- coding: utf-8 -*-
# Network Tools para NVDA v9
# Atalho: NVDA+Shift+R
# Estrutura: PONTO DE ENTRADA unico em globalPlugins/ (sem subpasta,
# sem __init__.py aqui dentro) - padrao confirmado pelo Developer Guide
# oficial do NVDA 2026. Uma tentativa anterior de transformar isto num
# pacote (globalPlugins/networkTools/__init__.py) impediu o NVDA de
# carregar o complemento, entao esse formato de arquivo unico e
# obrigatorio para o ponto de entrada.
#
# A logica do complemento (coleta/interpretacao de dados de rede,
# dialogos wx, utilitarios de sistema) mora em networkToolsLib/, um
# pacote comum na RAIZ do addon (fora de globalPlugins/, entao o
# globalPluginHandler nunca o enxerga como candidato a plugin). As
# poucas linhas abaixo colocam a raiz do addon no sys.path para permitir
# o import normal - a mesma tecnica usada por outros complementos do
# NVDA que empacotam bibliotecas auxiliares proprias.
#
# Internacionalizacao: todos os textos exibidos ao usuario passam pela
# funcao _() (gettext), instalada por addonHandler.initTranslation().
# As traducoes ficam em locale/<idioma>/LC_MESSAGES/nvda.po (.mo).
# O idioma original do codigo (texto-fonte do catalogo) e portugues do
# Brasil; se o NVDA estiver em um idioma sem arquivo de traducao, o
# texto em portugues e usado como ultimo recurso (comportamento padrao
# do gettext).

import os
import sys

_ADDON_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ADDON_ROOT not in sys.path:
	sys.path.insert(0, _ADDON_ROOT)

import threading
import concurrent.futures
import subprocess
import re
import json
import socket
import ipaddress
import time
import datetime
import statistics
import webbrowser

import wx
import gui
import ui
import tones
import addonHandler
import globalPluginHandler
import config
import globalVars
from scriptHandler import script

addonHandler.initTranslation()
# A documentacao oficial da NVDA e explicita: initTranslation() deve ser
# chamado no topo de CADA modulo Python do addon que usa _() - nao uma
# vez so aqui. Os outros arquivos do addon (dialogs.py, netinfo.py,
# settingsPanel.py, sysutils.py) tem cada um a propria chamada; uma
# teoria anterior (capturar so uma copia do builtin em cada modulo) se
# provou incorreta na pratica, confirmado ao vivo pelo usuario num teste
# com a NVDA em espanhol - o painel de Configuracoes continuava
# aparecendo em portugues ate cada modulo passar a chamar
# initTranslation() por conta propria.

from networkToolsLib import regexes as rx
from networkToolsLib import sysutils as su
from networkToolsLib import netinfo as net
from networkToolsLib import probes
from networkToolsLib import firewall as fw
from networkToolsLib import dialogs as dlg
from networkToolsLib import pshell as psh
from networkToolsLib import menuitems
from networkToolsLib.settingsPanel import NetworkToolsSettingsPanel
from gui.settingsDialogs import NVDASettingsDialog

ADDON_SUMMARY = "Network Tools"

# ---------------------------------------------------------------------------
# Configuracao persistente (config.conf) - hoje so guarda a interface de
# rede escolhida manualmente pelo usuario (string vazia = automatico,
# comportamento de sempre). Registrado uma vez na importacao do modulo.
# ---------------------------------------------------------------------------
config.conf.spec["networkTools"] = {
	"selectedInterface":   "string(default='')",
	"commandLog":          "boolean(default=true)",
	"monitorAutoStart":    "boolean(default=false)",
	"monitorInterval":     "integer(default=10,min=3,max=300)",
	"monitorLatencyLimit": "integer(default=0,min=0,max=10000)",
	"monitorStatsWindow":  "integer(default=5,min=0,max=1440)",
	"hiddenMenus":         "string_list(default=list())",
	"ifacesOnlyActive":    "boolean(default=false)",
	"hiddenIfaces":        "string_list(default=list())",
	"speedtestDefaultSize": "string(default='medium')",
	"speedtestConnections": "integer(default=4,min=1,max=8)",
	"pingDefaultCount":    "integer(default=4,min=1,max=1000)",
	"tracertDefaultHops":  "integer(default=30,min=1,max=64)",
	"dnsBestTimeout":      "integer(default=2,min=1,max=10)",
	"dnsBestSamples":      "integer(default=5,min=1,max=20)",
	"dnsBestFinalists":    "integer(default=8,min=1,max=20)",
	"dnsTestOneSamples":   "integer(default=10,min=1,max=50)",
	"dnsTestOneTimeout":   "integer(default=2,min=1,max=10)",
	"soundProgressBeeps":  "boolean(default=true)",
	"soundProgressSpeech": "boolean(default=true)",
	"soundTracertBeep":    "boolean(default=true)",
}


def _get_saved_iface():
	try:
		val = config.conf["networkTools"]["selectedInterface"]
	except Exception:
		su.log.debugWarning("Network Tools: could not read the saved interface", exc_info=True)
		return None
	return val or None


def _como_addon(fn):
	"""Embrulha o alvo de uma thread do complemento (ex.: o Monitor de
	Conexao) para os comandos dela entrarem na aba "Segundo plano do
	add-on" do Registro de Comandos."""
	def _w():
		with su.como_addon():
			fn()
	return _w


def _set_saved_iface(name):
	try:
		config.conf["networkTools"]["selectedInterface"] = name or ""
	except Exception:
		su.log.debugWarning("Network Tools: could not save the selected interface", exc_info=True)


# ---------------------------------------------------------------------------
# Menu principal
# ---------------------------------------------------------------------------
# A lista de itens (id_estavel, rotulo_traduzido) mora em
# networkToolsLib/menuitems.py, compartilhada com o painel de configuracoes.

_MENU = menuitems.MAIN_MENU

# ---------------------------------------------------------------------------
# Submenu Firewall
# ---------------------------------------------------------------------------
# As acoes que MUDAM configuracao (criar regra, remover regra) exigem
# Administrador, no mesmo padrao ja usado em Definir IP Estatico/DHCP/
# Reparo de Rede. As de somente leitura (portas em escuta, regras ativas,
# status por perfil, teste local de porta) nao exigem.

_FIREWALL_MENU = [
	# translators: item do submenu de firewall - portas com algo escutando agora
	("fw_listen",     _("Portas Realmente Escutando Agora")),
	# translators: item do submenu de firewall - regras ativas de entrada e de saida
	("fw_rules",      _("Ver Regras de Firewall Ativas (Entrada e Saída)")),
	# translators: item do submenu de firewall - criar regra nova, de entrada ou saida (requer admin)
	("fw_create",     _("Criar Regra de Firewall (Admin)")),
	# translators: item do submenu de firewall - estado ligado/desligado por perfil de rede
	("fw_profiles",   _("Status do Firewall por Perfil")),
	# translators: item do submenu de firewall - testar localmente se uma porta esta escutando e liberada no firewall
	("fw_local_test", _("Testar Porta Localmente")),
]

# ---------------------------------------------------------------------------
# Submenu DNS
# ---------------------------------------------------------------------------
# "Aplicar DNS Personalizado" MUDA configuracao (requer Administrador, mesmo
# padrao ja usado em Definir IP Estatico/DHCP/Reparo de Rede/Firewall). "Ver
# Servidores DNS Atuais" e so consulta, nao exige.

_DNS_MENU = [
	# translators: item do submenu DNS - consultar os servidores DNS configurados agora
	("dns_view",  _("Ver Servidores DNS Atuais")),
	# translators: item do submenu DNS - testar varios servidores DNS publicos conhecidos e sugerir o mais rapido (a aplicacao, se confirmada, requer admin)
	("dns_best",  _("Buscar Melhor DNS")),
	# translators: item do submenu DNS - aplicar um servidor DNS escolhido pelo usuario, com teste previo (requer admin)
	("dns_apply", _("Aplicar DNS Personalizado (Admin)")),
	# translators: item do submenu DNS - gerenciar a lista inteira de servidores testados pela Busca de Melhor DNS (adicionar, editar, remover, inclusive os pre-configurados)
	("dns_manage", _("Gerenciar Servidores DNS")),
	# translators: item do submenu DNS - testar um unico servidor DNS avulso, sem afetar a lista gerenciada nem a configuracao do sistema
	("dns_test_one", _("Testar um Servidor DNS")),
]

# ---------------------------------------------------------------------------
# Submenu Reparo e Limpeza DNS
# ---------------------------------------------------------------------------
# Cada etapa que antes rodava sempre junta, sem escolha, agora tem seu
# proprio item - o usuario decide exatamente o que rodar. "Reparo
# Completo" continua existindo pra quem so quer o botao de sempre, e roda
# a mesma sequencia de 4 passos que o antigo item unico "(Admin)" ja
# rodava (flushdns + release + renew + winsock reset) - os dois itens
# novos (registrar DNS, resetar TCP/IP) ficam de fora do "Completo" de
# proposito, pra nao mudar o que esse botao ja fazia antes.
_FLUSH_MENU = [
	# translators: item do submenu de reparo - limpa o cache DNS local (requer admin)
	("flush_dns",      _("Limpar Cache DNS (Admin)")),
	# translators: item do submenu de reparo - reenvia o nome da maquina para o servidor DNS (requer admin)
	("flush_register", _("Registrar DNS Novamente (Admin)")),
	# translators: item do submenu de reparo - libera e renova o endereco IP via DHCP (requer admin)
	("flush_renew",    _("Renovar IP (Admin)")),
	# translators: item do submenu de reparo - reseta a pilha de sockets do Windows, geralmente exige reiniciar o PC (requer admin)
	("flush_winsock",  _("Resetar Pilha Winsock (Admin)")),
	# translators: item do submenu de reparo - reseta toda a pilha TCP/IP para os padroes de fabrica, geralmente exige reiniciar o PC (requer admin)
	("flush_tcpip",    _("Resetar Pilha TCP/IP (Admin)")),
	# translators: item do submenu de reparo - roda a sequencia completa de reparo de uma vez (cache DNS, IP, Winsock) (requer admin)
	("flush_all",      _("Reparo Completo (Admin)")),
]

# ---------------------------------------------------------------------------
# Diagnostico Avancado do Adaptador (PowerShell)
# ---------------------------------------------------------------------------
# Unico ponto do complemento que depende de PowerShell (ver
# networkToolsLib/pshell.py para o porque disso ficar isolado) - expoe
# informacao que o netsh genuinamente nao tem (MTU, metrica de rota,
# contadores de erro/descarte de pacotes por adaptador). Acao direta, sem
# submenu (o teste de porta TCP que morava aqui foi removido - virou uma
# opcao dentro do proprio Ping Inteligente, usando socket puro em vez de
# PowerShell, ja que fazia a mesma coisa por dois caminhos diferentes). So
# consulta, nenhuma acao aqui muda configuracao do sistema, entao nao
# exige Administrador - so exige o PowerShell estar disponivel, checado na
# hora (com aviso claro se nao estiver).

# ---------------------------------------------------------------------------
# Submenu IPv6
# ---------------------------------------------------------------------------
# O Windows mostra o endereco IPv6 configurado, mas nao diz se ele
# realmente funciona (chega na internet). Este submenu e so de consulta -
# nenhuma acao aqui muda configuracao do sistema, entao nada exige
# Administrador.

# ---------------------------------------------------------------------------
# Monitor de Conexao - intervalo de re-deteccao de rede
# ---------------------------------------------------------------------------
# De quanto em quanto tempo (em segundos, independente do intervalo de
# verificacao configuravel) o Monitor confere se o alvo/gateway ainda
# fazem sentido pra rede atual - ver _monitor_start(). Fixo (nao
# configuravel) porque e um detalhe de robustez interno, nao uma
# preferencia que o usuario precisaria ajustar.
_MONITOR_REDETECT_SECONDS = 60

# Depois de o computador sair de suspensao/hibernacao, a rede costuma
# levar alguns segundos para voltar (o Wi-Fi precisa reassociar, o DHCP
# precisa responder). Durante esta janela, uma checagem que falha NAO
# conta como queda nem gera aviso por voz - so depois dela, se a rede
# ainda nao voltou, o aviso normal e dado.
_MONITOR_RESUME_GRACE_SECONDS = 30

# Quantos ciclos seguidos do monitor podem falhar com erro inesperado
# antes de avisar o usuario por voz (o erro completo vai pro log do
# NVDA desde o primeiro).
_MONITOR_MAX_ERRORS = 3

# Diferenca minima (em segundos) entre o relogio de parede e o tempo
# "acordado" do sistema para considerar que o computador dormiu entre
# dois ciclos do monitor. Cobre suspensoes curtas (alguns segundos) que
# um limite fixo de "ciclo demorou demais" nunca pegaria.
_MONITOR_SLEEP_MIN_SECONDS = 3

# Se, ao detectar que o computador dormiu, ja havia uma queda ABERTA que
# comecou ate este tempo antes da ultima checagem, ela foi a rede caindo
# porque o sistema estava entrando em suspensao (o Wi-Fi costuma ser
# desligado antes de a thread congelar) - nao uma queda real. A queda e
# desfeita (nao conta nas estatisticas).
_MONITOR_SLEEP_ENTRY_SECONDS = 120

# De quanto em quanto tempo, no maximo, o estado do adaptador (ligado ou
# desconectado) e consultado enquanto a conexao esta fora do ar.
_MONITOR_ADAPTER_CHECK_SECONDS = 10

# Depois que o adaptador volta (Wi-Fi religado, cabo plugado), a rede
# ainda leva alguns segundos para responder (associar, DHCP, DNS). Nesse
# intervalo, falhas nao contam como queda.
_MONITOR_RECONNECT_GRACE_SECONDS = 20

# Enquanto a conexao NAO esta estavel (caiu, esta reconectando, acabou de
# acordar), o Monitor checa a cada poucos segundos em vez de esperar o
# intervalo configurado - assim tanto a queda quanto a volta sao
# percebidas rapido. O intervalo configurado vale so para o estado estavel.
_MONITOR_FAST_SECONDS = 2

# Enquanto espera o proximo ciclo, o Monitor olha o estado do adaptador
# (leitura nativa, barata) neste ritmo e antecipa o ciclo se ele mudou -
# Wi-Fi desligado ou religado e percebido em ~1 s, nao no proximo ciclo.
_MONITOR_LINK_POLL_SECONDS = 1.0

# Adaptador fora do ar (Wi-Fi desligado, cabo solto): o aviso falado so sai
# depois deste tempo, para dar chance de a tela apagar/o computador suspender
# - em notebooks com "espera moderna" o Windows derruba o Wi-Fi ANTES de
# congelar os programas, e anunciar isso seria falso: e o sistema dormindo.
_MONITOR_OFFLINE_CONFIRM_SECONDS = 1.0

# Quando o Windows NAO diz que o usuario desligou o Wi-Fi (rastro do radio
# ainda ligado: perda de sinal, ou o computador indo dormir) - e tambem para
# adaptador de cabo - o aviso espera mais: o sistema leva ~6 s entre derrubar
# a rede e de fato suspender (medido nos logs de teste), e uma queda dessas
# nao e uma acao do usuario que precise de resposta instantanea.
_MONITOR_OFFLINE_SLOW_CONFIRM_SECONDS = 8.0

# Se a tela apagou ate este tempo antes de o adaptador cair (ou esta apagada
# agora), a queda do adaptador e atribuida ao computador indo dormir e o
# aviso nao e dado.
_MONITOR_DISPLAY_OFF_WINDOW_SECONDS = 5

# Uma falha NOVA das sondas (rede que estava boa) so vira "queda" depois
# deste tempo de falha continua. Quando o Wi-Fi e desligado ou o computador
# comeca a dormir, as sondas falham 100-300 ms ANTES de o adaptador aparecer
# como fora do ar; sem esta confirmacao esse instante era contado como queda.
_MONITOR_DROP_CONFIRM_SECONDS = 1.0

# Rede de seguranca: se uma queda foi contada e o adaptador aparece fora do
# ar ate este tempo depois (um ciclo de sondas lentas dura ate ~4 s), a
# queda era so o comeco da transicao - e desfeita (nao entra em "quedas"
# nem no tempo sem conexao).
_MONITOR_DROP_ABSORB_SECONDS = 4.0

# Aviso de latencia alta (ver _monitor_latencia): quantas verificacoes
# seguidas acima do limite confirmam o aviso (um pico isolado nao conta), e
# a fracao do limite abaixo da qual a latencia e considerada normalizada
# (histerese, para nao avisar "alta/normal" a cada oscilacao em torno do
# limite).
_MONITOR_LAT_CONFIRM = 2
_MONITOR_LAT_RECOVER = 0.8
# Eventos guardados por rede no historico do Monitor.
_MONITOR_EVENTS_MAX = 200
# Amostras de latencia guardadas por rede e por alvo (roteador / DNS): com
# verificacao a cada 3 s sao cerca de 16 h; as mais antigas saem primeiro.
_MONITOR_SAMPLES_MAX = 20000
# Duracao maxima de uma pausa do Monitor, em minutos.
_MONITOR_PAUSE_MAX_MINUTES = 240

# Nomes de adaptador que indicam Wi-Fi (reserva para quando o netsh wlan
# nao lista o adaptador, por exemplo com o radio desligado).
_RX_NOME_WIFI = re.compile(
	r"wi-?fi|wlan|wireless|sem fio|inal[aá]mbric|sans.fil|drahtlos|senza fili|беспровод|无线", re.I)

# ---------------------------------------------------------------------------
# Teste de Velocidade da Internet - presets de tamanho
# ---------------------------------------------------------------------------
# Nao e um submenu de navegacao como os outros (DNS/IPv6/Firewall): e so
# uma escolha unica perguntada antes do teste rodar, entao nao tem
# dispatch proprio nem _return_menu dedicado. Cada item: (id, rotulo,
# bytes de download, bytes de upload).
# _SPEEDTEST_SIZES foi movida para net.speedtest_sizes() - fonte unica
# de verdade compartilhada com settingsPanel.py (ver comentario la e em
# netinfo.py para o motivo: as duas copias tinham dessincronizado na
# pratica antes dessa mudanca).

_IPV6_MENU = [
	# translators: item do submenu IPv6 - testa se o IPv6 realmente sai para a internet
	("ipv6_conn",  _("Teste de Conectividade IPv6")),
	# translators: item do submenu IPv6 - testa se o DNS resolve enderecos IPv6 (AAAA) e se da para conectar neles
	("ipv6_dns",   _("Teste de DNS IPv6")),
	# translators: item do submenu IPv6 - roda todos os testes de uma vez e da uma conclusao unica
	("ipv6_diag",  _("Diagnóstico IPv6 Completo")),
	# translators: item do submenu IPv6 - liga ou desliga o protocolo IPv6 em cada adaptador de rede (requer Administrador)
	("ipv6_toggle", _("Ativar ou Desativar IPv6 no Adaptador (Admin)")),
]

# ---------------------------------------------------------------------------
# Submenu Varredura de Dispositivos
# ---------------------------------------------------------------------------
# Dois itens relacionados: a varredura em si (sempre offline, so rede
# local), e a atualizacao opcional da base completa de fabricantes por
# MAC (usa internet, so quando pedido - ver _update_oui_database). Ficam
# juntos porque a segunda so existe pra enriquecer o resultado da
# primeira.
_SCAN_MENU = [
	# translators: item do submenu de varredura - varre a rede local por dispositivos (ping+ARP+portas)
	("scan_run",   _("Varredura de Dispositivos")),
	# translators: item do submenu de varredura - baixa a base completa de fabricantes por MAC da IEEE (opcional, usa internet, so quando pedido)
	("oui_update", _("Atualizar Base de Fabricantes Completa")),
]

# ---------------------------------------------------------------------------
# Plugin Global
# ---------------------------------------------------------------------------


class GlobalPlugin(globalPluginHandler.GlobalPlugin):

	scriptCategory = ADDON_SUMMARY

	def __init__(self, *args, **kwargs):
		super().__init__(*args, **kwargs)
		# Tarefa longa em andamento (su.Progress) - enquanto existir, o
		# Escape fica ligado ao cancelamento (ver _task_start).
		self._task = None
		self._mon = None
		self._mon_on = False
		self._mon_wake = None
		# Numero de sessao do Monitor - incrementado toda vez que liga
		# (ver _monitor_start). A thread "vigia" de mudanca de rede (ver
		# NotifyAddrChange em sysutils.py) fica bloqueada esperando um
		# evento do Windows que pode demorar a acontecer; se o usuario
		# desligar e ligar o Monitor de novo nesse meio tempo, uma vigia
		# "orfa" da sessao anterior poderia acordar depois e mexer no
		# estado da sessao NOVA por engano. Cada vigia guarda consigo o
		# numero da sessao em que nasceu e confere se ainda bate antes de
		# fazer qualquer coisa - se nao bate, e uma vigia orfa, e so sai
		# sem efeito nenhum.
		self._mon_generation = 0
		# Estado estendido do monitor - preenchido quando ligado (ver
		# _monitor_toggle), consultado por _monitor_status sem precisar
		# esperar o proximo evento de queda/retomada.
		self._mon_start_ts = None
		# Estatisticas SEPARADAS por rede (SSID do Wi-Fi, ou MAC do
		# gateway para Ethernet/outros - ver _resolve_network_identity)
		# - cada valor e um dict com target/gateway/iface_name/
		# latencies/gw_latencies/drop_count/down_since/offline_since/
		# total_down_seconds/total_checks/last_latency_ms/
		# last_gw_latency_ms/last_scope/last_active_ts. Trocar de rede
		# NAO perde o historico da rede anterior - so passa a acumular
		# num dict diferente; voltar a uma rede ja visitada nesta sessao
		# CONTINUA de onde parou, sem perder nada (reiniciar a NVDA e a
		# unica coisa que zera tudo, ja que isto nunca e salvo em
		# disco - decisao deliberada, pra nao precisar lidar com
		# retencao/privacidade de guardar nomes de rede permanentemente).
		self._mon_networks = {}
		self._mon_current_network_id = None
		# Pausa do Monitor (instante em que termina) e pedido de "Verificar
		# agora" (instante do pedido) - ver _monitor_pause e _monitor_check_now.
		self._mon_pause_until = None
		self._mon_check_req = None
		# Para qual menu voltar depois de uma acao terminar (resultado,
		# mensagem, ou cancelamento no meio do caminho). _dispatch e
		# _dispatch_firewall atualizam isto ANTES de chamar o metodo da
		# acao escolhida - assim _back()/_say()/_show() sempre devolvem o
		# usuario ao menu de onde ele veio (principal ou Firewall), em vez
		# de sempre pular para o menu principal.
		self._return_menu = self._show_menu

		# Lista de interfaces ja lida (ver _interfaces_cached): o menu
		# principal abre na hora com ela, em vez de esperar um netsh.
		self._ifaces_cache = None
		self._ifaces_ts = 0.0

		# Excecao nao tratada numa tarefa em segundo plano: sem isto o
		# usuario ficaria em silencio depois do "aguarde" (ver su.run_bg).
		su.worker_error_handler = lambda: wx.CallAfter(
			self._say, _("Ocorreu um erro inesperado. Detalhes no log do NVDA."))
		su.command_log_enabled = config.conf["networkTools"]["commandLog"]
		# Aviso falado logo antes do pedido de permissao de Administrador
		# (ver su.run_rc(admin=True)): o Windows mostra o UAC em seguida.
		su.elevation_notice = lambda: wx.CallAfter(ui.message, _(
			"Esta ação precisa de Administrador. O Windows vai pedir "
			"permissão: confirme na janela que abrir."))

		NVDASettingsDialog.categoryClasses.append(NetworkToolsSettingsPanel)
		self._prefetch_interfaces()
		if config.conf["networkTools"]["monitorAutoStart"] and not self._oculto("monitor"):
			self._monitor_start(announce=False)

	# Atalho NVDA+Shift+R - padrao exato do Developer Guide oficial
	@script(
		# translators: descricao do comando no dialogo de gestos de entrada do NVDA
		description=_("Abre o menu do Network Tools"),
		gesture="kb:NVDA+shift+r",
	)
	def script_openMenu(self, gesture):
		wx.CallAfter(self._show_menu)

	@script(
		# translators: descricao do comando no dialogo de gestos de entrada do NVDA
		description=_("Fala o estado atual da conexão de internet"),
		gesture="kb:NVDA+shift+c",
	)
	def script_connectionStatus(self, gesture):
		if self._oculto("monitor"):
			ui.message(_("Função oculta nas configurações do Network Tools."))
			return
		wx.CallAfter(self._speak_connection_status)

	def _task_start(self, total=0, beeps=False, rotulo=None, tick_beeps=True):
		"""Registra uma tarefa longa com avisos de progresso discretos e
		liga o Escape ao cancelamento ENQUANTO ela durar (so durante a
		tarefa: depois o Escape volta a funcionar normalmente nos outros
		programas). Pode ser chamado de qualquer thread. Os bips e a fala
		do percentual respeitam o grupo "Sons" das Configuracoes."""
		conf = config.conf["networkTools"]
		def anuncia(pct):
			wx.CallAfter(ui.message, _("{pct}% concluído.").format(pct=pct))
		def bip(pct):
			wx.CallAfter(tones.beep, 400 + int(pct) * 5, 20)
		prog = su.Progress(
			total,
			announce=anuncia if conf["soundProgressSpeech"] else None,
			beep=bip if conf["soundProgressBeeps"] else None,
			tick_beeps=tick_beeps)
		self._task = prog
		wx.CallAfter(self._task_bind_escape)
		if beeps:
			prog.start_beeps(3.0)
		return prog

	def _task_bind_escape(self):
		if self._task is None:
			return
		try:
			self.bindGesture("kb:escape", "cancelTask")
		except Exception:
			su.log.debugWarning("Network Tools: could not bind Escape for cancel", exc_info=True)

	def _task_end(self, prog):
		prog.finish()
		wx.CallAfter(self._task_end_main, prog)

	def _task_end_main(self, prog):
		if self._task is prog:
			self._task = None
			try:
				self.removeGestureBinding("kb:escape")
			except Exception:
				su.log.debugWarning("Network Tools: could not unbind Escape", exc_info=True)

	def script_cancelTask(self, gesture):
		prog = self._task
		if prog is None or prog.cancelled:
			# Sem tarefa para cancelar: o Escape segue para o programa.
			gesture.send()
			return
		prog.cancel()
		ui.message(_("Cancelando."))

	def _speak_connection_status(self):
		"""Atalho pensado pra situacao em que o usuario esta lendo algo
		(ou digitando) bem na hora em que a conexao cai - o aviso falado
		do Monitor pode passar despercebido (ou ser cortado por uma tecla
		pressionada no momento errado). Isto da um jeito de perguntar "como
		esta minha conexao AGORA" a qualquer momento, sem precisar abrir
		menu nenhum.

		Depende do Monitor estar ligado - a resposta usa o que ELE ja sabe
		(conectado/perdida + latencia MEDIA do adaptador local e de
		DNS/internet, separadas), entao sem o Monitor rodando nao ha nada
		acumulado pra responder. Nao faz uma checagem avulsa nem liga o
		Monitor sozinho - so avisa que esta desativado, e quem quiser usar
		o atalho liga o Monitor primeiro pelo submenu."""
		if not self._mon_on:
			ui.message(_("Monitor desativado."))
			return
		if self._monitor_pausado():
			ui.message(_("Monitor pausado até {hora}.").format(
				hora=time.strftime("%H:%M", time.localtime(self._mon_pause_until))))
			return
		if not self._mon_current_network_id:
			ui.message(_("Monitor ativo, ainda aguardando a primeira verificação."))
			return
		rede = self._mon_networks[self._mon_current_network_id]
		agora = time.time()
		if rede["down_since"] or rede["offline_since"]:
			msg = _("Conexão de rede perdida (há {dur}).").format(
				dur=self._fmt_duration(agora - (rede["down_since"] or rede["offline_since"])))
			motivo = self._motivo_escopo(rede["last_scope"])
			if motivo:
				msg += " — " + motivo
			elif rede["last_scope"] == "local":
				msg += " " + _("O roteador também não está respondendo.")
		elif rede["amostras_dns"]:
			st_dns = self._mon_stats(rede, "amostras_dns")
			st_gw = self._mon_stats(rede, "amostras_gw")
			if st_dns is None:
				# Conectado, mas sem nenhuma verificacao dentro do periodo.
				msg = _("Conectado. Sem verificações nos {periodo}.").format(periodo=self._mon_janela_txt())
			elif st_gw is not None:
				nome_iface = rede["iface_name"] or _("adaptador de rede")
				msg = _(
					"Conectado. Latência média de {iface}: {gw} ms. "
					"Latência média do DNS/internet: {dns} ms."
				).format(iface=nome_iface, gw=round(st_gw["avg"]), dns=round(st_dns["avg"]))
				msg += " " + _("Período: {periodo}.").format(periodo=self._mon_janela_txt())
			else:
				msg = _("Conectado. Latência média do DNS/internet: {ms} ms.").format(ms=round(st_dns["avg"]))
				msg += " " + _("Período: {periodo}.").format(periodo=self._mon_janela_txt())
		else:
			msg = _("Monitor ativo, ainda aguardando a primeira verificação.")
		ui.message(msg)

	# Quanto tempo (s) a lista de interfaces guardada ainda vale para abrir o
	# menu: curto o bastante para um adaptador novo ou um Wi-Fi que ligou/
	# desligou aparecer logo, longo o bastante para reabrir o menu depois de
	# uma acao ser instantaneo.
	_IFACES_MAX_AGE_SECONDS = 15

	def _refresh_interfaces(self):
		"""Le a lista de interfaces agora (netsh) e guarda. Nao guarda uma
		leitura vazia (falha do netsh) para nao esconder as interfaces."""
		with su.como_addon():
			lista = net.list_interfaces()
		if lista:
			self._ifaces_cache = lista
			self._ifaces_ts = time.time()
		return lista

	def _interfaces_cached(self, max_age=None):
		"""Lista de interfaces: a guardada, se tem menos de max_age segundos;
		senao le agora."""
		if max_age is None:
			max_age = self._IFACES_MAX_AGE_SECONDS
		if self._ifaces_cache is not None and time.time() - self._ifaces_ts <= max_age:
			return self._ifaces_cache
		return self._refresh_interfaces()

	def _prefetch_interfaces(self):
		"""Atualiza a lista de interfaces em segundo plano, sem travar nada:
		a proxima abertura do menu ja a encontra pronta."""
		su.run_bg(self._refresh_interfaces)

	def _show_menu(self):
		# net.list_interfaces() dispara um netsh (subprocesso). O menu usa a
		# lista guardada (e a atualiza em segundo plano para a proxima vez) e
		# so le na hora quando nao ha lista ou ela esta velha - antes toda
		# abertura do menu bloqueava a tela esperando o netsh. Alem disso,
		# _build_iface_tabs() e _menu_items_for_iface() reaproveitam a MESMA
		# lista em vez de cada um rodar o comando por conta propria.
		interfaces = self._interfaces_cached()
		self._prefetch_interfaces()
		iface_tabs, initial_idx = self._build_iface_tabs(interfaces)
		initial_iface = iface_tabs[initial_idx][0] if iface_tabs else None
		menu_items = self._menu_items_for_iface(initial_iface, interfaces)
		if not menu_items:
			ui.message(_("Todos os itens do menu estão ocultos. Reative alguns em Preferências, Configurações, Network Tools."))
			return
		gui.mainFrame.prePopup()
		with dlg.MenuDialog(gui.mainFrame, ADDON_SUMMARY, menu_items,
				iface_tabs=iface_tabs, initial_tab_index=initial_idx,
				on_iface_change=self._on_iface_tab_changed) as d:
			ret = d.ShowModal()
			chosen = d.chosen
		gui.mainFrame.postPopup()
		if ret == wx.ID_OK and chosen:
			wx.CallAfter(self._dispatch, chosen)

	@staticmethod
	def _iface_is_wifi(name):
		"""True quando o NOME do adaptador indica claramente um radio
		Wi-Fi (mesmo criterio locale-independente ja usado no restante do
		complemento, via RX_WIFI_IFACE_NAME)."""
		return bool(name) and bool(rx.RX_WIFI_IFACE_NAME.search(name))

	@staticmethod
	def _oculto(item_id):
		"""True se o usuario ocultou este item do menu principal (Configuracoes
		> Network Tools). Item oculto nao aparece no menu e tambem nao roda
		por outro caminho (atalho, inicio automatico, acoes dentro de listas)."""
		try:
			return item_id in config.conf["networkTools"]["hiddenMenus"]
		except Exception:
			su.log.debugWarning("Network Tools: could not read hiddenMenus", exc_info=True)
			return False

	def _menu_items_for_iface(self, iface_name, interfaces=None):
		"""Filtra o item "Informacoes e Senha Wi-Fi" fora da lista de
		acoes quando ele claramente nao se aplica - nao faz sentido
		oferece-lo com uma interface Ethernet selecionada. Todo o resto
		do menu principal e universal e continua aparecendo sempre; so
		este item e tratado como especifico de interface.

		iface_name None = aba "Automatico": aqui nao ha uma interface
		especifica selecionada, entao o item so aparece se um adaptador
		Wi-Fi estiver de fato CONECTADO agora - senao o usuario cairia
		direto num "nenhuma rede Wi-Fi" sem necessidade.

		interfaces: lista ja obtida via net.list_interfaces(), pra quem
		chama (_show_menu) reaproveitar em vez de rodar o netsh nesse
		caso de novo. Se None, busca por conta propria - usado por quem
		chama isso fora do caminho de abertura do menu (troca de aba
		dentro do dialogo ja aberto), onde nao ha lista pronta pra
		reaproveitar mesmo."""
		if iface_name is None:
			if interfaces is None:
				with su.como_addon():
					interfaces = net.list_interfaces()
			show_wifi = any(
				self._iface_is_wifi(i["name"]) and i["connected"]
				for i in interfaces
			)
		else:
			show_wifi = self._iface_is_wifi(iface_name)
		return [item for item in _MENU
			if not self._oculto(item[0]) and (show_wifi or item[0] != "wifi")]

	def _build_iface_tabs(self, interfaces):
		"""Monta a lista de abas de interface (id, rotulo) para o menu
		principal: "Automatico" primeiro, depois uma aba por adaptador
		detectado. Devolve tambem o indice inicial que deve ficar
		selecionado, de acordo com a escolha salva atualmente.

		interfaces: lista ja obtida via net.list_interfaces() por quem
		chama (_show_menu) - ver comentario em _menu_items_for_iface."""
		saved = _get_saved_iface()
		# translators: rotulo curto da primeira aba de interface (modo automatico) - aparece dentro de uma faixa de abas, entao precisa ser curto
		tabs = [(None, _("Automático"))]
		initial_idx = 0
		# As ativas (conectadas) vem primeiro; as desconectadas ficam marcadas
		# no rotulo da aba (o id continua sendo o nome puro do adaptador, que
		# e o que se salva). Com "so as ativas" ligado nas Configuracoes, as
		# desconectadas somem - menos a escolhida (senao a escolha sumiria sem
		# aviso) - e, se nenhuma esta ativa, mostra todas para nao ficar sem
		# opcao.
		# Interfaces que o usuario escolheu ocultar da faixa (Configuracoes): so
		# a faixa muda - a deteccao automatica e as funcoes nao sao afetadas. A
		# escolhida continua visivel e, se sobrar nenhuma, mostra todas.
		ocultas = set(config.conf["networkTools"]["hiddenIfaces"])
		restantes = [x for x in interfaces if x["name"] not in ocultas or x["name"] == saved]
		interfaces = restantes or interfaces
		ativas = [x for x in interfaces if x["connected"]]
		desconectadas = [x for x in interfaces if not x["connected"]]
		if config.conf["networkTools"]["ifacesOnlyActive"] and ativas:
			desconectadas = [x for x in desconectadas if x["name"] == saved]
		for iface in ativas + desconectadas:
			rotulo = iface["name"] if iface["connected"] else _("{name} (desconectada)").format(name=iface["name"])
			tabs.append((iface["name"], rotulo))
			if saved and iface["name"] == saved:
				initial_idx = len(tabs) - 1
		return tabs, initial_idx

	def _on_iface_tab_changed(self, iface_name):
		"""Chamado na hora em que o usuario troca de aba de interface no
		menu principal (Ctrl+Tab ou setas) - aplica a escolha na hora, sem
		precisar confirmar nada, avisa por voz qual interface passou a
		valer, e devolve a lista de acoes recalculada para esta interface
		(hoje isto so muda a presenca do item de Wi-Fi) para que o
		MenuDialog atualize a lista de acoes visivel."""
		_set_saved_iface(iface_name)
		if iface_name:
			ui.message(_("Interface de rede definida como {name}.").format(name=iface_name))
		else:
			ui.message(_("Interface de rede definida como automática."))
		return self._menu_items_for_iface(iface_name)

	def _resolve_iface(self):
		"""Devolve a interface a usar: a escolhida manualmente pelo
		usuario, se ela ainda existir na maquina; senao None, que faz
		cada chamador cair de volta no active_iface() automatico de
		sempre. Se a interface salva sumiu (adaptador USB removido, VPN
		desligada etc.), limpa a escolha em vez de insistir num nome que
		nao existe mais."""
		saved = _get_saved_iface()
		if not saved:
			return None
		names = {i["name"] for i in self._interfaces_cached()}
		if saved not in names:
			# Pode ser lista guardada velha: confirma com uma leitura nova
			# antes de apagar a escolha do usuario.
			names = {i["name"] for i in self._refresh_interfaces()}
		if saved in names:
			return saved
		_set_saved_iface(None)
		return None

	def _resolve_network_identity(self, iface_name, gateway_ip):
		"""Identifica QUAL rede um adaptador esta conectado agora - usado
		pelo Monitor de Conexao como chave nas estatisticas por rede (ver
		_monitor_start), pra separar o historico de cada rede visitada
		durante a sessao em vez de misturar tudo numa media so.

		Wi-Fi usa o SSID (nome da rede) - dois roteadores diferentes tem
		SSIDs diferentes, mesmo que por acaso usem a mesma faixa de IP.
		Qualquer outra coisa (Ethernet, adaptador virtual etc., que nao
		tem SSID nenhum) usa o MAC do gateway - tambem um identificador
		fisico estavel, que nao muda so porque o IP do roteador mudou via
		DHCP.

		Devolve (chave, rotulo_de_exibicao) - nunca falha: se nada for
		identificavel (ex.: SendARP e a consulta de SSID falharam as
		duas), cai de volta pro proprio nome da interface, que sempre
		existe."""
		ssid = net.wifi_ssid_for_iface(iface_name) if iface_name else None
		if ssid:
			return f"wifi:{ssid}", ssid
		mac = net.gateway_mac(gateway_ip) if gateway_ip else None
		if mac:
			# translators: rotulo de uma rede sem SSID (Ethernet ou outro adaptador), identificada pelo MAC do roteador - {iface} e o nome do adaptador (ex. "Ethernet"), {mac} e o endereco MAC do gateway
			return f"mac:{mac}", _("Ethernet ({iface}, roteador {mac})").format(iface=iface_name, mac=mac)
		chave = f"iface:{iface_name}" if iface_name else "iface:desconhecida"
		return chave, (iface_name or _("rede desconhecida"))

	def _get_or_create_network(self, net_id, label, target, gateway, iface_name):
		"""Busca (ou cria, na primeira vez) a entrada de estatisticas de
		uma rede especifica dentro de self._mon_networks - ver o
		comentario completo la (no __init__) para a estrutura de cada
		entrada. Voltar a uma rede ja visitada nesta sessao do Monitor
		REAPROVEITA a entrada existente (soma ao que ja tinha, nao
		reinicia do zero) - so atualiza target/gateway/iface_name, que
		podem ter mudado um pouco mesmo sendo "a mesma rede" (ex.: o
		gateway trocou de IP via DHCP, mas o MAC dele - a chave usada -
		continua o mesmo)."""
		rede = self._mon_networks.get(net_id)
		if rede is None:
			rede = {
				"label": label,
				"target": target,
				"gateway": gateway,
				"iface_name": iface_name,
				"amostras_dns": [],
				"amostras_gw": [],
				"drop_count": 0,
				"down_since": None,
				"offline_since": None,
				"offline_announced": False,
				"offline_last_ts": 0,
				"offline_radio_ts": 0.0,
				"offline_radio_cache": None,
				"falha_desde": None,
				"inet_seen_ok": False,
				"total_down_seconds": 0.0,
				"total_checks": 0,
				"last_latency_ms": None,
				"last_gw_latency_ms": None,
				"last_scope": None,
				"last_check_ts": None,
				"first_seen_ts": time.time(),
				# Historico de eventos desta rede (ver _ev_abre): quedas,
				# adaptador desconectado e periodos de latencia alta.
				"eventos": [],
				"evento_aberto": None,
				"lat_evento": None,
				"lat_alta": False,
				"lat_cont": 0,
			}
			self._mon_networks[net_id] = rede
		else:
			rede["target"] = target
			rede["gateway"] = gateway
			rede["iface_name"] = iface_name
		return rede

	# --- Historico de eventos do Monitor ---

	def _mon_amostra(self, rede, chave, t, ms):
		"""Guarda uma amostra (instante, ms) de latencia da rede, no maximo
		_MONITOR_SAMPLES_MAX por alvo (as mais antigas saem primeiro)."""
		lista = rede[chave]
		lista.append((t, ms))
		if len(lista) > _MONITOR_SAMPLES_MAX:
			del lista[:len(lista) - _MONITOR_SAMPLES_MAX]

	def _mon_janela_min(self):
		"""Periodo das estatisticas, em minutos (0 = desde que o Monitor ligou)."""
		return config.conf["networkTools"]["monitorStatsWindow"]

	def _mon_janela_txt(self):
		"""O periodo das estatisticas como texto falavel."""
		m = self._mon_janela_min()
		if m <= 0:
			# translators: periodo das estatisticas do Monitor - todas as verificacoes desde que ele ligou
			return _("desde que o Monitor ligou")
		# translators: periodo das estatisticas do Monitor - {n} minutos para tras
		return _("últimos {n} min").format(n=m)

	def _mon_stats(self, rede, chave):
		"""Estatisticas da janela configurada para um alvo da rede (ver
		net.window_stats); None se nao ha amostra no periodo."""
		return net.window_stats(rede[chave], time.time(), self._mon_janela_min() * 60)

	def _ev_abre(self, rede, tipo, t, escopo=None, ms=None, chave="evento_aberto"):
		"""Abre um evento no historico da rede (tipo "queda", "adaptador" ou
		"latencia"). `chave` e o "espaco" onde o evento aberto fica guardado:
		"evento_aberto" (queda/adaptador, um de cada vez) ou "lat_evento"
		(latencia alta, que corre em paralelo). Um evento ainda aberto no
		mesmo espaco e encerrado antes."""
		ant = rede.get(chave)
		if ant is not None and ant.get("fim") is None:
			ant["fim"] = t
		ev = {"tipo": tipo, "t": t, "fim": None, "escopo": escopo, "ms": ms}
		rede["eventos"].append(ev)
		while len(rede["eventos"]) > _MONITOR_EVENTS_MAX:
			for i, e in enumerate(rede["eventos"]):
				if e.get("fim") is not None:
					del rede["eventos"][i]
					break
			else:
				break
		rede[chave] = ev
		return ev

	def _ev_fecha(self, rede, chave, fim, remover=False):
		"""Encerra o evento aberto em `chave` (nada acontece se nao ha). Com
		remover=True ele some do historico - para uma queda que foi desfeita
		(so o comeco de uma transicao, ou o sistema dormindo)."""
		ev = rede.get(chave)
		if ev is None:
			return
		rede[chave] = None
		if remover:
			try:
				rede["eventos"].remove(ev)
			except ValueError:
				pass
		elif ev.get("fim") is None:
			ev["fim"] = fim

	def _monitor_lat_reset(self, rede, t):
		"""Encerra, sem avisar, um periodo de latencia alta em andamento
		(queda, pausa ou suspensao)."""
		self._ev_fecha(rede, "lat_evento", t)
		rede["lat_alta"] = False
		rede["lat_cont"] = 0

	def _monitor_latencia(self, rede, up, ms, agora):
		"""Aviso de latencia alta do DNS/internet. O limite vem das
		configuracoes (0 = desligado) e e lido a cada verificacao, entao
		mudar la vale na hora. Avisa depois de _MONITOR_LAT_CONFIRM
		verificacoes seguidas acima do limite, e avisa de novo quando a
		latencia volta abaixo de _MONITOR_LAT_RECOVER do limite."""
		limite = config.conf["networkTools"]["monitorLatencyLimit"]
		if not up or ms is None or limite <= 0:
			if rede["lat_alta"] or rede["lat_evento"]:
				self._monitor_lat_reset(rede, agora)
			rede["lat_cont"] = 0
			return
		if ms > limite:
			rede["lat_cont"] += 1
			ev = rede["lat_evento"]
			if ev is not None and (ev["ms"] is None or ms > ev["ms"]):
				ev["ms"] = ms
			if rede["lat_cont"] >= _MONITOR_LAT_CONFIRM and not rede["lat_alta"]:
				rede["lat_alta"] = True
				self._ev_abre(rede, "latencia", agora, ms=ms, chave="lat_evento")
				wx.CallAfter(ui.message, _("Atenção: latência alta - {ms} ms (limite: {limite} ms).").format(
					ms=round(ms), limite=limite))
		elif ms <= limite * _MONITOR_LAT_RECOVER:
			if rede["lat_alta"]:
				self._ev_fecha(rede, "lat_evento", agora)
				rede["lat_alta"] = False
				wx.CallAfter(ui.message, _("Latência normalizada: {ms} ms.").format(ms=round(ms)))
			rede["lat_cont"] = 0
		elif not rede["lat_alta"]:
			rede["lat_cont"] = 0

	def _dispatch(self, choice):
		self._return_menu = self._show_menu
		if self._oculto(choice):
			return
		{
			"ip_info":   self._ip_info,
			"dns":       self._show_dns_menu,
			"ipv6":      self._show_ipv6_menu,
			"wifi":      self._wifi,
			"pub_ip":    self._pub_ip,
			"whois":     self._whois,
			"ping":      self._ping,
			"tracert":   self._tracert,
			"scan":      self._show_scan_menu,
			"speedtest": self._speedtest,
			"cmdlog":    self._cmdlog,
			"static_ip": self._static_ip,
			"dhcp":      self._dhcp,
			"flush":     self._show_flush_menu,
			"firewall":  self._show_firewall_menu,
			"monitor":   self._show_monitor_menu,
			"psh":       self._psh_adapter,
		}.get(choice, lambda: None)()

	def _show_dns_menu(self):
		gui.mainFrame.prePopup()
		with dlg.MenuDialog(gui.mainFrame, _("DNS"), _DNS_MENU) as d:
			ret = d.ShowModal()
			chosen = d.chosen
		gui.mainFrame.postPopup()
		if ret == wx.ID_OK and chosen:
			wx.CallAfter(self._dispatch_dns, chosen)
		else:
			# Cancelar/Escape aqui deve voltar ao menu PRINCIPAL, nao so
			# fechar tudo - sem isso, sair de um submenu sem escolher nada
			# "saia do complemento" por completo, exigindo acionar o
			# atalho de novo (confirmado ao vivo pelo usuario).
			wx.CallAfter(self._show_menu)

	def _dispatch_dns(self, choice):
		self._return_menu = self._show_dns_menu
		{
			"dns_view":  self._dns_view,
			"dns_best":  self._dns_best,
			"dns_apply": self._dns_apply,
			"dns_manage": self._dns_manage,
			"dns_test_one": self._dns_test_one,
		}.get(choice, lambda: None)()

	def _show_flush_menu(self):
		gui.mainFrame.prePopup()
		with dlg.MenuDialog(gui.mainFrame, _("Reparo e Limpeza DNS"), _FLUSH_MENU) as d:
			ret = d.ShowModal()
			chosen = d.chosen
		gui.mainFrame.postPopup()
		if ret == wx.ID_OK and chosen:
			wx.CallAfter(self._dispatch_flush, chosen)
		else:
			wx.CallAfter(self._show_menu)

	def _dispatch_flush(self, choice):
		self._return_menu = self._show_flush_menu
		{
			"flush_dns":      self._flush_dns,
			"flush_register": self._flush_register,
			"flush_renew":    self._flush_renew,
			"flush_winsock":  self._flush_winsock,
			"flush_tcpip":    self._flush_tcpip,
			"flush_all":      self._flush_all,
		}.get(choice, lambda: None)()

	def _monitor_toggle_label(self):
		"""Rotulo dinamico do item que liga/desliga o monitor - calculado
		TODA VEZ que o submenu e aberto (_show_monitor_menu chama isto de
		novo a cada abertura), entao sempre reflete o estado atual sem
		precisar entrar no item pra descobrir."""
		if self._mon_on:
			# translators: rotulo do item quando o monitor de conexao ja esta ativo
			return _("Desligar Monitor de Conexão (está ativo)")
		# translators: rotulo do item quando o monitor de conexao esta desligado
		return _("Ligar Monitor de Conexão (está desligado)")

	def _monitor_pausado(self):
		"""O Monitor esta ligado e pausado agora?"""
		return bool(self._mon_on and self._mon_pause_until and time.time() < self._mon_pause_until)

	def _monitor_pause_label(self):
		if self._monitor_pausado():
			# translators: rotulo do item do submenu de Monitor quando ele esta pausado - {hora} e a hora em que a pausa termina
			return _("Retomar o Monitor (pausado até {hora})").format(
				hora=time.strftime("%H:%M", time.localtime(self._mon_pause_until)))
		# translators: item do submenu de Monitor - suspende as verificacoes por alguns minutos
		return _("Pausar o Monitor")

	def _show_monitor_menu(self):
		itens = [
			("monitor_toggle", self._monitor_toggle_label()),
			# translators: item do submenu de Monitor - consulta o status atual sem ligar nem desligar nada
			("monitor_status", _("Ver Status do Monitor")),
			# translators: item do submenu de Monitor - forca uma verificacao imediata e fala o resultado
			("monitor_check", _("Verificar agora")),
			# translators: item do submenu de Monitor - lista as quedas, adaptadores desconectados e periodos de latencia alta registrados
			("monitor_history", _("Histórico de eventos")),
			# translators: item do submenu de Monitor - relatorio de latencia (minimo, maximo com horario, media, mediana, percentil 95) do periodo escolhido
			("monitor_report", _("Relatório de latência")),
			# translators: item do submenu de Monitor - escolhe quantos minutos para tras as estatisticas consideram
			("monitor_window", _("Período das estatísticas")),
			("monitor_pause", self._monitor_pause_label()),
			# translators: item do submenu de Monitor - apaga as estatisticas e o historico sem desligar o Monitor
			("monitor_reset", _("Zerar as estatísticas")),
		]
		gui.mainFrame.prePopup()
		with dlg.MenuDialog(gui.mainFrame, _("Monitor de Conexão"), itens) as d:
			ret = d.ShowModal()
			chosen = d.chosen
		gui.mainFrame.postPopup()
		if ret == wx.ID_OK and chosen:
			wx.CallAfter(self._dispatch_monitor, chosen)
		else:
			wx.CallAfter(self._show_menu)

	def _dispatch_monitor(self, choice):
		self._return_menu = self._show_monitor_menu
		{
			"monitor_toggle": self._monitor_toggle,
			"monitor_status": self._monitor_status,
			"monitor_check":   self._monitor_check_now,
			"monitor_history": self._monitor_history_abrir,
			"monitor_report":  self._monitor_report,
			"monitor_window":  self._monitor_window,
			"monitor_pause":   self._monitor_pause,
			"monitor_reset":   self._monitor_reset,
		}.get(choice, lambda: None)()

	def _show_ipv6_menu(self):
		gui.mainFrame.prePopup()
		with dlg.MenuDialog(gui.mainFrame, _("IPv6"), _IPV6_MENU) as d:
			ret = d.ShowModal()
			chosen = d.chosen
		gui.mainFrame.postPopup()
		if ret == wx.ID_OK and chosen:
			wx.CallAfter(self._dispatch_ipv6, chosen)
		else:
			wx.CallAfter(self._show_menu)

	def _dispatch_ipv6(self, choice):
		self._return_menu = self._show_ipv6_menu
		{
			"ipv6_conn":  self._ipv6_conn,
			"ipv6_dns":   self._ipv6_dns,
			"ipv6_diag":  self._ipv6_diag,
			"ipv6_toggle": self._ipv6_toggle,
		}.get(choice, lambda: None)()

	def _show_scan_menu(self):
		gui.mainFrame.prePopup()
		with dlg.MenuDialog(gui.mainFrame, _("Varredura de Dispositivos"), _SCAN_MENU) as d:
			ret = d.ShowModal()
			chosen = d.chosen
		gui.mainFrame.postPopup()
		if ret == wx.ID_OK and chosen:
			wx.CallAfter(self._dispatch_scan, chosen)
		else:
			wx.CallAfter(self._show_menu)

	def _dispatch_scan(self, choice):
		self._return_menu = self._show_scan_menu
		{
			"scan_run":   self._scan,
			"oui_update": self._update_oui_database,
		}.get(choice, lambda: None)()

	def _show_firewall_menu(self):
		gui.mainFrame.prePopup()
		with dlg.MenuDialog(gui.mainFrame, _("Firewall"), _FIREWALL_MENU) as d:
			ret = d.ShowModal()
			chosen = d.chosen
		gui.mainFrame.postPopup()
		if ret == wx.ID_OK and chosen:
			wx.CallAfter(self._dispatch_firewall, chosen)
		else:
			wx.CallAfter(self._show_menu)

	def _fw_service_message(self):
		"""Mensagem falada quando o servico do Firewall do Windows (MpsSvc)
		esta parado, inexistente ou inacessivel (ex.: bloqueado por Group
		Policy) - nesses casos o netsh falha de um jeito que, sem isto,
		pareceria "nenhuma regra". Devolve None se o servico esta ok ou se
		nao deu para saber (nesse caso segue o fluxo normal)."""
		estado = fw.service_state()
		if estado == "stopped":
			return _(
				"O serviço do Firewall do Windows (Windows Defender Firewall) "
				"está parado. Inicie o serviço no gerenciador de serviços do "
				"Windows ou peça ao administrador; em redes corporativas ele "
				"pode estar desativado por política de grupo."
			)
		if estado == "missing":
			return _(
				"O serviço do Firewall do Windows não existe neste "
				"computador. Pode haver outro firewall instalado ou o serviço "
				"foi removido por política do sistema."
			)
		if estado == "denied":
			return _(
				"O acesso ao serviço do Firewall do Windows foi negado, "
				"provavelmente por política de grupo. Peça ao administrador "
				"do computador."
			)
		return None

	def _fw_guard(self):
		"""True se o Firewall esta utilizavel; senao fala o motivo e volta
		ao menu de origem (False)."""
		msg = self._fw_service_message()
		if msg:
			self._back_say(msg)
			return False
		return True

	def _dispatch_firewall(self, choice):
		self._return_menu = self._show_firewall_menu
		if choice in ("fw_rules", "fw_create", "fw_profiles") and not self._fw_guard():
			return
		{
			"fw_listen":     self._fw_listen,
			"fw_rules":      self._fw_rules,
			"fw_create":     self._fw_create,
			"fw_profiles":   self._fw_profiles,
			"fw_local_test": self._fw_local_test,
		}.get(choice, lambda: None)()

	# --- Auxiliares de UI (unico lugar que fala com wx/ui/gui) ---

	def _back(self):
		"""Volta para o menu de onde a acao atual foi disparada (principal
		ou Firewall) - ver comentario de self._return_menu em __init__."""
		self._return_menu()

	def _back_say(self, txt):
		"""Volta ao menu de origem E fala `txt`, sem que a troca de foco
		corte a fala. Falar e abrir o menu em seguida cortava a mensagem
		no meio (ver o comentario de _say); aqui a fala e agendada para
		poucas centenas de ms DEPOIS do menu aparecer - o _back() abre o
		menu de forma modal e so retorna quando ele fecha, por isso o
		agendamento vem antes dele."""
		wx.CallLater(400, ui.message, txt)
		self._back()

	def _say(self, txt):
		# So fala a mensagem, sem reabrir o menu em seguida. Foi exatamente
		# essa combinacao (falar + trocar o foco pro menu logo depois) que
		# cortava a fala no meio - a troca de foco interrompe a fala do
		# NVDA. Sem reabrir nada automaticamente, nao sobra nenhuma acao
		# do addon que possa cortar essa fala. Efeito colateral aceito de
		# proposito: o menu NAO volta sozinho depois disto - e preciso
		# acionar o addon de novo (NVDA+Shift+R) para continuar usando.
		if getattr(self, "_acao_na_lista", False):
			# Falha de uma acao disparada de uma LISTA (ex.: "Sem resposta"
			# ao pingar um dispositivo da varredura): sem isto o usuario
			# ficaria sem nenhuma janela aberta. Volta para a lista falando.
			self._acao_na_lista = False
			self._back_say(txt)
			return
		ui.message(txt)

	def _show(self, title, txt):
		ui.message(txt.split("\n")[0])
		gui.mainFrame.prePopup()
		with dlg.ResultDialog(gui.mainFrame, title, txt) as d:
			d.ShowModal()
		gui.mainFrame.postPopup()
		self._back()

	def _show_tabs(self, title, tabs):
		"""Como _show, mas em abas separadas (dlg.TabbedResultDialog) - usado
		quando o resultado tem secoes bem distintas (ex.: Entrada/Saida) que
		ficariam dificeis de navegar como um unico texto longo."""
		gui.mainFrame.prePopup()
		with dlg.TabbedResultDialog(gui.mainFrame, title, tabs) as d:
			d.ShowModal()
		gui.mainFrame.postPopup()
		self._back()

	# --- Telas de informacao em lista (IP, DNS, IPv6, Wi-Fi, velocidade, portas) ---

	_RX_INFO_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
	_RX_INFO_PORTA = re.compile(r"^(TCP|UDP)\d*\s+(\d{1,5})\b", re.IGNORECASE)

	@classmethod
	def _info_linhas(cls, txt):
		"""Texto de uma tela de resultado (linhas "Rotulo: valor") -> itens
		da lista: line (a linha), val (o valor), ip (primeiro IPv4 valido do
		valor, para pingar), proto/porta (linhas de porta em escuta)."""
		itens = []
		for ln in (txt or "").splitlines():
			ln = ln.strip()
			if not ln:
				continue
			rot, sep, val = ln.partition(": ")
			it = {"line": ln, "val": val.strip() if sep else "", "ip": None, "proto": None, "porta": None}
			m = cls._RX_INFO_PORTA.match(ln)
			if m:
				it["proto"] = "UDP" if m.group(1).upper() == "UDP" else "TCP"
				it["porta"] = m.group(2)
				it["val"] = m.group(2)
			elif sep:
				for cand in cls._RX_INFO_IPV4.findall(it["val"]):
					try:
						ip = ipaddress.ip_address(cand)
					except ValueError:
						continue
					# Mascara (255.x) e 0.0.0.0 nao sao enderecos para pingar.
					if not cand.startswith("255.") and not ip.is_unspecified:
						it["ip"] = cand
						break
			itens.append(it)
		return itens

	def _show_info_tabs(self, title, tabs):
		self._show_info(title, "", tabs=tabs)

	def _show_info(self, title, txt, tabs=None):
		"""Como _show/_show_tabs, mas o resultado vira uma LISTA (uma linha
		por dado) com acoes diretas sobre a linha selecionada: copiar o
		valor ou a linha, pingar um IP, testar uma porta em escuta. Sem
		nenhuma linha aproveitavel, cai no dialogo de texto de antes."""
		if tabs and len(tabs) > 1:
			abas = [(rot, self._info_linhas(t)) for rot, t in tabs]
			copia = "\n\n".join(rot + "\n\n" + t for rot, t in tabs)
		else:
			if tabs:
				txt = tabs[0][1]
			abas = [("", self._info_linhas(txt))]
			copia = txt
		if not any(itens for _r, itens in abas):
			if tabs:
				self._show_tabs(title, tabs)
			else:
				self._show(title, txt)
			return
		self._inf_titulo = title
		self._inf_rots = [r for r, _i in abas]
		self._inf_abas = [i for _r, i in abas]
		self._inf_copia = copia
		self._inf_idx = (0, 0) if len(abas) > 1 else 0
		atual = getattr(self, "_return_menu", self._show_menu)
		# So na primeira abertura: depois de uma acao, _return_menu ja e a
		# propria lista, e a origem (o menu de onde veio) nao muda.
		if atual != self._show_info_list:
			self._inf_origem = atual
		self._show_info_list()

	def _show_info_list(self):
		self._return_menu = self._inf_origem
		self._acao_na_lista = False
		gui.mainFrame.prePopup()
		if len(self._inf_abas) > 1:
			tabs = [(rot, [i["line"] for i in itens], "-") for rot, itens in zip(self._inf_rots, self._inf_abas)]
			rotulos = []
		else:
			tabs = None
			rotulos = [i["line"] for i in self._inf_abas[0]]
		with dlg.ListResultDialog(gui.mainFrame, self._inf_titulo, "", rotulos,
				self._info_acoes_para, self._info_on_acao,
				initial_index=self._inf_idx, tabs=tabs) as d:
			ret = d.ShowModal()
			escolha = d.chosen
			self._inf_idx = d.selected_index
		gui.mainFrame.postPopup()
		if ret == wx.ID_OK and escolha:
			wx.CallAfter(self._info_executa, escolha[0], escolha[1])
		else:
			self._back()

	def _info_item(self, item):
		if isinstance(item, tuple):
			return self._inf_abas[item[0]][item[1]]
		return self._inf_abas[0][item]

	def _info_acoes_para(self, item):
		it = self._info_item(item)
		acoes = []
		if it["ip"] and not self._oculto("ping"):
			# translators: acao sobre uma linha de informacao que traz um endereco IP - pinga esse endereco
			acoes.append(("ping", _("Pingar este endereço")))
		if it["proto"] and not self._oculto("firewall"):
			# translators: acao sobre uma porta em escuta - testa a porta localmente
			acoes.append(("testar", _("Testar esta porta localmente")))
		if it["val"]:
			# translators: acao sobre uma linha de informacao - copia so o valor (sem o rotulo) para a area de transferencia
			acoes.append(("copy_valor", _("Copiar o valor")))
		acoes.append(("copy_line", _("Copiar a linha inteira")))
		return acoes

	def _info_on_acao(self, item, acao):
		if acao == "copy_all":
			texto, msg = self._inf_copia, _("Lista copiada.")
		elif acao == "copy_valor":
			texto, msg = self._info_item(item)["val"], _("Valor copiado.")
		elif acao == "copy_line":
			texto, msg = self._info_item(item)["line"], _("Linha copiada.")
		else:
			return True
		self._copiar_falando(texto, msg)
		return False

	def _info_executa(self, item, acao):
		it = self._info_item(item)
		self._return_menu = self._show_info_list
		self._acao_na_lista = True
		if acao == "ping" and it["ip"] and not self._oculto("ping"):
			self._ping_run(it["ip"], config.conf["networkTools"]["pingDefaultCount"])
		elif acao == "testar" and it["proto"] and not self._oculto("firewall"):
			self._fw_local_test_run(it["porta"], it["proto"])
		else:
			self._back()

	def _ask(self, title, label, default="", validate=None):
		"""validate (opcional): ver dialogs._valida_campos - o dialogo so
		fecha com OK se o valor passar, e o campo e "valor"."""
		gui.mainFrame.prePopup()
		with dlg.AskDialog(gui.mainFrame, title, label, default, validate=validate) as d:
			ret = d.ShowModal()
			val = d.value if ret == wx.ID_OK else None
		gui.mainFrame.postPopup()
		return val

	def _ask_target_param(self, title, target_label, target_default, param_label, param2_label=None,
			validate=None):
		"""Pede um alvo obrigatorio (com valor padrao pre-preenchido, como
		os outros dialogos ja fazem) mais um ou dois parametros opcionais
		(campos vazios de proposito). Devolve sempre uma tripla (alvo,
		texto_do_parametro, texto_do_parametro2) - os textos vem crus, sem
		validar como numero, porque cada chamador sabe qual e o proprio
		padrao e os proprios limites razoaveis. param2_texto vem "" quando
		param2_label nao foi pedido (o dialogo nem mostra esse campo nesse
		caso). Devolve (None, None, None) se o usuario cancelar.

		validate (opcional): ver dialogs._valida_campos; os campos sao
		"alvo", "param" e "param2"."""
		gui.mainFrame.prePopup()
		with dlg.TargetParamDialog(gui.mainFrame, title, target_label, target_default, param_label, param2_label,
				validate=validate) as d:
			ret = d.ShowModal()
			if ret == wx.ID_OK:
				target, param, param2 = d.target, d.param, d.param2
			else:
				target, param, param2 = None, None, None
		gui.mainFrame.postPopup()
		return target, param, param2

	@staticmethod
	def _parse_int_or_default(text, default, min_v, max_v):
		"""Converte o texto digitado num parametro numerico opcional (como
		numero de pacotes de ping ou limite de saltos). Em branco,
		invalido, ou fora da faixa razoavel -> usa o padrao normal em vez
		de travar a acao ou aceitar um valor absurdo."""
		text = (text or "").strip()
		if not text:
			return default
		try:
			n = int(text)
		except ValueError:
			return default
		if n < min_v or n > max_v:
			return default
		return n

	# --- Modulo A ---

	@staticmethod
	def _adapter_reads(iface):
		"""(mac, ipv6, velocidade) de um adaptador. As tres leituras sao
		independentes (getmac, netsh ipv6, WMI) e rodam AO MESMO TEMPO: o
		tempo da tela passa a ser o da mais lenta (o WMI), nao a soma das
		tres."""
		if not iface:
			return None, None, None
		with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
			f_mac = pool.submit(net.get_mac_address, iface)
			f_ipv6 = pool.submit(net.get_ipv6, iface)
			f_speed = pool.submit(net.get_link_speed, iface)
			def _res(f):
				try:
					return f.result()
				except Exception:
					su.log.debugWarning("Network Tools: adapter read failed", exc_info=True)
					return None
			return _res(f_mac), _res(f_ipv6), _res(f_speed)

	def _ip_block_text(self, d, host):
		"""Formata os dados de UM adaptador (o dict que get_ip_config()/
		all_ip_configs() devolvem) como o texto mostrado em Status de IP -
		extraido a parte para ser reaproveitado tanto na visao unica
		quanto em cada aba, quando ha mais de uma interface ativa."""
		iface = d.get("iface")
		mac, ipv6, speed = self._adapter_reads(iface)
		if d.get("dhcp") is True:
			modo = _("Dinâmico (DHCP)")
		elif d.get("dhcp") is False:
			modo = _("Fixo (Estático)")
		else:
			modo = _("não detectado")
		return su.fmt(
			(_("Nome do computador"), host),
			(_("Interface"),     iface),
			(_("Endereço IPv4"), d["ipv4"]),
			(_("Máscara"),       d["mask"] or _("não encontrada")),
			(_("Gateway"),       d["gateway"] or _("não encontrado")),
			(_("Modo de IP"),    modo),
			(_("Endereço MAC"),  mac or _("não encontrado")),
			(_("Endereço IPv6"), ipv6 or _("não encontrado")),
			(_("Velocidade do adaptador de rede"), speed or _("não detectada")),
		)

	def _ip_info(self):
		ui.message(_("Consultando IP, aguarde."))
		def worker():
			# Uma leitura de cada comando do Windows para a tela inteira
			# (ver net.snapshot): o netsh de configuracao, o getmac e o
			# netsh de IPv6 antes rodavam de novo a cada chamada.
			with net.snapshot():
				self._ip_info_worker()
		su.run_bg(worker)

	def _ip_info_worker(self):
		host = net.hostname()
		resolved = self._resolve_iface()
		if not resolved:
			# Modo automatico: se houver mais de uma interface com IP
			# valido ao mesmo tempo (ex.: Ethernet conectado e Wi-Fi
			# ativo simultaneamente), mostra todas em abas em vez de
			# escolher uma so - nesse caso ha ambiguidade real, e ver
			# tudo de uma vez e mais util do que adivinhar qual
			# interessa. Com uma interface so (o caso comum), segue o
			# fluxo normal abaixo, sem abas.
			all_configs = net.all_ip_configs()
			if len(all_configs) > 1:
				# Um bloco por adaptador, todos AO MESMO TEMPO.
				with concurrent.futures.ThreadPoolExecutor(max_workers=len(all_configs)) as pool:
					textos = list(pool.map(lambda d: self._ip_block_text(d, host), all_configs))
				tabs = [(d.get("iface") or _("Interface"), txt) for d, txt in zip(all_configs, textos)]
				wx.CallAfter(self._show_info_tabs, _("Status de IP e Gateway"), tabs)
				return
		d = net.get_ip_config(resolved)
		if d and d.get("ipv4"):
			wx.CallAfter(self._show_info, _("Status de IP e Gateway"), self._ip_block_text(d, host))
			return
		if resolved:
			# Interface escolhida manualmente nao tem IP valido agora.
			# NAO cai na reserva de ipconfig abaixo (que nao sabe
			# filtrar por interface e acabaria rotulando dados de OUTRO
			# adaptador como se fossem desta) - avisa claramente em vez
			# de misturar adaptadores diferentes.
			wx.CallAfter(self._say, _(
				"A interface selecionada ({iface}) não tem endereço IP configurado no momento."
			).format(iface=resolved))
			return
		# Reserva (so em modo automatico, sem interface escolhida
		# manualmente): ipconfig por texto (so reconhece ES/EN/PT)
		ok, out = su.run(["ipconfig", "/all"])
		if not ok:
			wx.CallAfter(self._say, _("Erro ao obter IP."))
			return
		d = net.parse_ipcfg(out)
		iface = net.active_iface()
		mac, ipv6, speed = self._adapter_reads(iface)
		wx.CallAfter(self._show_info, _("Status de IP e Gateway"), su.fmt(
			(_("Nome do computador"), host),
			(_("Interface"),     iface),
			(_("Endereço IPv4"), d["ipv4"] or _("não encontrado")),
			(_("Máscara"),       d["mask"] or _("não encontrada")),
			(_("Gateway"),       d["gateway"] or _("não encontrado")),
			(_("Endereço MAC"),  mac or _("não encontrado")),
			(_("Endereço IPv6"), ipv6 or _("não encontrado")),
			(_("Velocidade do adaptador de rede"), speed or _("não detectada")),
		))

	def _dns_view(self):
		ui.message(_("Consultando DNS, aguarde."))
		def worker():
			with net.snapshot():
				resolved = self._resolve_iface()
				d = net.get_ip_config(resolved)
			dns = d.get("dns") if d else None
			if not dns and resolved:
				# Interface escolhida manualmente nao tem IP valido agora -
				# NAO cai na reserva de ipconfig abaixo (que nao filtra por
				# interface e acabaria mostrando o DNS de OUTRO adaptador
				# como se fosse deste).
				wx.CallAfter(self._say, _(
					"A interface selecionada ({iface}) não tem endereço IP configurado no momento."
				).format(iface=resolved))
				return
			if not dns:
				# Reserva (so em modo automatico): ipconfig por texto (so reconhece ES/EN/PT)
				ok, out = su.run(["ipconfig", "/all"])
				if not ok:
					wx.CallAfter(self._say, _("Erro ao obter DNS."))
					return
				dns = net.parse_ipcfg(out)["dns"]
			if not dns:
				wx.CallAfter(self._say, _("Nenhum DNS encontrado."))
				return
			blocks = [_("Servidores DNS:")]
			for i, ip in enumerate(dns):
				consulta = net.dns_query(ip)
				provider = net.identify_dns_provider(ip)
				# translators: rotulo de latencia dentro do bloco de cada servidor DNS
				if consulta["ok"]:
					latency_txt = _("{ms} ms").format(ms=round(consulta["rtt_ms"]))
				elif consulta["reason"] == "rcode":
					# translators: o servidor DNS respondeu, mas com um codigo de erro (ex.: SERVFAIL, REFUSED)
					latency_txt = _("respondeu com erro {codigo}").format(codigo=net.dns_rcode_name(consulta["rcode"]))
				elif consulta["reason"] == "noanswer":
					# translators: o servidor DNS respondeu sem erro, mas sem nenhum resultado para o nome consultado
					latency_txt = _("respondeu, mas sem resultado")
				else:
					latency_txt = _("sem resposta")
				block = su.fmt(
					(_("Servidor {n}").format(n=i + 1), ip),
					(_("Latência"), latency_txt),
					(_("Provedor"), provider or _("não identificado")),
				)
				blocks.append(block)
			txt = "\n\n".join(blocks)
			wx.CallAfter(self._show_info, _("Servidores DNS"), txt)
		su.run_bg(worker)

	def _dns_best(self):
		# De onde a busca foi chamada: para la que o ranking volta ao ser
		# fechado, mesmo depois de acoes que reabrem o ranking.
		self._dnsb_origem = self._return_menu
		amostras = config.conf["networkTools"]["dnsBestSamples"]
		# translators: mensagem de progresso da busca em duas fases pelo DNS mais rapido e estavel - {n} mostra o numero de consultas por servidor configurado em Preferencias > Configuracoes, para confirmar visivelmente que o valor configurado esta sendo usado de verdade
		ui.message(_(
			"Buscando o DNS mais rápido e estável entre os servidores da "
			"sua lista ({n} consultas por servidor), aguarde."
		).format(n=amostras))
		def worker():
			with net.snapshot():
				resolved = self._resolve_iface()
				d = net.get_ip_config(resolved)
			dns_atual = d.get("dns") if d else None
			if not dns_atual and resolved:
				wx.CallAfter(self._say, _(
					"A interface selecionada ({iface}) não tem endereço IP configurado no momento."
				).format(iface=resolved))
				return
			if not dns_atual:
				# Reserva (so em modo automatico), igual a _dns_view.
				ok, out = su.run(["ipconfig", "/all"])
				if ok:
					dns_atual = net.parse_ipcfg(out)["dns"]
			primario_atual = dns_atual[0] if dns_atual else None

			# A lista de candidatos agora e UNICA e gerenciavel pelo
			# usuario (ver _dns_manage) - na primeira vez que roda, ja vem
			# semeada com os provedores publicos conhecidos; dai em
			# diante e so o que o usuario definiu, sem nenhuma lista fixa
			# somada por baixo dos panos.
			candidatos = net.load_dns_list(self._dns_list_path())
			if not candidatos:
				wx.CallAfter(self._say, _(
					"Sua lista de servidores DNS está vazia. Adicione ao "
					"menos um em \"Gerenciar Servidores DNS\" antes de "
					"buscar o melhor."
				))
				return

			# extra_ip garante que o DNS ATUALMENTE em uso seja medido junto
			# com a lista, mesmo que ele nao esteja nela (ex.: o resolver
			# do proprio provedor de internet) - sem isso nao haveria como
			# comparar "seu DNS atual" com "o mais rapido encontrado" de
			# forma justa.
			resultados = net.find_best_dns(
				candidates=candidatos,
				extra_ip=primario_atual,
				timeout=config.conf["networkTools"]["dnsBestTimeout"],
				samples=config.conf["networkTools"]["dnsBestSamples"],
				finalists=config.conf["networkTools"]["dnsBestFinalists"])
			if not resultados:
				wx.CallAfter(self._say, _(
					"Nenhum dos servidores DNS testados respondeu. Verifique sua conexão com a internet."
				))
				return
			# O numero de candidatos testados de VERDADE (fase 1, rapida,
			# todos de uma vez) e maior que len(resultados) quando a busca
			# usa varias amostras por servidor (dnsBestSamples > 1) - nesse
			# caso "resultados" reflete so os FINALISTAS que passaram pra
			# fase 2 (teste profundo de estabilidade, ver find_best_dns em
			# netinfo.py, quantidade configuravel em dnsBestFinalists), nao
			# o total testado. Calcula aqui pra mostrar o numero certo na
			# mensagem, em vez de "len(resultados)" (finalistas) fazendo
			# parecer que so alguns poucos foram testados no total.
			total_testados = len(candidatos)
			if primario_atual and primario_atual not in candidatos:
				total_testados += 1
			wx.CallAfter(self._dns_best_result, resultados, primario_atual, total_testados)
		su.run_bg(worker)

	def _dns_best_result(self, resultados, primario_atual, total_testados):
		"""Roda na thread principal (via wx.CallAfter), depois que a busca
		em paralelo termina. resultados ja vem ordenado do mais rapido para
		o mais lento (net.find_best_dns) - mas so contem os FINALISTAS que
		passaram pra fase 2 (teste profundo com varias amostras), nao o
		total testado de verdade na fase 1; total_testados e esse numero
		real, calculado por quem chama, e e o que deve aparecer nas
		mensagens faladas para nao parecer que a busca testou menos
		servidores do que testou. Se o DNS atualmente em uso ja for o mais
		rapido encontrado, so informa isso - nao ha nada a trocar. Caso
		contrario, mostra um resumo com os melhores colocados e pergunta se
		o usuario quer trocar para o mais rapido (com o segundo colocado
		como secundario automatico, para nao perder a redundancia)."""
		self._return_menu = getattr(self, "_dnsb_origem", self._return_menu)
		self._acao_na_lista = False
		self._dnsb = (resultados, primario_atual, total_testados)
		melhor = resultados[0]
		if primario_atual and melhor["ip"] == primario_atual:
			if "jitter_ms" in melhor:
				self._say(_(
					"Seu DNS atual ({ip} - {provedor}) já é o mais rápido e "
					"estável entre os {n} servidores testados, com {ms} ms "
					"de latência e {j} ms de jitter. Nenhuma alteração é "
					"necessária."
				).format(
					ip=primario_atual, provedor=melhor["provider"] or primario_atual,
					n=total_testados, ms=melhor["latency_ms"], j=melhor["jitter_ms"],
				))
			else:
				self._say(_(
					"Seu DNS atual ({ip} - {provedor}) já é o mais rápido entre "
					"os {n} servidores testados, com {ms} ms de latência. "
					"Nenhuma alteração é necessária."
				).format(
					ip=primario_atual,
					provedor=melhor["provider"] or primario_atual,
					n=total_testados,
					ms=melhor["latency_ms"],
				))
			return

		linhas = []
		for i, r in enumerate(resultados[:10], start=1):
			# translators: marca o item da lista que corresponde ao DNS que o usuario ja esta usando agora
			marca = _(" (em uso agora)") if r["ip"] == primario_atual else ""
			# jitter_ms so vem preenchido quando a busca fez varias
			# consultas por servidor (dnsBestSamples > 1 nas
			# Configuracoes) - com uma consulta so nao ha jitter/perda
			# pra calcular, entao a linha fica so com a latencia, como
			# sempre foi.
			if "jitter_ms" in r:
				extra = _(", jitter {j} ms, perda {p}%").format(j=r["jitter_ms"], p=r["loss_pct"])
			else:
				extra = ""
			linhas.append("{n}. {ip} - {provedor} - {ms} ms{extra}{marca}".format(
				n=i, ip=r["ip"], provedor=r["provider"] or _("não identificado"),
				ms=r["latency_ms"], extra=extra, marca=marca,
			))
		latencia_atual = next((r["latency_ms"] for r in resultados if r["ip"] == primario_atual), None)
		if primario_atual and latencia_atual is not None:
			atual_txt = _("Seu DNS atual é {ip} ({ms} ms).").format(ip=primario_atual, ms=latencia_atual)
		elif primario_atual:
			atual_txt = _("Seu DNS atual ({ip}) não respondeu dentro do tempo limite.").format(ip=primario_atual)
		else:
			atual_txt = _("Não foi possível determinar seu DNS atual.")
		segundo = resultados[1] if len(resultados) > 1 else None
		pergunta = _(
			"Deseja definir {ip_melhor} ({provedor}) como seu novo servidor "
			"DNS primário{sec_txt}?"
		).format(
			ip_melhor=melhor["ip"],
			provedor=melhor["provider"] or melhor["ip"],
			sec_txt=_(" (e {ip} como secundário)").format(ip=segundo["ip"]) if segundo else "",
		)
		gui.mainFrame.prePopup()
		with dlg.DnsBestDialog(gui.mainFrame, _("Melhor DNS Encontrado"), linhas, atual_txt, pergunta,
				actions_for=self._dnsb_acoes_para, on_action=self._dnsb_on_acao) as d:
			ret = d.ShowModal()
			escolha = d.chosen
		gui.mainFrame.postPopup()
		if ret == wx.ID_OK and escolha:
			wx.CallAfter(self._dnsb_executa, escolha[0], escolha[1])
			return
		if ret != wx.ID_YES:
			self._back()
			return
		self._dns_best_aplicar(melhor, segundo["ip"] if segundo else None)

	def _dnsb_acoes_para(self, idx):
		"""Acoes sobre o servidor `idx` do ranking do Melhor DNS."""
		return [
			# translators: acao sobre um servidor do ranking de DNS - define esse servidor como DNS primario do adaptador (requer Administrador)
			("usar",    _("Usar este servidor como DNS primário (Admin)")),
			# translators: acao sobre um servidor do ranking de DNS - repete o teste de latencia so nesse servidor
			("testar",  _("Testar este servidor de novo")),
			("copy_ip", _("Copiar o IP")),
		]

	def _dnsb_on_acao(self, idx, acao):
		if acao == "copy_ip":
			self._copiar_falando(self._dnsb[0][idx]["ip"], _("IP copiado."))
			return False
		return True

	def _dnsb_executa(self, idx, acao):
		resultados, primario_atual, total = self._dnsb
		r = resultados[idx]
		if acao == "usar":
			# O secundario e o melhor colocado que nao seja o escolhido,
			# para nao perder a redundancia (mesma ideia do "Sim, trocar").
			sec = next((x["ip"] for x in resultados if x["ip"] != r["ip"]), None)
			self._dns_best_aplicar(r, sec)
		elif acao == "testar":
			self._return_menu = lambda: self._dns_best_result(resultados, primario_atual, total)
			self._acao_na_lista = True
			self._dns_test_one_run(r["ip"])
		else:
			self._dns_best_result(resultados, primario_atual, total)

	def _dns_best_aplicar(self, melhor, secundario):
		"""Aplica `melhor` como DNS primario (e `secundario`, se houver) no
		adaptador selecionado. Usado tanto pelo "Sim, trocar" (o primeiro
		colocado) quanto pela acao "Usar este servidor" do ranking."""
		iface = self._resolve_iface() or net.active_iface()
		if not iface:
			self._back_say(_("Interface não detectada."))
			return
		ui.message(_("Aplicando DNS, aguarde."))
		def worker():
			rc, out, rc_sec, out_sec = net.apply_dns(iface, melhor["ip"], secundario)
			if rc == 0:
				linhas2 = [
					(_("Interface"),    iface),
					(_("DNS primário"), "{ip} — {ms} ms".format(ip=melhor["ip"], ms=melhor["latency_ms"])),
				]
				if secundario:
					linhas2.append((_("DNS secundário"), secundario))
					if rc_sec != 0:
						linhas2.append((_("Aviso"), _("Não foi possível configurar o DNS secundário: {detail}").format(detail=(out_sec or "").strip()[:150])))
				linhas2.append((_("Status"), _("✔ Aplicado com sucesso")))
				wx.CallAfter(self._show, _("Melhor DNS Aplicado"), su.fmt(*linhas2))
			else:
				wx.CallAfter(self._say, _(
					"Erro ao aplicar a configuração: {detail}"
				).format(detail=(out or "").strip()[:150]))
		su.run_bg(worker)

	def _dns_apply(self):
		iface = self._resolve_iface() or net.active_iface()
		if not iface:
			self._back_say(_("Interface não detectada."))
			return
		gui.mainFrame.prePopup()
		def valida(v):
			if not v["primario"]:
				return _("Informe o DNS primário."), "primario"
			for campo, chave in ((_("DNS primário"), "primario"), (_("DNS secundário"), "secundario")):
				val = v[chave]
				if not val:
					continue
				try:
					ipaddress.IPv4Address(val)
				except ValueError:
					return _("IP inválido em {campo}: {valor}").format(campo=campo, valor=val), chave
			return None
		with dlg.CustomDNSDialog(gui.mainFrame, _("Aplicar DNS Personalizado"), validate=valida) as d:
			ret = d.ShowModal()
			primario, secundario = d.primario, d.secundario
		gui.mainFrame.postPopup()
		if ret != wx.ID_OK:
			self._back()
			return

		# translators: mensagem de progresso do teste previo (sem alterar o sistema) antes de aplicar um DNS personalizado
		ui.message(_("Testando o servidor DNS {ip}, aguarde.").format(ip=primario))
		def worker():
			# Consulta DNS crua enviada diretamente ao IP digitado, sem
			# tocar em nenhuma configuracao do sistema - se o roteador ou
			# o provedor de internet estiver bloqueando a porta 53, isto
			# falha (devolve None) sem nunca ter mudado nada na maquina.
			latencia = net.measure_dns_latency(primario)
			if latencia is not None:
				# O secundario e testado so de forma informativa - o
				# resultado dele NAO impede a aplicacao (o Windows aceita
				# um secundario mesmo que ele nao responda agora; pode vir
				# a responder depois, ou so ser usado como reserva).
				latencia_sec = net.measure_dns_latency(secundario) if secundario else None
				rc, out, rc_sec, out_sec = net.apply_dns(iface, primario, secundario or None)
				if rc == 0:
					linhas = [
						(_("Interface"),         iface),
						(_("DNS primário"),      primario),
						(_("Latência do teste"), _("{ms} ms").format(ms=latencia)),
					]
					if secundario:
						sec_txt = _("{ms} ms").format(ms=latencia_sec) if latencia_sec is not None else _("sem resposta ao teste (configurado mesmo assim)")
						linhas.append((_("DNS secundário"), f"{secundario} — {sec_txt}"))
						if rc_sec != 0:
							linhas.append((_("Aviso"), _("Não foi possível configurar o DNS secundário: {detail}").format(detail=(out_sec or "").strip()[:150])))
					# translators: confirmacao textual de sucesso (equivalente ao indicador visual verde, mas legivel por leitor de tela)
					linhas.append((_("Status"), _("✔ Aplicado com sucesso (porta 53 disponível)")))
					wx.CallAfter(self._show, _("DNS Personalizado Aplicado"), su.fmt(*linhas))
				else:
					wx.CallAfter(self._say, _(
						"O teste funcionou, mas houve erro ao aplicar a configuração: {detail}"
					).format(detail=(out or "").strip()[:150]))
				return
			# Teste direto falhou - normalmente indica que o roteador ou o
			# provedor de internet esta bloqueando a porta 53.
			wx.CallAfter(self._dns_blocked, iface, primario, secundario)
		su.run_bg(worker)

	def _dns_manage(self):
		"""Abre uma caixa de texto multi-linha (um IP por linha) com TODOS
		os servidores DNS que a Busca de Melhor DNS testa - os que vieram
		por padrao (provedores publicos conhecidos) E os que o usuario ja
		tiver adicionado antes, todos juntos na mesma lista. Editar,
		adicionar ou remover QUALQUER linha livremente, inclusive as que
		vieram por padrao - nao existe mais distincao entre "lista fixa
		do addon" e "lista personalizada": a partir da primeira vez que
		esta tela e usada, o arquivo E a lista completa. Mostrar os
		padroes aqui tambem evita que o usuario adicione, sem querer, um
		servidor que o addon ja testa (nao ha como saber isso de cabeca
		sem ver a lista completa).

		So aceita IPv4 (mesma limitacao de find_best_dns, que so testa
		IPv4) e nao aceita duplicata - uma linha invalida ou repetida e
		recusada com aviso claro de qual linha foi, em vez de salvar uma
		lista parcialmente correta.

		Ao terminar (salvo com sucesso, erro de validacao, ou
		cancelado), volta direto para o submenu de DNS - excecao
		deliberada ao padrao geral de _say() (que normalmente NAO reabre
		menu nenhum, pra nao cortar a fala em cima da troca de foco) -
		aqui o retorno automatico foi pedido explicitamente, entao a
		fala roda primeiro e so depois o menu reabre."""
		caminho = self._dns_list_path()
		atuais = net.load_dns_list(caminho)
		gui.mainFrame.prePopup()
		with dlg.EditableListDialog(
			gui.mainFrame,
			_("Gerenciar Servidores DNS"),
			_(
				"Um endereço IPv4 por linha - inclui os servidores padrão e "
				"os que você já adicionou. Edite, adicione ou remova "
				"livremente (inclusive os padrão). Esses são os servidores "
				"testados na próxima Busca de Melhor DNS. Deixe em branco "
				"para não ter nenhum."
			),
			"\n".join(atuais),
		) as d:
			ret = d.ShowModal()
			texto = d.value
		gui.mainFrame.postPopup()
		if ret != wx.ID_OK:
			self._back()
			return
		ok, motivo = net.save_dns_list(caminho, texto)
		if ok:
			n = len(net.load_dns_list(caminho))
			if n == 0:
				txt = _(
					"Lista salva vazia - a Busca de Melhor DNS não vai ter "
					"nenhum servidor para testar até que você adicione algum aqui."
				)
			else:
				txt = _(
					"Lista salva - {n} servidor(es) DNS."
				).format(n=n)
		else:
			txt = motivo or _("Não foi possível salvar a lista.")
		self._back_say(txt)

	def _dns_test_one(self):
		"""Testa UM UNICO servidor DNS avulso, digitado na hora - nao
		afeta a lista gerenciada (ver _dns_manage) nem a configuracao de
		DNS do sistema, e um diagnostico isolado. O teste envia uma
		consulta DNS de verdade via UDP na porta 53 direto pro servidor
		informado (net.measure_dns_latency_multi - mesmo mecanismo usado
		pela Busca de Melhor DNS, NAO e ping/ICMP), mostrando media,
		minima, maxima, jitter e perda.

		Quantidade de consultas (dnsTestOneSamples, padrao 10 - mais
		minucioso que o padrao da Busca de Melhor DNS, ja que aqui e so
		UM servidor, nao ha custo de multiplicar por varios finalistas)
		e tempo limite (dnsTestOneTimeout) tem CONFIGURACOES PROPRIAS,
		separadas de dnsBestSamples/dnsBestTimeout - assim testar um
		servidor especifico com mais rigor nao deixa a Busca de Melhor
		DNS mais lenta (que multiplicaria esse custo por varios
		finalistas de uma vez)."""
		def valida(v):
			try:
				ipaddress.IPv4Address(v["valor"])
			except ValueError:
				return _("Endereço IPv4 inválido: {ip}").format(ip=v["valor"]), "valor"
			return None
		ip = self._ask(_("Testar um Servidor DNS"), _("Endereço IPv4 do servidor DNS:"),
			validate=lambda v: valida(v) if v["valor"] else None)
		if not ip:
			self._back()
			return
		self._dns_test_one_run(ip)

	def _dns_test_one_run(self, ip):
		"""Testa e mostra o resultado de UM servidor DNS ja definido.
		Separado de _dns_test_one para que o ranking do Melhor DNS possa
		testar de novo um servidor sem repetir a pergunta."""
		amostras = config.conf["networkTools"]["dnsTestOneSamples"]
		tempo_limite = config.conf["networkTools"]["dnsTestOneTimeout"]
		ui.message(_("Testando {ip}, aguarde.").format(ip=ip))
		def worker():
			stats = net.measure_dns_latency_multi(ip, samples=amostras, timeout=tempo_limite)
			provedor = net.identify_dns_provider(ip)
			if stats["avg"] is None:
				wx.CallAfter(self._say, _(
					"{ip} não respondeu a nenhuma das {n} consultas."
				).format(ip=ip, n=amostras))
				return
			wx.CallAfter(self._show, _("Teste de Servidor DNS"), "\n".join([
				_("Servidor: {ip}{provedor}").format(
					ip=ip, provedor=f" - {provedor}" if provedor else ""),
				_("Latência média: {ms} ms").format(ms=stats["avg"]),
				_("Mínima: {ms} ms").format(ms=stats["min"]),
				_("Máxima: {ms} ms").format(ms=stats["max"]),
				_("Jitter: {j} ms").format(j=stats["jitter"]),
				_("Perda: {p}% ({recv} de {sent} consultas responderam)").format(
					p=stats["loss"], recv=stats["recv"], sent=stats["sent"]),
			]))
		su.run_bg(worker)

	def _dns_blocked(self, iface, ip, secundario=None):
		template = net.doh_template_for(ip)
		if not template:
			self._say(_(
				"Não foi possível confirmar o DNS {ip} pela porta 53 (isso "
				"costuma indicar bloqueio pelo roteador ou pelo provedor de "
				"internet). O Modo Seguro (DNS via HTTPS) não está disponível "
				"para este servidor, porque ele não é um provedor público com "
				"suporte documentado a DNS criptografado. Tente novamente com "
				"um provedor como Google (8.8.8.8), Cloudflare (1.1.1.1) ou "
				"Quad9 (9.9.9.9)."
			).format(ip=ip))
			return
		if not self._confirm(
			_("Porta 53 Bloqueada"),
			_(
				"DNS {ip} não respondeu pela porta 53 (provável bloqueio "
				"do roteador ou provedor). Ativar Modo Seguro (DNS via "
				"HTTPS, porta 443)?"
			).format(ip=ip)
		):
			self._back()
			return
		ui.message(_("Testando DNS via HTTPS (Modo Seguro), aguarde."))
		def worker():
			ok = net.test_doh(ip)
			if not ok:
				wx.CallAfter(self._say, _(
					"O Modo Seguro também não funcionou: o servidor {ip} não "
					"respondeu pela porta 443 (HTTPS). Isso pode indicar um "
					"bloqueio mais amplo da rede, ou que o serviço esteja "
					"temporariamente indisponível."
				).format(ip=ip))
				return
			rc, out = net.enable_doh(ip, template)
			if rc != 0:
				wx.CallAfter(self._say, _(
					"O teste via HTTPS funcionou, mas este Windows não aceitou "
					"o registro de DNS criptografado: {detail} Esse recurso "
					"requer uma versão mais recente do Windows 10 ou 11."
				).format(detail=(out or "").strip()[:150]))
				return
			rc2, out2, rc_sec, out_sec = net.apply_dns(iface, ip, secundario)
			if rc2 == 0:
				linhas = [
					(_("Interface"),    iface),
					(_("Servidor DNS"), ip),
					(_("Modo"),         _("DNS via HTTPS (DoH)")),
				]
				if secundario:
					linhas.append((_("DNS secundário"), secundario))
					if rc_sec != 0:
						linhas.append((_("Aviso"), _("Não foi possível configurar o DNS secundário: {detail}").format(detail=(out_sec or "").strip()[:150])))
					else:
						# translators: aviso de que o DNS secundario continua usando porta 53 tradicional, mesmo com o Modo Seguro ativo no primario
						linhas.append((_("Aviso"), _(
							"O DNS secundário usa a porta 53 tradicional, não o Modo "
							"Seguro - se o mesmo bloqueio afetar esse servidor, o "
							"Windows deve usar o primário normalmente."
						)))
				# translators: confirmacao textual de sucesso do Modo Seguro (equivalente ao indicador visual verde, mas legivel por leitor de tela)
				linhas.append((_("Status"), _("✔ Proteção ativa — bloqueio de porta 53 contornado")))
				wx.CallAfter(self._show, _("Modo Seguro Ativo"), su.fmt(*linhas))
			else:
				wx.CallAfter(self._say, _("Erro ao aplicar o DNS: {detail}").format(detail=(out2 or "").strip()[:150]))
		su.run_bg(worker)

	def _wifi(self):
		ui.message(_("Consultando Wi-Fi, aguarde."))
		def cb_iface(ok, out):
			if not ok or not out.strip():
				wx.CallAfter(self._say, _("Nenhuma rede Wi-Fi."))
				return
			# O Windows recusa dados de WLAN via WlanQueryInterface quando o
			# servico de Localizacao do sistema esta desativado nas
			# configuracoes de privacidade - o netsh roda normalmente, mas
			# devolve um aviso em vez do bloco de interface. "WlanQueryInterface"
			# e o URI "privacy-location" sao identificadores tecnicos que o
			# Windows nao traduz em nenhum idioma, entao servem de marcador
			# confiavel independente de locale (mesmo principio das outras
			# deteccoes estruturais do projeto). Sem este checkpoint, o texto
			# de erro cai direto no parser de wifi_interfaces(), que nao acha
			# nenhum bloco "Nome:" valido e reporta erroneamente "Nenhuma rede
			# Wi-Fi.", mascarando a causa real (permissao do Windows).
			if "WlanQueryInterface" in out or "privacy-location" in out:
				wx.CallAfter(self._say, _(
					"O Windows está bloqueando o acesso às informações de "
					"Wi-Fi porque o serviço de Localização do sistema está "
					"desativado. Abra as Configurações, vá em Privacidade e "
					"segurança, Localização, e ative o serviço de "
					"Localização. Depois tente novamente."
				))
				return
			adapters = net.wifi_interfaces(out)
			if not adapters:
				wx.CallAfter(self._say, _("Nenhuma rede Wi-Fi."))
				return
			resolved = self._resolve_iface()
			if resolved:
				# Interface escolhida manualmente: so mostra dados se ela
				# for de fato um dos radios Wi-Fi listados aqui. Antes,
				# escolher uma interface nao-Wi-Fi (Ethernet, vEthernet
				# etc.) fazia esta tela cair silenciosamente no Wi-Fi
				# conectado mais proximo, misturando dados de adaptadores
				# diferentes - cada adaptador tem que ser independente.
				chosen = next((a for a in adapters if a["name"] == resolved), None)
				if chosen is None:
					wx.CallAfter(self._say, _(
						"A interface selecionada ({iface}) não é um adaptador Wi-Fi."
					).format(iface=resolved))
					return
			else:
				# Modo automatico: sem uma escolha explicita, prefere o
				# primeiro radio Wi-Fi realmente conectado a uma rede;
				# sem nenhum conectado, cai no primeiro da lista (preserva
				# o diagnostico de "sem Wi-Fi" de sempre).
				chosen = next((a for a in adapters if a["connected"] and a["ssid"]), None)
				if chosen is None:
					chosen = adapters[0]
			block = chosen["block"]
			ssid = chosen["ssid"] or "?"
			# Sem SSID: nao ha rede Wi-Fi ativa no momento. Antes de mostrar
			# uma tela cheia de "?"/"nao detectado", verifica se a conexao
			# em uso agora e por cabo Ethernet (ou outro adaptador nao-Wi-Fi)
			# para dar uma mensagem clara em vez de campos vazios.
			if ssid == "?":
				active_iface = net.active_iface()
				if active_iface and not rx.RX_WIFI_IFACE_NAME.search(active_iface):
					wx.CallAfter(self._say, _(
						"Conectado via cabo Ethernet (adaptador: {iface}). "
						"Nenhuma rede Wi-Fi ativa no momento."
					).format(iface=active_iface))
				else:
					wx.CallAfter(self._say, _(
						"Nenhuma rede Wi-Fi conectada no momento."
					))
				return
			sig  = (m := rx.RX_SIGNAL.search(block)) and m.group(1) + "%" or "?"
			auth = (m := rx.RX_AUTH.search(block)) and m.group(1).strip() or "?"
			bssid   = (m := rx.RX_WLAN_BSSID.search(block)) and m.group(1)
			channel = (m := rx.RX_WLAN_CHANNEL.search(block)) and m.group(1)
			radio   = (m := rx.RX_WLAN_RADIO.search(block)) and m.group(1).strip()
			rate    = (m := rx.RX_WLAN_RATE.search(block)) and m.group(1).strip()
			def cb_prof(ok2, out2):
				pwd = (m := rx.RX_KEY.search(out2)) and m.group(1).strip() if ok2 else None
				wx.CallAfter(self._show_info, _("Wi-Fi"), su.fmt(
					(_("Adaptador"),     chosen["name"]),
					(_("Rede"),          ssid),
					(_("Sinal"),         sig),
					(_("Autenticação"),  auth),
					(_("Canal"),         channel or _("não detectado")),
					(_("Tipo de rádio"), radio or _("não detectado")),
					(_("BSSID (roteador)"), bssid or _("não detectado")),
					(_("Velocidade do link Wi-Fi"), _("{v} Mbps").format(v=rate) if rate else _("não detectada")),
					(_("Senha"),         pwd or _("não disponível (requer Admin)")),
				))
			su.run_async(["netsh","wlan","show","profile",f"name={ssid}","key=clear"], cb_prof)
		su.run_async(["netsh","wlan","show","interfaces"], cb_iface)

	def _pub_ip(self):
		ui.message(_("Buscando IP público, aguarde."))
		def worker():
			ip = net.public_ip_nslookup()
			if ip:
				# translators: {ip} e substituido pelo endereco IP encontrado
				wx.CallAfter(self._show_info, _("IP Público"), _("IP Público: {ip}").format(ip=ip))
				return
			for url in ["https://api.ipify.org?format=json","https://checkip.amazonaws.com","https://icanhazip.com"]:
				ok, body = su.http(url, 8)
				if not ok or not body.strip():
					continue
				c = body.strip()
				try:
					c = json.loads(body).get("ip", c)
				except Exception:
					pass
				if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", c):
					wx.CallAfter(self._show_info, _("IP Público"), _("IP Público: {ip}").format(ip=c))
					return
			wx.CallAfter(self._say, _("Não foi possível obter o IP público."))
		su.run_bg(worker)

	# --- Modulo B ---

	def _ping(self):
		padrao_count = config.conf["networkTools"]["pingDefaultCount"]
		def valida(v):
			t = v["alvo"] or "8.8.8.8"
			if not self._host_seguro(t):
				return _("Endereço ou host inválido: {host}").format(host=t), "alvo"
			ptxt = (v["param2"] or "").strip()
			if ptxt and self._parse_int_or_default(ptxt, default=None, min_v=1, max_v=65535) is None:
				return _(
					"Porta inválida - use um número entre 1 e 65535, ou "
					"deixe o campo em branco para ping ICMP normal."
				), "param2"
			return None
		host, count_txt, porta_txt = self._ask_target_param(
			_("Ping"),
			# translators: rotulo do campo de destino do ping
			_("Endereço ou IP para pingar:"), "8.8.8.8",
			# translators: rotulo do campo opcional de quantidade de pacotes do ping (o {default} mostra o padrao configurado em Preferencias > Configuracoes, usado se ficar em branco)
			_("Número de pacotes (deixe em branco para usar o padrão: {default}):").format(default=padrao_count),
			# translators: rotulo do campo opcional de porta TCP - em branco usa ping ICMP normal; preenchido, testa alcance de uma porta especifica em vez de so o host
			_("Porta TCP (opcional - deixe em branco para ping ICMP normal):"),
			validate=valida,
		)
		if host is None:
			self._back()
			return
		t = host or "8.8.8.8"
		# Teto alto o suficiente para nao atrapalhar pedidos legitimos
		# (30, 64, 100...) - o ping.exe em si nao tem um limite baixo de
		# verdade, o unico limite pratico e o tempo que voce quer esperar.
		count = self._parse_int_or_default(count_txt, default=padrao_count, min_v=1, max_v=1000)

		porta_txt = (porta_txt or "").strip()
		porta = None
		if porta_txt:
			porta = self._parse_int_or_default(porta_txt, default=None, min_v=1, max_v=65535)

		self._ping_run(t, count, porta)

	def _ping_run(self, t, count, porta=None):
		"""Executa o ping (ICMP ou, com `porta`, TCP) para um alvo ja
		definido e mostra o resultado. Separado de _ping para que outras
		telas (ex.: as acoes da lista da varredura) possam pingar sem
		passar pelo dialogo de perguntas."""
		if porta:
			# Ping "TCP" - mesma apresentacao de resultado do ICMP abaixo
			# (net.tcp_ping devolve o mesmo formato de net.ping_parse), so
			# que testando uma PORTA especifica via socket puro, sem
			# depender de ping.exe nem de nenhum processo externo.
			ui.message(_("Testando porta TCP {porta} de {host}, aguarde.").format(porta=porta, host=t))
			def worker_tcp():
				d = net.tcp_ping(t, porta, count=count)
				su.log_command("TCP connect %s:%s (%d)" % (t, porta, count), 0 if d.get("recv") else 1,
					"sent=%s recv=%s avg=%s ms" % (d.get("sent"), d.get("recv"), d.get("avg")))
				if not d.get("recv"):
					wx.CallAfter(self._say, _("Sem resposta de {host} na porta {porta}.").format(host=t, porta=porta))
					return
				status_label = {
					"excellent": _("Excelente"),
					"stable":    _("Estável"),
					"unstable":  _("Instável"),
				}.get(d.get("status"), _("não determinado"))
				dest_ip = d.get("dest_ip")
				mesmo_ip = dest_ip == t
				wx.CallAfter(self._show, _("Ping TCP - {host}:{porta}").format(host=t, porta=porta), su.fmt(
					(_("Destino") if not mesmo_ip else None, t if not mesmo_ip else None),
					(_("IP de destino"),      dest_ip),
					(_("Pacotes enviados"),   d.get("sent")),
					(_("Pacotes recebidos"),  d.get("recv")),
					(_("Perda de pacotes"),   _("{loss}%").format(loss=d.get("loss"))),
					(_("Latência mínima"),    _("{v} ms").format(v=d.get("min")) if d.get("min") is not None else None),
					(_("Latência média"),     _("{avg} ms").format(avg=d.get("avg"))),
					(_("Latência máxima"),    _("{v} ms").format(v=d.get("max")) if d.get("max") is not None else None),
					(_("Desvio padrão"),      _("{v} ms").format(v=d.get("std")) if d.get("std") is not None else None),
					(_("Jitter"),             _("{v} ms").format(v=d.get("jitter")) if d.get("jitter") is not None else None),
					(_("TTL"),                d.get("ttl")),
					(_("Status"),             status_label),
				))
			su.run_bg(worker_tcp)
			return

		# O timeout do comando precisa crescer com a quantidade de
		# pacotes, senao pedir mais pacotes do que o padrao corta o ping
		# no meio antes de terminar.
		timeout = max(15, count * 2)
		ui.message(_("Ping para {host}, aguarde.").format(host=t))
		def worker():
			d = net.ping_parse(t, count=count, timeout=timeout)
			if d is not None:
				if not d.get("recv"):
					wx.CallAfter(self._say, _("Sem resposta de {host}.").format(host=t))
					return
				status_label = {
					"excellent": _("Excelente"),
					"stable":    _("Estável"),
					"unstable":  _("Instável"),
				}.get(d.get("status"), _("não determinado"))
				dest_ip = d.get("dest_ip")
				# Quando o destino digitado ja e um IP (nao um nome), o
				# ping nao "resolve" nada de fato - "Destino" e "IP de
				# destino" ficam identicos. Mostrar os dois nesse caso e
				# so redundancia; colapsa numa linha so.
				mesmo_ip = dest_ip == t
				wx.CallAfter(self._show, _("Ping - {host}").format(host=t), su.fmt(
					(_("Destino") if not mesmo_ip else None, t if not mesmo_ip else None),
					(_("IP de destino"),      dest_ip),
					(_("Pacotes enviados"),   d.get("sent")),
					(_("Pacotes recebidos"),  d.get("recv")),
					(_("Perda de pacotes"),   _("{loss}%").format(loss=d.get("loss"))),
					(_("Latência mínima"),    _("{v} ms").format(v=d.get("min")) if d.get("min") is not None else None),
					(_("Latência média"),     _("{avg} ms").format(avg=d.get("avg"))),
					(_("Latência máxima"),    _("{v} ms").format(v=d.get("max")) if d.get("max") is not None else None),
					(_("Desvio padrão"),      _("{v} ms").format(v=d.get("std")) if d.get("std") is not None else None),
					(_("Jitter"),             _("{v} ms").format(v=d.get("jitter")) if d.get("jitter") is not None else None),
					(_("TTL"),                d.get("ttl")),
					(_("Status"),             status_label),
				))
				return
			# Reserva: ping.exe por texto (so reconhece ES/EN/PT)
			ok, out = su.run(["ping", "-n", str(count), t], timeout + 15)
			if not ok:
				wx.CallAfter(self._say, _("Erro ao pingar {host}.").format(host=t))
				return
			avg  = (m := rx.RX_PING_AVG.search(out)) and m.group(1)
			loss = (m := rx.RX_PING_LOSS.search(out)) and str(int(m.group(1))*25) or "0"
			ttls = [int(x) for x in rx.RX_PING_TTL.findall(out)]
			ttl = ttls[0] if ttls else None
			dest_m = rx.RX_PING_DEST_IP.search(out)
			dest_ip = dest_m.group(1) if dest_m else t
			if not avg:
				wx.CallAfter(self._say, _("Sem resposta de {host}.").format(host=t))
				return
			wx.CallAfter(self._show, _("Ping - {host}").format(host=t), su.fmt(
				(_("Destino"),          t),
				(_("IP de destino"),    dest_ip),
				(_("Latência média"),   _("{avg} ms").format(avg=avg)),
				(_("TTL"),              ttl),
				(_("Perda de pacotes"), _("{loss}%").format(loss=loss)),
			))
		su.run_bg(worker)

	# --- Modulo IPv6 ---
	# O Windows mostra o endereco IPv6 configurado na interface, mas nunca
	# diz se ele realmente funciona. Um adaptador pode ter um endereco
	# IPv6 global perfeitamente valido e mesmo assim nao conseguir sair
	# para a internet (roteador que nao repassa, provedor que bloqueia,
	# ou so o link-local de sempre). Estes quatro testes existem para
	# responder "funciona de verdade?" em vez de so "existe um endereco?".

	def _ipv6_conn(self):
		ui.message(_("Testando conectividade IPv6, aguarde."))
		def worker():
			iface = self._resolve_iface() or net.active_iface()
			addrs = net.ipv6_addresses(iface) if iface else {"global": None, "link_local": None}
			if not addrs["global"] and not addrs["link_local"]:
				wx.CallAfter(self._say, _("Nenhum endereço IPv6 encontrado nesta interface."))
				return
			ok, provedor = net.ipv6_connectivity_test()
			if ok:
				resultado = _("IPv6 funcionando: conexão de saída para a internet confirmada.")
			else:
				resultado = _("IPv6 presente, mas sem conexão.")
			wx.CallAfter(self._show_info, _("Teste de Conectividade IPv6"), su.fmt(
				(_("Endereço IPv6 global"), addrs["global"] or _("nenhum")),
				(_("Endereço IPv6 local (link-local)"), addrs["link_local"] or _("nenhum")),
				(_("Testado contra"), provedor or _("nenhum servidor respondeu")),
				(_("Resultado"), resultado),
			))
		su.run_bg(worker)

	def _ipv6_dns(self):
		# translators: titulo do dialogo que pede o dominio para testar a resolucao IPv6
		host = self._ask(_("Teste de DNS IPv6"), _("Domínio para testar:"), "google.com")
		if host is None:
			self._back()
			return
		ui.message(_("Testando DNS IPv6 para {host}, aguarde.").format(host=host))
		def worker():
			r = net.ipv6_dns_test(host)
			if not r["resolved"]:
				wx.CallAfter(self._show_info, _("Teste de DNS IPv6"), su.fmt(
					(_("Domínio"), host),
					(_("Resultado"), _("O DNS não retornou nenhum endereço IPv6 (AAAA) para este domínio.")),
				))
				return
			if r["connected"]:
				resultado = _("DNS IPv6 ok, conexão IPv6 funcionando.")
			else:
				resultado = _("DNS IPv6 ok, conexão IPv6 quebrada.")
			wx.CallAfter(self._show_info, _("Teste de DNS IPv6"), su.fmt(
				(_("Domínio"), host),
				(_("Endereço IPv6 resolvido"), r["address"]),
				(_("Resultado"), resultado),
			))
		su.run_bg(worker)

	def _ipv6_diag(self):
		ui.message(_("Executando diagnóstico completo de IPv6, aguarde."))
		def worker():
			iface = self._resolve_iface() or net.active_iface()
			addrs = net.ipv6_addresses(iface) if iface else {"global": None, "link_local": None}
			has_gw, gw_addr = net.ipv6_default_route()
			ok, provedor = net.ipv6_connectivity_test()
			veredito = net.ipv6_verdict(ok, addrs["global"], addrs["link_local"], has_gw,
				adaptador_conhecido=bool(iface))
			conclusao = {
				"working": _("IPv6 funcionando."),
				# Tem endereco global (recebeu prefixo do roteador), mas mesmo
				# assim nao chega na internet.
				"no_internet": _("IPv6 presente, mas sem internet."),
				# Nem o link-local (fe80::), que todo adaptador com IPv6 ligado
				# tem: o protocolo esta DESATIVADO neste adaptador - dizer
				# "provedor nao oferece" seria enganoso.
				"disabled": _(
					"IPv6 parece estar desativado neste adaptador. Use "
					"\"Ativar ou Desativar IPv6 no Adaptador\" no menu IPv6."
				),
				# Ha rota padrao IPv6 anunciada, mas este aparelho nao recebeu
				# endereco global proprio.
				"router_no_ipv6": _("Roteador não entrega IPv6."),
				# Nenhuma rota, nenhum endereco global.
				"provider_no_ipv6": _("Provedor não oferece IPv6."),
			}[veredito]
			wx.CallAfter(self._show_info, _("Diagnóstico IPv6 Completo"), su.fmt(
				(_("Endereço IPv6 global"), addrs["global"] or _("nenhum")),
				(_("Endereço IPv6 local (link-local)"), addrs["link_local"] or _("nenhum")),
				(_("Rota padrão IPv6 na rede"), _("sim") if has_gw else _("não")),
				(_("Conectividade de saída"), _("confirmada") if ok else _("falhou")),
				(_("Conclusão"), conclusao),
			))
		su.run_bg(worker)

	@staticmethod
	def _ps_indisponivel_msg():
		"""Mensagem falada quando o PowerShell nao responde, escolhida pelo
		motivo detectado em psh.failure_kind() (ver pshell.py)."""
		motivo = psh.failure_kind()
		if motivo == "missing":
			return _("O PowerShell não foi encontrado neste computador. Este recurso precisa dele; o restante do Network Tools continua funcionando.")
		if motivo == "blocked":
			return _("O PowerShell está bloqueado neste computador (política de execução, AppLocker ou política de grupo). Este recurso precisa dele; peça ao administrador para liberar ou use as demais ferramentas do Network Tools.")
		if motivo == "timeout":
			return _("O PowerShell demorou demais para responder (máquina lenta ou antivírus verificando). Tente novamente em alguns instantes.")
		return _(
			"Não foi possível consultar. O PowerShell pode não estar disponível "
			"neste computador (às vezes bloqueado por política do sistema) ou a "
			"consulta falhou. O restante do Network Tools continua funcionando "
			"normalmente sem ele."
		)

	def _ipv6_toggle(self):
		"""Lista os adaptadores com o estado do IPv6 em cada um e deixa
		ligar/desligar (ver psh.ipv6_bindings / psh.set_ipv6_enabled)."""
		ui.message(_("Consultando o IPv6 nos adaptadores, aguarde."))
		def worker():
			dados = psh.ipv6_bindings()
			if dados is None:
				wx.CallAfter(self._say, self._ps_indisponivel_msg())
				return
			if not dados:
				wx.CallAfter(self._say, _("Nenhum adaptador com IPv6 encontrado."))
				return
			self._v6_dados = dados
			ativo = self._resolve_iface() or net.active_iface()
			self._v6_idx = next((i for i, d in enumerate(dados) if d.get("Name") == ativo), 0)
			wx.CallAfter(self._show_v6_list)
		su.run_bg(worker)

	@staticmethod
	def _v6_linha(d):
		status = {"Up": _("conectado"), "Disconnected": _("desconectado")}.get(d.get("Status"), d.get("Status") or "")
		v6 = _("IPv6 ativado") if d.get("Enabled") else _("IPv6 desativado")
		return " - ".join(x for x in (d.get("Name"), status, v6) if x)

	def _show_v6_list(self):
		self._return_menu = self._show_ipv6_menu
		self._acao_na_lista = False
		gui.mainFrame.prePopup()
		with dlg.ListResultDialog(gui.mainFrame, _("IPv6 nos Adaptadores"), "",
				[self._v6_linha(d) for d in self._v6_dados],
				self._v6_acoes_para, self._v6_on_acao,
				initial_index=self._v6_idx) as d:
			ret = d.ShowModal()
			escolha = d.chosen
			self._v6_idx = d.selected_index
		gui.mainFrame.postPopup()
		if ret == wx.ID_OK and escolha:
			wx.CallAfter(self._v6_executa, escolha[0], escolha[1])
		else:
			self._back()

	def _v6_acoes_para(self, idx):
		if self._v6_dados[idx].get("Enabled"):
			# translators: acao sobre um adaptador da lista de IPv6 - desliga o protocolo IPv6 nele (requer Administrador)
			return [("desativar", _("Desativar o IPv6 neste adaptador (Admin)"))]
		# translators: acao sobre um adaptador da lista de IPv6 - liga o protocolo IPv6 nele (requer Administrador)
		return [("ativar", _("Ativar o IPv6 neste adaptador (Admin)"))]

	def _v6_on_acao(self, idx, acao):
		return True

	def _v6_executa(self, idx, acao):
		d = self._v6_dados[idx]
		nome = d.get("Name")
		ativar = (acao == "ativar")
		self._return_menu = self._show_v6_list
		self._acao_na_lista = True
		if not ativar and not self._confirm(
			_("Confirmar Desativação do IPv6"),
			_(
				"Desativar o IPv6 em \"{nome}\" pode afetar VPN, Hyper-V e "
				"outros programas que dependem dele. Continuar?"
			).format(nome=nome)
		):
			self._back()
			return
		ui.message(_("Ativando o IPv6, aguarde.") if ativar else _("Desativando o IPv6, aguarde."))
		def worker():
			ok, saida = psh.set_ipv6_enabled(nome, ativar)
			if ok:
				d["Enabled"] = ativar
				if ativar:
					msg = _(
						"IPv6 ativado em {nome}. Aguarde cerca de 20 segundos "
						"antes de rodar o diagnóstico."
					).format(nome=nome)
				else:
					msg = _("IPv6 desativado em {nome}.").format(nome=nome)
				wx.CallAfter(self._back_say, msg)
			else:
				if not saida and not psh.powershell_available():
					wx.CallAfter(self._say, self._ps_indisponivel_msg())
				else:
					wx.CallAfter(self._say, _("Erro ao alterar o IPv6: {detail}").format(detail=(saida or "").strip()[:150]))
		su.run_bg(worker)

	# --- Registro de Comandos ---

	def _cmdlog(self):
		"""Lista os comandos que o complemento executou nesta sessao (ver
		su.log_command), em duas abas: os que a pessoa acionou e os que o
		complemento fez sozinho. Do mais recente para o mais antigo."""
		self._cl_idx = (0, 0)
		self._show_cmdlog_list()

	def _cmdlog_linha(self, r):
		hora = time.strftime("%H:%M:%S", time.localtime(r["t"]))
		res = _("código {rc}").format(rc=r["rc"]) if r["rc"] is not None else _("sem código")
		linha = "{hora} - {pref}{cmd} - {res}".format(
			hora=hora, pref=_("[Admin] ") if r["elev"] else "", cmd=r["cmd"], res=res)
		if r["n"] > 1:
			linha += _(" - {n} vezes").format(n=r["n"])
		return linha

	def _cmdlog_bloco(self, r):
		resposta = _("(resposta oculta: pode conter dados sensíveis)") if r["oculto"] else r["out"]
		return su.fmt(
			(_("Comando"), r["cmd"]),
			(_("Hora"), time.strftime("%H:%M:%S", time.localtime(r["t"]))),
			(_("Código de saída"), str(r["rc"]) if r["rc"] is not None else None),
			(_("Duração"), _("{ms} ms").format(ms=r["ms"])),
			(_("Execuções"), str(r["n"]) if r["n"] > 1 else None),
			(_("Elevado"), _("sim") if r["elev"] else None),
			(_("Resposta"), resposta),
		)

	def _cmdlog_rotulos(self):
		"""Rotulos das duas abas, com a quantidade de cada uma."""
		return (_("Minhas ações ({n})").format(n=len(self._cl[0])),
			_("Segundo plano do add-on ({n})").format(n=len(self._cl[1])))

	def _show_cmdlog_list(self):
		self._return_menu = self._show_menu
		self._acao_na_lista = False
		self._cl = (list(reversed(su.command_log(su.ORIGEM_USUARIO))),
			list(reversed(su.command_log(su.ORIGEM_ADDON))))
		if not self._cl[0] and not self._cl[1]:
			if not su.command_log_enabled:
				ui.message(_("O registro de comandos está desligado nas configurações do Network Tools."))
			else:
				ui.message(_("Nenhum comando registrado ainda."))
			return
		r_minhas, r_addon = self._cmdlog_rotulos()
		tabs = [
			(r_minhas, [self._cmdlog_linha(r) for r in self._cl[0]],
				_("Nenhum comando seu registrado ainda.")),
			(r_addon, [self._cmdlog_linha(r) for r in self._cl[1]],
				_("Nenhum comando do add-on registrado ainda.")),
		]
		aba, idx = self._cl_idx
		aba = min(max(aba, 0), 1)
		idx = min(idx, max(len(self._cl[aba]) - 1, 0))
		gui.mainFrame.prePopup()
		with dlg.ListResultDialog(gui.mainFrame,
				_("Registro de Comandos - {n} comandos").format(n=len(self._cl[0]) + len(self._cl[1])), "",
				[], self._cmdlog_acoes_para, self._cmdlog_on_acao,
				initial_index=(aba, idx), tabs=tabs) as d:
			ret = d.ShowModal()
			escolha = d.chosen
			self._cl_idx = d.selected_index
		gui.mainFrame.postPopup()
		if ret == wx.ID_OK and escolha:
			wx.CallAfter(self._cmdlog_executa, escolha[0], escolha[1])
		else:
			self._back()

	def _cmdlog_acoes_para(self, item):
		aba, idx = item
		r = self._cl[aba][idx]
		acoes = [
			# translators: acao sobre um comando do Registro de Comandos - mostra todos os campos (comando, hora, codigo, resposta)
			("detalhes", _("Ver detalhes do comando")),
			# translators: acao sobre um comando do Registro de Comandos - copia a linha de comando para colar no PowerShell
			("copy_cmd", _("Copiar o comando")),
		]
		if r["out"]:
			# translators: acao sobre um comando do Registro de Comandos - copia a resposta que o Windows devolveu
			acoes.append(("copy_out", _("Copiar a resposta")))
		acoes += [
			("copy_line", _("Copiar a linha inteira")),
			# translators: acao do Registro de Comandos - grava os comandos e respostas da aba aberta num arquivo de texto escolhido pelo usuario
			("salvar", _("Salvar esta aba em arquivo")),
			# translators: acao do Registro de Comandos - grava os comandos e respostas das duas abas num arquivo de texto escolhido pelo usuario
			("salvar_tudo", _("Salvar as duas abas em arquivo")),
			# translators: acao do Registro de Comandos - apaga os registros da aba aberta
			("limpar", _("Limpar esta aba")),
			# translators: acao do Registro de Comandos - apaga os registros das duas abas
			("limpar_tudo", _("Limpar as duas abas")),
		]
		return acoes

	def _cmdlog_texto(self, abas=(0, 1)):
		"""Texto de uma ou das duas abas; com as duas, cada uma leva o
		seu titulo."""
		def aba_txt(a):
			return "\n\n".join(self._cmdlog_bloco(r) for r in self._cl[a])
		if len(abas) == 1:
			return aba_txt(abas[0])
		rot = self._cmdlog_rotulos()
		return "\n\n".join(rot[a] + "\n\n" + (aba_txt(a) or _("Nenhum comando registrado.")) for a in abas)

	def _cmdlog_on_acao(self, item, acao):
		if acao == "copy_all":
			texto, msg = self._cmdlog_texto((item[0],)), _("Lista copiada.")
		elif acao == "copy_cmd":
			texto, msg = self._cl[item[0]][item[1]]["cmd"], _("Comando copiado.")
		elif acao == "copy_out":
			texto, msg = self._cl[item[0]][item[1]]["out"], _("Resposta copiada.")
		elif acao == "copy_line":
			texto, msg = self._cmdlog_linha(self._cl[item[0]][item[1]]), _("Linha copiada.")
		else:
			return True
		self._copiar_falando(texto, msg)
		return False

	def _cmdlog_executa(self, item, acao):
		aba, idx = item
		self._return_menu = self._show_cmdlog_list
		self._acao_na_lista = True
		if acao == "detalhes":
			self._show(_("Registro de Comandos"), self._cmdlog_bloco(self._cl[aba][idx]))
		elif acao in ("limpar", "limpar_tudo"):
			su.clear_command_log((su.ORIGEM_USUARIO, su.ORIGEM_ADDON)[aba] if acao == "limpar" else None)
			self._cl_idx = (aba, 0)
			self._back_say(_("Registro limpo."))
		elif acao in ("salvar", "salvar_tudo"):
			gui.mainFrame.prePopup()
			with wx.FileDialog(gui.mainFrame, _("Salvar Registro de Comandos"),
					defaultFile="network-tools-comandos.txt",
					wildcard=_("Arquivo de texto (*.txt)|*.txt"),
					style=wx.FD_SAVE | wx.FD_OVERWRITE_PROMPT) as fd:
				ret = fd.ShowModal()
				caminho = fd.GetPath()
			gui.mainFrame.postPopup()
			if ret != wx.ID_OK:
				self._back()
				return
			try:
				with open(caminho, "w", encoding="utf-8", newline="\r\n") as f:
					f.write(self._cmdlog_texto((aba,) if acao == "salvar" else (0, 1)) + "\n")
				msg = _("Registro salvo em {caminho}.").format(caminho=caminho)
			except OSError:
				su.log.debugWarning("Network Tools: could not save the command log", exc_info=True)
				msg = _("Não foi possível salvar o arquivo.")
			self._back_say(msg)
		else:
			self._back()

	def _tracert(self):
		padrao_hops = config.conf["networkTools"]["tracertDefaultHops"]
		def valida(v):
			if not self._host_seguro(v["alvo"]):
				return _("Endereço ou host inválido: {host}").format(host=v["alvo"]), "alvo"
			return None
		host, hops_txt, proto_txt = self._ask_target_param(
			_("Traceroute"),
			_("Endereço de destino:"), "google.com",
			_("Limite de saltos (deixe em branco para usar o padrão: {default}):").format(default=padrao_hops),
			_("Protocolo - digite 4 para IPv4, 6 para IPv6, ou deixe em branco para automático:"),
			validate=valida,
		)
		if host is None:
			self._back()
			return
		MAX_HOPS = self._parse_int_or_default(hops_txt, default=padrao_hops, min_v=1, max_v=64)
		# Sem forcar -4/-6 (protocolo em branco = "automatico"), o Windows
		# decide sozinho qual protocolo usar, baseado em qual registro o
		# DNS devolver primeiro - o mesmo destino pode sair como IPv4 ou
		# IPv6 dependendo da rede do usuario, o que pode confundir mais do
		# que ajudar (confirmado ao vivo: o usuario esperava ver um
		# endereco e o Windows tracejou por IPv6 sem avisar). Deixar
		# escolher explicitamente da previsibilidade a quem quiser - "4"
		# forca -4 (so IPv4), "6" forca -6 (so IPv6), qualquer outra coisa
		# (inclusive em branco) mantem o automatico de sempre.
		proto_flag = None
		proto_txt_limpo = (proto_txt or "").strip()
		if proto_txt_limpo == "4":
			proto_flag = "-4"
		elif proto_txt_limpo == "6":
			proto_flag = "-6"
		self._tracert_run(host, MAX_HOPS, proto_flag)

	def _tracert_run(self, host, MAX_HOPS, proto_flag=None):
		"""Executa o traceroute para um alvo ja definido e mostra o
		resultado. Separado de _tracert pelo mesmo motivo de _ping_run."""
		# De onde o traceroute foi chamado (menu principal ou a lista da
		# varredura): e para la que Escape volta a partir da lista de saltos.
		self._tr_origem = self._return_menu
		comando = [su.sys_exe("tracert"), "-h", str(MAX_HOPS)]
		if proto_flag:
			comando.append(proto_flag)
		comando += ["-d", host]
		ui.message(_("Traceroute para {host}. Bipes a cada salto.").format(host=host))
		def worker():
			# IMPORTANTE: usamos Popen + leitura linha a linha em vez de
			# su.run()/subprocess.run(). O subprocess.run so devolve o texto
			# depois que o tracert termina por completo, entao os bipes
			# antigos disparavam todos de uma vez, em rajada, junto com a
			# abertura do dialogo de resultado — e por isso pareciam nao
			# soar. Lendo linha a linha, cada bipe soa no momento em que
			# aquele salto realmente responde, com o mesmo espacamento
			# real da rede.
			hops = []  # cada item: {"n", "ip" (ou None se sem resposta), "ms" (ou None)}
			try:
				proc = subprocess.Popen(
					comando,
					stdout=subprocess.PIPE,
					stderr=subprocess.STDOUT,
					**su.popen_kwargs()
				)
			except Exception:
				wx.CallAfter(self._say, _("Erro no traceroute."))
				return
			try:
				for raw_line in iter(proc.stdout.readline, b""):
					line = su.decode_console_bytes(raw_line)
					if line is None:
						continue
					m = rx.RX_TRACERT.match(line)
					if m:
						n, times_str, ip = m.group(1), m.group(2), m.group(3)
						ms_list = [int(x) for x in rx.RX_TRACERT_MS.findall(times_str)]
						if ms_list:
							# Salto respondeu: guarda o IP real e a media.
							avg_ms = round(sum(ms_list) / len(ms_list))
							hops.append({"n": n, "ip": ip, "ms": avg_ms})
						else:
							# Timeout total (3 asteriscos): o "ip" capturado
							# pela regex aqui NAO e um endereco de verdade -
							# e so a primeira palavra da mensagem localizada
							# de timeout do Windows (ex.: "Tiempo de espera
							# agotado...", "Request timed out."). Um roteador
							# que nao responde a ICMP e normal e NAO e erro;
							# por isso registramos so como "sem resposta",
							# sem inventar um endereco.
							hops.append({"n": n, "ip": None, "ms": None})
						if config.conf["networkTools"]["soundTracertBeep"]:
							wx.CallAfter(tones.beep, 880, 60)
				# O tempo limite do processo precisa crescer com o limite de
				# saltos, senao pedir mais saltos do que o padrao corta o
				# traceroute no meio antes de terminar.
				proc.wait(timeout=max(120, MAX_HOPS * 4))
			except subprocess.TimeoutExpired:
				proc.kill()
			except Exception:
				pass
			finally:
				try:
					proc.stdout.close()
				except Exception:
					pass
			if not hops:
				wx.CallAfter(self._say, _("Nenhum salto encontrado."))
				return
			lines = []
			for h in hops:
				if h["ip"] is not None:
					lines.append(_("Salto {n}: {ip} - {ms} ms").format(n=h["n"], ip=h["ip"], ms=h["ms"]))
				else:
					# translators: salto do traceroute sem resposta (roteador que nao responde a ICMP, o que e normal)
					lines.append(_("Salto {n}: sem resposta (roteador não responde a ICMP)").format(n=h["n"]))
			# Verifica se o destino foi realmente alcancado. NAO comparamos
			# com um IP resolvido separadamente por nos (socket.gethostbyname):
			# dominios grandes (CDN/anycast, ex. google.com) podem devolver
			# um IP diferente a cada resolucao, entao essa comparacao falha
			# mesmo quando o tracert chegou no destino de verdade. O sinal
			# confiavel e outro: o tracert so encerra ANTES do limite de
			# saltos quando ele mesmo (com a sua propria resolucao) detecta
			# que chegou no destino, ou recebe um erro de rede inalcancavel.
			# Um timeout isolado no meio do caminho e normal (o salto
			# seguinte respondendo prova que o roteador anterior so nao
			# responde a ICMP, mas encaminha o trafego normalmente). So vale
			# destacar como possivel problema quando o destino NUNCA aparece
			# E os ultimos saltos, em sequencia, ficaram todos sem resposta.
			last_hop = hops[-1]
			reached_hop = last_hop["n"] if (len(hops) < MAX_HOPS and last_hop["ip"] is not None) else None
			trailing_timeouts = 0
			for h in reversed(hops):
				if h["ip"] is None:
					trailing_timeouts += 1
				else:
					break
			summary = _("Total: {n} saltos").format(n=len(hops))
			if reached_hop:
				summary += "\n" + _("Destino alcançado no salto {n}.").format(n=reached_hop)
			elif trailing_timeouts >= 3:
				summary += "\n" + _(
					"Destino não alcançado: os últimos {n} saltos não responderam."
				).format(n=trailing_timeouts)
			else:
				summary += "\n" + _("Destino não alcançado dentro do limite de saltos.")
			self._tr_host = host
			self._tr_hops = hops
			self._tr_cab = summary
			self._tr_lines = lines
			self._tr_idx = 0
			wx.CallAfter(self._show_tracert_list, True)
		su.run_bg(worker)

	def _show_tracert_list(self, primeira=False):
		"""Mostra os saltos do ultimo traceroute numa lista com acoes
		diretas sobre o salto selecionado (mesmo padrao de
		_show_scan_list). Escape volta para onde o traceroute foi chamado."""
		self._return_menu = self._tr_origem
		self._acao_na_lista = False
		hops = getattr(self, "_tr_hops", None)
		if not hops:
			self._back()
			return
		# O resumo (total de saltos, se o destino foi alcancado) vai no
		# TITULO: o NVDA le o titulo ao abrir o dialogo, e uma fala dada
		# antes seria cortada pela troca de foco. Tambem fica no campo de
		# texto acima da lista (Shift+Tab a partir da lista).
		titulo = _("Traceroute - {host}").format(host=self._tr_host) + " - " + " ".join(self._tr_cab.split("\n"))
		gui.mainFrame.prePopup()
		with dlg.ListResultDialog(gui.mainFrame, titulo,
				self._tr_cab, self._tr_lines,
				self._tr_acoes_para, self._tr_on_acao,
				initial_index=getattr(self, "_tr_idx", 0)) as d:
			ret = d.ShowModal()
			escolha = d.chosen
			self._tr_idx = d.selected_index
		gui.mainFrame.postPopup()
		if ret == wx.ID_OK and escolha:
			wx.CallAfter(self._tr_executa, escolha[0], escolha[1])
		else:
			self._back()

	def _tr_acoes_para(self, idx):
		"""Acoes do salto `idx`. Um salto sem resposta nao tem IP, so a
		linha pode ser copiada."""
		acoes = []
		if self._tr_hops[idx]["ip"]:
			if not self._oculto("ping"):
				# translators: acao sobre um salto do traceroute - pinga o IP desse salto
				acoes.append(("ping", _("Pingar este salto")))
			if not self._oculto("whois"):
				# translators: acao sobre um salto do traceroute - consulta o Whois do IP desse salto (so faz sentido para IPs publicos)
				acoes.append(("whois", _("Consultar o Whois deste salto")))
			acoes.append(("copy_ip", _("Copiar o IP")))
		acoes.append(("copy_line", _("Copiar a linha inteira")))
		return acoes

	def _tr_on_acao(self, idx, acao):
		if acao == "copy_all":
			self._copiar_falando(self._tr_cab + "\n\n" + "\n".join(self._tr_lines), _("Lista copiada."))
		elif acao == "copy_ip":
			self._copiar_falando(self._tr_hops[idx]["ip"], _("IP copiado."))
		elif acao == "copy_line":
			self._copiar_falando(self._tr_lines[idx], _("Linha copiada."))
		else:
			return True
		return False

	def _tr_executa(self, idx, acao):
		ip = self._tr_hops[idx]["ip"]
		self._return_menu = self._show_tracert_list
		self._acao_na_lista = True
		if acao == "ping" and ip and not self._oculto("ping"):
			self._ping_run(ip, config.conf["networkTools"]["pingDefaultCount"])
		elif acao == "whois" and ip and not self._oculto("whois"):
			self._whois_run(ip)
		else:
			self._back()

	def _discover_devices(self):
		"""Descobre os aparelhos da rede local (ver _discover_devices_impl),
		com aviso de progresso e Escape para cancelar. Devolve (None, None)
		se algo impediu a varredura OU se foi cancelada (a mensagem ja foi
		falada)."""
		holder = {}
		try:
			return self._discover_devices_impl(holder)
		finally:
			if holder.get("prog") is not None:
				self._task_end(holder["prog"])

	def _discover_devices_impl(self, holder):
		"""Descoberta de dispositivos na rede local (ping+ARP+portas, com
		verificacao cruzada contra a tabela ARP do sistema no final).

		Roda na thread de fundo de quem chamar (nao cria a propria) e
		devolve (found, arp): found e uma lista de IPs (str) ja ordenada;
		arp e o dict IP -> MAC lido no final. Em caso de erro (rede local
		nao detectada), ja avisa o usuario por conta propria e devolve
		(None, None) - quem chama so precisa checar "if found is None:
		return".

		Nao tenta resolver nome de aparelho (DNS reverso/NetBIOS) de
		proposito - na pratica, quase nunca resolve nada alem da propria
		maquina local (a maioria dos roteadores domesticos nao mantem
		registro de DNS reverso pros aparelhos da LAN, e NetBIOS so
		funciona pra Windows), entao o ganho real era pequeno pro custo
		de manter. O IP e o MAC (com fabricante, quando reconhecido) ja
		identificam o aparelho o suficiente pra fins de diagnostico de
		rede - MAC e o identificador realmente ESTAVEL de um aparelho,
		nome nao."""
		try:
			lip = net.local_ip()
			if not lip:
				raise OSError("sem IP local")
			ipaddress.IPv4Address(lip)
		except Exception:
			wx.CallAfter(self._say, _("Não foi possível detectar a rede local."))
			return None, None
		# A mascara vem ANTES de varrer: define quantos enderecos existem e
		# quais devem ser testados. (Antes era sempre um /24, o que errava
		# em redes /16, /23, /25 etc.)
		netw = net.local_ipv4_network(lip)
		if netw is None:
			su.log.warning("Network Tools: subnet mask not available for %s, assuming /24", lip)
			netw = ipaddress.IPv4Network(f"{lip}/24", strict=False)
		alvo, limitado = net.scan_block(netw, lip)
		self._scan_rede = (netw, alvo, limitado)
		total = max(netw.num_addresses - 2, 0)
		if limitado:
			# translators: aviso falado antes da varredura quando a rede e grande demais para varrer inteira; {rede} e a rede com prefixo (ex.: 192.168.0.0/16), {n} a quantidade de enderecos, {bloco} o trecho que sera varrido
			wx.CallAfter(ui.message, _(
				"A rede {rede} tem {n} endereços, grande demais para varrer "
				"inteira. Varrendo só {bloco}, onde você está; aparelhos já "
				"conhecidos da tabela ARP em toda a rede também entram."
			).format(rede=str(netw), n=total, bloco=str(alvo)))
		else:
			# translators: aviso falado antes da varredura; {rede} e a rede com prefixo (ex.: 192.168.1.0/24), {n} a quantidade de enderecos
			wx.CallAfter(ui.message, _(
				"Rede {rede}, {n} endereços."
			).format(rede=str(netw), n=total))
		# O total do progresso e o que VAI ser varrido (alvo), nao o tamanho da
		# rede inteira: numa /16 ou /23 limitada a um trecho, usar a rede toda
		# deixava o percentual sempre perto de zero e nenhuma faixa era dita.
		prog = holder["prog"] = self._task_start(max(sum(1 for _h in alvo.hosts()), 1))
		# translators: dica falada no inicio de uma tarefa longa
		wx.CallAfter(ui.message, _("Pressione Escape para cancelar."))
		found = []
		# MACs capturados DIRETO da resposta do SendARP - ver o motivo
		# abaixo, em _one(). Guardado separado de "arp" (a tabela do
		# sistema) porque a fonte e diferente: isto e o que a PROPRIA
		# chamada devolveu, nao o que o Windows guardou depois.
		arp_extra = {}
		lock = threading.Lock()
		# Quantos aparelhos cada metodo achou (vai para o log do NVDA, para
		# comparar varreduras com dados em vez de impressao).
		por_metodo = {"ping": 0, "arp": 0, "portas": 0, "arp_2a_passada": 0, "tabela_arp": 0}
		t_inicio = time.time()
		def _portas_em_paralelo(ip, portas=(80, 443, 22, 445, 8080, 139, 5000), timeout=0.3):
			"""Testa varias portas TCP AO MESMO TEMPO (nao uma atras da
			outra) e devolve True assim que a primeira responder, ou
			False se nenhuma responder dentro do timeout. As 7 portas
			em sequencia custavam ate 7 x 0.3s = 2.1s por endereco SEM
			aparelho nenhum (o caso mais comum numa varredura de /24) -
			em paralelo, o pior caso cai pra so 0.3s, quase um setimo do
			tempo."""
			resultado = {"ok": False}
			def _uma(port):
				if resultado["ok"]:
					return
				try:
					# "with" fecha o socket explicitamente em qualquer
					# caso (sucesso, timeout ou recusa de conexao), em
					# vez de deixar para o coletor de lixo - importante
					# aqui porque a varredura abre muitos sockets em
					# sequencia rapida.
					with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
						s.settimeout(timeout)
						s.connect((ip, port))
					resultado["ok"] = True
				except OSError:
					pass
			ts_portas = [threading.Thread(target=_uma, args=(p,), daemon=True) for p in portas]
			for t in ts_portas: t.start()
			for t in ts_portas: t.join(timeout=timeout + 0.2)
			return resultado["ok"]
		def _one(ip_obj):
			ip = str(ip_obj)
			reachable = False
			via = None
			# 1) Ping (ICMP) primeiro - timeout LIMITADO explicitamente
			# (400 ms via -w), o que importa muito numa varredura de
			# /24: a grande maioria dos 254 enderecos NAO tem
			# aparelho nenhum, entao o tempo total da varredura e
			# dominado pelo caso NEGATIVO (sem resposta), nao pelo
			# positivo.
			ok, out = su.run(["ping", "-n", "1", "-w", "400", ip], timeout=2, quiet=True)
			if ok and rx.RX_PING_TTL.search(out):
				reachable = True
				via = "ping"
			if not reachable:
				# 2) ARP ativo nativo (SendARP) - reserva pros que nao
				# responderam ping (aparelhos que bloqueiam ICMP mas
				# ainda assim estao conectados). timeout=1.0 (mais
				# generoso que o ping) porque alguns aparelhos - IoT
				# em modo economia de energia, por exemplo - demoram
				# mais pra "acordar" a placa de rede e responder; um
				# limite curto demais aqui cortava respostas
				# legitimas cedo demais (encontrado ao vivo no
				# hardware do usuario). su.send_arp ja tem o proprio
				# timeout embutido (a API do Windows nao oferece
				# essa opcao nativamente).
				#
				# IMPORTANTE: guarda o MAC que o PROPRIO SendARP
				# devolveu (arp_extra), em vez de confiar so na
				# releitura da tabela ARP do sistema no final - a
				# chamada ja devolve o MAC de brinde quando encontra
				# o aparelho, entao usar isso direto e estritamente
				# melhor que jogar fora e torcer pra ele reaparecer
				# numa releitura depois (custo zero: nao e uma
				# chamada extra, so aproveita o que ja veio).
				mac_arp = su.send_arp(ip, timeout=1.0)
				if mac_arp is not None:
					reachable = True
					via = "arp"
					with lock:
						arp_extra[ip] = mac_arp
			if not reachable:
				# 3) Ultima reserva: alguns aparelhos bloqueiam ICMP
				# mas tem servicos abertos - tenta portas comuns, TODAS
				# em paralelo (ver _portas_em_paralelo acima).
				if _portas_em_paralelo(ip):
					reachable = True
					via = "portas"
			if reachable:
				with lock:
					found.append(ip)
					por_metodo[via] += 1
		# Conjunto LIMITADO de tarefas (50 ao mesmo tempo) em vez de uma
		# thread por endereco: numa rede grande isso seriam milhares de
		# threads criadas de uma vez.
		def _seguro(ip_obj):
			# Um erro inesperado num endereco nao pode abortar a varredura.
			if prog.cancelled:
				return
			try:
				_one(ip_obj)
			except Exception:
				su.log.debugWarning("Network Tools: scan of %s failed", ip_obj, exc_info=True)
			finally:
				prog.tick()
		with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
			list(pool.map(_seguro, alvo.hosts()))
		if prog.cancelled:
			wx.CallAfter(self._say, _("Varredura cancelada."))
			return None, None

		# Segunda passada, so por ARP e so nos enderecos que ficaram sem
		# resposta: aparelhos em economia de energia (celular, TV, IoT no
		# Wi-Fi) costumam ignorar o primeiro contato - ele os "acorda" - e
		# respondem ao segundo. Tempo curto, porque o aparelho ja esta
		# acordado se existir; o custo e pequeno mesmo numa rede grande.
		found_set = set(found)
		pendentes = [h for h in alvo.hosts() if str(h) not in found_set]
		def _arp_2a(ip_obj):
			ip = str(ip_obj)
			if prog.cancelled:
				return
			try:
				mac_arp = su.send_arp(ip, timeout=0.6)
			except Exception:
				su.log.debugWarning("Network Tools: second ARP pass failed for %s", ip, exc_info=True)
				return
			if mac_arp is not None:
				with lock:
					arp_extra[ip] = mac_arp
					found.append(ip)
					por_metodo["arp_2a_passada"] += 1
		with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
			list(pool.map(_arp_2a, pendentes))
		if prog.cancelled:
			wx.CallAfter(self._say, _("Varredura cancelada."))
			return None, None

		# Verificacao cruzada: le a tabela ARP do SISTEMA (nao a nossa,
		# a do Windows) depois que a varredura inteira termina. Ela
		# reflete qualquer troca de pacote que aconteceu com um
		# endereco local, independente de qual dos 3 metodos acima
		# pegou (ou nao pegou) aquele aparelho especifico - cobre o
		# caso em que um timeout individual (ping ou ARP) desistiu
		# cedo demais de um aparelho, mas a resolucao terminou em
		# segundo plano a tempo de aparecer aqui antes do fim da
		# varredura. Isto e o que responde "como saber se o resultado
		# esta certo": qualquer endereco da mesma sub-rede que aparece
		# na tabela ARP do sistema, mas que os 3 metodos individuais
		# não pegaram, e recuperado aqui em vez de ficar de fora.
		arp = net.arp_table()
		# Funde os MACs capturados direto do SendARP (arp_extra) - dado
		# que ja tinhamos na mao, sem custo de chamada nenhuma extra.
		# setdefault: se o mesmo IP tambem estiver na tabela do sistema,
		# mantem o valor de la (deveria ser o mesmo MAC de qualquer
		# forma).
		for ip_extra, mac_extra in arp_extra.items():
			arp.setdefault(ip_extra, mac_extra)
		found_set = set(found)
		antes_tabela = len(found)
		for ip in list(arp):
			# Qualquer aparelho da rede (nao so do trecho varrido) que a
			# tabela ARP do sistema ja conhece.
			try:
				ip_obj = ipaddress.IPv4Address(ip)
			except ValueError:
				continue
			if (ip_obj not in netw or ip_obj in (netw.network_address, netw.broadcast_address)
					or ip in found_set):
				continue
			found.append(ip)
			found_set.add(ip)
		por_metodo["tabela_arp"] = len(found) - antes_tabela
		su.log.info("Network Tools: device scan of %s (active block %s, %d addresses tested) found %d device(s) in %.1f s: %s",
			netw, alvo, max(alvo.num_addresses - 2, 0), len(found), time.time() - t_inicio,
			", ".join("%s=%d" % kv for kv in por_metodo.items()))
		su.log_command("device scan %s (ICMP + ARP)" % alvo, 0,
			"%d addresses tested, %d device(s) found: %s" % (max(alvo.num_addresses - 2, 0), len(found),
				", ".join("%s=%d" % kv for kv in por_metodo.items())), (time.time() - t_inicio) * 1000)

		# O IP do PROPRIO computador nunca aparece na tabela ARP do
		# sistema - ARP resolve o MAC de OUTROS hosts; a maquina local ja
		# sabe o proprio MAC direto da placa de rede, sem precisar
		# perguntar pra rede. Sem isso, o unico aparelho que deveria
		# SEMPRE ter MAC certo (o seu) ficaria sem, sempre - completa
		# aqui usando getmac.exe (get_mac_address, ja usado em outro
		# lugar do projeto), so pra esse IP especifico.
		try:
			iface_local = (net.get_ip_config(self._resolve_iface()) or {}).get("iface")
			if iface_local and lip and lip not in arp:
				mac_local = net.get_mac_address(iface_local)
				if mac_local:
					arp[lip] = mac_local.replace("-", ":").lower()
		except Exception:
			su.log.debugWarning("Network Tools: could not add the local MAC to the scan result", exc_info=True)

		found.sort(key=lambda ip: tuple(int(p) for p in ip.split(".")))
		return found, arp

	def _oui_cache_path(self):
		"""Caminho do cache local da base COMPLETA de fabricantes (IEEE
		oui.csv, baixada sob demanda - ver _update_oui_database). Fica
		dentro da PASTA DE CONFIGURACAO da NVDA (globalVars.appArgs.
		configPath), nao na pasta de instalacao do addon - a de
		instalacao pode nao ter permissao de escrita, e o conteudo dela
		e apagado/substituido numa atualizacao do addon; a pasta de
		configuracao e onde a propria NVDA guarda os dados dela, sempre
		gravavel, e sobrevive a atualizacoes.

		Usar globalVars.appArgs.configPath (em vez de montar um caminho
		fixo tipo "%APPDATA%\\nvda") tambem funciona corretamente com
		instalacao portatil ou com --config-path customizado - a propria
		NVDA ja resolve isso, sem o addon precisar saber nome de usuario
		nem tipo de instalacao nenhum."""
		pasta = os.path.join(globalVars.appArgs.configPath, "networkTools")
		os.makedirs(pasta, exist_ok=True)
		return os.path.join(pasta, "oui_cache.csv")

	def _dns_list_path(self):
		"""Caminho do arquivo com a lista COMPLETA de servidores DNS que o
		usuario gerencia via "Gerenciar Servidores DNS" - mesma pasta de
		configuracao da NVDA que _oui_cache_path usa, pelo mesmo motivo
		(sobrevive a atualizacao do addon, sempre gravavel, funciona com
		instalacao portatil).

		Nome do arquivo (dns_servers.txt) e DIFERENTE do usado por uma
		versao anterior deste recurso (custom_dns.txt, quando a lista
		ainda era "so personalizados", separada da lista curada) de
		proposito: load_dns_list() so semeia com os padroes quando o
		arquivo NAO existe - um custom_dns.txt vazio deixado por essa
		versao anterior (confirmado ao vivo: usuario testou aquela
		versao, deixou vazio, e depois via a lista sempre vazia mesmo
		apos a fusao das duas listas) ficaria "existindo, mas vazio" pra
		sempre, e nunca seria semeado. Um nome de arquivo novo garante
		que a semeadura aconteca do zero, sem depender de detectar/migrar
		o arquivo antigo."""
		from networkToolsLib.settingsPanel import dns_list_path
		return dns_list_path()

	def _update_oui_database(self):
		"""Baixa a base COMPLETA de fabricantes por MAC da IEEE (~3 MB,
		~33 mil entradas) e guarda em cache local (ver _oui_cache_path).
		Acao explicita e separada de proposito - mesmo motivo dos
		Detalhes Adicionais Online que existiram antes: usa internet e
		baixa um arquivo de verdade, entao pede confirmacao e deixa claro
		o tamanho antes de fazer. Depois de baixada uma vez, a Varredura
		de Dispositivos passa a consultar essa base automaticamente (ver
		_scan) - nao precisa baixar de novo, a nao ser que queira
		atualizar pra pegar fabricantes registrados depois.

		DOWNLOAD CONDICIONAL: se a base local ja existir, o pedido leva
		a data da ultima vez que baixamos - o servidor da IEEE responde
		so "nao mudou nada" (sem reenviar os ~3 MB) se for o caso. Entao
		rodar isto de novo sem necessidade nao tem custo pesado nenhum -
		ver net.download_oui_database para o mecanismo completo.

		O cache fica na pasta de CONFIGURACAO da NVDA (ver
		_oui_cache_path), nao na pasta de instalacao do addon - por isso
		sobrevive normalmente a uma atualizacao do addon (que so
		substitui os arquivos da instalacao, nunca mexe na pasta de
		configuracao)."""
		existe, quando, n_atual = net.oui_database_info(self._oui_cache_path())
		if existe:
			data_txt = datetime.datetime.fromtimestamp(quando).strftime("%d/%m/%Y %H:%M")
			status_txt = _(
				"Já existe uma base local, baixada em {data}, com {n} fabricantes."
			).format(data=data_txt, n=n_atual)
		else:
			status_txt = _("Ainda não existe nenhuma base local baixada.")
		if not self._confirm(_("Atualizar Base de Fabricantes Completa"), status_txt + " " + _(
			"Vai verificar se há uma versão mais nova da base da IEEE "
			"(~3 MB) e baixar só se houver mudança. Precisa de internet. "
			"Continuar?"
		)):
			self._back()
			return
		ui.message(_("Verificando base de fabricantes, aguarde."))
		def worker():
			ok, atualizou, erro = net.download_oui_database(self._oui_cache_path())
			if ok and atualizou:
				_e, _q, n_novo = net.oui_database_info(self._oui_cache_path())
				wx.CallAfter(self._say, _(
					"Base de fabricantes atualizada com sucesso - {n} "
					"fabricantes disponíveis. A Varredura de Dispositivos já "
					"vai usar ela a partir de agora."
				).format(n=n_novo))
			elif ok and not atualizou:
				wx.CallAfter(self._say, _(
					"A base de fabricantes já estava atualizada - não foi "
					"necessário baixar de novo."
				))
			else:
				wx.CallAfter(self._say, _(
					"Não foi possível baixar a base de fabricantes ({erro})."
				).format(erro=erro))
		su.run_bg(worker)

	def _scan(self):
		ui.message(_("Varrendo rede local com ping, aguarde alguns segundos."))
		def worker():
			found, arp = self._discover_devices()
			if found is None:
				return
			if not found:
				wx.CallAfter(self._say, _("Nenhum dispositivo encontrado."))
				return
			oui_cache = self._oui_cache_path()
			itens = []
			for ip in found:
				mac = arp.get(ip)
				fabricante = None
				if mac:
					fabricante = net.mac_vendor(mac, oui_cache_path=oui_cache)
					if fabricante:
						linha = f"{ip}  ({mac} - {fabricante})"
					else:
						linha = f"{ip}  ({mac})"
				else:
					linha = ip
				itens.append({"ip": ip, "mac": mac, "vendor": fabricante, "line": linha})
			cab = _("Total: {n}").format(n=len(found))
			rede_info = getattr(self, "_scan_rede", None)
			if rede_info and rede_info[2]:
				cab += "\n" + _("Rede: {rede} (varrido: {bloco})").format(
					rede=str(rede_info[0]), bloco=str(rede_info[1]))
			elif rede_info:
				cab += "\n" + _("Rede: {rede}").format(rede=str(rede_info[0]))
			self._scan_cab = cab
			self._scan_items = itens
			self._scan_idx = 0
			wx.CallAfter(self._show_scan_list, True)
		su.run_bg(worker)

	def _show_scan_list(self, primeira=False):
		"""Mostra os dispositivos da ultima varredura numa lista com acoes
		diretas sobre o item selecionado. E tambem o destino de _back()
		depois de cada acao (self._return_menu), para o usuario continuar
		na mesma lista; Escape/Fechar volta ao submenu da varredura."""
		self._return_menu = self._show_scan_menu
		self._acao_na_lista = False
		itens = getattr(self, "_scan_items", None)
		if not itens:
			self._back()
			return
		if primeira:
			ui.message(self._scan_cab.split("\n")[0])
		gui.mainFrame.prePopup()
		with dlg.ListResultDialog(gui.mainFrame, _("Dispositivos na Rede"),
				self._scan_cab, [i["line"] for i in itens],
				self._scan_acoes_para, self._scan_on_acao,
				initial_index=getattr(self, "_scan_idx", 0)) as d:
			ret = d.ShowModal()
			escolha = d.chosen
			self._scan_idx = d.selected_index
		gui.mainFrame.postPopup()
		if ret == wx.ID_OK and escolha:
			wx.CallAfter(self._scan_executa, escolha[0], escolha[1])
		else:
			self._back()

	def _scan_acoes_para(self, idx):
		"""Acoes disponiveis para o dispositivo `idx` da lista da varredura
		(pares id_estavel/rotulo, no formato do dlg.MenuDialog)."""
		it = self._scan_items[idx]
		acoes = [
			# translators: acao sobre um dispositivo da varredura - pinga o IP dele
			("ping",      _("Pingar este dispositivo")),
			# translators: acao sobre um dispositivo da varredura - traceroute ate o IP dele
			("route",     _("Traçar a rota até ele")),
			# translators: acao sobre um dispositivo da varredura - pergunta uma porta TCP e testa se ela responde nele
			("port",      _("Testar uma porta TCP neste dispositivo")),
			# translators: acao sobre um dispositivo da varredura - abre http://IP no navegador padrao (ex.: pagina de configuracao de um roteador)
			("web",       _("Abrir no navegador")),
			# translators: acao sobre um dispositivo da varredura - copia o IP para a area de transferencia
			("copy_ip",   _("Copiar o IP")),
		]
		if it.get("mac"):
			# translators: acao sobre um dispositivo da varredura - copia o MAC para a area de transferencia
			acoes.append(("copy_mac", _("Copiar o MAC")))
		# translators: acao sobre um dispositivo da varredura - copia a linha inteira (IP, MAC e fabricante) para a area de transferencia
		acoes.append(("copy_line", _("Copiar a linha inteira")))
		# Ping e Rastreio de Rota ocultos no menu: tambem somem daqui.
		oculta = {"ping": self._oculto("ping"), "route": self._oculto("tracert")}
		return [a for a in acoes if not oculta.get(a[0])]

	def _scan_on_acao(self, idx, acao):
		"""Chamado pelo dialogo da lista quando uma acao e escolhida.
		Devolve False para as acoes resolvidas ali mesmo (copiar) - a lista
		continua aberta; True para as demais, que _scan_executa roda depois
		que a lista fecha."""
		if acao == "copy_all":
			linhas = [i["line"] for i in self._scan_items]
			texto = self._scan_cab + "\n\n" + "\n".join(linhas)
			msg = _("Lista copiada.")
		elif acao in ("copy_ip", "copy_mac", "copy_line"):
			it = self._scan_items[idx]
			texto = {"copy_ip": it["ip"], "copy_mac": it.get("mac"), "copy_line": it["line"]}[acao]
			msg = {"copy_ip": _("IP copiado."), "copy_mac": _("MAC copiado."),
				"copy_line": _("Linha copiada.")}[acao]
		else:
			return True
		self._copiar_falando(texto, msg)
		return False

	def _copiar_falando(self, texto, msg):
		"""Copia `texto` para a area de transferencia e fala `msg` (ou o
		aviso de falha). Usado pelas acoes de copiar de todas as listas."""
		if not texto or not dlg.copiar_texto(texto):
			msg = _("Não foi possível copiar.")
		# Adiado: a volta do foco para a lista, logo depois, cortaria a fala.
		wx.CallLater(400, ui.message, msg)

	def _scan_executa(self, idx, acao):
		"""Roda a acao escolhida sobre o dispositivo `idx`. A partir daqui,
		_back() (e _say, em caso de falha) reabrem a lista da varredura."""
		it = self._scan_items[idx]
		ip = it["ip"]
		self._return_menu = self._show_scan_list
		self._acao_na_lista = True
		if acao == "ping" and not self._oculto("ping"):
			self._ping_run(ip, config.conf["networkTools"]["pingDefaultCount"])
		elif acao == "route" and not self._oculto("tracert"):
			self._tracert_run(ip, config.conf["networkTools"]["tracertDefaultHops"])
		elif acao == "port":
			self._scan_porta(ip)
		elif acao == "web":
			try:
				webbrowser.open("http://" + ip)
				msg = _("Abrindo {ip} no navegador.").format(ip=ip)
			except Exception:
				su.log.debugWarning("Network Tools: could not open %s in the browser", ip, exc_info=True)
				msg = _("Não foi possível abrir o navegador.")
			self._back_say(msg)
		else:
			self._back()

	def _scan_porta(self, ip):
		def valida(v):
			if not self._valida_porta((v["valor"] or "").strip()):
				return _("Porta inválida - use um número entre 1 e 65535."), "valor"
			return None
		txt = self._ask(_("Testar Porta TCP"),
			# translators: rotulo do campo da porta TCP a testar num dispositivo da varredura; {ip} e o IP do dispositivo
			_("Porta TCP para testar em {ip}:").format(ip=ip), "80", validate=valida)
		if not txt:
			self._back()
			return
		self._ping_run(ip, config.conf["networkTools"]["pingDefaultCount"], int(txt.strip()))

	def _whois(self):
		# translators: titulo do dialogo que pede o IP a consultar
		# Valida o formato ANTES de mandar para o servico externo (senao
		# qualquer texto digitado seria embutido na URL de consulta) e
		# DENTRO do dialogo, para o usuario corrigir sem redigitar.
		def valida(v):
			try:
				ipaddress.ip_address(v["valor"])
			except ValueError:
				return _("Endereço IP inválido: {ip}").format(ip=v["valor"]), "valor"
			return None
		ip = self._ask(_("Localizar IP"), _("IP para consultar:"),
			validate=lambda v: valida(v) if v["valor"] else None)
		if not ip:
			self._back()
			return
		self._whois_run(ip)

	def _whois_run(self, ip):
		"""Consulta e mostra o Whois de um IP ja definido. Separado de
		_whois para que outras telas (ex.: os saltos do traceroute)
		possam consultar sem passar pelo dialogo de perguntas."""
		ui.message(_("Consultando {ip}, aguarde.").format(ip=ip))
		def cb(ok, body):
			if not ok:
				wx.CallAfter(self._say, _("Erro ao consultar {ip}.").format(ip=ip))
				return
			try:
				d = json.loads(body)
			except Exception:
				wx.CallAfter(self._say, _("Resposta inválida."))
				return
			if d.get("status") != "success":
				wx.CallAfter(self._say, _("IP {ip} não encontrado ou privado.").format(ip=ip))
				return
			wx.CallAfter(self._show, _("Whois - {ip}").format(ip=ip), su.fmt(
				(_("IP"),         d.get("query", ip)),
				(_("País"),       d.get("country","?")),
				(_("Estado"),     d.get("regionName","?")),
				(_("Cidade"),     d.get("city","?")),
				(_("Fuso horário"), d.get("timezone","?")),
				(_("Provedor"),   d.get("isp","?")),
				(_("Organização"), d.get("org","?")),
				(_("ASN"),        d.get("as","?")),
			))
		su.http_async(net.GEO_URL.format(ip=ip), cb)

	def _speedtest(self):
		# A escolha de tamanho, que antes era perguntada TODA vez via
		# MenuDialog, agora vem direto de Preferencias > Configuracoes >
		# Network Tools (padrao de fabrica: "medium") - o proposito de
		# expor esse valor nas Configuracoes e justamente parar de
		# perguntar de novo a cada execucao. Se o valor salvo nao bater
		# com nenhum preset conhecido (config corrompido, por exemplo),
		# cai no "medium" em vez de falhar.
		preset_id = config.conf["networkTools"]["speedtestDefaultSize"]
		down_bytes = up_bytes = None
		tamanhos = net.speedtest_sizes()
		for sid, _label, d_bytes, u_bytes in tamanhos:
			if sid == preset_id:
				down_bytes, up_bytes = d_bytes, u_bytes
				break
		if down_bytes is None:
			_sid, _label, down_bytes, up_bytes = tamanhos[1]
			preset_id = _sid
		# O preset "Grande" e pensado pra conexoes rapidas (1 Gbps ou
		# mais) - nessas, uma unica conexao TCP muitas vezes nao satura
		# o link sozinha (ver _speedtest_download_mbps em netinfo.py), e
		# o resultado sai mais baixo que a velocidade real contratada.
		# Varias conexoes em paralelo (quantidade configuravel em
		# Preferencias > Configuracoes, padrao 4) medem o throughput
		# agregado - a mesma tecnica que ferramentas profissionais de
		# teste de velocidade usam. Pequeno/Medio continuam com 1
		# conexao so - em links mais lentos isso ja satura sozinho, sem
		# ganho nenhum em complicar.
		conexoes = config.conf["networkTools"]["speedtestConnections"] if preset_id == "large" else 1
		# translators: mensagem falada enquanto o teste de velocidade roda em segundo plano
		ui.message(_("Testando velocidade da internet, isso pode levar alguns segundos."))
		# Progresso real em bytes (download + upload de todas as conexoes);
		# o bip fica por conta do bip periodico, ja que antes de o download
		# comecar (latencia, metadados) nao ha bytes para contar.
		prog = self._task_start((down_bytes + up_bytes) * conexoes, beeps=True, tick_beeps=False)
		# translators: dica falada no inicio de uma tarefa longa
		ui.message(_("Pressione Escape para cancelar."))
		def on_stage(nome):
			if nome == "download":
				wx.CallAfter(ui.message, _("Medindo download."))
			elif nome == "upload":
				wx.CallAfter(ui.message, _("Medindo upload."))
		def worker():
			try:
				result = net.internet_speed_test(down_bytes, up_bytes, connections=conexoes,
					cancel=prog.cancel_event, on_stage=on_stage, progress=prog)
			finally:
				self._task_end(prog)
			if result.get("cancelled"):
				wx.CallAfter(self._say, _("Teste de velocidade cancelado."))
				return
			latency_ms = result.get("latency_ms")
			download = result.get("download")
			upload = result.get("upload")
			if not download and not upload:
				# translators: mostra o motivo real da falha (ex.: erro de rede) em vez de so dizer que falhou, para dar uma pista do que investigar
				detalhe = result.get("download_error") or result.get("upload_error") or _("motivo desconhecido")
				explicacao = net.explain_http_failure(detalhe)
				msg = _("Não foi possível medir a velocidade da internet ({detail}).").format(detail=detalhe)
				if explicacao:
					msg = explicacao + " " + msg
				wx.CallAfter(self._say, msg)
				return
			latency_txt = _("{ms} ms").format(ms=latency_ms) if latency_ms is not None else _("sem resposta")
			download_txt = download or _("falhou ({detail})").format(detail=result.get("download_error") or _("motivo desconhecido"))
			upload_txt = upload or _("falhou ({detail})").format(detail=result.get("upload_error") or _("motivo desconhecido"))

			meta = result.get("meta") or {}
			loss = result.get("packet_loss_pct")
			jitter = result.get("jitter_ms")
			jitter_std = result.get("jitter_std_ms")
			loss_txt = _("{pct}%").format(pct=loss) if loss is not None else _("não foi possível medir")
			jitter_txt = (
				_("{j} ms (desvio padrão: {std} ms)").format(j=jitter, std=jitter_std)
				if jitter is not None else _("não foi possível medir")
			)

			linhas = [
				(_("Latência"),  latency_txt),
				(_("Download"),  download_txt),
				(_("Upload"),    upload_txt),
				# As duas linhas abaixo existem pra dar uma forma CONCRETA
				# de conferir que os parametros configurados (tamanho do
				# preset, conexoes paralelas) estao realmente sendo usados,
				# em vez de precisar adivinhar pela "sensacao" de rapido/
				# devagar - o volume total transferido muda de forma
				# visivel e calculavel quando "conexoes" muda (cada
				# conexao transfere o valor CHEIO configurado, nao
				# dividido - ver _speedtest_download_mbps em netinfo.py).
				(_("Dados solicitados no teste (download / upload)"), _("{down} MB / {up} MB").format(
					down=round((down_bytes * conexoes) / 1_000_000),
					up=round((up_bytes * conexoes) / 1_000_000))),
				(_("Conexões paralelas usadas"), str(conexoes)),
				(_("Perda de pacotes (20 pacotes para {host})").format(host="1.1.1.1"), loss_txt),
				(_("Jitter"),    jitter_txt),
			]
			# Se os metadados do Cloudflare falharem, mostra o MOTIVO real
			# numa unica linha em vez de deixar as tres linhas (IP/
			# protocolo/datacenter) simplesmente sumirem da tela sem
			# explicacao - "sumiu" parece bug; "falhou por X" e informacao
			# de verdade.
			if meta.get("ip"):
				linhas.append((_("IP público usado no teste"), meta.get("ip")))
				linhas.append((_("Protocolo"), meta.get("protocol")))
				linhas.append((_("Datacenter do teste"), meta.get("colo")))
			else:
				linhas.append((_("Metadados do Cloudflare"), _("não disponíveis ({detail})").format(
					detail=meta.get("error") or _("motivo desconhecido"))))
				_expl = net.explain_http_failure(meta.get("error"))
				if _expl:
					linhas.append((_("Observação"), _expl))

			# Diagnostico inteligente: velocidade de download/upload alta
			# sozinha nao garante uma conexao BOA pra tempo real (chamada
			# de voz/video, jogos online) - perda de pacotes ou jitter
			# elevados atrapalham isso mesmo com banda de sobra. Sem este
			# aviso, o usuario veria "88 Mbps" e presumiria que esta tudo
			# bem, sem saber que a conexao esta instavel por baixo.
			# Limiares: 25 Mbps ja e "rapido o bastante" pra qualquer uso
			# domestico comum (a instabilidade nao seria explicada por
			# falta de banda); jitter acima de 30 ms e perda acima de 1%
			# ja sao niveis que comecam a incomodar chamadas de voz/video
			# em tempo real, mesmo que o teste normal de velocidade nao
			# pegue isso.
			velocidade_alta = (result.get("download_mbps") or 0) >= 25
			jitter_alto = jitter is not None and jitter > 30
			perda_alta = loss is not None and loss > 1
			if velocidade_alta and (jitter_alto or perda_alta):
				motivos = []
				if perda_alta:
					motivos.append(_("perda de pacotes de {pct}%").format(pct=loss))
				if jitter_alto:
					motivos.append(_("jitter de {j} ms").format(j=jitter))
				linhas.append((_("Diagnóstico"), _(
					"Apesar da velocidade medida ser boa, sua conexão "
					"parece instável ({motivos}) - isso pode causar "
					"travamentos em chamadas de voz/vídeo e jogos "
					"online, mesmo com download/upload rápidos."
				).format(motivos=" e ".join(motivos))))

			wx.CallAfter(self._show_info, _("Teste de Velocidade da Internet"), su.fmt(*linhas))
		su.run_bg(worker)

	# --- Modulo C ---

	def _static_ip(self):
		# Resolve a interface e le a configuracao ATUAL dela ANTES de abrir
		# o dialogo, pra pre-preencher os campos com o que a interface ja
		# tem agora (IP, mascara, gateway atuais) em vez de um exemplo fixo
		# sem relacao nenhuma com a rede de verdade do usuario - ver
		# StaticIPDialog em dialogs.py para o motivo completo.
		iface = self._resolve_iface() or net.active_iface()
		cfg_atual = net.get_ip_config(iface) if iface else None
		ip_atual = (cfg_atual or {}).get("ipv4") or ""
		mask_atual = (cfg_atual or {}).get("mask") or ""
		gw_atual = (cfg_atual or {}).get("gateway") or ""
		# Valida os tres campos DENTRO do dialogo, antes de rodar um comando
		# com privilegio de administrador: um erro de digitacao mantem o
		# dialogo aberto, com o foco no campo errado, em vez de apagar tudo
		# o que foi digitado. Nao evita nenhum ataque por si so (o netsh ja
		# recebe cada valor como argumento separado, sem shell) - mas evita
		# aplicar uma configuracao de rede claramente invalida. A mascara
		# tem que ser contigua (255.255.255.0, nao 255.0.255.0).
		def valida(v):
			for chave, label in (("ip", _("IP")), ("mask", _("Máscara")), ("gateway", _("Gateway"))):
				try:
					ipaddress.IPv4Address(v[chave])
				except ValueError:
					return _("Valor inválido em {campo}: {valor}").format(campo=label, valor=v[chave]), chave
			if net.ipv4_network(v["ip"], v["mask"]) is None:
				return _("Valor inválido em {campo}: {valor}").format(campo=_("Máscara"), valor=v["mask"]), "mask"
			return None
		gui.mainFrame.prePopup()
		with dlg.StaticIPDialog(gui.mainFrame, ip_atual, mask_atual, gw_atual, validate=valida) as d:
			ret = d.ShowModal()
			ip, mask, gw = d.ip, d.mask, d.gateway
		gui.mainFrame.postPopup()
		if ret != wx.ID_OK:
			self._back()
			return
		if not iface:
			self._back_say(_("Interface não detectada."))
			return
		# Mesma ideia do _dhcp(): se o adaptador ja esta parado exatamente
		# neste IP/mascara/gateway em modo estatico, nao ha necessidade de
		# reaplicar - evita uma pequena interrupcao de rede a toa.
		d = net.get_ip_config(iface)
		if (d and d.get("iface") == iface and d.get("dhcp") is False
				and d.get("ipv4") == ip and d.get("mask") == mask and d.get("gateway") == gw):
			self._back_say(_("Este adaptador já está configurado com este IP estático."))
			return
		ui.message(_("Aplicando {ip}, aguarde.").format(ip=ip))
		def cb(rc, out):
			# Sucesso pelo CODIGO DE SAIDA do netsh, nao pelo texto (que vem
			# traduzido: "Ok." / "Aceptar." / "Ok." ...).
			if rc == 0:
				wx.CallAfter(self._show, _("IP Estático OK"), su.fmt(
					(_("Interface"), iface), (_("IP"), ip), (_("Máscara"), mask), (_("Gateway"), gw)
				))
			else:
				wx.CallAfter(self._say, _("Erro: {detail}").format(detail=out.strip()[:150]))
		su.run_rc_async(["netsh","interface","ip","set","address",
			f"name={iface}","source=static",f"addr={ip}",f"mask={mask}",f"gateway={gw}"], cb, 15, admin=True)

	def _dhcp(self):
		iface = self._resolve_iface() or net.active_iface()
		if not iface:
			self._back_say(_("Interface não detectada."))
			return
		# Evita rodar o comando a toa quando o adaptador ja esta em DHCP -
		# nao causa dano (o comando e idempotente), mas gera uma pequena
		# renovacao de IP desnecessaria e uma confirmacao enganosa ("DHCP
		# OK") mesmo sem nenhuma mudanca real ter acontecido.
		d = net.get_ip_config(iface)
		if d and d.get("iface") == iface and d.get("dhcp") is True:
			self._back_say(_("Este adaptador já está em modo dinâmico (DHCP)."))
			return
		ui.message(_("Revertendo para DHCP, aguarde."))
		def w():
			# Os dois comandos num unico pedido de permissao.
			(rc_ip, out_ip), (rc_dns, out_dns) = (su.run_rc_multi([
				["netsh","interface","ip","set","address",f"name={iface}","source=dhcp"],
				["netsh","interface","ip","set","dns",f"name={iface}","source=dhcp"],
			], 15, admin=True) + [(None, "")] * 2)[:2]
			if rc_ip != 0:
				wx.CallAfter(self._say, _("Erro: {detail}").format(detail=out_ip.strip()[:150]))
				return
			if rc_dns != 0:
				wx.CallAfter(self._say, _("Erro: {detail}").format(detail=out_dns.strip()[:150]))
				return
			wx.CallAfter(self._show, _("DHCP OK"), su.fmt((_("Interface"), iface), (_("Status"), _("IP dinâmico ativado"))))
		su.run_bg(w)

	def _flush_run(self, steps, title):
		"""Roda uma sequencia de comandos de reparo/limpeza (uma etapa
		unica ou varias em sequencia) e mostra o resultado de cada uma -
		OK/FALHA sempre pelo CODIGO DE RETORNO do comando, nunca pelo texto
		da saida (que vem traduzido). Reaproveitado por todos os itens do
		submenu de Reparo e Limpeza DNS, de uma etapa isolada ate o
		"Reparo Completo"."""
		ui.message(_("Executando, aguarde."))
		def worker():
			lines = []
			# Todas as etapas num unico pedido de permissao.
			resultados = su.run_rc_multi([cmd for cmd, _lbl in steps], 30 * len(steps), admin=True)
			resultados += [(None, "")] * (len(steps) - len(resultados))
			for (cmd, lbl), (rc, _out) in zip(steps, resultados):
				status = _("OK") if rc == 0 else _("FALHA")
				lines.append(f"{status}: {lbl}")
			wx.CallAfter(self._show, title, "\n".join(lines))
		su.run_bg(worker)

	def _flush_dns(self):
		self._flush_run(
			[(["ipconfig", "/flushdns"], _("Cache DNS limpo"))],
			_("Limpar Cache DNS"),
		)

	def _flush_register(self):
		self._flush_run(
			[(["ipconfig", "/registerdns"], _("DNS registrado novamente"))],
			_("Registrar DNS Novamente"),
		)

	def _flush_renew(self):
		# /release e /renew ficam sempre juntos, nunca como itens
		# separados: rodar so o /release deixaria o usuario sem IP nenhum
		# ate ele lembrar de rodar o /renew depois - juntar os dois evita
		# esse intervalo sem rede por acidente.
		#
		# IMPORTANTE: mira so na interface ativa (resolvida), em vez de
		# rodar "ipconfig /release"/"/renew" sem nome nenhum - sem
		# especificar, o ipconfig tenta renovar TODOS os adaptadores da
		# maquina de uma vez, inclusive os que nao tem nada a ver com a
		# conexao de verdade do usuario (ex.: uma porta Ethernet fisica
		# sem cabo plugado, ou um adaptador virtual do VirtualBox/Hyper-V)
		# - um desses falhando ("No se puede realizar ninguna operación
		# en Ethernet mientras los medios estén desconectados", confirmado
		# ao vivo no hardware do usuario) faz a operacao inteira aparecer
		# como FALHA, mesmo que a conexao que a pessoa realmente usa (ex.:
		# Wi-Fi) estivesse perfeitamente saudavel.
		iface = self._resolve_iface() or net.active_iface()
		if iface:
			passos = [
				(["ipconfig", "/release", iface], _("IP liberado")),
				(["ipconfig", "/renew", iface],   _("Novo IP solicitado")),
			]
		else:
			# Reserva: se nao foi possivel identificar nenhuma interface,
			# cai no comportamento antigo (todos os adaptadores) em vez de
			# simplesmente desistir.
			passos = [
				(["ipconfig", "/release"], _("IP liberado")),
				(["ipconfig", "/renew"],   _("Novo IP solicitado")),
			]
		self._flush_run(passos, _("Renovar IP"))

	def _flush_winsock(self):
		# Mais invasivo que limpar cache/renovar IP (mexe na pilha de
		# sockets inteira e normalmente so faz efeito completo depois de
		# reiniciar) - por isso pede confirmacao explicita antes, igual ao
		# padrao ja usado em outras acoes de maior risco do complemento.
		if not self._confirm(_("Resetar Pilha Winsock"), _(
			"Reseta a pilha de sockets do Windows - exige reiniciar o "
			"computador. Continuar?"
		)):
			self._back()
			return
		self._flush_run(
			[(["netsh", "winsock", "reset"], _("Pilha Winsock resetada (reinicie o computador)"))],
			_("Resetar Pilha Winsock"),
		)

	def _flush_tcpip(self):
		# O mais invasivo dos seis - reseta toda a configuracao de rede
		# para os padroes de fabrica do Windows. Mesma logica de
		# confirmacao explicita do reset de Winsock acima.
		if not self._confirm(_("Resetar Pilha TCP/IP"), _(
			"Reseta toda a configuração TCP/IP para os padrões de fábrica "
			"- exige reiniciar o computador. Continuar?"
		)):
			self._back()
			return
		self._flush_run(
			[(["netsh", "int", "ip", "reset"], _("Pilha TCP/IP resetada (reinicie o computador)"))],
			_("Resetar Pilha TCP/IP"),
		)

	def _flush_all(self):
		# Mesma sequencia de 4 passos que o antigo item unico "Reparo e
		# Limpeza DNS (Admin)" ja rodava, preservada aqui para quem so
		# quer o botao de sempre. De proposito NAO inclui os dois itens
		# novos (registrar DNS, resetar TCP/IP) - ver comentario em
		# _FLUSH_MENU.
		#
		# release/renew miram na interface ativa - mesmo motivo do
		# comentario em _flush_renew (evitar que um adaptador
		# desconectado/irrelevante derrube a operacao inteira).
		iface = self._resolve_iface() or net.active_iface()
		if iface:
			passo_release = (["ipconfig", "/release", iface], _("IP liberado"))
			passo_renew = (["ipconfig", "/renew", iface], _("Novo IP solicitado"))
		else:
			passo_release = (["ipconfig", "/release"], _("IP liberado"))
			passo_renew = (["ipconfig", "/renew"], _("Novo IP solicitado"))
		self._flush_run(
			[
				(["ipconfig", "/flushdns"],     _("Cache DNS limpo")),
				passo_release,
				passo_renew,
				(["netsh", "winsock", "reset"], _("Pilha resetada (reinicie o PC)")),
			],
			_("Reparo Completo"),
		)

	# --- Modulo D ---

	def _fmt_duration(self, seconds):
		"""Formata uma duracao em segundos como texto curto ("45 s",
		"2 min 5 s", "1 h 3 min") - usado nas mensagens de queda/retomada
		e no status do monitor. Sempre em numeros, entao nao precisa de
		plural/singular por idioma."""
		seconds = max(0, int(seconds))
		if seconds < 60:
			return _("{s} s").format(s=seconds)
		minutos, s = divmod(seconds, 60)
		if minutos < 60:
			return _("{m} min {s} s").format(m=minutos, s=s) if s else _("{m} min").format(m=minutos)
		horas, m = divmod(minutos, 60)
		return _("{h} h {m} min").format(h=horas, m=m) if m else _("{h} h").format(h=horas)

	@staticmethod
	def _jitter_stats(latencias):
		"""Calcula jitter e desvio padrao de uma lista de latencias (ms),
		reaproveitando EXATAMENTE a mesma definicao ja usada e testada em
		net.ping_parse() (Ping Inteligente) - assim os dois recursos do
		complemento falam a "mesma lingua" de jitter, em vez de duas
		metricas parecidas mas calculadas diferente:

		- jitter = media da variacao ABSOLUTA entre amostras
		  CONSECUTIVAS (a definicao classica de jitter de VoIP/RFC 3550 -
		  mais fiel a "trava a chamada" do que o desvio padrao sozinho,
		  porque pega variacao de UM PULO PRO OUTRO, nao dispersao geral)
		- desvio padrao (statistics.stdev) como medida complementar, mais
		  familiar pra quem ja conhece estatistica

		Devolve (jitter, std) ou (None, None) se houver menos de 2
		amostras (nao da pra medir variacao com uma unica leitura)."""
		if len(latencias) < 2:
			return None, None
		deltas = [abs(latencias[i] - latencias[i - 1]) for i in range(1, len(latencias))]
		jitter = sum(deltas) / len(deltas)
		std = statistics.stdev(latencias)
		return jitter, std

	@staticmethod
	def _monitor_confirmacao_offline(rede):
		"""(segundos_de_confirmacao, radio_desligado) para o aviso de
		adaptador fora do ar. Se o Windows diz que o radio Wi-Fi foi
		DESLIGADO (o usuario desligou o Wi-Fi), confirma rapido. Se o radio
		continua ligado (perda de sinal ou o computador indo dormir) ou o
		adaptador e de cabo, espera o suficiente para a suspensao acontecer
		primeiro. Se nao da para saber o estado do radio, mantem o
		comportamento rapido (as outras protecoes - tela apagada e
		suspensao - continuam valendo)."""
		if rede["last_scope"] == "adapter_wifi":
			# A leitura do radio custa uma chamada ao Windows; o aviso
			# segurado consulta isto varias vezes por segundo, entao
			# reaproveita a leitura por um instante.
			agora_c = time.time()
			if agora_c - rede.get("offline_radio_ts", 0.0) < 0.8:
				radio_off = rede.get("offline_radio_cache")
			else:
				radio_off = su.wifi_radio_off()
				rede["offline_radio_ts"] = agora_c
				rede["offline_radio_cache"] = radio_off
			if radio_off is True or radio_off is None:
				return _MONITOR_OFFLINE_CONFIRM_SECONDS, radio_off
			return _MONITOR_OFFLINE_SLOW_CONFIRM_SECONDS, radio_off
		return _MONITOR_OFFLINE_SLOW_CONFIRM_SECONDS, None

	@staticmethod
	def _monitor_segurar_aviso_offline(rede, agora):
		"""True se o aviso de "adaptador fora do ar" ainda deve ser segurado:
		(1) ainda nao passou o tempo de confirmacao (ver
		_monitor_confirmacao_offline); (2) o sistema avisou que vai
		suspender; ou (3) a tela esta apagada, ou apagou pouco antes de o
		adaptador cair e ainda nao voltou - nesses casos e o computador indo
		dormir (espera moderna), nao o usuario desligando o Wi-Fi."""
		confirma, radio_off = GlobalPlugin._monitor_confirmacao_offline(rede)
		rede["offline_confirm"] = confirma
		rede["offline_radio_off"] = radio_off
		if agora - rede["offline_since"] < confirma:
			return True
		if su.power.suspended:
			return True
		if su.power.display_on is False:
			return True
		# A tela apagou pouco antes de o adaptador cair e ainda nao voltou a
		# acender desde entao. (Se ja acendeu, o ciclo apagar/acender terminou:
		# uma queda de agora em diante nao e o computador indo dormir.)
		if (su.power.last_display_off_ts >= rede["offline_since"] - _MONITOR_DISPLAY_OFF_WINDOW_SECONDS
				and su.power.last_display_on_ts <= su.power.last_display_off_ts):
			return True
		return False

	@staticmethod
	def _motivo_escopo(scope):
		"""Texto da causa MEDIDA da falha, para o escopo dado (None quando
		nao ha uma causa especifica a dizer - ex.: escopo "local", que tem
		frase propria)."""
		if scope == "adapter_wifi":
			return _("o Wi-Fi está desligado ou desconectado")
		if scope == "adapter_cabo":
			return _("o adaptador de rede está desconectado (verifique o cabo)")
		if scope == "adapter_outro":
			return _("o adaptador de rede está desconectado")
		if scope == "internet":
			return _("a rede local responde, mas não há acesso à internet")
		if scope == "dns":
			return _("a internet responde, mas o servidor DNS não está resolvendo nomes")
		return None

	@staticmethod
	def _monitor_adapter_state(iface_name):
		"""Confere se o adaptador monitorado esta desconectado/desligado.
		Devolve "wifi" ou "cabo" quando esta (Wi-Fi desligado, sem rede
		associada, cabo solto, adaptador desabilitado) e None quando esta
		conectado OU quando nao da pra saber (netsh falhou) - na duvida
		nao acusa o adaptador."""
		if not iface_name:
			return None
		try:
			lista = net.list_interfaces()
		except Exception:
			su.log.debugWarning("Network Tools: could not list interfaces for the monitor", exc_info=True)
			return None
		if not lista:
			return None
		alvo = iface_name.strip().lower()
		entrada = next((i for i in lista if i["name"].strip().lower() == alvo), None)
		if entrada is not None and entrada["connected"]:
			return None
		# Desconectado, ou sumiu da lista (adaptador desabilitado): decide
		# se e Wi-Fi ou cabo para dar a mensagem certa.
		eh_wifi = bool(_RX_NOME_WIFI.search(iface_name))
		if not eh_wifi:
			try:
				ok, out = su.run(["netsh", "wlan", "show", "interfaces"], timeout=10)
				if ok:
					eh_wifi = any(w["name"].strip().lower() == alvo for w in net.wifi_interfaces(out))
			except Exception:
				su.log.debugWarning("Network Tools: could not check Wi-Fi interfaces for the monitor", exc_info=True)
		return "wifi" if eh_wifi else "cabo"

	def _monitor_adapter_cached(self, rede, agora):
		"""_monitor_adapter_state com cache curto: enquanto a conexao esta
		fora do ar o ciclo roda a cada poucos segundos, e o netsh nao
		precisa ser chamado em todos."""
		if agora - rede.get("adapter_check_ts", 0) >= _MONITOR_ADAPTER_CHECK_SECONDS:
			rede["adapter_state"] = self._monitor_adapter_state(rede["iface_name"])
			rede["adapter_check_ts"] = agora
		return rede.get("adapter_state")

	def _monitor_toggle(self):
		if self._mon_on:
			if self._mon:
				self._mon_stop = True
				if self._mon_wake is not None:
					self._mon_wake.set()
			su.power.stop()
			self._mon_on = False
			self._mon_pause_until = None
			self._back_say(_("Monitor desativado."))
			return
		self._monitor_start()
		self._back()

	def _monitor_start(self, announce=True):
		"""Liga o monitor de conexao. Reaproveitado tanto pelo item de
		menu (_monitor_toggle) quanto pelo auto-inicio na inicializacao do
		NVDA (ver __init__), quando "Iniciar o Monitor de Conexão
		automaticamente" esta marcado nas Configuracoes - por isso NAO
		chama self._back() aqui dentro (no auto-inicio nao ha menu nenhum
		aberto pra voltar) e aceita announce=False pra nao falar nada no
		meio da inicializacao do NVDA.

		net.get_ip_config() e list_interfaces() (dentro de
		_resolve_iface()) rodam um processo externo (netsh/ipconfig) e por
		isso SO acontecem dentro da thread de fundo, nunca aqui - rodar
		isso direto no __init__ travaria a inicializacao do NVDA ate o
		comando terminar.

		Sobem DUAS threads: loop() faz as verificacoes periodicas de
		sempre (DNS/internet + roteador, no intervalo configurado);
		watcher() fica bloqueada esperando o Windows avisar uma mudanca
		de rede de verdade (NotifyAddrChange, ver sysutils.py) e acorda a
		loop na hora, em vez de deixar a re-deteccao de rede esperar ate
		_MONITOR_REDETECT_SECONDS. As duas sao daemon (encerram sozinhas
		quando o NVDA fecha) e verificam self._mon_generation pra nunca
		mexer no estado de uma sessao do Monitor diferente da que as
		criou."""
		self._mon_start_ts = time.time()
		self._mon_stop = False
		# Zera as estatisticas por rede - so aqui, no LIGAR do Monitor
		# (nunca durante uma troca de rede em andamento, ver o loop
		# abaixo) - reiniciar o Monitor e a unica acao que apaga o
		# historico acumulado das redes visitadas.
		self._mon_networks = {}
		self._mon_current_network_id = None
		self._mon_pause_until = None
		self._mon_check_req = None
		self._mon_generation += 1
		minha_geracao = self._mon_generation
		self._mon_wake = threading.Event()
		# Copia LOCAL do evento desta sessao: se o Monitor for desligado
		# e ligado de novo, self._mon_wake passa a apontar para o evento
		# da sessao NOVA, e uma thread antiga nao pode acabar esperando
		# (ou acordando) o evento errado.
		wake = self._mon_wake
		# Estado da tela (ver su.power): acorda esta sessao quando a tela
		# apaga/acende, e e a pista mais cedo de que o computador vai dormir.
		su.power.start()
		su.power.add_listener(wake)
		intervalo = config.conf["networkTools"]["monitorInterval"]

		def loop():
			# O alvo "externo" e o primeiro DNS configurado na interface
			# atual (mais relevante pro usuario que um IP fixo alheio a
			# configuracao dele) - 8.8.8.8 so entra como reserva quando nao
			# ha nenhum DNS detectado.
			def resolve_alvo():
				iface = self._resolve_iface()
				cfg = net.get_ip_config(iface) or {}
				dns_list = cfg.get("dns") or []
				return (dns_list[0] if dns_list else "8.8.8.8"), cfg.get("gateway"), cfg.get("iface")

			def iniciar_rede():
				alvo0, gateway0, iface0 = resolve_alvo()
				net_id0, net_label0 = self._resolve_network_identity(iface0, gateway0)
				self._mon_current_network_id = net_id0
				self._get_or_create_network(net_id0, net_label0, alvo0, gateway0, iface0)

			def ativo():
				# Esta sessao do Monitor ainda e a valida? (nao foi
				# desligada, e nao foi substituida por uma sessao nova -
				# o contador de geracao evita que um loop antigo continue
				# rodando em paralelo com o novo se o usuario desligar e
				# ligar o Monitor rapidamente.)
				return (not self._mon_stop) and self._mon_generation == minha_geracao

			proxima_deteccao = time.time() + _MONITOR_REDETECT_SECONDS
			was_up = None
			ultimo_ciclo_ts = time.time()
			ultimo_awake = su.unbiased_seconds()
			carencia_ate = 0
			modo_rapido = True
			espera_curta = None
			# Leitura nativa do estado do adaptador (ver sysutils). So passa
			# a valer para afirmar "adaptador fora" depois de ter visto o
			# adaptador "up" ao menos uma vez (prova de que a leitura bate
			# com a realidade neste computador), e e desligada de vez se
			# disser "fora" enquanto a rede esta claramente funcionando.
			nativo = {"confiavel": False, "desativado": False}

			def estado_leve():
				if nativo["desativado"] or not nativo["confiavel"]:
					return None
				rede_l = self._mon_networks.get(self._mon_current_network_id)
				if not rede_l:
					return None
				info = su.native_adapter_info(rede_l["iface_name"])
				return info["state"] if info else None

			def esperar(segundos):
				"""Espera ate `segundos`, mas acorda ANTES se houver evento de
				rede, se o Monitor for desligado ou se o adaptador mudar de
				estado (ligou/desligou). Devolve True se acordou antes."""
				fim = time.monotonic() + segundos
				base = estado_leve()
				while ativo():
					restante = fim - time.monotonic()
					if restante <= 0:
						return False
					if wake.wait(timeout=min(_MONITOR_LINK_POLL_SECONDS, restante)):
						wake.clear()
						return True
					atual = estado_leve()
					if base is None:
						base = atual
					elif atual is not None and atual != base:
						return True
				return False

			def ciclo():
				# Um ciclo de checagem. Foi separado do laco de espera
				# (abaixo) para que QUALQUER erro inesperado dentro dele
				# seja registrado no log do NVDA e o monitor continue no
				# ciclo seguinte - antes, uma excecao aqui matava a thread
				# em silencio e o addon seguia achando que o Monitor
				# estava ligado.
				nonlocal proxima_deteccao, was_up, ultimo_ciclo_ts, ultimo_awake, carencia_ate, modo_rapido, espera_curta

				# --- suspensao/hibernacao do computador. Sem tratar isto, a
				# rede caindo ao dormir (ou ainda reconectando ao acordar)
				# virava um falso "conexao perdida", contado nas
				# estatisticas, e o tempo dormindo era somado como tempo
				# sem conexao. Duas pistas, qualquer uma basta:
				#  1) o relogio de parede andou mais que o tempo em que o
				#     sistema esteve ACORDADO (su.unbiased_seconds) - pega
				#     ate suspensoes de poucos segundos;
				#  2) passou muito mais tempo que o normal desde o ciclo
				#     anterior (ex.: processo congelado sem o sistema
				#     dormir de verdade).
				t_ret = time.time()
				awake_ret = su.unbiased_seconds()
				dormiu = 0.0
				if awake_ret is not None and ultimo_awake is not None:
					dormiu = (t_ret - ultimo_ciclo_ts) - (awake_ret - ultimo_awake)
				gap = t_ret - ultimo_ciclo_ts
				if dormiu > _MONITOR_SLEEP_MIN_SECONDS or gap > max(60, intervalo * 3):
					rede_ret = self._mon_networks.get(self._mon_current_network_id)
					if rede_ret and rede_ret["down_since"]:
						if ultimo_ciclo_ts - rede_ret["down_since"] <= _MONITOR_SLEEP_ENTRY_SECONDS:
							# A queda comecou pouco antes do sono: foi o
							# sistema desligando a rede ao suspender.
							rede_ret["drop_count"] = max(0, rede_ret["drop_count"] - 1)
							self._ev_fecha(rede_ret, "evento_aberto", ultimo_ciclo_ts, remover=True)
						else:
							rede_ret["total_down_seconds"] += max(0, ultimo_ciclo_ts - rede_ret["down_since"])
							self._ev_fecha(rede_ret, "evento_aberto", ultimo_ciclo_ts)
						rede_ret["down_since"] = None
					if rede_ret and rede_ret["offline_since"] and not rede_ret["offline_announced"]:
						# Adaptador que caiu e ainda nao tinha sido anunciado:
						# foi o sistema dormindo, nao uma ocorrencia a avisar.
						rede_ret["offline_since"] = None
					if rede_ret:
						self._monitor_lat_reset(rede_ret, ultimo_ciclo_ts)
					was_up = None
					proxima_deteccao = 0
					carencia_ate = t_ret + _MONITOR_RESUME_GRACE_SECONDS
					su.log.info("Network Tools: monitor resumed after a pause (%d s between checks, ~%d s asleep)",
						int(gap), int(max(dormiu, 0)))
				elif (su.power.display_on and su.power.last_display_on_ts > ultimo_ciclo_ts
						and 0 < su.power.last_display_off_ts <= su.power.last_display_on_ts):
					# A tela acendeu desde o ultimo ciclo (voltou de uma
					# suspensao curta, ou so saiu do descanso de tela): o que
					# estava pendente e so da transicao, e a rede ganha uma
					# carencia para reconectar.
					rede_ret = self._mon_networks.get(self._mon_current_network_id)
					if rede_ret and rede_ret["offline_since"] and not rede_ret["offline_announced"]:
						rede_ret["offline_since"] = None
					was_up = None
					proxima_deteccao = 0
					carencia_ate = max(carencia_ate, t_ret + _MONITOR_RESUME_GRACE_SECONDS)
					su.log.info("Network Tools: display turned on; pending adapter alert dropped, grace period started")
				ultimo_ciclo_ts = t_ret
				ultimo_awake = awake_ret

				if self._mon_current_network_id not in self._mon_networks:
					iniciar_rede()

				# --- deteccao de rede dinamica: se o usuario trocou de
				# Wi-Fi, plugou um cabo, ligou uma VPN etc., o alvo/gateway
				# resolvidos la no inicio da thread podem nao valer mais.
				# So confere de tempos em tempos (nao every ciclo), pra nao
				# dobrar as chamadas a netsh/ipconfig sem necessidade.
				# Antes de qualquer outra coisa, o estado do adaptador pela
				# API nativa do Windows (instantaneo): se o adaptador
				# monitorado esta FORA, nao ha o que testar - o aviso sai
				# na hora, sem gastar segundos em sondas que so iriam falhar
				# nem na releitura da configuracao de rede.
				rede = self._mon_networks[self._mon_current_network_id]
				nat = None if nativo["desativado"] else su.native_adapter_info(rede["iface_name"])
				estado_nat = nat["state"] if nat else None
				if estado_nat == "up":
					nativo["confiavel"] = True
				via_rapida = (estado_nat == "down" and nativo["confiavel"])

				agora_ts = time.time()
				if agora_ts >= proxima_deteccao and not via_rapida:
					novo_alvo, novo_gateway, novo_iface_name = resolve_alvo()
					rede_agora = self._mon_networks[self._mon_current_network_id]
					# So considera troca de rede de VERDADE se os novos
					# valores forem validos (nao None/vazio) - quando o
					# sinal cai so por um instante (ex.: Wi-Fi reconectando
					# na MESMA rede apos perder o sinal), a interface pode
					# ficar sem IP/gateway/DNS momentaneamente, e
					# resolve_alvo() devolve None nesse meio-tempo. Sem essa
					# checagem, isso seria interpretado como "rede mudou" e
					# trocaria de estatisticas a toa - mesmo a rede
					# voltando a ser exatamente a mesma de antes.
					if novo_alvo and novo_gateway and (
							novo_alvo != rede_agora["target"] or novo_gateway != rede_agora["gateway"]
							or novo_iface_name != rede_agora["iface_name"]):
						# Troca de rede de verdade: identifica QUAL rede
						# (SSID ou MAC do gateway) e troca so o "ponteiro"
						# atual - se ja tiver visitado essa rede antes
						# nesta sessao, REAPROVEITA as estatisticas dela
						# (soma ao que ja tinha), em vez de comecar do
						# zero (decisao explicita: voltar pra uma rede ja
						# vista continua a MESMA contagem de antes).
						novo_net_id, novo_net_label = self._resolve_network_identity(
							novo_iface_name, novo_gateway)
						self._mon_current_network_id = novo_net_id
						rede_agora = self._get_or_create_network(
							novo_net_id, novo_net_label, novo_alvo, novo_gateway, novo_iface_name)
						wx.CallAfter(ui.message, _(
							"Rede alterada - agora monitorando {rede} ({target})."
						).format(rede=novo_net_label, target=novo_alvo))
					proxima_deteccao = agora_ts + _MONITOR_REDETECT_SECONDS

				rede = self._mon_networks[self._mon_current_network_id]

				agora = time.time()
				rede["last_check_ts"] = agora
				rede["total_checks"] += 1
				if via_rapida:
					# Adaptador fora do ar (Wi-Fi desligado, cabo solto...):
					# estado conhecido sem testar nada.
					up = False
					latencia_ms = None
					rede["last_gw_latency_ms"] = None
					rede["last_latency_ms"] = None
					rede["last_scope"] = "adapter_" + nat["kind"]
				else:
					# --- sondas em PARALELO: roteador (ICMP), servidor DNS
					# (consulta validada) e alcance da internet (enderecos
					# publicos). O veredito sai no tempo da sonda mais lenta,
					# nao na soma - e no caso normal, em milissegundos.
					pr = probes.run_probes(rede["target"], rede["gateway"])
					gw_up = pr["gw_ok"]
					rede["last_gw_latency_ms"] = pr["gw_ms"]
					if gw_up and pr["gw_ms"] is not None:
						self._mon_amostra(rede, "amostras_gw", agora, pr["gw_ms"])
					dns = pr["dns"] or {}
					dns_ok = bool(dns.get("ok"))
					dns_viva = dns.get("reason") in ("ok", "rcode", "noanswer")  # o servidor respondeu algo
					inet = pr["inet_ok"]
					if inet:
						rede["inet_seen_ok"] = True
					# "Conectado" = o servidor DNS da rede responde de verdade.
					# Se a internet ja foi vista funcionando nesta rede e agora
					# nao responde, o DNS local (ex.: o roteador, respondendo
					# de cache) nao basta: e queda. Em rede interna, que nunca
					# teve internet, nao ha o que cobrar.
					up = dns_ok and not (inet is False and rede["inet_seen_ok"])
					latencia_ms = dns["rtt_ms"] if dns_ok else None
					if estado_nat == "down" and up:
						# A leitura nativa diz "fora" mas a rede funciona: ela nao
						# e confiavel neste computador - volta ao metodo por texto.
						nativo["desativado"] = True
						su.log.warning("Network Tools: native adapter state disagrees with a working network; disabled")
					if up:
						rede["last_latency_ms"] = latencia_ms
						rede["last_scope"] = None
						rede["adapter_state"] = None
						rede["adapter_check_ts"] = 0
						self._mon_amostra(rede, "amostras_dns", agora, latencia_ms)
					else:
						rede["last_latency_ms"] = None
						# Causa MEDIDA da falha, da camada mais baixa para a mais
						# alta: adaptador -> DNS/internet -> rede local.
						adaptador = None
						if estado_nat != "up" and gw_up is not True and inet is not True:
							# Sem leitura nativa confiavel: confirma pelo netsh
							# (Wi-Fi desligado, cabo solto) antes de culpar a rede.
							adaptador = self._monitor_adapter_cached(rede, agora)
						if adaptador:
							rede["last_scope"] = "adapter_" + adaptador
						elif inet is True and not dns_ok:
							rede["last_scope"] = "dns"         # a internet responde, o DNS nao resolve
						elif inet is False and (gw_up is True or dns_viva):
							rede["last_scope"] = "internet"    # a rede local responde, a internet nao
						elif gw_up is False and not dns_viva:
							rede["last_scope"] = "local"       # nem o roteador nem o DNS respondem
						else:
							rede["last_scope"] = None

				# Aviso de latencia alta e historico: o escopo da falha em
				# andamento vai sendo atualizado no evento aberto.
				self._monitor_latencia(rede, up, latencia_ms, agora)
				ev_a = rede.get("evento_aberto")
				if ev_a is not None and not up and rede["last_scope"]:
					ev_a["escopo"] = rede["last_scope"]

				# Logo depois de uma retomada de suspensao, falhas ainda
				# nao contam como queda (ver _MONITOR_RESUME_GRACE_SECONDS).
				if up:
					carencia_ate = 0  # rede ja voltou: a janela de carencia acabou
				em_carencia = (not up) and agora < carencia_ate

				# Adaptador desligado/desconectado (Wi-Fi desligado, cabo
				# solto, computador acabando de acordar) NAO e uma queda
				# de rede: o aviso falado continua, mas nao entra em
				# "quedas" nem no tempo sem conexao.
				offline = (not up) and str(rede["last_scope"] or "").startswith("adapter_")
				if offline:
					rede["offline_last_ts"] = agora
				# O adaptador acabou de voltar mas a rede ainda nao
				# responde (Wi-Fi reassociando, DHCP, DNS): da um tempo
				# antes de tratar como queda de verdade.
				reconectando = ((not up) and (not offline) and bool(rede["offline_since"])
					and agora - rede["offline_last_ts"] < _MONITOR_RECONNECT_GRACE_SECONDS)

				# Falha nova (rede estava boa, nenhuma queda aberta): espera
				# confirmar antes de contar, para nao contar o instante em que
				# as sondas falham antes de o adaptador aparecer como fora.
				confirmando = False
				if up or offline:
					rede["falha_desde"] = None
				elif not (em_carencia or reconectando or rede["down_since"]):
					if rede["falha_desde"] is None:
						rede["falha_desde"] = agora
					confirmando = (agora - rede["falha_desde"]) < _MONITOR_DROP_CONFIRM_SECONDS

				if em_carencia or reconectando or confirmando:
					pass
				elif offline:
					if not rede["offline_since"]:
						# Se havia uma queda aberta, ela termina aqui:
						# dai em diante o adaptador esta fora, nao a rede.
						# Se foi contada ha instantes, era so o comeco da
						# transicao: desfaz a contagem.
						if rede["down_since"]:
							if agora - rede["down_since"] <= _MONITOR_DROP_ABSORB_SECONDS:
								rede["drop_count"] = max(0, rede["drop_count"] - 1)
								self._ev_fecha(rede, "evento_aberto", agora, remover=True)
								su.log.info("Network Tools: drop absorbed (adapter went offline %.1fs after the failure began)",
									agora - rede["down_since"])
							else:
								rede["total_down_seconds"] += agora - rede["down_since"]
								self._ev_fecha(rede, "evento_aberto", agora)
							rede["down_since"] = None
						rede["offline_since"] = agora
						rede["offline_announced"] = False
						confirma, radio_off = self._monitor_confirmacao_offline(rede)
						su.log.info("Network Tools: adapter offline detected, not counted as a drop "
							"(scope=%s, interface=%s, radio_off=%s, display_on=%s, suspended=%s, confirm=%.1fs)",
							rede["last_scope"], rede["iface_name"], radio_off, su.power.display_on,
							su.power.suspended, confirma)
					if not rede["offline_announced"] and not self._monitor_segurar_aviso_offline(rede, agora):
						rede["offline_announced"] = True
						self._ev_abre(rede, "adaptador", rede["offline_since"], escopo=rede["last_scope"])
						su.log.info("Network Tools: adapter offline announced (scope=%s, radio_off=%s, waited=%.1fs)",
							rede["last_scope"], rede.get("offline_radio_off"), agora - rede["offline_since"])
						motivo = self._motivo_escopo(rede["last_scope"])
						if was_up is True:
							msg = _("Atenção: conexão perdida - {motivo}.").format(motivo=motivo)
						else:
							msg = _("Aviso: sem conexão no momento - {motivo}.").format(motivo=motivo)
						wx.CallAfter(ui.message, msg)
				elif was_up is False and up:
					# So avisa a volta se a queda foi avisada (queda real ou
					# adaptador anunciado); um aviso que foi segurado e
					# descartado (tela apagada/suspensao) nao tem "volta".
					falar = bool(rede["down_since"] or rede["offline_announced"])
					ref = rede["down_since"] or rede["offline_since"]
					dur = self._fmt_duration(agora - ref) if ref else None
					if rede["down_since"]:
						rede["total_down_seconds"] += agora - rede["down_since"]
					rede["down_since"] = None
					self._ev_fecha(rede, "evento_aberto", agora)
					su.log.info("Network Tools: connection restored (down for %s, announced=%s)", dur, falar)
					if falar:
						if dur:
							wx.CallAfter(ui.message, _(
								"Conexão restabelecida após {dur} sem conexão."
							).format(dur=dur))
						else:
							wx.CallAfter(ui.message, _("Conexão restabelecida."))
				elif (not up) and (was_up is not False or not rede["down_since"]):
					# Queda de verdade: a rede parou de responder com o
					# adaptador conectado (inclui o caso do adaptador que
					# voltou e a rede continuou fora depois da carencia).
					rede["offline_since"] = None
					rede["offline_announced"] = False
					rede["drop_count"] += 1
					rede["down_since"] = agora
					self._ev_abre(rede, "queda", agora, escopo=rede["last_scope"])
					su.log.info("Network Tools: connection lost (scope=%s, interface=%s)",
						rede["last_scope"], rede["iface_name"])
					motivo = self._motivo_escopo(rede["last_scope"])
					if motivo:
						if was_up is None:
							msg = _("Aviso: sem conexão no momento - {motivo}.").format(motivo=motivo)
						else:
							msg = _("Atenção: conexão perdida - {motivo}.").format(motivo=motivo)
					elif was_up is None:
						if rede["last_scope"] == "local":
							msg = _(
								"Aviso: sem conexão no momento - o roteador também "
								"não está respondendo (parece ser um problema na rede local)."
							)
						else:
							msg = _("Aviso: sem conexão no momento.")
					else:
						if rede["last_scope"] == "local":
							msg = _(
								"Atenção: conexão perdida - o roteador também não "
								"está respondendo (parece ser um problema na rede local)."
							)
						else:
							msg = _("Atenção: conexão de rede perdida.")
					wx.CallAfter(ui.message, msg)
				if up:
					rede["offline_since"] = None
					rede["offline_announced"] = False
					self._ev_fecha(rede, "evento_aberto", agora)
				if not (em_carencia or reconectando or confirmando):
					was_up = up
				# Aviso do adaptador ainda segurado: volta a olhar logo, para
				# soltar (ou descartar) assim que der.
				espera_curta = None
				if rede["offline_since"] and not rede["offline_announced"]:
					espera_curta = _MONITOR_OFFLINE_CONFIRM_SECONDS
				elif confirmando:
					espera_curta = 0.5
				# Estavel = conectado e ja confirmado; qualquer outra situacao
				# (caiu, reconectando, carencia, ainda sem confirmacao) checa
				# mais seguido.
				modo_rapido = not (up and was_up is True)
				# "Verificar agora": este ciclo comecou depois do pedido, entao
				# o resultado e dele - fala o estado da conexao.
				req = self._mon_check_req
				if req is not None and req <= t_ret:
					self._mon_check_req = None
					wx.CallAfter(self._speak_connection_status)

			pausa = {"ativa": False, "desde": 0.0}

			def apos_pausa(inicio):
				"""A pausa acabou (tempo ou retomada manual): o que estava
				pendente era da pausa, nao da rede - nada vira queda, e a
				rede ganha uma carencia para reconectar (o usuario pode ter
				trocado o cabo ou reiniciado o roteador)."""
				nonlocal was_up, proxima_deteccao, carencia_ate, ultimo_ciclo_ts, ultimo_awake
				agora_r = time.time()
				rede_p = self._mon_networks.get(self._mon_current_network_id)
				if rede_p:
					if rede_p["down_since"]:
						rede_p["total_down_seconds"] += max(0, inicio - rede_p["down_since"])
						rede_p["down_since"] = None
						self._ev_fecha(rede_p, "evento_aberto", inicio)
					if rede_p["offline_since"] and not rede_p["offline_announced"]:
						rede_p["offline_since"] = None
					self._monitor_lat_reset(rede_p, inicio)
				was_up = None
				proxima_deteccao = 0
				carencia_ate = agora_r + _MONITOR_RESUME_GRACE_SECONDS
				ultimo_ciclo_ts = agora_r
				ultimo_awake = su.unbiased_seconds()
				su.log.info("Network Tools: monitor resumed after a pause of %d s", int(agora_r - inicio))

			def pausado_agora():
				"""True enquanto o Monitor esta pausado (e ja esperou um
				pouco); quando a pausa acaba, retoma e devolve False."""
				ate = self._mon_pause_until
				agora_p = time.time()
				if ate is not None and agora_p < ate:
					if not pausa["ativa"]:
						pausa["ativa"] = True
						pausa["desde"] = agora_p
						su.log.info("Network Tools: monitor paused until %s", time.strftime("%H:%M:%S", time.localtime(ate)))
					wake.wait(timeout=min(1.0, max(ate - agora_p, 0.05)))
					wake.clear()
					return True
				if pausa["ativa"]:
					pausa["ativa"] = False
					if ate is not None:
						# acabou por tempo (a retomada manual ja zerou isto e avisou)
						self._mon_pause_until = None
						wx.CallAfter(ui.message, _("Monitor retomado."))
					apos_pausa(pausa["desde"])
				return False

			erros_seguidos = 0
			while ativo():
				if pausado_agora():
					continue
				try:
					ciclo()
					erros_seguidos = 0
				except Exception:
					erros_seguidos += 1
					if erros_seguidos <= _MONITOR_MAX_ERRORS:
						su.log.error("Network Tools: connection monitor cycle failed (%d in a row)",
							erros_seguidos, exc_info=True)
					else:
						su.log.debugWarning("Network Tools: connection monitor cycle failed (%d in a row)",
							erros_seguidos, exc_info=True)
					if erros_seguidos == _MONITOR_MAX_ERRORS:
						# translators: aviso falado quando o monitor de conexao falha varias vezes seguidas por erro interno
						wx.CallAfter(ui.message, _(
							"Atenção: o monitor de conexão está com falhas repetidas "
							"e pode não estar funcionando corretamente."
						))
				# Event.wait(intervalo) se comporta como time.sleep(intervalo)
				# quando ninguem acorda a thread antes da hora (devolve False
				# no timeout, igual sempre foi) - a diferenca e que a thread
				# vigia (ver watcher() abaixo) pode chamar wake.set() ANTES
				# do timeout, assim que o Windows avisar uma mudanca de rede de
				# verdade, acordando o loop na hora em vez de esperar ate 60s
				# pela proxima janela de re-deteccao periodica. Desligar o
				# Monitor tambem acorda o loop, para ele encerrar na hora.
				espera = min(intervalo, _MONITOR_FAST_SECONDS) if modo_rapido else intervalo
				if espera_curta:
					espera = min(espera, espera_curta)
				try:
					acordou = esperar(espera)
				except Exception:
					# A espera nunca pode matar o monitor: se a leitura leve do
					# adaptador falhar, cai na espera simples.
					su.log.debugWarning("Network Tools: monitor wait helper failed", exc_info=True)
					acordou = wake.wait(timeout=espera)
					wake.clear()
				if acordou:
					proxima_deteccao = 0  # forca a re-deteccao logo no topo do proximo ciclo

			su.power.remove_listener(wake)

		def watcher():
			# Fica esperando em wait_for_network_change() (NotifyAddrChange,
			# ver sysutils.py) ate o Windows reportar uma mudanca de rede de
			# verdade, e acorda o loop principal na hora atraves do Event -
			# so existe pra isso, nao mexe em nenhum outro estado do monitor
			# diretamente. minha_geracao evita que uma vigia "orfa" de uma
			# sessao anterior do Monitor mexa na sessao atual (ver comentario
			# em self._mon_generation, no __init__).
			while not self._mon_stop and self._mon_generation == minha_geracao:
				mudou = su.wait_for_network_change(
					should_stop=lambda: self._mon_stop or self._mon_generation != minha_geracao)
				if self._mon_stop or self._mon_generation != minha_geracao:
					return
				if mudou:
					wake.set()
				else:
					# NotifyAddrChange falhou (ambiente sem a DLL, por
					# exemplo) - desiste silenciosamente em vez de girar
					# num loop apertado tentando de novo sem parar. A
					# sondagem periodica de 60s continua funcionando
					# normalmente como rede de seguranca.
					return

		self._mon = threading.Thread(target=_como_addon(loop), daemon=True)
		self._mon.start()
		threading.Thread(target=_como_addon(watcher), daemon=True).start()
		self._mon_on = True
		if announce:
			ui.message(_("Monitor ativado. NVDA avisará sobre quedas de rede."))

	def _format_network_status_lines(self, rede):
		"""Monta as linhas de status de UMA rede especifica (usado por
		_monitor_status para gerar o conteudo de cada aba) - a mesma
		logica que existia antes, so que lendo de um dict de rede em vez
		de variaveis unicas do monitor inteiro."""
		agora = time.time()
		if rede["down_since"] or rede["offline_since"]:
			estado = _("Sem conexão há {dur}").format(
				dur=self._fmt_duration(agora - (rede["down_since"] or rede["offline_since"])))
			motivo = self._motivo_escopo(rede["last_scope"])
			if motivo:
				estado += " — " + motivo
			elif rede["last_scope"] == "local":
				estado += " — " + _("o roteador também não está respondendo (problema na rede local)")
		elif rede["last_latency_ms"] is not None:
			estado = _("Conectado ({ms} ms de latência do DNS/internet na última verificação)").format(
				ms=round(rede["last_latency_ms"]))
		else:
			estado = _("Aguardando a primeira verificação...")
		if rede["last_check_ts"]:
			ultima = _("há {dur}").format(dur=self._fmt_duration(agora - rede["last_check_ts"]))
		else:
			ultima = _("ainda não verificou")

		# Tempo sem conexao NESTA REDE inclui a queda ATUAL em andamento
		# (se houver), somada ao que ja foi acumulado nas quedas
		# anteriores DESTA MESMA REDE - por isso soma total_down_seconds
		# com o trecho da queda em curso, em vez de usar so um dos dois.
		# A disponibilidade e calculada desde a PRIMEIRA vez que esta
		# rede foi vista nesta sessao (first_seen_ts), nao desde que o
		# Monitor ligou - se o Monitor comecou numa rede diferente e so
		# trocou pra esta depois, o tempo "ligado" dessa rede especifica
		# comeca so quando ela realmente entrou em cena.
		queda_atual = (agora - rede["down_since"]) if rede["down_since"] else 0
		tempo_sem_conexao = rede["total_down_seconds"] + queda_atual
		tempo_monitorada = agora - rede["first_seen_ts"]
		disponibilidade = (
			max(0.0, (tempo_monitorada - tempo_sem_conexao) / tempo_monitorada * 100)
			if tempo_monitorada > 0 else 100.0
		)

		st_dns = self._mon_stats(rede, "amostras_dns")
		if st_dns:
			latencia_media = _("{ms} ms").format(ms=round(st_dns["avg"]))
			latencia_min_max = _("{min} ms / {max} ms").format(min=round(st_dns["min"]), max=round(st_dns["max"]))
		else:
			latencia_media = _("sem dados ainda")
			latencia_min_max = _("sem dados ainda")

		nome_iface = rede["iface_name"] or _("adaptador de rede")
		st_gw = self._mon_stats(rede, "amostras_gw")
		if st_gw:
			gw_latencia_media = _("{ms} ms").format(ms=round(st_gw["avg"]))
			gw_latencia_min_max = _("{min} ms / {max} ms").format(min=round(st_gw["min"]), max=round(st_gw["max"]))
		elif not rede["gateway"]:
			gw_latencia_media = gw_latencia_min_max = _("roteador não detectado")
		else:
			gw_latencia_media = gw_latencia_min_max = _("sem dados ainda")

		# Jitter (variacao de latencia entre uma verificacao e a proxima)
		# e o que costuma causar "travadas" em chamada de voz/video, mais
		# do que a latencia media sozinha. Mesma definicao da Ping
		# Inteligente (ver _jitter_stats), agora sobre o periodo escolhido.
		jitter_dns, std_dns = self._jitter_stats([ms for _t, ms in net.window_slice(rede["amostras_dns"], time.time(), self._mon_janela_min() * 60)])
		jitter_dns_txt = _("{j} ms (desvio padrão: {std} ms)").format(
			j=round(jitter_dns, 1), std=round(std_dns, 1)) if jitter_dns is not None else _("sem dados ainda")
		jitter_gw, std_gw = self._jitter_stats([ms for _t, ms in net.window_slice(rede["amostras_gw"], time.time(), self._mon_janela_min() * 60)])
		jitter_gw_txt = _("{j} ms (desvio padrão: {std} ms)").format(
			j=round(jitter_gw, 1), std=round(std_gw, 1)) if jitter_gw is not None else _("sem dados ainda")

		return [
			(_("Conexão"),                       estado),
			(_("Última verificação"),            ultima),
			(_("Período das estatísticas de latência"), self._mon_janela_txt()),
			(_("Monitorando esta rede há"),      self._fmt_duration(tempo_monitorada)),
			(_("Latência média ({iface} - roteador)").format(iface=nome_iface),      gw_latencia_media),
			(_("Latência mínima / máxima ({iface})").format(iface=nome_iface),       gw_latencia_min_max),
			(_("Jitter ({iface})").format(iface=nome_iface),                         jitter_gw_txt),
			(_("Latência média (DNS/internet)"),                   latencia_media),
			(_("Latência mínima / máxima (DNS/internet)"),         latencia_min_max),
			(_("Jitter (DNS/internet)"),                           jitter_dns_txt),
			(_("Disponibilidade nesta rede"),    _("{pct}%").format(pct=round(disponibilidade, 1))),
			(_("Tempo total sem conexão"),       self._fmt_duration(tempo_sem_conexao)),
			(_("Verificações realizadas"),       str(rede["total_checks"])),
			(_("Servidor testado (internet)"),   rede["target"] or _("não definido")),
			(_("Roteador testado (rede local)"), rede["gateway"] or _("não detectado")),
			(_("Quedas nesta rede"),             str(rede["drop_count"])),
		]

	def _monitor_check_now(self):
		"""Forca uma verificacao imediata e fala o resultado. Acorda o laco
		do Monitor, que roda um ciclo ja e, ao terminar, fala o estado (ver o
		fim de ciclo() em _monitor_start). Nao reabre o menu: a fala do
		resultado seria cortada pela troca de foco."""
		if not self._mon_on:
			self._say(_("O monitor de conexão está desligado no momento."))
			return
		if self._monitor_pausado():
			self._say(_("Monitor pausado até {hora}.").format(
				hora=time.strftime("%H:%M", time.localtime(self._mon_pause_until))))
			return
		self._mon_check_req = time.time()
		if self._mon_wake is not None:
			self._mon_wake.set()
		ui.message(_("Verificando agora, aguarde."))

	def _monitor_pause(self):
		"""Pausa o Monitor por alguns minutos (ou, se ja esta pausado, o
		retoma). Pausado, ele nao verifica nem avisa nada - serve para
		trocar um cabo ou reiniciar o roteador sem falsos avisos de queda.
		As estatisticas e o historico ficam como estao."""
		if not self._mon_on:
			self._say(_("O monitor de conexão está desligado no momento."))
			return
		if self._monitor_pausado():
			self._mon_pause_until = None
			if self._mon_wake is not None:
				self._mon_wake.set()
			self._back_say(_("Monitor retomado."))
			return
		def valida(v):
			t = v["valor"]
			if not (t.isascii() and t.isdigit()) or not 1 <= int(t) <= _MONITOR_PAUSE_MAX_MINUTES:
				return _("Digite um número de minutos entre 1 e {max}.").format(max=_MONITOR_PAUSE_MAX_MINUTES), "valor"
			return None
		txt = self._ask(_("Pausar o Monitor"),
			_("Por quantos minutos pausar o Monitor (de 1 a {max})?").format(max=_MONITOR_PAUSE_MAX_MINUTES),
			"10", validate=valida)
		if txt is None:
			self._back()
			return
		minutos = int(txt)
		self._mon_pause_until = time.time() + minutos * 60
		if self._mon_wake is not None:
			self._mon_wake.set()
		self._back_say(_("Monitor pausado por {min} min, até {hora}.").format(
			min=minutos, hora=time.strftime("%H:%M", time.localtime(self._mon_pause_until))))

	def _monitor_window(self):
		"""Escolhe o periodo das estatisticas do Monitor (minutos para tras;
		0 = desde que o Monitor ligou). Guardado na configuracao, a mesma do
		painel de configuracoes do NVDA."""
		def valida(v):
			t = v["valor"]
			if not (t.isascii() and t.isdigit()) or int(t) > 1440:
				return _("Digite um número de minutos entre 0 e 1440."), "valor"
			return None
		txt = self._ask(_("Período das estatísticas"),
			_("As estatísticas do Monitor devem considerar quantos minutos para trás (0 = desde que o Monitor ligou, até 1440)?"),
			str(self._mon_janela_min()), validate=valida)
		if txt is None:
			self._back()
			return
		config.conf["networkTools"]["monitorStatsWindow"] = int(txt)
		self._back_say(_("As estatísticas agora consideram: {periodo}.").format(periodo=self._mon_janela_txt()))

	def _mon_linhas_latencia(self, st):
		"""Linhas (uma por dado) de uma aba do relatorio de latencia, a
		partir das estatisticas da janela (net.window_stats). [] sem dados."""
		if st is None:
			return []
		hora = lambda t: time.strftime("%H:%M:%S", time.localtime(t))
		return [
			_("Verificações: {n}").format(n=st["n"]),
			_("Mínima: {ms} ms (às {hora})").format(ms=round(st["min"]), hora=hora(st["min_t"])),
			_("Máxima: {ms} ms (às {hora})").format(ms=round(st["max"]), hora=hora(st["max_t"])),
			_("Média: {ms} ms").format(ms=round(st["avg"])),
			_("Mediana: {ms} ms").format(ms=round(st["median"])),
			_("95% das verificações ficaram abaixo de {ms} ms").format(ms=round(st["p95"])),
			_("Jitter: {j} ms").format(j=round(st["jitter"], 1)),
		]

	def _mon_relatorio_dados(self, rede):
		"""[(rotulo, [(texto, evento_ou_None)], texto_se_vazia)] das abas do
		relatorio de latencia da rede no periodo configurado: Resumo,
		Roteador, DNS/internet e Eventos."""
		agora = time.time()
		janela = self._mon_janela_min() * 60
		corte = agora - janela if janela > 0 else 0
		nome_iface = rede["iface_name"] or _("adaptador de rede")
		st_gw = self._mon_stats(rede, "amostras_gw")
		st_dns = self._mon_stats(rede, "amostras_dns")
		hora = lambda t: time.strftime("%H:%M:%S", time.localtime(t))
		evs = sorted((e for e in rede["eventos"] if e.get("fim") is None or e["fim"] >= corte),
			key=lambda e: e["t"], reverse=True)
		quedas = sum(1 for e in evs if e["tipo"] == "queda")
		lat_altas = sum(1 for e in evs if e["tipo"] == "latencia")
		limite = config.conf["networkTools"]["monitorLatencyLimit"]
		if limite > 0:
			lat_alta = _("Períodos de latência alta (acima de {limite} ms): {n}").format(limite=limite, n=lat_altas)
		else:
			lat_alta = _("Aviso de latência alta: desligado.")
		resumo = [_("Relatório de latência de {rede} - {periodo}").format(
			rede=rede["label"], periodo=self._mon_janela_txt())]
		if st_gw:
			resumo.append(_("Maior latência do roteador: {ms} ms (às {hora})").format(
				ms=round(st_gw["max"]), hora=hora(st_gw["max_t"])))
		if st_dns:
			resumo.append(_("Maior latência do DNS/internet: {ms} ms (às {hora})").format(
				ms=round(st_dns["max"]), hora=hora(st_dns["max_t"])))
		if not st_gw and not st_dns:
			resumo.append(_("Sem verificações no período."))
		resumo += [_("Quedas: {n}").format(n=quedas), lat_alta]
		sem_dados = _("Sem verificações no período.")
		return [
			(_("Resumo"), [(t, None) for t in resumo], ""),
			(_("Roteador ({iface})").format(iface=nome_iface),
				[(t, None) for t in self._mon_linhas_latencia(st_gw)],
				sem_dados if rede["gateway"] else _("roteador não detectado")),
			(_("DNS/internet"), [(t, None) for t in self._mon_linhas_latencia(st_dns)], sem_dados),
			(_("Eventos ({n})").format(n=len(evs)), [(self._mon_ev_linha(e), e) for e in evs],
				_("Nenhum evento no período.")),
		]

	def _monitor_report(self):
		"""Relatorio de latencia da rede atual no periodo escolhido, em
		listas (uma por aba) com acoes sobre o item selecionado."""
		if not self._mon_on:
			self._say(_("O monitor de conexão está desligado no momento."))
			return
		if not self._mon_networks.get(self._mon_current_network_id):
			self._say(_("Monitor ativo, ainda aguardando a primeira verificação."))
			return
		self._rl_idx = (0, 0)
		self._monitor_report_show()

	def _monitor_report_show(self):
		self._return_menu = self._show_monitor_menu
		self._acao_na_lista = False
		rede = self._mon_networks.get(self._mon_current_network_id)
		if not rede:
			self._say(_("Monitor ativo, ainda aguardando a primeira verificação."))
			return
		self._rl = self._mon_relatorio_dados(rede)
		tabs = [(rot, [t for t, _ev in itens], vazio) for rot, itens, vazio in self._rl]
		aba, idx = getattr(self, "_rl_idx", (0, 0))
		aba = min(max(aba, 0), len(self._rl) - 1)
		gui.mainFrame.prePopup()
		with dlg.ListResultDialog(gui.mainFrame, _("Relatório de latência"), "", [],
				self._rl_acoes_para, self._rl_on_acao, initial_index=(aba, idx), tabs=tabs) as d:
			ret = d.ShowModal()
			escolha = d.chosen
			self._rl_idx = d.selected_index
		gui.mainFrame.postPopup()
		if ret == wx.ID_OK and escolha:
			wx.CallAfter(self._rl_executa, escolha[0], escolha[1])
		else:
			self._back()

	def _rl_acoes_para(self, item):
		aba, idx = item
		acoes = [("copy_line", _("Copiar a linha inteira"))]
		if self._rl[aba][1][idx][1] is not None:
			acoes = [("detalhes", _("Ver detalhes do evento")), acoes[0],
				("copy_det", _("Copiar os detalhes do evento"))]
		acoes += [
			# translators: acao do Relatorio de latencia - reabre o relatorio depois de mudar quantos minutos as estatisticas consideram
			("periodo", _("Mudar o período das estatísticas")),
			# translators: acao do Relatorio de latencia - grava o relatorio (todas as abas) num arquivo de texto escolhido pelo usuario
			("salvar", _("Salvar o relatório em arquivo")),
		]
		return acoes

	def _rl_texto(self, aba=None):
		abas = range(len(self._rl)) if aba is None else (aba,)
		partes = []
		for a in abas:
			rot, itens, vazio = self._rl[a]
			partes.append(rot + "\n" + ("\n".join(t for t, _ev in itens) or vazio))
		return "\n\n".join(partes)

	def _rl_on_acao(self, item, acao):
		aba, idx = item
		if acao == "copy_all":
			texto, msg = self._rl_texto(aba), _("Lista copiada.")
		elif acao == "copy_line":
			texto, msg = self._rl[aba][1][idx][0], _("Linha copiada.")
		elif acao == "copy_det":
			texto, msg = self._mon_ev_bloco(self._rl[aba][1][idx][1]), _("Detalhes copiados.")
		else:
			return True
		self._copiar_falando(texto, msg)
		return False

	def _rl_executa(self, item, acao):
		aba, idx = item
		self._return_menu = self._monitor_report_show
		self._acao_na_lista = True
		if acao == "detalhes":
			self._show(_("Relatório de latência"), self._mon_ev_bloco(self._rl[aba][1][idx][1]))
		elif acao == "periodo":
			self._monitor_window()
		elif acao == "salvar":
			gui.mainFrame.prePopup()
			with wx.FileDialog(gui.mainFrame, _("Salvar relatório de latência"),
					defaultFile="network-tools-latencia.txt",
					wildcard=_("Arquivo de texto (*.txt)|*.txt"),
					style=wx.FD_SAVE | wx.FD_OVERWRITE_PROMPT) as fd:
				ret = fd.ShowModal()
				caminho = fd.GetPath()
			gui.mainFrame.postPopup()
			if ret != wx.ID_OK:
				self._back()
				return
			try:
				with open(caminho, "w", encoding="utf-8", newline="\r\n") as f:
					f.write(self._rl_texto() + "\n")
				msg = _("Relatório salvo em {caminho}.").format(caminho=caminho)
			except OSError:
				su.log.debugWarning("Network Tools: could not save the latency report", exc_info=True)
				msg = _("Não foi possível salvar o arquivo.")
			self._back_say(msg)
		else:
			self._back()

	def _monitor_reset(self):
		"""Zera as estatisticas e o historico SEM desligar o Monitor. So a
		rede atual continua (recomeca do zero); as outras visitadas somem. Se
		a rede esta sem conexao agora, essa queda em andamento segue contada
		(como 1 queda, com o inicio verdadeiro) para o aviso de volta continuar
		correto."""
		if not self._mon_on:
			self._say(_("O monitor de conexão está desligado no momento."))
			return
		if not self._mon_networks:
			self._say(_("Monitor ativo, ainda aguardando a primeira verificação."))
			return
		if not self._confirm(_("Zerar as estatísticas"), _(
				"Apagar todas as estatísticas e o histórico de eventos do Monitor? "
				"Ele continua ligado e recomeça a contar agora.")):
			self._back()
			return
		agora = time.time()
		atual = self._mon_current_network_id
		for nid in list(self._mon_networks):
			if nid != atual:
				del self._mon_networks[nid]
		rede = self._mon_networks.get(atual)
		if rede:
			rede["amostras_dns"] = []
			rede["amostras_gw"] = []
			rede["total_down_seconds"] = 0.0
			rede["total_checks"] = 0
			rede["drop_count"] = 1 if rede["down_since"] else 0
			rede["first_seen_ts"] = rede["down_since"] or agora
			rede["eventos"] = [e for e in (rede.get("evento_aberto"), rede.get("lat_evento")) if e is not None]
			rede["eventos"].sort(key=lambda e: e["t"])
		self._mon_start_ts = agora
		self._back_say(_("Estatísticas do Monitor zeradas."))

	# --- Historico de eventos (tela) ---

	def _mon_ev_motivo(self, ev):
		scope = ev.get("escopo")
		motivo = self._motivo_escopo(scope)
		if motivo:
			return motivo
		if scope == "local":
			return _("o roteador também não está respondendo (problema na rede local)")
		return _("causa não identificada")

	def _mon_ev_dur(self, ev):
		if ev.get("fim") is None:
			return _("em andamento")
		return self._fmt_duration(ev["fim"] - ev["t"])

	def _mon_ev_linha(self, ev):
		hora = time.strftime("%H:%M:%S", time.localtime(ev["t"]))
		dur = self._mon_ev_dur(ev)
		if ev["tipo"] == "queda":
			return _("{hora} - Queda ({dur}) - {motivo}").format(hora=hora, dur=dur, motivo=self._mon_ev_motivo(ev))
		if ev["tipo"] == "adaptador":
			return _("{hora} - Adaptador desconectado ({dur}) - {motivo}").format(
				hora=hora, dur=dur, motivo=self._mon_ev_motivo(ev))
		return _("{hora} - Latência alta ({dur}, pico de {ms} ms)").format(
			hora=hora, dur=dur, ms=round(ev["ms"] or 0))

	def _mon_ev_bloco(self, ev):
		tipo = {
			"queda": _("Queda de conexão"),
			"adaptador": _("Adaptador desconectado"),
		}.get(ev["tipo"], _("Latência alta"))
		fim = (time.strftime("%H:%M:%S", time.localtime(ev["fim"])) if ev.get("fim") is not None
			else _("em andamento"))
		return su.fmt(
			(_("Tipo"), tipo),
			(_("Início"), time.strftime("%H:%M:%S", time.localtime(ev["t"]))),
			(_("Fim"), fim),
			(_("Duração"), self._mon_ev_dur(ev)),
			(_("Causa"), self._mon_ev_motivo(ev) if ev["tipo"] != "latencia" else None),
			(_("Pico de latência"), _("{ms} ms").format(ms=round(ev["ms"])) if ev["tipo"] == "latencia" and ev["ms"] else None),
		)

	def _mon_hist_dados(self):
		"""[(rotulo, [eventos do mais recente ao mais antigo])] - a rede
		atual primeiro, como na tela de status."""
		ids = ([self._mon_current_network_id] if self._mon_current_network_id in self._mon_networks else []) + [
			nid for nid in self._mon_networks if nid != self._mon_current_network_id]
		dados = []
		for nid in ids:
			rede = self._mon_networks[nid]
			rotulo = (_("{rede} (atual)").format(rede=rede["label"]) if nid == self._mon_current_network_id
				else rede["label"])
			dados.append((rotulo, sorted(rede["eventos"], key=lambda e: e["t"], reverse=True)))
		return dados

	def _monitor_history_abrir(self):
		self._mh_idx = (0, 0)
		self._monitor_history()

	def _monitor_history(self):
		"""Lista os eventos que o Monitor registrou nesta sessao (quedas,
		adaptador desconectado, latencia alta), uma aba por rede."""
		self._return_menu = self._show_monitor_menu
		self._acao_na_lista = False
		self._mh = self._mon_hist_dados()
		if not self._mh:
			self._say(_("Nenhum evento do Monitor registrado ainda."))
			return
		total = sum(len(evs) for _r, evs in self._mh)
		tabs = [("%s (%d)" % (rot, len(evs)), [self._mon_ev_linha(e) for e in evs],
			_("Nenhum evento registrado nesta rede.")) for rot, evs in self._mh]
		aba, idx = getattr(self, "_mh_idx", (0, 0))
		aba = min(max(aba, 0), len(self._mh) - 1)
		gui.mainFrame.prePopup()
		with dlg.ListResultDialog(gui.mainFrame,
				_("Histórico do Monitor de Conexão - {n} eventos").format(n=total), "", [],
				self._mh_acoes_para, self._mh_on_acao, initial_index=(aba, idx), tabs=tabs) as d:
			ret = d.ShowModal()
			escolha = d.chosen
			self._mh_idx = d.selected_index
		gui.mainFrame.postPopup()
		if ret == wx.ID_OK and escolha:
			wx.CallAfter(self._mh_executa, escolha[0], escolha[1])
		else:
			self._back()

	def _mh_acoes_para(self, item):
		return [
			# translators: acao sobre um evento do Historico do Monitor - mostra todos os campos do evento
			("detalhes", _("Ver detalhes do evento")),
			("copy_line", _("Copiar a linha inteira")),
			# translators: acao sobre um evento do Historico do Monitor - copia todos os campos do evento
			("copy_det", _("Copiar os detalhes do evento")),
			# translators: acao do Historico do Monitor - grava os eventos de todas as redes num arquivo de texto escolhido pelo usuario
			("salvar", _("Salvar o histórico em arquivo")),
		]

	def _mh_texto(self, aba=None):
		abas = range(len(self._mh)) if aba is None else (aba,)
		partes = []
		for a in abas:
			rot, evs = self._mh[a]
			corpo = "\n\n".join(self._mon_ev_bloco(e) for e in evs) or _("Nenhum evento registrado nesta rede.")
			partes.append(rot + "\n\n" + corpo)
		return "\n\n\n".join(partes)

	def _mh_on_acao(self, item, acao):
		aba, idx = item
		if acao == "copy_all":
			texto, msg = self._mh_texto(aba), _("Lista copiada.")
		elif acao == "copy_line":
			texto, msg = self._mon_ev_linha(self._mh[aba][1][idx]), _("Linha copiada.")
		elif acao == "copy_det":
			texto, msg = self._mon_ev_bloco(self._mh[aba][1][idx]), _("Detalhes copiados.")
		else:
			return True
		self._copiar_falando(texto, msg)
		return False

	def _mh_executa(self, item, acao):
		aba, idx = item
		self._return_menu = self._monitor_history
		self._acao_na_lista = True
		if acao == "detalhes":
			self._show(_("Histórico do Monitor de Conexão"), self._mon_ev_bloco(self._mh[aba][1][idx]))
		elif acao == "salvar":
			gui.mainFrame.prePopup()
			with wx.FileDialog(gui.mainFrame, _("Salvar histórico do Monitor"),
					defaultFile="network-tools-monitor.txt",
					wildcard=_("Arquivo de texto (*.txt)|*.txt"),
					style=wx.FD_SAVE | wx.FD_OVERWRITE_PROMPT) as fd:
				ret = fd.ShowModal()
				caminho = fd.GetPath()
			gui.mainFrame.postPopup()
			if ret != wx.ID_OK:
				self._back()
				return
			try:
				with open(caminho, "w", encoding="utf-8", newline="\r\n") as f:
					f.write(self._mh_texto() + "\n")
				msg = _("Registro salvo em {caminho}.").format(caminho=caminho)
			except OSError:
				su.log.debugWarning("Network Tools: could not save the monitor history", exc_info=True)
				msg = _("Não foi possível salvar o arquivo.")
			self._back_say(msg)
		else:
			self._back()

	def _monitor_status(self):
		"""Consulta o estado atual do monitor sem ligar nem desligar nada.
		Mostra uma ABA POR REDE visitada nesta sessao (SSID do Wi-Fi, ou
		MAC do gateway para Ethernet - ver _resolve_network_identity) -
		cada rede acumula suas proprias estatisticas (latencia, quedas,
		disponibilidade), sem misturar com as de outra rede diferente
		visitada na mesma sessao. A aba da rede ATUAL vem primeiro,
		marcada como tal; as outras seguem na ordem em que foram
		visitadas."""
		if not self._mon_on:
			self._say(_("O monitor de conexão está desligado no momento."))
			return
		if not self._mon_networks:
			self._say(_("Monitor ativo, ainda aguardando a primeira verificação."))
			return
		agora = time.time()
		ligado_ha = self._fmt_duration(agora - self._mon_start_ts) if self._mon_start_ts else _("desconhecido")
		cabecalho = _("Monitor ativo (ligado há {dur} no total). {n} rede(s) visitada(s) nesta sessão.").format(
			dur=ligado_ha, n=len(self._mon_networks))
		if self._monitor_pausado():
			cabecalho += " " + _("Monitor pausado até {hora}.").format(
				hora=time.strftime("%H:%M", time.localtime(self._mon_pause_until)))

		abas = []
		# A rede ATUAL vai primeiro, sempre - e a informacao mais
		# relevante agora, entao nao faz sentido obrigar a navegar por
		# outras abas pra chegar nela. As demais seguem na ordem em que
		# foram visitadas nesta sessao.
		ids_ordenados = [self._mon_current_network_id] + [
			nid for nid in self._mon_networks if nid != self._mon_current_network_id
		]
		for net_id in ids_ordenados:
			rede = self._mon_networks[net_id]
			linhas = self._format_network_status_lines(rede)
			if net_id == self._mon_current_network_id:
				# translators: rotulo da aba da rede ATUALMENTE ativa no Monitor de Conexao - {rede} e o nome/SSID da rede
				rotulo = _("{rede} (atual)").format(rede=rede["label"])
			else:
				rotulo = rede["label"]
			conteudo = cabecalho + "\n\n" + su.fmt(*linhas)
			abas.append((rotulo, conteudo))
		self._show_tabs(_("Status do Monitor de Conexão"), abas)

	def _confirm(self, title, message):
		"""Confirmacao extra (Sim/Nao), usada so onde uma acao aumenta o
		risco de exposicao da maquina (abrir porta) - diferente do padrao
		"requer Administrador" ja usado em todo o resto do complemento, que
		so impede execucao acidental sem privilegio, nao pede confirmacao
		de intencao."""
		gui.mainFrame.prePopup()
		box = wx.MessageDialog(gui.mainFrame, message, title, wx.YES_NO | wx.ICON_WARNING)
		ret = box.ShowModal()
		box.Destroy()
		gui.mainFrame.postPopup()
		return ret == wx.ID_YES

	def _valida_porta(self, porta):
		# isascii(): str.isdigit() aceita tambem "²" e outros digitos que o
		# int() rejeita com ValueError.
		return porta.isascii() and porta.isdigit() and 1 <= int(porta) <= 65535

	def _host_seguro(self, host):
		"""Recusa um endereco/host digitado pelo usuario que comece com
		"-" antes de virar argumento de linha de comando pro ping.exe/
		tracert.exe. Nao ha risco de injecao de COMANDO aqui (todo
		subprocesso deste addon roda com uma lista de argumentos, nunca
		via shell - ver su.run/run_rc), mas uma string assim ainda
		poderia ser confundida pela PROPRIA ferramenta nativa como uma
		das flags DELA (ex.: um host "-t" faria o ping.exe pingar
		continuamente em vez de ser tratado como hostname invalido,
		ignorando o "-n 1" que a gente pediu). Devolve True se for
		seguro passar adiante, False se devesse ser recusado."""
		return not host.startswith("-")

	# --- Modulo E (Firewall) ---

	def _fw_listen(self):
		ui.message(_("Consultando portas em escuta, aguarde."))
		def worker():
			itens = fw.list_listening_ports()
			if not itens:
				wx.CallAfter(self._say, _("Nenhuma porta em escuta encontrada."))
				return
			linhas = [
				_("{proto} {porta} — processo: {proc} (PID {pid})").format(
					proto=it["protocolo"], porta=it["porta"], proc=it["processo"], pid=it["pid"])
				for it in itens
			]
			txt = _("Total: {n} portas em escuta").format(n=len(itens)) + "\n\n" + "\n".join(linhas)
			wx.CallAfter(self._show_info, _("Portas em Escuta"), txt)
		su.run_bg(worker)

	def _fw_rules(self, aviso=None):
		"""Consulta as regras ativas e mostra a lista (_show_fw_list). Com
		`aviso`, e uma releitura depois de remover/desativar uma regra: em
		vez de "Consultando...", o aviso e falado quando a lista reabrir."""
		if not aviso:
			ui.message(_("Consultando regras de firewall ativas, aguarde."))
			self._fw_idx = (0, 0)
		def worker():
			try:
				registradas = fw.load_own_rules(self._fw_own_path())
			except Exception:
				su.log.debugWarning("Network Tools: could not read the own-rules registry", exc_info=True)
				registradas = set()
			entrada = fw.list_listed_rules("in", registradas)
			saida = fw.list_listed_rules("out", registradas)
			self._fw_dados = (entrada, saida)
			self._fw_aviso = aviso
			if not entrada and not saida:
				wx.CallAfter(self._say, self._fw_service_message() or _("Nenhuma regra de firewall ativa encontrada."))
				return
			wx.CallAfter(self._show_fw_list)
		su.run_bg(worker)

	@staticmethod
	def _fw_linha(r):
		"""Uma regra numa linha so, para a lista: nome, perfis, protocolo,
		porta local e acao (o que estiver preenchido)."""
		partes = [r.get("nome"), r.get("profiles"), r.get("protocol"), r.get("localport"), r.get("action"),
			None if r.get("ativa", True) else _("desativada")]
		return " - ".join(str(x) for x in partes if x)

	@staticmethod
	def _fw_bloco(r):
		linhas = [
			(_("Nome"),        r.get("nome")),
			(_("Perfis"),      r.get("profiles")),
			(_("Protocolo"),   r.get("protocol")),
			(_("Porta local"), r.get("localport")),
			(_("Ação"),        r.get("action")),
		]
		if not r.get("ativa", True):
			linhas.append((_("Estado"), _("desativada")))
		return su.fmt(*linhas)

	def _fw_texto(self, regras, msg_vazio):
		if not regras:
			return msg_vazio
		return "\n\n".join(self._fw_bloco(r) for r in regras)

	def _show_fw_list(self):
		"""Regras de firewall ativas em duas abas (Entrada/Saida), cada uma
		uma lista com acoes diretas sobre a regra selecionada. E tambem o
		destino de _back() depois de cada acao; Escape volta ao submenu."""
		self._return_menu = self._show_firewall_menu
		self._acao_na_lista = False
		entrada, saida = getattr(self, "_fw_dados", ([], []))
		if not entrada and not saida:
			self._back()
			return
		aviso = getattr(self, "_fw_aviso", None)
		self._fw_aviso = None
		if aviso:
			# Adiado: o foco entrando na lista cortaria a fala.
			wx.CallLater(400, ui.message, aviso)
		tabs = [
			(_("Entrada ({n})").format(n=len(entrada)),
				[self._fw_linha(r) for r in entrada], _("Nenhuma regra de entrada ativa.")),
			(_("Saída ({n})").format(n=len(saida)),
				[self._fw_linha(r) for r in saida], _("Nenhuma regra de saída ativa.")),
		]
		# O total vai no titulo do dialogo (o NVDA le o titulo ao abrir).
		inativas = sum(1 for r in entrada + saida if not r.get("ativa", True))
		if inativas:
			total = _("Total: {n} regras ({entrada} de entrada, {saida} de saída), {inativas} desativadas").format(
				n=len(entrada) + len(saida), entrada=len(entrada), saida=len(saida), inativas=inativas)
		else:
			total = _("Total: {n} regras ativas ({entrada} de entrada, {saida} de saída)").format(
				n=len(entrada) + len(saida), entrada=len(entrada), saida=len(saida))
		gui.mainFrame.prePopup()
		with dlg.ListResultDialog(gui.mainFrame,
				_("Regras de Firewall Ativas") + " - " + total, "", [],
				self._fw_acoes_para, self._fw_on_acao,
				initial_index=getattr(self, "_fw_idx", (0, 0)), tabs=tabs) as d:
			ret = d.ShowModal()
			escolha = d.chosen
			self._fw_idx = d.selected_index
		gui.mainFrame.postPopup()
		if ret == wx.ID_OK and escolha:
			wx.CallAfter(self._fw_executa, escolha[0], escolha[1])
		else:
			self._back()

	def _fw_own_path(self):
		"""Arquivo com o registro das regras criadas por este complemento
		(ver fw.load_own_rules) - mesma pasta de configuracao da NVDA do
		resto dos arquivos do complemento."""
		pasta = os.path.join(globalVars.appArgs.configPath, "networkTools")
		os.makedirs(pasta, exist_ok=True)
		return os.path.join(pasta, "firewall_own_rules.json")

	def _fw_eh_propria(self, nome, direcao):
		try:
			registradas = fw.load_own_rules(self._fw_own_path())
		except Exception:
			su.log.debugWarning("Network Tools: could not read the own-rules registry", exc_info=True)
			registradas = set()
		return fw.is_own_rule(nome, direcao, registradas)

	def _fw_registra(self, nome, direcao, criada):
		"""Anota (criada=True) ou tira (False) a regra do registro de
		regras proprias. Falha de gravacao so vai para o log: o pior efeito
		e pedir uma confirmacao extra a mais."""
		try:
			if criada:
				fw.register_own_rule(self._fw_own_path(), nome, direcao)
			else:
				fw.forget_own_rule(self._fw_own_path(), nome, direcao)
		except Exception:
			su.log.debugWarning("Network Tools: could not update the own-rules registry", exc_info=True)

	def _fw_porta_testavel(self, r):
		"""True se a regra tem UMA porta local TCP/UDP que da para testar."""
		return (fw._proto_normalizado(r.get("protocol")) in ("TCP", "UDP")
			and self._valida_porta((r.get("localport") or "").strip()))

	def _fw_acoes_para(self, item):
		aba, idx = item
		r = self._fw_dados[aba][idx]
		acoes = [
			# translators: acao sobre uma regra de firewall da lista - mostra todos os campos da regra
			("detalhes", _("Ver detalhes da regra")),
		]
		ativa = r.get("ativa", True)
		if ativa and self._fw_porta_testavel(r):
			# translators: acao sobre uma regra de firewall da lista - testa localmente a porta da regra (algo escutando, regra permitindo)
			acoes.append(("testar", _("Testar a porta desta regra localmente")))
		if ativa:
			# translators: acao sobre uma regra de firewall da lista - desliga a regra sem apaga-la (requer Administrador)
			acoes.append(("desativar", _("Desativar a regra (Admin)")))
		else:
			# translators: acao sobre uma regra de firewall da lista - liga de novo uma regra desativada (requer Administrador)
			acoes.append(("ativar", _("Ativar a regra (Admin)")))
		acoes += [
			# translators: acao sobre uma regra de firewall da lista - apaga a regra (requer Administrador)
			("remover", _("Remover a regra (Admin)")),
			# translators: acao sobre uma regra de firewall da lista - copia o nome da regra
			("copy_nome", _("Copiar o nome da regra")),
			# translators: acao sobre uma regra de firewall da lista - copia todos os campos da regra
			("copy_detalhes", _("Copiar os detalhes da regra")),
		]
		return acoes

	def _fw_on_acao(self, item, acao):
		if acao == "copy_all":
			entrada, saida = self._fw_dados
			texto = (_("Entrada ({n})").format(n=len(entrada)) + "\n\n"
				+ self._fw_texto(entrada, _("Nenhuma regra de entrada ativa.")) + "\n\n"
				+ _("Saída ({n})").format(n=len(saida)) + "\n\n"
				+ self._fw_texto(saida, _("Nenhuma regra de saída ativa.")))
			self._copiar_falando(texto, _("Lista copiada."))
		elif acao == "copy_nome":
			self._copiar_falando(self._fw_dados[item[0]][item[1]].get("nome"), _("Nome copiado."))
		elif acao == "copy_detalhes":
			self._copiar_falando(self._fw_bloco(self._fw_dados[item[0]][item[1]]), _("Detalhes copiados."))
		else:
			return True
		return False

	def _fw_executa(self, item, acao):
		aba, idx = item
		r = self._fw_dados[aba][idx]
		nome = r.get("nome")
		direcao = "in" if aba == 0 else "out"
		self._return_menu = self._show_fw_list
		self._acao_na_lista = True
		if acao == "detalhes":
			self._show(nome, self._fw_bloco(r))
		elif acao == "testar" and self._fw_porta_testavel(r):
			self._fw_local_test_run(r["localport"].strip(), fw._proto_normalizado(r.get("protocol")))
		elif acao in ("desativar", "remover", "ativar"):
			self._fw_muda_regra(nome, direcao, acao)
		else:
			self._back()

	def _fw_muda_regra(self, nome, direcao, acao):
		"""Remove, desativa ou ativa a regra `nome` (direcao "in"/"out"), com as
		mesmas salvaguardas da tela de Remover Regra: exige Administrador e
		pede confirmacao extra para regra que nao foi criada pelo Network
		Tools. Se der certo, relê a lista (a regra some ou deixa de ser
		ativa) falando o resultado."""
		direcao_txt = _("Entrada") if direcao == "in" else _("Saída")
		proprio = self._fw_eh_propria(nome, direcao)
		if acao == "remover":
			if not proprio and not self._confirm(
				_("Confirmar Remoção de Regra do Sistema"),
				_(
					"A regra \"{nome}\" ({direcao}) não foi criada pelo "
					"Network Tools - removê-la pode afetar outro programa "
					"ou uma exceção do sistema. Continuar mesmo assim?"
				).format(nome=nome, direcao=direcao_txt)
			):
				self._back()
				return
			ui.message(_("Removendo regra, aguarde."))
		elif acao == "ativar":
			# So regras proprias desativadas aparecem para ativar: nao ha
			# o que confirmar, ativar devolve a regra ao que o usuario criou.
			ui.message(_("Ativando regra, aguarde."))
		else:
			if not proprio and not self._confirm(
				_("Confirmar Desativação de Regra do Sistema"),
				_(
					"A regra \"{nome}\" ({direcao}) não foi criada pelo "
					"Network Tools - desativá-la pode afetar outro programa "
					"ou uma exceção do sistema. Continuar mesmo assim?"
				).format(nome=nome, direcao=direcao_txt)
			):
				self._back()
				return
			ui.message(_("Desativando regra, aguarde."))
		def worker():
			if acao == "remover":
				rc, out = fw.delete_rule(nome, direcao)
				if rc == 0:
					self._fw_registra(nome, direcao, False)
				ok_msg = _("Regra removida: {nome}").format(nome=nome)
				erro = _("Erro ao remover a regra: {detail}")
			elif acao == "ativar":
				rc, out = fw.set_rule_enabled(nome, direcao, True)
				ok_msg = _("Regra ativada: {nome}").format(nome=nome)
				erro = _("Erro ao ativar a regra: {detail}")
			else:
				rc, out = fw.set_rule_enabled(nome, direcao, False)
				ok_msg = _("Regra desativada: {nome}").format(nome=nome)
				erro = _("Erro ao desativar a regra: {detail}")
			if rc == 0:
				wx.CallAfter(self._fw_rules, ok_msg)
			else:
				wx.CallAfter(self._say, erro.format(detail=(out or "").strip()[:150]))
		su.run_bg(worker)

	def _fw_create(self):
		def valida(v):
			if v["tipo"] == 1:
				if not v["programa"]:
					return _("Informe o caminho do programa."), "programa"
			elif fw.normalizar_portas(v["porta"]) is None:
				return _("Porta inválida: {porta}").format(porta=v["porta"]), "porta"
			return None
		gui.mainFrame.prePopup()
		with dlg.FirewallRuleDialog(gui.mainFrame, _("Criar Regra de Firewall"), validate=valida) as d:
			ret = d.ShowModal()
			tipo, direcao_idx = d.tipo, d.direcao
			porta, protocolo = d.porta, d.protocolo
			programa, ip_remoto = d.programa, d.ip_remoto
			acao_idx = d.acao
			pd, pp, ppub = d.perfil_dominio, d.perfil_privado, d.perfil_publico
			nome, descricao = d.nome, d.descricao
		gui.mainFrame.postPopup()
		if ret != wx.ID_OK:
			self._back()
			return

		direcao = "out" if direcao_idx == 1 else "in"
		acao = "block" if acao_idx == 1 else "allow"
		usa_programa = (tipo == 1)

		if usa_programa:
			protocolo_final, porta_final = None, None
		else:
			# Ja validada no dialogo; aqui so normaliza ("80, 443" -> "80,443").
			protocolo_final, porta_final = protocolo, fw.normalizar_portas(porta)
			programa = None

		perfis_legiveis = []
		perfis_chaves = []
		if pd:
			perfis_legiveis.append(_("Domínio")); perfis_chaves.append("domain")
		if pp:
			perfis_legiveis.append(_("Privado")); perfis_chaves.append("private")
		if ppub:
			perfis_legiveis.append(_("Público")); perfis_chaves.append("public")
		# Se nenhum perfil for marcado, nao restringe (todos os perfis) - e
		# mais seguro do que criar silenciosamente uma regra que nao vale
		# para perfil nenhum sem o usuario perceber.
		perfis_final = perfis_chaves or None
		perfis_txt = ", ".join(perfis_legiveis) if perfis_legiveis else _("Todos")

		if not nome:
			nome = fw.sugerir_nome_regra(direcao, acao, protocolo=protocolo_final,
				porta=porta_final, programa=programa)

		# Confirmacao extra so quando a acao de fato AUMENTA a exposicao da
		# maquina (permitir entrada) - mesmo criterio ja usado antes so
		# para "Abrir Porta".
		if direcao == "in" and acao == "allow":
			alvo = programa if usa_programa else f"{porta_final}/{protocolo_final}"
			if not self._confirm(
				_("Confirmar Regra de Entrada"),
				_(
					"Permite conexões de ENTRADA em {alvo}, vindas de "
					"{escopo}, até remover a regra depois. Continuar?"
				).format(alvo=alvo, escopo=ip_remoto if ip_remoto else _("QUALQUER endereço"))
			):
				self._back()
				return

		ui.message(_("Criando regra de firewall, aguarde."))
		def worker():
			rc, out, nome_criado = fw.add_custom_rule(
				nome, direcao, acao, protocolo=protocolo_final, porta=porta_final,
				programa=programa, ip_remoto=ip_remoto or None,
				perfis=perfis_final, descricao=descricao or None,
			)
			if rc == 0:
				self._fw_registra(nome_criado, direcao, True)
				linhas = [
					(_("Regra"),     nome_criado),
					(_("Direção"),   _("Entrada") if direcao == "in" else _("Saída")),
					(_("Ação"),      _("Permitir") if acao == "allow" else _("Bloquear")),
				]
				if usa_programa:
					linhas.append((_("Programa"), programa))
				else:
					linhas.append((_("Porta"), f"{porta_final}/{protocolo_final}"))
				if ip_remoto:
					linhas.append((_("IP remoto"), ip_remoto))
				linhas.append((_("Perfis"), perfis_txt))
				linhas.append((_("Status"), _("Regra criada com sucesso")))
				wx.CallAfter(self._show, _("Regra de Firewall Criada"), su.fmt(*linhas))
			else:
				wx.CallAfter(self._say, _("Erro ao criar a regra: {detail}").format(detail=(out or "").strip()[:150]))
		su.run_bg(worker)

	def _fw_profiles(self):
		ui.message(_("Consultando status do firewall, aguarde."))
		def worker():
			perfis = fw.firewall_profiles_state()
			if not perfis:
				wx.CallAfter(self._say, self._fw_service_message() or _(
					"Não foi possível consultar o status do firewall. Ele pode estar "
					"bloqueado por política de grupo ou o serviço pode não estar respondendo."))
				return
			linhas = [
				_("{perfil}: {status}").format(
					perfil=p["perfil"],
					status=_("Ligado") if p["ligado"] else _("Desligado"),
				) for p in perfis
			]
			wx.CallAfter(self._show, _("Status do Firewall por Perfil"), "\n".join(linhas))
		su.run_bg(worker)

	def _fw_local_test(self):
		def valida(v):
			if not self._valida_porta(v["porta"]):
				return _("Porta inválida: {porta}").format(porta=v["porta"]), "porta"
			return None
		gui.mainFrame.prePopup()
		with dlg.FirewallPortDialog(gui.mainFrame, _("Testar Porta Localmente"), validate=valida) as d:
			ret = d.ShowModal()
			porta, protocolo = d.porta, d.protocolo
		gui.mainFrame.postPopup()
		if ret != wx.ID_OK:
			self._back()
			return
		self._fw_local_test_run(porta, protocolo)

	def _fw_local_test_run(self, porta, protocolo):
		"""Testa a porta localmente e mostra o resultado, para uma porta ja
		definida. Separado de _fw_local_test para que a lista de regras
		possa testar a porta de uma regra sem repetir a pergunta."""
		ui.message(_("Testando a porta {porta}/{protocolo} localmente, aguarde.").format(porta=porta, protocolo=protocolo))
		def worker():
			r = fw.test_port_local(protocolo, porta)
			linhas = [
				(_("Porta"),                      f"{porta}/{protocolo}"),
				(_("Algo escutando agora"),        _("Sim") if r["escutando"] else _("Não")),
			]
			if r["escutando"]:
				linhas.append((_("Processo"), _("{proc} (PID {pid})").format(proc=r["processo"], pid=r["pid"])))
			linhas.append((
				_("Regra de firewall permitindo"),
				_("Sim") if r["regra_permite"] else _("Não encontrada"),
			))
			if r["regra_permite"]:
				linhas.append((_("Nome da regra"), r["regra_nome"]))
				linhas.append((_("Tipo de regra"), _("Específica desta porta")))
			elif r["so_regra_generica"]:
				# translators: aviso quando a porta testada so e coberta por regras genericas de programa (LocalPort "Any"), sem regra feita para ela; de proposito nao cita o nome de nenhum programa
				linhas.append((_("Aviso"), _(
					"Existem apenas regras genéricas de programa, que liberam "
					"qualquer porta e não são exclusivas da porta {porta}. "
					"Nenhuma regra foi criada especificamente para ela."
				).format(porta=porta)))
			if r["conexao_local_ok"] is not None:
				linhas.append((
					_("Conexão local de teste"),
					_("Bem-sucedida") if r["conexao_local_ok"] else _("Falhou"),
				))
			if r["porta_comumente_bloqueada_pelo_provedor"]:
				# translators: aviso mostrado quando a porta testada esta entre
				# as que provedores de internet costumam bloquear por padrao,
				# mesmo que o teste local mostre resultado positivo
				linhas.append((_("Aviso"), _(
					"A porta {porta} está entre as que a maioria dos "
					"provedores de internet bloqueia por padrão, "
					"independente de qualquer configuração sua. Mesmo um "
					"resultado local positivo aqui não garante acesso "
					"vindo de fora da sua rede."
				).format(porta=porta)))
			wx.CallAfter(self._show, _("Teste de Porta Local"), su.fmt(*linhas))
		su.run_bg(worker)

	# --- Modulo F (Diagnostico Avancado - PowerShell) ---

	def _psh_adapter(self):
		"""Diagnostico detalhado de UM adaptador via PowerShell - MTU,
		metrica de rota, contadores de erro/descarte de pacotes. Ver
		networkToolsLib/pshell.py para o porque de isolar isso do resto,
		que usa so netsh."""
		ui.message(_(
			"Consultando diagnóstico avançado via PowerShell, aguarde "
			"(pode levar alguns segundos na primeira vez)."
		))
		def worker():
			iface = self._resolve_iface() or net.active_iface()
			if not iface:
				wx.CallAfter(self._say, _("Interface não detectada."))
				return
			dados = psh.adapter_rich_diagnostics(iface)
			if dados is None:
				wx.CallAfter(self._say, self._ps_indisponivel_msg())
				return
			# DNS Servers vem como lista, misturando IPv4/IPv6 sem ordem -
			# agrupa IPv4 primeiro (mais lido no dia a dia), depois IPv6,
			# preservando a ordem relativa DENTRO de cada grupo (e a
			# preferencia primario/secundario que o Windows ja reportou).
			# Cada servidor em sua PROPRIA linha (rotulo "Servidor N",
			# mesmo padrao ja usado em "Ver Servidores DNS Atuais") - uma
			# linha so com tudo separado por virgula lia mal no NVDA e
			# misturava os enderecos visualmente.
			dns_servers = dados.get("DNSServers") or []
			dns_ipv4 = [s for s in dns_servers if ":" not in s]
			dns_ipv6 = [s for s in dns_servers if ":" in s]
			dns_ordenados = dns_ipv4 + dns_ipv6
			dns_linhas = (
				[(_("Servidor {n}").format(n=i + 1), ip) for i, ip in enumerate(dns_ordenados)]
				if dns_ordenados else [(_("Servidores DNS"), _("não disponível"))]
			)

			linhas = [
				(_("Interface"),              dados.get("InterfaceAlias") or iface),
				(_("Descrição do adaptador"), dados.get("InterfaceDescription") or _("não disponível")),
				(_("Endereço IPv4"),          dados.get("IPv4Address") or _("não disponível")),
				(_("Gateway"),                dados.get("IPv4Gateway") or _("não disponível")),
				*dns_linhas,
				(_("MTU"),                    str(dados.get("Mtu")) if dados.get("Mtu") is not None else _("não disponível")),
				(_("Métrica de rota"),        str(dados.get("InterfaceMetric")) if dados.get("InterfaceMetric") is not None else _("não disponível")),
				(_("Estado da conexão"),      dados.get("ConnectionState") or _("não disponível")),
				(_("Bytes recebidos"),        str(dados.get("ReceivedBytes")) if dados.get("ReceivedBytes") is not None else _("não disponível")),
				(_("Bytes enviados"),         str(dados.get("SentBytes")) if dados.get("SentBytes") is not None else _("não disponível")),
				(_("Pacotes recebidos descartados"), str(dados.get("ReceivedDiscardedPackets") or 0)),
				(_("Pacotes recebidos com erro"),    str(dados.get("ReceivedPacketErrors") or 0)),
				(_("Pacotes enviados descartados"),  str(dados.get("OutboundDiscardedPackets") or 0)),
				(_("Pacotes enviados com erro"),     str(dados.get("OutboundPacketErrors") or 0)),
			]
			wx.CallAfter(self._show, _("Diagnóstico Avançado do Adaptador"), su.fmt(*linhas))
		su.run_bg(worker)

	def terminate(self):
		self._mon_stop = True
		if self._mon_wake is not None:
			self._mon_wake.set()
		su.power.stop()
		su.worker_error_handler = None
		su.elevation_notice = None
		if NetworkToolsSettingsPanel in NVDASettingsDialog.categoryClasses:
			NVDASettingsDialog.categoryClasses.remove(NetworkToolsSettingsPanel)
		super().terminate()
