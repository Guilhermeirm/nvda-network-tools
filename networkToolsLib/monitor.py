# -*- coding: utf-8 -*-
# Sessao do Monitor de Conexao: o laco de verificacao e a vigia de mudanca de
# rede, que ficavam como funcoes aninhadas dentro de _monitor_start() em
# globalPlugins/networkTools.py (centenas de linhas compartilhando variaveis
# por "nonlocal"). Agora o estado do laco vive em atributos desta classe e
# cada etapa e um metodo.
#
# `plugin` e o GlobalPlugin: o estado por rede (_mon_networks, ...) e os
# auxiliares do Monitor (_ev_abre, _monitor_latencia...) continuam la.

try:
	import addonHandler
	addonHandler.initTranslation()
except Exception:
	# Teste isolado fora da NVDA: "_" so devolve o texto.
	def _(texto):
		return texto

import re
import threading
import time

import config
import gui
import ui
import wx

from . import dialogs as dlg
from . import netinfo as net
from . import probes
from . import sysutils as su

def _como_addon(fn):
	"""Embrulha o alvo de uma thread do complemento (ex.: o Monitor de
	Conexao) para os comandos dela entrarem na aba "Segundo plano do
	add-on" do Registro de Comandos."""
	def _w():
		with su.como_addon():
			fn()
	return _w



# Nomes de adaptador que indicam Wi-Fi (reserva para quando o netsh wlan
# nao lista o adaptador, por exemplo com o radio desligado).
_RX_NOME_WIFI = re.compile(
	r"wi-?fi|wlan|wireless|sem fio|inal[aá]mbric|sans.fil|drahtlos|senza fili|беспровод|无线", re.I)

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


class MonitorSession:
	"""Uma sessao do Monitor (de ligar ate desligar)."""

	def __init__(self, plugin, geracao, wake, intervalo):
		self.p = plugin
		self.geracao = geracao
		self.wake = wake
		self.intervalo = intervalo

	def run(self):
		"""Corpo da thread do Monitor (o antigo loop() de _monitor_start): checa a
		rede de tempos em tempos ate a sessao ser desligada ou substituida."""
		self.proxima_deteccao = time.time() + _MONITOR_REDETECT_SECONDS
		self.was_up = None
		self.ultimo_ciclo_ts = time.time()
		self.ultimo_awake = su.unbiased_seconds()
		self.carencia_ate = 0
		self.modo_rapido = True
		self.espera_curta = None
		# Leitura nativa do estado do adaptador (ver sysutils). So passa
		# a valer para afirmar "adaptador fora" depois de ter visto o
		# adaptador "up" ao menos uma vez (prova de que a leitura bate
		# com a realidade neste computador), e e desligada de vez se
		# disser "fora" enquanto a rede esta claramente funcionando.
		self.nativo = {"confiavel": False, "desativado": False}
		self.pausa = {"ativa": False, "desde": 0.0}
		erros_seguidos = 0
		while self.ativo():
			if self.pausado_agora():
				continue
			try:
				self.ciclo()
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
			espera = min(self.intervalo, _MONITOR_FAST_SECONDS) if self.modo_rapido else self.intervalo
			if self.espera_curta:
				espera = min(espera, self.espera_curta)
			try:
				acordou = self.esperar(espera)
			except Exception:
				# A espera nunca pode matar o monitor: se a leitura leve do
				# adaptador falhar, cai na espera simples.
				su.log.debugWarning("Network Tools: monitor wait helper failed", exc_info=True)
				acordou = self.wake.wait(timeout=espera)
				self.wake.clear()
			if acordou:
				self.proxima_deteccao = 0  # forca a re-deteccao logo no topo do proximo ciclo
		su.power.remove_listener(self.wake)

	def resolve_alvo(self):
		p = self.p
		iface = p._resolve_iface()
		cfg = net.get_ip_config(iface) or {}
		dns_list = cfg.get("dns") or []
		return (dns_list[0] if dns_list else "8.8.8.8"), cfg.get("gateway"), cfg.get("iface")

	def iniciar_rede(self):
		p = self.p
		alvo0, gateway0, iface0 = self.resolve_alvo()
		net_id0, net_label0 = p._resolve_network_identity(iface0, gateway0)
		p._mon_current_network_id = net_id0
		p._get_or_create_network(net_id0, net_label0, alvo0, gateway0, iface0)

	def ativo(self):
		# Esta sessao do Monitor ainda e a valida? (nao foi
		# desligada, e nao foi substituida por uma sessao nova -
		# o contador de geracao evita que um loop antigo continue
		# rodando em paralelo com o novo se o usuario desligar e
		# ligar o Monitor rapidamente.)
		p = self.p
		return (not p._mon_stop) and p._mon_generation == self.geracao

	def estado_leve(self):
		p = self.p
		if self.nativo["desativado"] or not self.nativo["confiavel"]:
			return None
		rede_l = p._mon_networks.get(p._mon_current_network_id)
		if not rede_l:
			return None
		info = su.native_adapter_info(rede_l["iface_name"])
		return info["state"] if info else None

	def esperar(self, segundos):
		"""Espera ate `segundos`, mas acorda ANTES se houver evento de
		rede, se o Monitor for desligado ou se o adaptador mudar de
		estado (ligou/desligou). Devolve True se acordou antes."""
		fim = time.monotonic() + segundos
		base = self.estado_leve()
		while self.ativo():
			restante = fim - time.monotonic()
			if restante <= 0:
				return False
			if self.wake.wait(timeout=min(_MONITOR_LINK_POLL_SECONDS, restante)):
				self.wake.clear()
				return True
			atual = self.estado_leve()
			if base is None:
				base = atual
			elif atual is not None and atual != base:
				return True
		return False

	def ciclo(self):
		# Um ciclo de checagem. Foi separado do laco de espera
		# (abaixo) para que QUALQUER erro inesperado dentro dele
		# seja registrado no log do NVDA e o monitor continue no
		# ciclo seguinte - antes, uma excecao aqui matava a thread
		# em silencio e o addon seguia achando que o Monitor
		# estava ligado.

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
		p = self.p
		t_ret = time.time()
		awake_ret = su.unbiased_seconds()
		dormiu = 0.0
		if awake_ret is not None and self.ultimo_awake is not None:
			dormiu = (t_ret - self.ultimo_ciclo_ts) - (awake_ret - self.ultimo_awake)
		gap = t_ret - self.ultimo_ciclo_ts
		if dormiu > _MONITOR_SLEEP_MIN_SECONDS or gap > max(60, self.intervalo * 3):
			rede_ret = p._mon_networks.get(p._mon_current_network_id)
			if rede_ret and rede_ret["down_since"]:
				if self.ultimo_ciclo_ts - rede_ret["down_since"] <= _MONITOR_SLEEP_ENTRY_SECONDS:
					# A queda comecou pouco antes do sono: foi o
					# sistema desligando a rede ao suspender.
					rede_ret["drop_count"] = max(0, rede_ret["drop_count"] - 1)
					p._ev_fecha(rede_ret, "evento_aberto", self.ultimo_ciclo_ts, remover=True)
				else:
					rede_ret["total_down_seconds"] += max(0, self.ultimo_ciclo_ts - rede_ret["down_since"])
					p._ev_fecha(rede_ret, "evento_aberto", self.ultimo_ciclo_ts)
				rede_ret["down_since"] = None
			if rede_ret and rede_ret["offline_since"] and not rede_ret["offline_announced"]:
				# Adaptador que caiu e ainda nao tinha sido anunciado:
				# foi o sistema dormindo, nao uma ocorrencia a avisar.
				rede_ret["offline_since"] = None
			if rede_ret:
				p._monitor_lat_reset(rede_ret, self.ultimo_ciclo_ts)
			self.was_up = None
			self.proxima_deteccao = 0
			self.carencia_ate = t_ret + _MONITOR_RESUME_GRACE_SECONDS
			su.log.info("Network Tools: monitor resumed after a pause (%d s between checks, ~%d s asleep)",
				int(gap), int(max(dormiu, 0)))
		elif (su.power.display_on and su.power.last_display_on_ts > self.ultimo_ciclo_ts
				and 0 < su.power.last_display_off_ts <= su.power.last_display_on_ts):
			# A tela acendeu desde o ultimo ciclo (voltou de uma
			# suspensao curta, ou so saiu do descanso de tela): o que
			# estava pendente e so da transicao, e a rede ganha uma
			# carencia para reconectar.
			rede_ret = p._mon_networks.get(p._mon_current_network_id)
			if rede_ret and rede_ret["offline_since"] and not rede_ret["offline_announced"]:
				rede_ret["offline_since"] = None
			self.was_up = None
			self.proxima_deteccao = 0
			self.carencia_ate = max(self.carencia_ate, t_ret + _MONITOR_RESUME_GRACE_SECONDS)
			su.log.info("Network Tools: display turned on; pending adapter alert dropped, grace period started")
		self.ultimo_ciclo_ts = t_ret
		self.ultimo_awake = awake_ret

		if p._mon_current_network_id not in p._mon_networks:
			self.iniciar_rede()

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
		rede = p._mon_networks[p._mon_current_network_id]
		nat = None if self.nativo["desativado"] else su.native_adapter_info(rede["iface_name"])
		estado_nat = nat["state"] if nat else None
		if estado_nat == "up":
			self.nativo["confiavel"] = True
		via_rapida = (estado_nat == "down" and self.nativo["confiavel"])

		agora_ts = time.time()
		if agora_ts >= self.proxima_deteccao and not via_rapida:
			novo_alvo, novo_gateway, novo_iface_name = self.resolve_alvo()
			rede_agora = p._mon_networks[p._mon_current_network_id]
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
				novo_net_id, novo_net_label = p._resolve_network_identity(
					novo_iface_name, novo_gateway)
				p._mon_current_network_id = novo_net_id
				rede_agora = p._get_or_create_network(
					novo_net_id, novo_net_label, novo_alvo, novo_gateway, novo_iface_name)
				wx.CallAfter(ui.message, _(
					"Rede alterada - agora monitorando {rede} ({target})."
				).format(rede=novo_net_label, target=novo_alvo))
			self.proxima_deteccao = agora_ts + _MONITOR_REDETECT_SECONDS

		rede = p._mon_networks[p._mon_current_network_id]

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
				p._mon_amostra(rede, "amostras_gw", agora, pr["gw_ms"])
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
				self.nativo["desativado"] = True
				su.log.warning("Network Tools: native adapter state disagrees with a working network; disabled")
			if up:
				rede["last_latency_ms"] = latencia_ms
				rede["last_scope"] = None
				rede["adapter_state"] = None
				rede["adapter_check_ts"] = 0
				p._mon_amostra(rede, "amostras_dns", agora, latencia_ms)
			else:
				rede["last_latency_ms"] = None
				# Causa MEDIDA da falha, da camada mais baixa para a mais
				# alta: adaptador -> DNS/internet -> rede local.
				adaptador = None
				if estado_nat != "up" and gw_up is not True and inet is not True:
					# Sem leitura nativa confiavel: confirma pelo netsh
					# (Wi-Fi desligado, cabo solto) antes de culpar a rede.
					adaptador = p._monitor_adapter_cached(rede, agora)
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
		p._monitor_latencia(rede, up, latencia_ms, agora)
		ev_a = rede.get("evento_aberto")
		if ev_a is not None and not up and rede["last_scope"]:
			ev_a["escopo"] = rede["last_scope"]

		# Logo depois de uma retomada de suspensao, falhas ainda
		# nao contam como queda (ver _MONITOR_RESUME_GRACE_SECONDS).
		if up:
			self.carencia_ate = 0  # rede ja voltou: a janela de carencia acabou
		em_carencia = (not up) and agora < self.carencia_ate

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
						p._ev_fecha(rede, "evento_aberto", agora, remover=True)
						su.log.info("Network Tools: drop absorbed (adapter went offline %.1fs after the failure began)",
							agora - rede["down_since"])
					else:
						rede["total_down_seconds"] += agora - rede["down_since"]
						p._ev_fecha(rede, "evento_aberto", agora)
					rede["down_since"] = None
				rede["offline_since"] = agora
				rede["offline_announced"] = False
				confirma, radio_off = p._monitor_confirmacao_offline(rede)
				su.log.info("Network Tools: adapter offline detected, not counted as a drop "
					"(scope=%s, interface=%s, radio_off=%s, display_on=%s, suspended=%s, confirm=%.1fs)",
					rede["last_scope"], rede["iface_name"], radio_off, su.power.display_on,
					su.power.suspended, confirma)
			if not rede["offline_announced"] and not p._monitor_segurar_aviso_offline(rede, agora):
				rede["offline_announced"] = True
				p._ev_abre(rede, "adaptador", rede["offline_since"], escopo=rede["last_scope"])
				su.log.info("Network Tools: adapter offline announced (scope=%s, radio_off=%s, waited=%.1fs)",
					rede["last_scope"], rede.get("offline_radio_off"), agora - rede["offline_since"])
				motivo = p._motivo_escopo(rede["last_scope"])
				if self.was_up is True:
					msg = _("Atenção: conexão perdida - {motivo}.").format(motivo=motivo)
				else:
					msg = _("Aviso: sem conexão no momento - {motivo}.").format(motivo=motivo)
				wx.CallAfter(ui.message, msg)
		elif self.was_up is False and up:
			# So avisa a volta se a queda foi avisada (queda real ou
			# adaptador anunciado); um aviso que foi segurado e
			# descartado (tela apagada/suspensao) nao tem "volta".
			falar = bool(rede["down_since"] or rede["offline_announced"])
			ref = rede["down_since"] or rede["offline_since"]
			dur = p._fmt_duration(agora - ref) if ref else None
			if rede["down_since"]:
				rede["total_down_seconds"] += agora - rede["down_since"]
			rede["down_since"] = None
			p._ev_fecha(rede, "evento_aberto", agora)
			su.log.info("Network Tools: connection restored (down for %s, announced=%s)", dur, falar)
			if falar:
				if dur:
					wx.CallAfter(ui.message, _(
						"Conexão restabelecida após {dur} sem conexão."
					).format(dur=dur))
				else:
					wx.CallAfter(ui.message, _("Conexão restabelecida."))
		elif (not up) and (self.was_up is not False or not rede["down_since"]):
			# Queda de verdade: a rede parou de responder com o
			# adaptador conectado (inclui o caso do adaptador que
			# voltou e a rede continuou fora depois da carencia).
			rede["offline_since"] = None
			rede["offline_announced"] = False
			rede["drop_count"] += 1
			rede["down_since"] = agora
			p._ev_abre(rede, "queda", agora, escopo=rede["last_scope"])
			su.log.info("Network Tools: connection lost (scope=%s, interface=%s)",
				rede["last_scope"], rede["iface_name"])
			motivo = p._motivo_escopo(rede["last_scope"])
			if motivo:
				if self.was_up is None:
					msg = _("Aviso: sem conexão no momento - {motivo}.").format(motivo=motivo)
				else:
					msg = _("Atenção: conexão perdida - {motivo}.").format(motivo=motivo)
			elif self.was_up is None:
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
			p._ev_fecha(rede, "evento_aberto", agora)
		if not (em_carencia or reconectando or confirmando):
			self.was_up = up
		# Aviso do adaptador ainda segurado: volta a olhar logo, para
		# soltar (ou descartar) assim que der.
		self.espera_curta = None
		if rede["offline_since"] and not rede["offline_announced"]:
			self.espera_curta = _MONITOR_OFFLINE_CONFIRM_SECONDS
		elif confirmando:
			self.espera_curta = 0.5
		# Estavel = conectado e ja confirmado; qualquer outra situacao
		# (caiu, reconectando, carencia, ainda sem confirmacao) checa
		# mais seguido.
		self.modo_rapido = not (up and self.was_up is True)
		# "Verificar agora": este ciclo comecou depois do pedido, entao
		# o resultado e dele - fala o estado da conexao.
		req = p._mon_check_req
		if req is not None and req <= t_ret:
			p._mon_check_req = None
			wx.CallAfter(p._speak_connection_status)

	def apos_pausa(self, inicio):
		"""A pausa acabou (tempo ou retomada manual): o que estava
		pendente era da pausa, nao da rede - nada vira queda, e a
		rede ganha uma carencia para reconectar (o usuario pode ter
		trocado o cabo ou reiniciado o roteador)."""
		p = self.p
		agora_r = time.time()
		rede_p = p._mon_networks.get(p._mon_current_network_id)
		if rede_p:
			if rede_p["down_since"]:
				rede_p["total_down_seconds"] += max(0, inicio - rede_p["down_since"])
				rede_p["down_since"] = None
				p._ev_fecha(rede_p, "evento_aberto", inicio)
			if rede_p["offline_since"] and not rede_p["offline_announced"]:
				rede_p["offline_since"] = None
			p._monitor_lat_reset(rede_p, inicio)
		self.was_up = None
		self.proxima_deteccao = 0
		self.carencia_ate = agora_r + _MONITOR_RESUME_GRACE_SECONDS
		self.ultimo_ciclo_ts = agora_r
		self.ultimo_awake = su.unbiased_seconds()
		su.log.info("Network Tools: monitor resumed after a pause of %d s", int(agora_r - inicio))

	def pausado_agora(self):
		"""True enquanto o Monitor esta pausado (e ja esperou um
		pouco); quando a pausa acaba, retoma e devolve False."""
		p = self.p
		ate = p._mon_pause_until
		agora_p = time.time()
		if ate is not None and agora_p < ate:
			if not self.pausa["ativa"]:
				self.pausa["ativa"] = True
				self.pausa["desde"] = agora_p
				su.log.info("Network Tools: monitor paused until %s", time.strftime("%H:%M:%S", time.localtime(ate)))
			self.wake.wait(timeout=min(1.0, max(ate - agora_p, 0.05)))
			self.wake.clear()
			return True
		if self.pausa["ativa"]:
			self.pausa["ativa"] = False
			if ate is not None:
				# acabou por tempo (a retomada manual ja zerou isto e avisou)
				p._mon_pause_until = None
				wx.CallAfter(ui.message, _("Monitor retomado."))
			self.apos_pausa(self.pausa["desde"])
		return False

	def watch(self):
		# Fica esperando em wait_for_network_change() (NotifyAddrChange,
		# ver sysutils.py) ate o Windows reportar uma mudanca de rede de
		# verdade, e acorda o loop principal na hora atraves do Event -
		# so existe pra isso, nao mexe em nenhum outro estado do monitor
		# diretamente. minha_geracao evita que uma vigia "orfa" de uma
		# sessao anterior do Monitor mexa na sessao atual (ver comentario
		# em self._mon_generation, no __init__).
		p = self.p
		while not p._mon_stop and p._mon_generation == self.geracao:
			mudou = su.wait_for_network_change(
				should_stop=lambda: p._mon_stop or p._mon_generation != self.geracao)
			if p._mon_stop or p._mon_generation != self.geracao:
				return
			if mudou:
				self.wake.set()
			else:
				# NotifyAddrChange falhou (ambiente sem a DLL, por
				# exemplo) - desiste silenciosamente em vez de girar
				# num loop apertado tentando de novo sem parar. A
				# sondagem periodica de 60s continua funcionando
				# normalmente como rede de seguranca.
				return


class MonitorMixin:
	"""Metodos do Monitor de Conexao que vivem no GlobalPlugin (herdado dele):
	estado por rede, eventos, latencia, relatorio, historico e status. O menu
	e o _dispatch_monitor continuam em globalPlugins/networkTools.py."""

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
		confirma, radio_off = MonitorMixin._monitor_confirmacao_offline(rede)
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

		sessao = MonitorSession(self, minha_geracao, wake, intervalo)

		self._mon = threading.Thread(target=_como_addon(sessao.run), daemon=True)
		self._mon.start()
		threading.Thread(target=_como_addon(sessao.watch), daemon=True).start()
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
