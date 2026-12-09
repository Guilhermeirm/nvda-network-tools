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

import time

import ui
import wx

from . import netinfo as net
from . import probes
from . import sysutils as su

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
