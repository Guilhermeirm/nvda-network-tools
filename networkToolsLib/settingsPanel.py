# -*- coding: utf-8 -*-
# Painel de configuracoes do Network Tools, integrado em Preferencias >
# Configuracoes do NVDA (categoria "Network Tools" na lista a esquerda).
# Cada campo aqui e so a INTERFACE - o valor persistido de verdade mora
# em config.conf["networkTools"], cujo schema (confspec) e registrado em
# globalPlugins/networkTools.py junto com o resto da configuracao ja
# existente do complemento (selectedInterface).
#
# A documentacao oficial da NVDA e explicita: initTranslation() deve ser
# chamado "no topo de CADA modulo Python" do addon, nao uma vez so no
# arquivo principal - cada modulo precisa da propria chamada pra ter
# _() de verdade. Confirmado ao vivo: o painel de Configuracoes
# aparecia sempre em portugues, mesmo com a NVDA configurada e
# reiniciada em espanhol - porque este arquivo nunca chamava
# initTranslation() por conta propria, so contava com uma suposicao
# (capturar uma copia do builtin) que se provou incorreta na pratica.

import addonHandler
addonHandler.initTranslation()

import re
import os
import wx
import ui
import globalVars
from gui import guiHelper, nvdaControls
from gui.settingsDialogs import SettingsPanel
import config
from . import netinfo as net
from . import sysutils as su
from . import menuitems

_SPEC_DEFAULT_RX = re.compile(r"default=('[^']*'|[^,)]*)")


def factory_defaults():
	"""Valores de fabrica de TODOS os parametros do complemento, lidos do
	proprio schema (confspec) registrado em globalPlugins/networkTools.py -
	fonte unica de verdade: nao existe uma segunda tabela de padroes que
	possa dessincronizar do schema. "selectedInterface" (interface de rede
	escolhida) nao e um parametro de ajuste, por isso fica de fora."""
	spec = config.conf.spec["networkTools"]
	out = {}
	for key, texto in spec.items():
		if key == "selectedInterface":
			continue
		m = _SPEC_DEFAULT_RX.search(texto)
		if not m:
			continue
		bruto = m.group(1).strip()
		if texto.startswith("boolean"):
			out[key] = bruto.lower() == "true"
		elif texto.startswith("string_list"):
			out[key] = []
		elif texto.startswith("integer"):
			out[key] = int(bruto)
		else:
			out[key] = bruto.strip("'\"")
	return out


def dns_list_path():
	"""Mesmo arquivo de "Gerenciar Servidores DNS" (ver _dns_list_path em
	globalPlugins/networkTools.py, que delega para ca)."""
	pasta = os.path.join(globalVars.appArgs.configPath, "networkTools")
	os.makedirs(pasta, exist_ok=True)
	return os.path.join(pasta, "dns_servers.txt")


def restore_dns_list():
	"""Regrava a lista de servidores DNS com os padroes de fabrica."""
	ok, _msg = net.save_dns_list(dns_list_path(), "\n".join(net.DEFAULT_DNS_CANDIDATES))
	return ok


class NetworkToolsSettingsPanel(SettingsPanel):
	# translators: titulo da categoria do Network Tools em Preferencias > Configuracoes do NVDA
	title = _("Network Tools")

	def _group(self, parent_helper, label):
		"""Cria um grupo rotulado (caixa com titulo) dentro do painel e
		devolve (helper_do_grupo, caixa). O NVDA anuncia o rotulo do grupo
		ao entrar nele com Tab."""
		sizer = wx.StaticBoxSizer(wx.VERTICAL, self, label=label)
		box = sizer.GetStaticBox()
		helper = guiHelper.BoxSizerHelper(box, sizer=sizer)
		parent_helper.addItem(sizer)
		return helper, box

	def makeSettings(self, settingsSizer):
		root = guiHelper.BoxSizerHelper(self, sizer=settingsSizer)
		conf = config.conf["networkTools"]

		# ---- Menu principal ----
		# translators: titulo do grupo de opcoes do menu principal no painel de configuracoes
		h, box = self._group(root, _("Menu principal"))
		self._menuIds = [sid for sid, _lbl in menuitems.MAIN_MENU]
		self._menuList = h.addLabeledControl(
			# translators: rotulo da lista de itens do menu principal; marcado = aparece, desmarcado = fica oculto e deixa de funcionar
			_("&Quais itens do menu principal ficam visíveis (desmarque para ocultar):"),
			# CustomCheckListBox (do proprio NVDA): fala marcado/desmarcado ao apertar Espaco;
			# o wx.CheckListBox comum nao anuncia a mudanca de estado.
			nvdaControls.CustomCheckListBox, choices=[lbl for _sid, lbl in menuitems.MAIN_MENU])
		self._set_menu_checks(conf["hiddenMenus"])
		# translators: opcao do painel de configuracoes - a faixa de abas Interface de Rede do menu principal passa a listar so os adaptadores conectados
		self._ifacesOnlyActive = h.addItem(
			wx.CheckBox(box, label=_("Mostrar só as interfaces ativas na &faixa Interface de Rede")))
		self._ifacesOnlyActive.SetValue(conf["ifacesOnlyActive"])

		# Interfaces detectadas agora, mais as ja ocultas que nao aparecem
		# neste momento (assim ainda da para reexibi-las).
		ocultas = list(conf["hiddenIfaces"])
		try:
			nomes = [i["name"] for i in net.list_interfaces()]
		except Exception:
			nomes = []
		self._ifaceNames = nomes + [n for n in ocultas if n not in nomes]
		self._ifaceList = h.addLabeledControl(
			# translators: rotulo da lista de interfaces de rede do painel de configuracoes; marcada = aparece na faixa Interface de Rede do menu, desmarcada = oculta da faixa
			_("Interfaces mostradas na fai&xa Interface de Rede (desmarque para ocultar):"),
			nvdaControls.CustomCheckListBox,
			choices=[n if n in nomes else _("{name} (não detectada agora)").format(name=n) for n in self._ifaceNames])
		self._set_iface_checks(ocultas)

		# ---- Monitor de Conexao ----
		# translators: titulo do grupo de opcoes do Monitor de Conexao no painel de configuracoes
		h, box = self._group(root, _("Monitor de Conexão"))
		# translators: opcao para iniciar o Monitor de Conexao automaticamente quando o NVDA inicia
		self._autoStart = h.addItem(
			wx.CheckBox(box, label=_("&Iniciar o Monitor de Conexão automaticamente com o NVDA")))
		self._autoStart.SetValue(conf["monitorAutoStart"])
		self._interval = h.addLabeledControl(
			# translators: rotulo do campo de intervalo de verificacao do Monitor de Conexao, em segundos
			_("I&ntervalo de verificação do Monitor (segundos):"),
			nvdaControls.SelectOnFocusSpinCtrl,
			min=3, max=300, initial=conf["monitorInterval"])
		self._latLimit = h.addLabeledControl(
			# translators: rotulo do campo do limite de latencia do Monitor de Conexao, em milissegundos; 0 desliga o aviso
			_("Avisar quando a &latência do Monitor passar de (ms; 0 = não avisar):"),
			nvdaControls.SelectOnFocusSpinCtrl,
			min=0, max=10000, initial=conf["monitorLatencyLimit"])
		self._statsWindow = h.addLabeledControl(
			# translators: rotulo do campo do periodo das estatisticas do Monitor, em minutos; 0 = desde que o Monitor ligou
			_("Período das estatísticas do Monitor (min&utos; 0 = desde que ligou):"),
			nvdaControls.SelectOnFocusSpinCtrl,
			min=0, max=1440, initial=conf["monitorStatsWindow"])

		# ---- Teste de Velocidade ----
		# translators: titulo do grupo de opcoes do Teste de Velocidade no painel de configuracoes
		h, box = self._group(root, _("Teste de Velocidade"))
		# net.speedtest_sizes() - fonte UNICA de verdade compartilhada com
		# o Teste de Velocidade em si (globalPlugins/networkTools.py).
		self._speedtestSizes = net.speedtest_sizes()
		speedtest_labels = [label for _sid, label, _d, _u in self._speedtestSizes]
		self._speedtestChoice = h.addLabeledControl(
			# translators: rotulo do campo de tamanho padrao do Teste de Velocidade
			_("&Tamanho padrão do Teste de Velocidade:"),
			wx.Choice, choices=speedtest_labels)
		self._select_speed_size(conf["speedtestDefaultSize"])
		self._speedtestConnections = h.addLabeledControl(
			# translators: rotulo do campo de conexoes paralelas do preset Grande do Teste de Velocidade
			_("Conexões paralelas no preset &Grande do Teste de Velocidade:"),
			nvdaControls.SelectOnFocusSpinCtrl,
			min=1, max=8, initial=conf["speedtestConnections"])

		# ---- Diagnostico de Rede ----
		# translators: titulo do grupo de opcoes de Ping e Traceroute no painel de configuracoes
		h, box = self._group(root, _("Diagnóstico de Rede"))
		self._pingCount = h.addLabeledControl(
			# translators: rotulo do campo de quantidade padrao de pacotes do Ping
			_("Quantidade padrão de pacotes do &Ping:"),
			nvdaControls.SelectOnFocusSpinCtrl,
			min=1, max=1000, initial=conf["pingDefaultCount"])
		self._tracertHops = h.addLabeledControl(
			# translators: rotulo do campo de limite padrao de saltos do Traceroute
			_("Limite padrão de &saltos do Traceroute:"),
			nvdaControls.SelectOnFocusSpinCtrl,
			min=1, max=64, initial=conf["tracertDefaultHops"])

		# ---- DNS ----
		# translators: titulo do grupo de opcoes de DNS (Busca de Melhor DNS e teste avulso) no painel de configuracoes
		h, box = self._group(root, _("DNS"))
		self._dnsTimeout = h.addLabeledControl(
			# translators: rotulo do campo de tempo limite por servidor na Busca de Melhor DNS, em segundos
			_("Tempo limite por servidor na Busca de Melhor &DNS (segundos):"),
			nvdaControls.SelectOnFocusSpinCtrl,
			min=1, max=10, initial=conf["dnsBestTimeout"])
		self._dnsSamples = h.addLabeledControl(
			# translators: rotulo do campo de quantidade de consultas por servidor na Busca de Melhor DNS (para medir estabilidade, nao so velocidade)
			_("Consultas por servidor na Busca de Melhor DNS (&estabilidade):"),
			nvdaControls.SelectOnFocusSpinCtrl,
			min=1, max=20, initial=conf["dnsBestSamples"])
		self._dnsFinalists = h.addLabeledControl(
			# translators: rotulo do campo de quantidade de servidores no ranking final (finalistas) da Busca de Melhor DNS
			_("Quantidade de servidores no &ranking da Busca de Melhor DNS:"),
			nvdaControls.SelectOnFocusSpinCtrl,
			min=1, max=20, initial=conf["dnsBestFinalists"])
		self._dnsTestOneSamples = h.addLabeledControl(
			# translators: rotulo do campo de quantidade de consultas no teste avulso de um unico servidor DNS (separado da Busca de Melhor DNS)
			_("&Consultas no Teste de um Servidor DNS avulso:"),
			nvdaControls.SelectOnFocusSpinCtrl,
			min=1, max=50, initial=conf["dnsTestOneSamples"])
		self._dnsTestOneTimeout = h.addLabeledControl(
			# translators: rotulo do campo de tempo limite no teste avulso de um unico servidor DNS (separado da Busca de Melhor DNS), em segundos
			_("Tempo limite no Teste de um Servidor DNS a&vulso (segundos):"),
			nvdaControls.SelectOnFocusSpinCtrl,
			min=1, max=10, initial=conf["dnsTestOneTimeout"])

		# ---- Sons ----
		# translators: titulo do grupo de opcoes de som (bips e avisos falados de progresso) no painel de configuracoes
		h, box = self._group(root, _("Sons"))
		# translators: opcao que liga/desliga os bips durante tarefas longas (varredura de dispositivos e teste de velocidade)
		self._soundProgressBeeps = h.addItem(
			wx.CheckBox(box, label=_("&Bip durante tarefas longas (varredura e teste de velocidade)")))
		self._soundProgressBeeps.SetValue(conf["soundProgressBeeps"])
		# translators: opcao que liga/desliga a fala da porcentagem de progresso em tarefas longas
		self._soundProgressSpeech = h.addItem(
			wx.CheckBox(box, label=_("Falar a porcentagem de pr&ogresso nas tarefas longas")))
		self._soundProgressSpeech.SetValue(conf["soundProgressSpeech"])
		# translators: opcao que liga/desliga o bip a cada salto do Rastreio de Rota
		self._soundTracertBeep = h.addItem(
			wx.CheckBox(box, label=_("Bip a cada salto (&hop) do Rastreio de Rota")))
		self._soundTracertBeep.SetValue(conf["soundTracertBeep"])

		# ---- Registro de Comandos ----
		# translators: titulo do grupo da opcao do Registro de Comandos no painel de configuracoes
		h, box = self._group(root, _("Registro de Comandos"))
		# translators: opcao para registrar (so em memoria) os comandos que o complemento executa, mostrados no item Registro de Comandos do menu
		self._commandLog = h.addItem(
			wx.CheckBox(box, label=_("Registrar os co&mandos executados (item Registro de Comandos do menu)")))
		self._commandLog.SetValue(conf["commandLog"])

		# ---- Restaurar padroes ----
		# translators: botao do painel de configuracoes que devolve todos os parametros aos valores de fabrica
		self._restoreBtn = root.addItem(wx.Button(self, label=_("Rest&aurar padrões")))
		self._restoreBtn.Bind(wx.EVT_BUTTON, self._onRestoreDefaults)

	def _select_speed_size(self, size_id):
		ids = [sid for sid, _label, _d, _u in self._speedtestSizes]
		try:
			self._speedtestChoice.SetSelection(ids.index(size_id))
		except ValueError:
			self._speedtestChoice.SetSelection(min(1, len(ids) - 1))  # "medium" - preset padrao de fabrica

	def _yes_no(self, titulo, mensagem):
		"""Confirmacao Sim/Nao acessivel; o botao padrao e "Nao" (Enter
		sem querer nao destroi nada)."""
		box = wx.MessageDialog(self, mensagem, titulo,
			wx.YES_NO | wx.NO_DEFAULT | wx.ICON_QUESTION)
		try:
			return box.ShowModal() == wx.ID_YES
		finally:
			box.Destroy()

	def _set_menu_checks(self, ocultos):
		for i, sid in enumerate(self._menuIds):
			self._menuList.Check(i, sid not in ocultos)

	def _set_iface_checks(self, ocultas):
		for i, nome in enumerate(self._ifaceNames):
			self._ifaceList.Check(i, nome not in ocultas)

	def _set_controls_from(self, d):
		self._set_iface_checks(d["hiddenIfaces"])
		self._set_menu_checks(d["hiddenMenus"])
		self._ifacesOnlyActive.SetValue(d["ifacesOnlyActive"])
		self._commandLog.SetValue(d["commandLog"])
		self._soundProgressBeeps.SetValue(d["soundProgressBeeps"])
		self._soundProgressSpeech.SetValue(d["soundProgressSpeech"])
		self._soundTracertBeep.SetValue(d["soundTracertBeep"])
		self._autoStart.SetValue(d["monitorAutoStart"])
		self._interval.SetValue(d["monitorInterval"])
		self._latLimit.SetValue(d["monitorLatencyLimit"])
		self._statsWindow.SetValue(d["monitorStatsWindow"])
		self._select_speed_size(d["speedtestDefaultSize"])
		self._speedtestConnections.SetValue(d["speedtestConnections"])
		self._pingCount.SetValue(d["pingDefaultCount"])
		self._tracertHops.SetValue(d["tracertDefaultHops"])
		self._dnsTimeout.SetValue(d["dnsBestTimeout"])
		self._dnsSamples.SetValue(d["dnsBestSamples"])
		self._dnsFinalists.SetValue(d["dnsBestFinalists"])
		self._dnsTestOneSamples.SetValue(d["dnsTestOneSamples"])
		self._dnsTestOneTimeout.SetValue(d["dnsTestOneTimeout"])

	def _onRestoreDefaults(self, evt):
		# translators: titulo da confirmacao do botao Restaurar padroes
		titulo = _("Restaurar padrões")
		if not self._yes_no(titulo, _(
			# translators: pergunta de confirmacao do botao Restaurar padroes
			"Restaurar todos os parâmetros do Network Tools para os valores de fábrica? "
			"Sua lista personalizada de servidores DNS não será alterada.")):
			return
		defaults = factory_defaults()
		self._set_controls_from(defaults)
		conf = config.conf["networkTools"]
		for key, value in defaults.items():
			conf[key] = value
		su.command_log_enabled = conf["commandLog"]
		dns_ok = None
		if self._yes_no(titulo, _(
			# translators: segunda pergunta do botao Restaurar padroes, sobre a lista de servidores DNS
			"Restaurar também a lista de servidores DNS para a lista padrão? "
			"Os servidores que você adicionou ou removeu serão perdidos.")):
			dns_ok = restore_dns_list()
		if dns_ok is True:
			# translators: fala depois de restaurar os padroes e a lista de DNS
			msg = _("Parâmetros e lista de servidores DNS restaurados para os valores de fábrica.")
		elif dns_ok is False:
			# translators: fala quando os parametros foram restaurados mas a lista de DNS nao pode ser gravada
			msg = _("Parâmetros restaurados, mas não foi possível restaurar a lista de servidores DNS.")
		else:
			# translators: fala depois de restaurar so os parametros, mantendo a lista de DNS
			msg = _("Parâmetros restaurados para os valores de fábrica. A lista de servidores DNS foi mantida.")
		try:
			self._autoStart.SetFocus()
		except Exception:
			pass
		wx.CallLater(300, ui.message, msg)

	def onSave(self):
		conf = config.conf["networkTools"]
		conf["commandLog"] = self._commandLog.GetValue()
		su.command_log_enabled = conf["commandLog"]
		conf["soundProgressBeeps"] = self._soundProgressBeeps.GetValue()
		conf["soundProgressSpeech"] = self._soundProgressSpeech.GetValue()
		conf["soundTracertBeep"] = self._soundTracertBeep.GetValue()
		conf["monitorAutoStart"] = self._autoStart.GetValue()
		conf["monitorInterval"] = self._interval.GetValue()
		conf["monitorLatencyLimit"] = self._latLimit.GetValue()
		conf["monitorStatsWindow"] = self._statsWindow.GetValue()
		conf["ifacesOnlyActive"] = self._ifacesOnlyActive.GetValue()
		conf["hiddenIfaces"] = [n for i, n in enumerate(self._ifaceNames) if not self._ifaceList.IsChecked(i)]
		conf["hiddenMenus"] = [sid for i, sid in enumerate(self._menuIds) if not self._menuList.IsChecked(i)]
		ids = [sid for sid, _label, _d, _u in self._speedtestSizes]
		idx = self._speedtestChoice.GetSelection()
		# wx.NOT_FOUND (-1) nao pode virar "o ultimo item" da lista.
		if 0 <= idx < len(ids):
			conf["speedtestDefaultSize"] = ids[idx]
		conf["speedtestConnections"] = self._speedtestConnections.GetValue()
		conf["pingDefaultCount"] = self._pingCount.GetValue()
		conf["tracertDefaultHops"] = self._tracertHops.GetValue()
		conf["dnsBestTimeout"] = self._dnsTimeout.GetValue()
		conf["dnsBestSamples"] = self._dnsSamples.GetValue()
		conf["dnsBestFinalists"] = self._dnsFinalists.GetValue()
		conf["dnsTestOneSamples"] = self._dnsTestOneSamples.GetValue()
		conf["dnsTestOneTimeout"] = self._dnsTestOneTimeout.GetValue()
