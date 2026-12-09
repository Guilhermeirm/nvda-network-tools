# -*- coding: utf-8 -*-
# Itens do menu principal do Network Tools - FONTE UNICA: o menu em
# globalPlugins/networkTools.py e a lista "Itens visiveis no menu principal"
# do painel de configuracoes (settingsPanel.py) leem daqui.
#
# Cada item e um par (id_estavel, rotulo_traduzido). O id_estavel nunca
# muda: e usado para despachar a acao e para gravar quais itens o usuario
# ocultou (config "hiddenMenus"); o rotulo e o unico texto que aparece, na
# tela e por voz, e que varia conforme o idioma.

try:
	import addonHandler
	addonHandler.initTranslation()
except Exception:
	# Teste isolado fora da NVDA: "_" so devolve o texto.
	def _(texto):
		return texto

MAIN_MENU = [
	# translators: item de menu - consultar IP, mascara e gateway
	("ip_info",   _("Status de IP e Gateway")),
	# translators: item de menu - abre o submenu DNS (ver servidores atuais / aplicar DNS personalizado)
	("dns",       _("DNS (submenu)")),
	# translators: item de menu - abre o submenu com os diagnosticos de IPv6
	("ipv6",      _("IPv6 (submenu)")),
	# translators: item de menu - consultar dados e senha do Wi-Fi
	("wifi",      _("Informações e Senha Wi-Fi")),
	# translators: item de menu - descobrir o IP publico
	("pub_ip",    _("Descobrir IP Público")),
	# translators: item de menu - localizar geograficamente um IP
	("whois",     _("Localizar IP Externo")),
	# translators: item de menu - testar latencia com ping
	("ping",      _("Ping Inteligente")),
	# translators: item de menu - rastrear a rota ate um destino
	("tracert",   _("Rastreio de Rota")),
	# translators: item de menu - abre o submenu de varredura de dispositivos (varrer, e atualizar a base de fabricantes)
	("scan",      _("Varredura de Dispositivos (submenu)")),
	# translators: item de menu - testar velocidade de download e upload da internet
	("speedtest", _("Teste de Velocidade da Internet")),
	# translators: item de menu - definir IP estatico (requer admin)
	("static_ip", _("Definir IP Estático (Admin)")),
	# translators: item de menu - voltar a obter IP via DHCP (requer admin)
	("dhcp",      _("Voltar para IP Dinâmico (Admin)")),
	# translators: item de menu - abre o submenu de reparo e limpeza de rede
	("flush",     _("Reparo e Limpeza DNS (submenu)")),
	# translators: item de menu - abre o submenu com as ferramentas de firewall/portas
	("firewall",  _("Firewall (submenu)")),
	# translators: item de menu - abre o submenu do monitor de conexao (ligar/desligar, ver status)
	("monitor",   _("Monitor de Conexão (submenu)")),
	# translators: item de menu - MTU, metrica de rota e contadores de erro/descarte de pacotes do adaptador, via PowerShell (opcional, so se disponivel)
	("psh",       _("Diagnóstico Avançado do Adaptador (PowerShell)")),
	# translators: item de menu - lista dos comandos que o complemento executou nesta sessao, com a resposta de cada um
	("cmdlog",    _("Registro de Comandos")),
]
