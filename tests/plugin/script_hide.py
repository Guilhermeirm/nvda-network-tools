import os, sys
import stubs
from stubs import msgs
import networkTools as NT
fails = []
def check(c, m):
    print(("OK   " if c else "FALHA"), m)
    if not c: fails.append(m)
conf = NT.config.conf["networkTools"]
pl = NT.GlobalPlugin()
ids = lambda itens: [i[0] for i in itens]
todos = ids(NT._MENU)
conf["hiddenMenus"] = []
check(ids(pl._menu_items_for_iface("Ethernet", [])) == [i for i in todos if i != "wifi"], "nada oculto: menu completo (menos Wi-Fi em Ethernet)")
conf["hiddenMenus"] = ["ping", "monitor", "static_ip"]
vis = ids(pl._menu_items_for_iface("Wi-Fi", []))
check("ping" not in vis and "monitor" not in vis and "static_ip" not in vis and "wifi" in vis and len(vis) == len(todos) - 3, "itens ocultos somem do menu")
# bloqueio no dispatch
chamadas = []
for nome in ("_ping", "_show_monitor_menu", "_static_ip", "_dhcp"):
    setattr(pl, nome, (lambda n: lambda *a: chamadas.append(n))(nome))
for c in ("ping", "monitor", "static_ip", "dhcp"):
    pl._dispatch(c)
check(chamadas == ["_dhcp"], "dispatch ignora os ocultos e roda o resto: %r" % chamadas)
# atalho NVDA+Shift+C
agendado = []
NT.wx.CallAfter = lambda f, *a, **k: agendado.append(f)
msgs.clear(); pl.script_connectionStatus(None)
check(not agendado and msgs and "oculta" in msgs[-1], "atalho do Monitor oculto: avisa e nao roda")
conf["hiddenMenus"] = []
pl.script_connectionStatus(None); check(len(agendado) == 1, "atalho funciona sem ocultar")
# acoes em listas
pl._inf_abas = [[{"ip": "1.1.1.1", "proto": "TCP", "val": "v", "line": "l", "porta": 80}]]
pl._info_item = lambda item: pl._inf_abas[0][0]
k = lambda acs: [a[0] for a in acs]
check(k(pl._info_acoes_para(0)) == ["ping", "testar", "copy_valor", "copy_line"], "lista de info: acoes completas")
conf["hiddenMenus"] = ["ping"]; check("ping" not in k(pl._info_acoes_para(0)) and "testar" in k(pl._info_acoes_para(0)), "ping oculto some da lista de info")
conf["hiddenMenus"] = ["firewall"]; check("testar" not in k(pl._info_acoes_para(0)) and "ping" in k(pl._info_acoes_para(0)), "firewall oculto: sem testar porta")
pl._tr_hops = [{"ip": "8.8.8.8"}]
conf["hiddenMenus"] = []; check(k(pl._tr_acoes_para(0)) == ["ping", "whois", "copy_ip", "copy_line"], "traceroute: acoes completas")
conf["hiddenMenus"] = ["ping", "whois"]; check(k(pl._tr_acoes_para(0)) == ["copy_ip", "copy_line"], "traceroute: sem ping nem whois")
pl._scan_items = [{"ip": "1.2.3.4", "mac": "aa", "line": "x"}]
conf["hiddenMenus"] = []; check(k(pl._scan_acoes_para(0))[:3] == ["ping", "route", "port"], "varredura: acoes completas")
conf["hiddenMenus"] = ["ping", "tracert"]; check(k(pl._scan_acoes_para(0))[:2] == ["port", "web"], "varredura: sem ping nem rota")
# execucao tambem bloqueada
rodou = []
pl._ping_run = lambda *a, **k: rodou.append("ping"); pl._tracert_run = lambda *a, **k: rodou.append("rota")
pl._back = lambda: rodou.append("back"); pl._scan_porta = lambda ip: rodou.append("porta")
pl._scan_executa(0, "ping"); pl._scan_executa(0, "route"); pl._scan_executa(0, "port")
check(rodou == ["back", "back", "porta"], "executar acao oculta nao roda: %r" % rodou)
conf["hiddenMenus"] = []
# interfaces: ativas primeiro, desconectadas marcadas; opcao "so ativas"
I = lambda n, c: {"name": n, "connected": c}
conf["selectedInterface"] = ""; conf["ifacesOnlyActive"] = False
tabs, idx = pl._build_iface_tabs([I("Wi-Fi", False), I("Ethernet", True), I("VPN", True)])
check([t[0] for t in tabs] == [None, "Ethernet", "VPN", "Wi-Fi"] and tabs[3][1] == "Wi-Fi (desconectada)" and tabs[1][1] == "Ethernet", "padrao: todas, ativas primeiro, desconectada marcada: %r" % tabs)
conf["ifacesOnlyActive"] = True
tabs, idx = pl._build_iface_tabs([I("Ethernet", True), I("Wi-Fi", False), I("VPN", True)])
check([t[0] for t in tabs] == [None, "Ethernet", "VPN"], "so ativas: %r" % tabs)
conf["selectedInterface"] = "Wi-Fi"
tabs, idx = pl._build_iface_tabs([I("Ethernet", True), I("Wi-Fi", False)])
check([t[0] for t in tabs] == [None, "Ethernet", "Wi-Fi"] and tabs[idx][0] == "Wi-Fi", "so ativas: a escolhida continua visivel")
conf["selectedInterface"] = ""
tabs, idx = pl._build_iface_tabs([I("Wi-Fi", False), I("Eth", False)])
check([t[0] for t in tabs] == [None, "Wi-Fi", "Eth"], "nenhuma ativa: mostra todas")
conf["ifacesOnlyActive"] = False
# interfaces ocultas pelo usuario
conf["hiddenIfaces"] = ["VMnet1", "VMnet3", "Loopback"]
lista = [I("Wi-Fi", True), I("VMnet1", True), I("VMnet8", True), I("VMnet3", True), I("Loopback", True), I("Eth", False)]
tabs, idx = pl._build_iface_tabs(lista)
check([t[0] for t in tabs] == [None, "Wi-Fi", "VMnet8", "Eth"], "interfaces ocultas somem da faixa: %r" % tabs)
conf["selectedInterface"] = "VMnet1"
tabs, idx = pl._build_iface_tabs(lista)
check("VMnet1" in [t[0] for t in tabs] and tabs[idx][0] == "VMnet1", "a escolhida continua visivel mesmo oculta")
conf["selectedInterface"] = ""
conf["hiddenIfaces"] = [x["name"] for x in lista]
tabs, idx = pl._build_iface_tabs(lista)
check(len(tabs) == 1 + len(lista), "tudo oculto: mostra todas")
conf["hiddenIfaces"] = []
# tudo oculto
conf["hiddenMenus"] = list(todos)
check(ids(pl._menu_items_for_iface(None, [])) == [], "tudo oculto: menu vazio")
conf["hiddenMenus"] = []
print("\nFALHAS:", len(fails)); sys.exit(1 if fails else 0)
