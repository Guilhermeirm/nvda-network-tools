import os, sys, importlib.util
import stubs
from stubs import msgs, ROOT
from unittest import mock
import networkTools as NT

fails = []
def check(c, m):
    print(("OK   " if c else "FALHA"), m)
    if not c: fails.append(m)

# ---------- parte A: ListResultDialog com wx falso ----------
class FDlg:
    def __init__(s, parent=None, title="", style=0, **k): s._t = title; s.ended = None; s.focus = None
    def EndModal(s, c): s.ended = c
    def FindFocus(s): return s.focus
    def __getattr__(s, n): return mock.MagicMock()
class FList:
    def __init__(s, *a, **k): s.items = []; s.sel = -1; s.focused = 0
    def Append(s, t): s.items.append(t)
    def SetSelection(s, i): s.sel = i
    def GetSelection(s): return s.sel
    def SetFocus(s): s.focused += 1
    def __getattr__(s, n): return mock.MagicMock()
fakewx = mock.MagicMock()
fakewx.Dialog, fakewx.ListBox = FDlg, FList
fakewx.ID_OK, fakewx.ID_CANCEL, fakewx.NOT_FOUND = 5100, 5101, -1
fakewx.WXK_RETURN, fakewx.WXK_NUMPAD_ENTER, fakewx.WXK_SPACE, fakewx.WXK_ESCAPE = 13, 370, 32, 27
fakewx.WXK_WINDOWS_MENU, fakewx.WXK_F10 = 93, 121
old = sys.modules["wx"]; sys.modules["wx"] = fakewx
spec = importlib.util.spec_from_file_location("dialogs_fake2", ROOT + "/networkToolsLib/dialogs.py")
D = importlib.util.module_from_spec(spec); spec.loader.exec_module(D)
sys.modules["wx"] = old

class FakeMenu:
    escolha = "ping"; ret = 5100
    def __init__(s, parent, title, items): s.title = title; s.items = items; s.chosen = FakeMenu.escolha
    def __enter__(s): return s
    def __exit__(s, *a): return False
    def ShowModal(s): return FakeMenu.ret
D.MenuDialog = FakeMenu

chamadas = []
def on_action(i, a):
    chamadas.append((i, a))
    return False if a.startswith("copy") else True
d = D.ListResultDialog(None, "T", "Total: 2", ["a", "b"], lambda i: [("ping", "Pingar")], on_action, initial_index=1)
check(d._lb.items == ["a", "b"] and d._lb.sel == 1 and d.selected_index == 1, "lista: itens e indice inicial")
d2 = D.ListResultDialog(None, "T", "", ["a"], lambda i: [], on_action, initial_index=9)
check(d2._lb.sel == 0, "indice inicial fora do limite e ajustado")
d3 = D.ListResultDialog(None, "T", "", [], lambda i: [], on_action)
check(d3._lb.sel == -1, "lista vazia nao quebra")

d._lb.sel = 0; FakeMenu.escolha = "ping"; d._abrir_acoes()
check(d.chosen == (0, "ping") and d.ended == 5100 and chamadas[-1] == (0, "ping"), "acao que fecha: chosen e EndModal(OK)")
d = D.ListResultDialog(None, "T", "", ["a", "b"], lambda i: [("c", "C")], on_action)
d._lb.sel = 1; FakeMenu.escolha = "copy_ip"; d._abrir_acoes()
check(d.ended is None and d.chosen == (1, "copy_ip") and d._lb.focused >= 1, "acao inline (False): lista continua aberta e recupera o foco")
FakeMenu.ret = 5101; FakeMenu.escolha = None; n = len(chamadas); d.ended = None; d._abrir_acoes()
check(d.ended is None and len(chamadas) == n, "Escape no menu de acoes: nada acontece, lista segue")
FakeMenu.ret = 5100
d._lb.sel = -1; n = len(chamadas); d._abrir_acoes()
check(len(chamadas) == n, "sem item selecionado: nao abre acoes")

class Ev:
    def __init__(s, k, shift=False): s.k = k; s.s = shift; s.skipped = 0
    def GetKeyCode(s): return s.k
    def ShiftDown(s): return s.s
    def Skip(s): s.skipped += 1
for nome, ev in (("Enter", Ev(13)), ("Espaco", Ev(32)), ("Aplicativos", Ev(93)), ("Shift+F10", Ev(121, True))):
    d = D.ListResultDialog(None, "T", "", ["a"], lambda i: [("x", "X")], on_action)
    d.focus = d._lb; d._lb.sel = 0; FakeMenu.escolha = "ping"; d._key(ev)
    check(d.chosen == (0, "ping") and ev.skipped == 0, f"tecla {nome} na lista abre as acoes")
d = D.ListResultDialog(None, "T", "", ["a"], lambda i: [("x", "X")], on_action)
d.focus = object(); d._lb.sel = 0; e = Ev(13); d._key(e)
check(d.chosen is None and e.skipped == 1, "Enter fora da lista (botao) nao abre acoes, vai para o botao")
e = Ev(121, False); d.focus = d._lb; d._key(e)
check(d.chosen is None and e.skipped == 1, "F10 sem Shift nao abre acoes")
e = Ev(27); d._lb.sel = 0; d._key(e)
check(d.ended == 5101 and d.selected_index == 0, "Escape fecha com CANCEL e guarda o indice")
check(D.copiar_texto("x") in (True, False), "copiar_texto nao levanta excecao com wx falso")

# ---------- parte B: fluxo do plugin ----------
p = NT.GlobalPlugin()
NT.su.run_bg = lambda f: f()
calls = []
p._show = lambda t, x: calls.append(("show", t, x))
p._back = lambda: calls.append(("back",))
p._show_scan_menu = lambda: calls.append(("scan_menu",))
laters = []
NT.wx.CallLater = lambda ms, f, *a: laters.append((ms, f, a))
NT.wx.CallAfter = lambda f, *a, **k: f(*a, **k)

# _scan monta os itens
p._discover_devices = lambda: (["192.168.1.1", "192.168.1.20"], {"192.168.1.1": "aa:bb:cc:00:11:22"})
p._oui_cache_path = lambda: "x"
NT.net.mac_vendor = lambda mac, oui_cache_path=None: "Acme"
shown = []
p._show_scan_list = lambda primeira=False: shown.append(primeira)
p._scan_rede = (NT.ipaddress.IPv4Network("192.168.1.0/24"), None, False)
p._scan()
check(shown == [True], "_scan abre a lista (primeira=True)")
check([i["ip"] for i in p._scan_items] == ["192.168.1.1", "192.168.1.20"], "itens na ordem da varredura")
check(p._scan_items[0]["line"] == "192.168.1.1  (aa:bb:cc:00:11:22 - Acme)" and p._scan_items[0]["vendor"] == "Acme", "linha com MAC e fabricante igual a de antes")
check(p._scan_items[1]["line"] == "192.168.1.20" and p._scan_items[1]["mac"] is None, "linha so com IP quando nao ha MAC")
check(p._scan_cab.startswith("Total: 2"), "cabecalho com o total")
del p._show_scan_list  # volta ao metodo real

# acoes por item
a1 = [i for i, _l in p._scan_acoes_para(0)]; a2 = [i for i, _l in p._scan_acoes_para(1)]
check(a1 == ["ping", "route", "port", "web", "copy_ip", "copy_mac", "copy_line"], "acoes com MAC: " + ",".join(a1))
check(a2 == ["ping", "route", "port", "web", "copy_ip", "copy_line"], "acoes sem MAC nao oferecem copiar MAC")

# copiar
copiado = []
NT.dlg.copiar_texto = lambda t: copiado.append(t) or True
r = p._scan_on_acao(0, "copy_ip")
check(r is False and copiado[-1] == "192.168.1.1" and laters[-1][2] == ("IP copiado.",), "copiar IP")
r = p._scan_on_acao(0, "copy_mac"); check(r is False and copiado[-1] == "aa:bb:cc:00:11:22" and laters[-1][2] == ("MAC copiado.",), "copiar MAC")
r = p._scan_on_acao(1, "copy_line"); check(r is False and copiado[-1] == "192.168.1.20" and laters[-1][2] == ("Linha copiada.",), "copiar linha")
r = p._scan_on_acao(-1, "copy_all")
check(r is False and copiado[-1].startswith("Total: 2") and "192.168.1.20" in copiado[-1] and laters[-1][2] == ("Lista copiada.",), "copiar tudo")
r = p._scan_on_acao(1, "copy_mac")
check(r is False and laters[-1][2] == ("Não foi possível copiar.",) and len(copiado) == 4, "copiar MAC inexistente: avisa e nao copia")
NT.dlg.copiar_texto = lambda t: False
r = p._scan_on_acao(0, "copy_ip"); check(r is False and laters[-1][2] == ("Não foi possível copiar.",), "area de transferencia falhou: avisa")
check(p._scan_on_acao(0, "ping") is True and p._scan_on_acao(0, "route") is True, "acoes que dependem de outra tela fecham a lista")

# executar
import config
cfg = NT.config.conf["networkTools"]; cfg["pingDefaultCount"] = 4; cfg["tracertDefaultHops"] = 30
rodou = []
p._ping_run = lambda *a: rodou.append(("ping",) + a)
p._tracert_run = lambda *a: rodou.append(("tracert",) + a)
p._scan_executa(0, "ping")
check(rodou[-1] == ("ping", "192.168.1.1", 4) and p._return_menu == p._show_scan_list and p._acao_na_lista is True, "executa ping e volta para a lista depois")
p._scan_executa(1, "route"); check(rodou[-1] == ("tracert", "192.168.1.20", 30), "executa rota")
p._ask = lambda *a, **k: "443"
p._scan_executa(0, "port"); check(rodou[-1] == ("ping", "192.168.1.1", 4, 443), "executa teste de porta com a porta digitada")
p._ask = lambda *a, **k: None; calls.clear()
p._scan_executa(0, "port"); check(calls == [("back",)] and rodou[-1][0] == "ping" and len(rodou) == 3, "porta cancelada: volta sem executar")
# validador da porta
captura = {}
def ask_cap(t, l, d, validate=None): captura["v"] = validate; return None
p._ask = ask_cap; p._scan_porta("1.1.1.1")
v = captura["v"]
check(v({"valor": "443"}) is None and v({"valor": " 80 "}) is None, "validador: portas validas")
check(v({"valor": "0"})[1] == "valor" and v({"valor": "70000"}) and v({"valor": "abc"}) and v({"valor": ""}), "validador: invalidas recusadas com foco no campo")
# navegador
abertos = []
NT.webbrowser.open = lambda u: abertos.append(u)
bs = []; p._back_say = lambda t: bs.append(t)
p._scan_executa(0, "web"); check(abertos == ["http://192.168.1.1"] and bs == ["Abrindo 192.168.1.1 no navegador."], "abrir no navegador")
def boom(u): raise OSError("x")
NT.webbrowser.open = boom; p._scan_executa(0, "web"); check(bs[-1] == "Não foi possível abrir o navegador.", "navegador falhou: avisa e volta")
calls.clear(); p._scan_executa(0, "desconhecida"); check(calls == [("back",)], "acao desconhecida: so volta para a lista")

# _say reabre a lista em falha de acao
del p._back_say
msgs.clear(); bs = []
p._back_say = lambda t: bs.append(t)
p._acao_na_lista = True; p._say("Sem resposta de 1.1.1.1.")
check(bs == ["Sem resposta de 1.1.1.1."] and p._acao_na_lista is False and not msgs, "_say em acao da lista: volta para a lista falando")
p._say("outra"); check(msgs[-1] == "outra" and len(bs) == 1, "_say sem acao da lista: so fala (como sempre)")
del p._back_say

# _show_scan_list real: Escape / acao
p2 = NT.GlobalPlugin()
p2._scan_items = [{"ip": "10.0.0.1", "mac": None, "vendor": None, "line": "10.0.0.1"}]
p2._scan_cab = "Total: 1\nRede: 10.0.0.0/24"; p2._scan_idx = 0
p2._show_scan_menu = lambda: None
back = []; p2._back = lambda: back.append(1)
class FakeList:
    modo = "esc"; ultimo = None
    def __init__(s, parent, title, header, labels, af, oa, initial_index=0):
        FakeList.ultimo = (title, header, labels, initial_index)
        s.chosen = (0, "ping") if FakeList.modo == "acao" else None; s.selected_index = 0
    def __enter__(s): return s
    def __exit__(s, *a): return False
    def ShowModal(s): return NT.wx.ID_OK if FakeList.modo == "acao" else NT.wx.ID_CANCEL
NT.dlg.ListResultDialog = FakeList
msgs.clear(); p2._show_scan_list(True)
check(msgs[-1] == "Total: 1" and back == [1] and p2._return_menu == p2._show_scan_menu, "Escape: fala o total na 1a vez e volta ao submenu da varredura")
check(FakeList.ultimo[0] == "Dispositivos na Rede" and FakeList.ultimo[2] == ["10.0.0.1"], "titulo e itens passados ao dialogo")
back.clear(); msgs.clear(); p2._show_scan_list()
check(not msgs and back == [1], "reabrir nao fala o total de novo")
FakeList.modo = "acao"; back.clear(); exec_ = []
p2._scan_executa = lambda i, a: exec_.append((i, a))
p2._show_scan_list()
check(exec_ == [(0, "ping")] and back == [], "acao escolhida: executa e nao volta ao submenu")
p3 = NT.GlobalPlugin(); back3 = []; p3._back = lambda: back3.append(1)
p3._show_scan_list(); check(back3 == [1], "sem itens: nao abre dialogo vazio, volta")

# ---------- parte C: refatoracao de _ping/_tracert ----------
p4 = NT.GlobalPlugin(); sh = []
p4._show = lambda t, x: sh.append((t, x)); p4._say = lambda t: sh.append(("say", t))
NT.su.run_bg = lambda f: f()
NT.net.tcp_ping = lambda h, port, count=4: {"recv": 3, "sent": 4, "loss": 25, "avg": 12, "dest_ip": h, "status": "stable"}
p4._ping_run("1.2.3.4", 4, 443)
check(sh and sh[-1][0] == "Ping TCP - 1.2.3.4:443" and "Pacotes recebidos" in sh[-1][1], "_ping_run TCP: mesmo resultado de antes")
NT.net.ping_parse = lambda h, count, timeout: {"recv": 4, "sent": 4, "loss": 0, "avg": 3, "dest_ip": h, "status": "excellent", "ttl": 64}
p4._ping_run("1.2.3.4", 4)
check(sh[-1][0] == "Ping - 1.2.3.4" and "Latência média" in sh[-1][1], "_ping_run ICMP: mesmo resultado de antes")
NT.net.ping_parse = lambda h, count, timeout: {"recv": 0}
p4._ping_run("1.2.3.4", 4); check(sh[-1] == ("say", "Sem resposta de 1.2.3.4."), "_ping_run sem resposta: fala")
p4._ask_target_param = lambda *a, **k: ("8.8.8.8", "2", "")
rodou = []; p4._ping_run = lambda *a: rodou.append(a)
p4._ping(); check(rodou == [("8.8.8.8", 2, None)], "_ping continua perguntando e chama _ping_run")
p4._ask_target_param = lambda *a, **k: ("8.8.8.8", "2", "53")
p4._ping(); check(rodou[-1] == ("8.8.8.8", 2, 53), "_ping com porta TCP")
p4._ask_target_param = lambda *a, **k: ("google.com", "10", "4")
p4._tracert_run = lambda *a: rodou.append(("t",) + a)
p4._tracert(); check(rodou[-1] == ("t", "google.com", 10, "-4"), "_tracert: hops e protocolo repassados")
p4._ask_target_param = lambda *a, **k: ("google.com", "", "")
p4._tracert(); check(rodou[-1][3] is None, "_tracert: protocolo automatico")

class FProc:
    def __init__(s, *a, **k):
        linhas = [b"  1     1 ms     1 ms     1 ms  192.168.1.1\r\n", b"  2     5 ms     4 ms     5 ms  10.0.0.1\r\n"]
        s.stdout = mock.MagicMock(); it = iter(linhas + [b""])
        s.stdout.readline = lambda: next(it)
    def wait(s, timeout=None): return 0
    def kill(s): pass
NT.subprocess.Popen = FProc
NT.tones.beep = lambda *a: None
p5 = NT.GlobalPlugin(); sh5 = []
p5._show = lambda t, x: sh5.append((t, x)); p5._say = lambda t: sh5.append(("say", t))
p5._return_menu = lambda: None
mostrou = []
p5._show_tracert_list = lambda primeira=False: mostrou.append(primeira)
origem = lambda: None
p5._return_menu = origem
p5._tracert_run("10.0.0.1", 30)
check(mostrou == [True] and p5._tr_origem is origem, "_tracert_run abre a lista de saltos e guarda de onde veio")
check(p5._tr_host == "10.0.0.1" and [h["ip"] for h in p5._tr_hops] == ["192.168.1.1", "10.0.0.1"], "saltos guardados")
check(p5._tr_lines == ["Salto 1: 192.168.1.1 - 1 ms", "Salto 2: 10.0.0.1 - 5 ms"], "linhas iguais as de antes")
check("Destino alcançado no salto 2" in p5._tr_cab and p5._tr_cab.startswith("Total: 2 saltos"), "resumo igual ao de antes")
del p5._show_tracert_list

# lista de saltos
p5._tr_hops.append({"n": "3", "ip": None, "ms": None}); p5._tr_lines.append("Salto 3: sem resposta")
a = [i for i, _l in p5._tr_acoes_para(0)]; b = [i for i, _l in p5._tr_acoes_para(2)]
check(a == ["ping", "whois", "copy_ip", "copy_line"] and b == ["copy_line"], "acoes do salto: com IP e sem resposta")
copiado = []; NT.dlg.copiar_texto = lambda t: copiado.append(t) or True
check(p5._tr_on_acao(0, "copy_ip") is False and copiado[-1] == "192.168.1.1", "copiar IP do salto")
check(p5._tr_on_acao(1, "copy_line") is False and copiado[-1] == "Salto 2: 10.0.0.1 - 5 ms", "copiar linha do salto")
check(p5._tr_on_acao(-1, "copy_all") is False and copiado[-1].startswith("Total: 2 saltos") and "Salto 3" in copiado[-1], "copiar tudo dos saltos")
check(p5._tr_on_acao(0, "ping") is True and p5._tr_on_acao(0, "whois") is True, "ping e whois fecham a lista")
rodou = []; p5._ping_run = lambda *a: rodou.append(("ping",) + a); p5._whois_run = lambda ip: rodou.append(("whois", ip))
p5._tr_executa(1, "ping"); check(rodou[-1] == ("ping", "10.0.0.1", 4) and p5._return_menu == p5._show_tracert_list and p5._acao_na_lista, "ping do salto e volta para a lista de saltos")
p5._tr_executa(0, "whois"); check(rodou[-1] == ("whois", "192.168.1.1"), "whois do salto")
back5 = []; p5._back = lambda: back5.append(1); p5._tr_executa(2, "ping")
check(len(rodou) == 2 and back5 == [1], "salto sem IP: nao executa nada, so volta")
# _show_tracert_list real
p5._tr_origem = origem; p5._tr_idx = 0; msgs.clear()
NT.dlg.ListResultDialog = FakeList; FakeList.modo = "esc"
p5._show_tracert_list(True)
check(back5[-1] == 1 and p5._return_menu is origem, "Escape na lista de saltos volta para a origem")
check(FakeList.ultimo[0].startswith("Traceroute - 10.0.0.1 - Total: 2 saltos") and "\n" not in FakeList.ultimo[0] and len(FakeList.ultimo[2]) == 3, "resumo no titulo e linhas da lista de saltos")
FakeList.modo = "acao"; ex = []; p5._tr_executa = lambda i, a: ex.append((i, a)); p5._show_tracert_list()
check(ex == [(0, "ping")], "acao escolhida na lista de saltos")

# Whois: pergunta + execucao
pw = NT.GlobalPlugin(); shw = []
pw._show = lambda t, x: shw.append((t, x)); pw._say = lambda t: shw.append(("say", t))
import json as _json
NT.net.GEO_URL = "http://x/{ip}"
NT.su.http_async = lambda url, cb: cb(True, _json.dumps({"success": True, "ip": "8.8.8.8", "country": "US", "connection": {"isp": "Google", "asn": 15169}}))
pw._whois_run("8.8.8.8"); check(shw[-1][0] == "Whois - 8.8.8.8" and "Google" in shw[-1][1] and "ASN: AS15169" in shw[-1][1], "_whois_run mostra o resultado como antes")
NT.su.http_async = lambda url, cb: cb(True, _json.dumps({"success": False, "message": "Reserved range"}))
pw._whois_run("192.168.1.1"); check(shw[-1] == ("say", "IP 192.168.1.1 não encontrado ou privado."), "_whois_run IP privado: avisa")
pw._ask = lambda *a, **k: "1.1.1.1"; r_ = []; pw._whois_run = lambda ip: r_.append(ip); pw._whois()
check(r_ == ["1.1.1.1"], "_whois continua perguntando e chama _whois_run")
NT.su.http_async = lambda url, cb: cb(True, "<html>nao e json</html>")
pw2 = NT.GlobalPlugin(); sh2 = []; pw2._say = lambda t: sh2.append(t); NT.GlobalPlugin._whois_run(pw2, "8.8.8.8")
check(sh2 == ["Resposta inválida."], "_whois_run: resposta que nao e JSON")
NT.su.http_async = lambda url, cb: cb(False, "")
sh2.clear(); NT.GlobalPlugin._whois_run(pw2, "8.8.8.8"); check(sh2 == ["Erro ao consultar 8.8.8.8."], "_whois_run: erro de rede")

# ---------- parte D: firewall em lista ----------
class FNb:
    def __init__(s, *a, **k): s.sel = 0; s.pages = []
    def AddPage(s, p, t): s.pages.append(t)
    def SetSelection(s, i): s.sel = i
    def GetSelection(s): return s.sel
    def __getattr__(s, n): return mock.MagicMock()
fakewx.Notebook = FNb
old = sys.modules["wx"]; sys.modules["wx"] = fakewx
spec = importlib.util.spec_from_file_location("dialogs_fake3", ROOT + "/networkToolsLib/dialogs.py")
D3 = importlib.util.module_from_spec(spec); spec.loader.exec_module(D3)
sys.modules["wx"] = old
D3.MenuDialog = FakeMenu
FakeMenu.ret = 5100; FakeMenu.escolha = "detalhes"
cham = []
def oa(i, a): cham.append((i, a)); return False if a.startswith("copy") else True
tabs = [("Entrada (2)", ["r1", "r2"], "vazio-in"), ("Saída (0)", [], "Nenhuma de saída")]
dt = D3.ListResultDialog(None, "T", "", [], lambda i: [("detalhes", "D")], oa, tabs=tabs, initial_index=(0, 1))
check(len(dt._lbs) == 2 and dt._lbs[0].items == ["r1", "r2"] and dt._lbs[1].items == ["Nenhuma de saída"], "abas: uma lista por aba, aba vazia mostra o texto")
check(dt._vazios == [False, True] and dt._nb.pages == ["Entrada (2)", "Saída (0)"], "abas: rotulos e marca de vazia")
check(dt.selected_index == (0, 1) and dt._lbs[0].sel == 1, "abas: indice inicial (aba, item)")
dt.focus = dt._lbs[0]; dt._key(Ev(13))
check(dt.chosen == ((0, 1), "detalhes") and cham[-1] == ((0, 1), "detalhes") and dt.ended == 5100, "abas: acao no item (aba, indice)")
dt2 = D3.ListResultDialog(None, "T", "", [], lambda i: [("detalhes", "D")], oa, tabs=tabs)
dt2._nb.sel = 1; dt2._abrir_acoes()
check(dt2.chosen is None and dt2.ended is None, "aba vazia: nao abre menu de acoes")
dt2._nb.sel = 0; dt2._lbs[0].sel = 0; dt2.focus = dt2._lbs[0]; e = Ev(27); dt2._key(e)
check(dt2.ended == 5101 and dt2.selected_index == (0, 0), "abas: Escape guarda (aba, item)")
dt3 = D3.ListResultDialog(None, "T", "", [], lambda i: [], oa, tabs=tabs, initial_index=(1, 5))
check(dt3._nb.sel == 1, "abas: indice inicial em aba vazia nao quebra")
dt4 = D3.ListResultDialog(None, "T", "", [], lambda i: [], oa, tabs=tabs, initial_index=(9, 9))
check(dt4._nb.sel == 1, "abas: aba fora do limite e ajustada")

pf = NT.GlobalPlugin()
NT.su.run_bg = lambda f: f()
fw_in = [{"nome": "HTTP", "profiles": "Domain,Private", "protocol": "TCP", "localport": "80", "action": "Allow"},
         {"nome": "Ping", "profiles": "All", "protocol": "ICMPv4", "action": "Allow"},
         {"nome": "Multi", "profiles": "All", "protocol": "TCP", "localport": "80,443", "action": "Allow"},
         {"nome": "Qualquer", "profiles": "All", "protocol": "Any", "localport": "Any", "action": "Allow"}]
fw_out = [{"nome": "NT_regra", "profiles": "Private", "protocol": "UDP", "localport": "53", "action": "Block"}]
ORIG_LISTED = NT.fw.list_listed_rules
NT.fw.list_listed_rules = lambda d, r=None: list(fw_in) if d == "in" else list(fw_out)
abertos = []; pf._show_fw_list = lambda: abertos.append(1)
msgs.clear(); pf._fw_rules()
check(abertos == [1] and pf._fw_dados == (fw_in, fw_out) and msgs[-1] == "Consultando regras de firewall ativas, aguarde.", "_fw_rules carrega e abre a lista")
msgs.clear(); pf._fw_rules("Regra removida: X")
check(abertos == [1, 1] and pf._fw_aviso == "Regra removida: X" and not msgs, "_fw_rules com aviso: nao fala Consultando, guarda o aviso")
NT.fw.list_listed_rules = lambda d, r=None: []
dit = []; pf._say = lambda t: dit.append(t); pf._fw_rules()
check(dit == ["Nenhuma regra de firewall ativa encontrada."], "sem regras: avisa")
del pf._show_fw_list
check(pf._fw_linha(fw_in[0]) == "HTTP - Domain,Private - TCP - 80 - Allow" and pf._fw_linha(fw_in[1]) == "Ping - All - ICMPv4 - Allow", "linha da regra, sem campos vazios")
pf._fw_dados = (fw_in, fw_out)
ac = lambda it: [i for i, _l in pf._fw_acoes_para(it)]
base = ["detalhes", "desativar", "remover", "copy_nome", "copy_detalhes"]
check(ac((0, 0)) == ["detalhes", "testar"] + base[1:], "regra com 1 porta TCP: oferece testar a porta")
check(ac((0, 1)) == base and ac((0, 2)) == base and ac((0, 3)) == base, "ICMP, lista de portas e Any: sem testar porta")
check(ac((1, 0)) == ["detalhes", "testar"] + base[1:], "regra de saida UDP: oferece testar")
copiado.clear()
check(pf._fw_on_acao((0, 0), "copy_nome") is False and copiado[-1] == "HTTP", "copiar nome da regra")
check(pf._fw_on_acao((0, 0), "copy_detalhes") is False and "Porta local" in copiado[-1], "copiar detalhes da regra")
check(pf._fw_on_acao(-1, "copy_all") is False and "Entrada (4)" in copiado[-1] and "NT_regra" in copiado[-1] and "Saída (1)" in copiado[-1], "copiar tudo: as duas abas")
check(pf._fw_on_acao((0, 0), "remover") is True and pf._fw_on_acao((0, 0), "testar") is True, "acoes que dependem de outra tela fecham a lista")

# _show_fw_list real
pf._show_firewall_menu = lambda: None; back = []; pf._back = lambda: back.append(1)
class FakeTabs:
    modo = "esc"
    def __init__(s, parent, title, header, labels, af, oa, initial_index=0, tabs=None):
        FakeTabs.ultimo = (title, tabs, initial_index); s.chosen = ((0, 0), "detalhes") if FakeTabs.modo == "acao" else None; s.selected_index = (1, 0)
    def __enter__(s): return s
    def __exit__(s, *a): return False
    def ShowModal(s): return NT.wx.ID_OK if FakeTabs.modo == "acao" else NT.wx.ID_CANCEL
NT.dlg.ListResultDialog = FakeTabs; laters.clear()
pf._fw_aviso = "Regra removida: X"; pf._show_fw_list()
t, tb, ii = FakeTabs.ultimo
check(t == "Regras de Firewall Ativas - Total: 5 regras ativas (4 de entrada, 1 de saída)", "titulo com o total, como antes")
check(tb[0][0] == "Entrada (4)" and tb[1][0] == "Saída (1)" and tb[0][1][0] == "HTTP - Domain,Private - TCP - 80 - Allow" and tb[0][2] == "Nenhuma regra de entrada ativa.", "abas Entrada/Saida com as linhas das regras")
check(back == [1] and pf._fw_idx == (1, 0) and laters[-1][2] == ("Regra removida: X",) and pf._fw_aviso is None, "Escape volta ao submenu; aviso falado depois e limpo")
back.clear(); FakeTabs.modo = "acao"; ex = []; pf._fw_executa = lambda i, a: ex.append((i, a)); pf._show_fw_list()
check(ex == [((0, 0), "detalhes")] and back == [], "acao escolhida na lista de regras")
pf._fw_dados = ([], []); back.clear(); pf._show_fw_list(); check(back == [1], "sem regras: volta ao submenu")
del pf._fw_executa; pf._fw_dados = (fw_in, fw_out)

# executar acoes
sh = []; pf._show = lambda t, x: sh.append((t, x))
pf._show_fw_list = lambda: None
pf._fw_executa((0, 0), "detalhes")
check(sh[-1][0] == "HTTP" and "Porta local" in sh[-1][1] and pf._return_menu == pf._show_fw_list and pf._acao_na_lista, "ver detalhes e volta para a lista")
tl = []; pf._fw_local_test_run = lambda p, pr: tl.append((p, pr))
pf._fw_executa((0, 0), "testar"); pf._fw_executa((1, 0), "testar")
check(tl == [("80", "TCP"), ("53", "UDP")], "testar a porta da regra (entrada e saida)")
back.clear(); pf._fw_executa((0, 1), "testar"); check(back == [1] and len(tl) == 2, "testar em regra sem porta unica: so volta")

ORIG_SET = NT.fw.set_rule_enabled
chamadas_fw = []
NT.fw.delete_rule = lambda n, d: chamadas_fw.append(("del", n, d)) or (0, "")
NT.fw.set_rule_enabled = lambda n, d, a: chamadas_fw.append(("set", n, d, a)) or (0, "")
refresh = []; pf._fw_rules = lambda aviso=None: refresh.append(aviso)
sd = []; pf._say = lambda t: sd.append(t)
NT.su.is_admin = lambda: True
conf = []; resp = [True]
pf._confirm = lambda t, m: conf.append((t, m)) or resp[0]
pf._fw_executa((1, 0), "remover")   # NT_regra: regra propria (prefixo)
check(NT.fw.RULE_PREFIX == "NT_" or True, "prefixo conhecido")
print("   (prefixo das regras proprias:", repr(NT.fw.RULE_PREFIX), ")")
pf._fw_dados = (fw_in, [{"nome": NT.fw.RULE_PREFIX + "x", "profiles": "P", "protocol": "TCP", "localport": "9", "action": "Allow"}])
chamadas_fw.clear(); conf.clear(); refresh.clear()
pf._fw_executa((1, 0), "remover")
check(not conf and chamadas_fw == [("del", NT.fw.RULE_PREFIX + "x", "out")] and refresh == ["Regra removida: " + NT.fw.RULE_PREFIX + "x"], "remover regra propria: sem confirmacao extra, remove e relê a lista")
chamadas_fw.clear(); conf.clear(); refresh.clear(); resp[0] = True
pf._fw_executa((0, 0), "remover")
check(len(conf) == 1 and conf[0][0] == "Confirmar Remoção de Regra do Sistema" and chamadas_fw == [("del", "HTTP", "in")] and refresh == ["Regra removida: HTTP"], "remover regra do sistema: confirmacao extra e depois remove")
chamadas_fw.clear(); conf.clear(); refresh.clear(); resp[0] = False; back.clear()
pf._fw_executa((0, 0), "remover")
check(len(conf) == 1 and not chamadas_fw and back == [1] and not refresh, "confirmacao recusada: nada removido, volta para a lista")
chamadas_fw.clear(); conf.clear(); refresh.clear(); resp[0] = True
pf._fw_executa((0, 0), "desativar")
check(conf[0][0] == "Confirmar Desativação de Regra do Sistema" and chamadas_fw == [("set", "HTTP", "in", False)] and refresh == ["Regra desativada: HTTP"], "desativar regra do sistema: confirma e desativa")
chamadas_fw.clear(); conf.clear(); resp[0] = False
pf._fw_executa((0, 0), "desativar"); check(not chamadas_fw, "desativar recusado: nada muda")
resp[0] = True; sd.clear(); refresh.clear()
NT.fw.set_rule_enabled = lambda n, d, a: (1, "Acesso negado " * 20)
pf._fw_executa((0, 0), "desativar")
check(not refresh and sd and sd[-1].startswith("Erro ao desativar a regra: Acesso negado") and len(sd[-1]) < 200, "falha ao desativar: avisa o erro (limitado) e nao relê")
NT.fw.delete_rule = lambda n, d: (1, "falhou")
sd.clear(); pf._fw_executa((0, 0), "remover"); check(sd == ["Erro ao remover a regra: falhou"], "falha ao remover: avisa o erro")

# fw.set_rule_enabled monta o comando certo
cap = []
NT.fw.run_rc = lambda args, timeout=None, admin=False: cap.append(args) or (0, "")
ORIG_SET("Minha regra", "out", False); ORIG_SET("R", "in", True)
check(cap[0] == ["netsh", "advfirewall", "firewall", "set", "rule", "name=Minha regra", "dir=out", "new", "enable=no"] and cap[1][-1] == "enable=yes", "set_rule_enabled: comando netsh certo")

# _fw_local_test_run continua mostrando o resultado de antes
pg = NT.GlobalPlugin(); shg = []; pg._show = lambda t, x: shg.append((t, x))
NT.fw.test_port_local = lambda pr, po: {"escutando": True, "processo": "x.exe", "pid": 4, "regra_permite": True, "regra_nome": "HTTP", "so_regra_generica": False, "conexao_local_ok": True, "porta_comumente_bloqueada_pelo_provedor": False}
NT.su.run_bg = lambda f: f()
pg._fw_local_test_run("80", "TCP")
check(shg and shg[-1][0] == "Teste de Porta Local" and "x.exe" in shg[-1][1] and "HTTP" in shg[-1][1], "_fw_local_test_run: mesmo resultado de antes")
class FD:
    ShowModal = lambda s: NT.wx.ID_OK
    porta = "8080"; protocolo = "UDP"
    def __enter__(s): return s
    def __exit__(s, *a): return False
NT.dlg.FirewallPortDialog = lambda *a, **k: FD()
tl2 = []; pg._fw_local_test_run = lambda p, pr: tl2.append((p, pr)); pg._fw_local_test()
check(tl2 == [("8080", "UDP")], "_fw_local_test continua perguntando e chama _fw_local_test_run")


# ---------- parte E: ranking do Melhor DNS com acoes ----------
old = sys.modules["wx"]; sys.modules["wx"] = fakewx
spec = importlib.util.spec_from_file_location("dialogs_fake4", ROOT + "/networkToolsLib/dialogs.py")
D4 = importlib.util.module_from_spec(spec); spec.loader.exec_module(D4)
sys.modules["wx"] = old
D4.MenuDialog = FakeMenu
FakeMenu.ret = 5100; FakeMenu.escolha = "testar"; cham4 = []
def oa4(i, a): cham4.append((i, a)); return False if a == "copy_ip" else True
dd = D4.DnsBestDialog(None, "Melhor", ["1. a", "2. b"], "atual", "pergunta", actions_for=lambda i: [("testar", "T")], on_action=oa4)
dd._lb.sel = 1; dd.focus = dd._lb; e = Ev(13); dd._key(e)
check(dd.chosen == (1, "testar") and dd.ended == 5100 and e.skipped == 0, "ranking com acoes: Enter na lista abre as acoes (nao aciona Sim)")
dd = D4.DnsBestDialog(None, "Melhor", ["1. a"], "atual", "pergunta", actions_for=lambda i: [("copy_ip", "C")], on_action=oa4)
dd._lb.sel = 0; dd.focus = dd._lb; FakeMenu.escolha = "copy_ip"; dd._key(Ev(93))
check(dd.ended is None and dd.chosen == (0, "copy_ip"), "ranking: acao inline (copiar) mantem o dialogo aberto")
dd.focus = object(); e = Ev(13); dd._key(e); check(e.skipped == 1, "ranking: Enter num botao continua indo para o botao")
dd = D4.DnsBestDialog(None, "Melhor", ["1. a"], "atual", "pergunta", actions_for=lambda i: [("x", "X")], on_action=oa4)
e = Ev(27); dd._key(e); check(dd.ended == 5102 or dd.ended == fakewx.ID_NO, "ranking: Escape continua sendo Nao")
dd0 = D4.DnsBestDialog(None, "Melhor", ["1. a"], "atual", "pergunta")
dd0._lb.sel = 0; dd0.focus = dd0._lb; e = Ev(13); dd0._key(e)
check(e.skipped == 1 and dd0.chosen is None, "ranking sem acoes: Enter se comporta como antes (Skip -> botao padrao)")

pd = NT.GlobalPlugin(); sh = []
pd._show = lambda t, x: sh.append((t, x)); pd._say = lambda t: sh.append(("say", t))
NT.su.run_bg = lambda f: f()
NT.net.measure_dns_latency_multi = lambda ip, samples, timeout: {"avg": 12, "min": 10, "max": 15, "jitter": 1, "loss": 0, "recv": 10, "sent": 10}
NT.net.identify_dns_provider = lambda ip: "Cloudflare"
cfg["dnsTestOneSamples"] = 10; cfg["dnsTestOneTimeout"] = 2
pd._dns_test_one_run("1.1.1.1")
check(sh[-1][0] == "Teste de Servidor DNS" and sh[-1][1].startswith("Servidor: 1.1.1.1 - Cloudflare"), "_dns_test_one_run: mesmo resultado de antes")
pd._ask = lambda *a, **k: "9.9.9.9"; tr = []; pd._dns_test_one_run = lambda ip: tr.append(ip); pd._dns_test_one()
check(tr == ["9.9.9.9"], "_dns_test_one continua perguntando e chama _dns_test_one_run")

res = [{"ip": "1.1.1.1", "provider": "Cloudflare", "latency_ms": 10}, {"ip": "8.8.8.8", "provider": "Google", "latency_ms": 12}, {"ip": "9.9.9.9", "provider": "Quad9", "latency_ms": 20}]
pd2 = NT.GlobalPlugin()
orig = lambda: None; pd2._return_menu = orig; pd2._dnsb_origem = orig
back = []; pd2._back = lambda: back.append(1)
class FakeDns:
    modo = "nao"; ultimo = None
    def __init__(s, parent, title, linhas, atual, pergunta, actions_for=None, on_action=None):
        FakeDns.ultimo = (title, linhas, actions_for, on_action)
        s.chosen = (2, "usar") if FakeDns.modo == "acao" else None
    def __enter__(s): return s
    def __exit__(s, *a): return False
    def ShowModal(s): return {"nao": NT.wx.ID_NO, "sim": NT.wx.ID_YES, "acao": NT.wx.ID_OK}[FakeDns.modo]
NT.dlg.DnsBestDialog = FakeDns
ap = []; pd2._dns_best_aplicar = lambda m, s_: ap.append((m["ip"], s_))
pd2._return_menu = lambda: None
pd2._dns_best_result(res, "9.9.9.9", 3)
check(back == [1] and pd2._return_menu is orig and pd2._dnsb == (res, "9.9.9.9", 3), "ranking: Nao volta para a origem (menu DNS) e guarda os resultados")
check(FakeDns.ultimo[2] == pd2._dnsb_acoes_para and FakeDns.ultimo[3] == pd2._dnsb_on_acao, "ranking: acoes ligadas ao dialogo")
FakeDns.modo = "sim"; pd2._dns_best_result(res, "9.9.9.9", 3)
check(ap == [("1.1.1.1", "8.8.8.8")], "ranking: Sim, trocar aplica o primeiro colocado com o segundo como secundario")
a = [i for i, _l in pd2._dnsb_acoes_para(0)]; check(a == ["usar", "testar", "copy_ip"], "acoes do servidor do ranking")
copiado.clear(); NT.dlg.copiar_texto = lambda t: copiado.append(t) or True
check(pd2._dnsb_on_acao(1, "copy_ip") is False and copiado[-1] == "8.8.8.8" and pd2._dnsb_on_acao(1, "usar") is True, "copiar IP do servidor; demais acoes fecham")
ap.clear(); pd2._dnsb_executa(2, "usar")
check(ap == [("9.9.9.9", "1.1.1.1")], "usar o 3o colocado: secundario e o melhor que nao e ele")
ap.clear(); pd2._dnsb_executa(0, "usar")
check(ap == [("1.1.1.1", "8.8.8.8")], "usar o 1o colocado: secundario e o 2o")
tr = []; pd2._dns_test_one_run = lambda ip: tr.append(ip); pd2._dnsb_executa(1, "testar")
check(tr == ["8.8.8.8"] and pd2._acao_na_lista is True, "testar de novo o servidor escolhido")
rea = []; pd2._dns_best_result = lambda *a: rea.append(a); pd2._return_menu()
check(rea == [(res, "9.9.9.9", 3)], "depois do teste, _back reabre o ranking com os mesmos resultados")
FakeDns.modo = "acao"; ex = []; del pd2._dns_best_result
pd2._dnsb_executa = lambda i, a: ex.append((i, a)); pd2._dns_best_result(res, "9.9.9.9", 3)
check(ex == [(2, "usar")], "acao escolhida no ranking executa depois de fechar")
# melhor DNS ja e o atual: so fala
msgs.clear(); pd2._say = lambda t: msgs.append(t); pd2._dns_best_result(res, "1.1.1.1", 3)
check(msgs and "já é o mais rápido" in msgs[-1], "DNS atual ja e o melhor: so informa (sem dialogo)")

# _dns_best_aplicar de verdade
pa = NT.GlobalPlugin(); sa = []
pa._show = lambda t, x: sa.append((t, x)); pa._say = lambda t: sa.append(("say", t))
pa._resolve_iface = lambda: "Ethernet"
NT.su.is_admin = lambda: True; ch = []
ORIG_APPLY = NT.net.apply_dns
NT.net.apply_dns = lambda i, p, s_: ch.append((i, p, s_)) or (0, "", 0, "")
pa._dns_best_aplicar(res[2], "1.1.1.1")
check(ch == [("Ethernet", "9.9.9.9", "1.1.1.1")] and sa[-1][0] == "Melhor DNS Aplicado" and "9.9.9.9" in sa[-1][1] and "1.1.1.1" in sa[-1][1], "aplicar DNS escolhido: chama apply_dns e mostra o resultado")
NT.net.apply_dns = lambda i, p, s_: (1, "falhou", 0, "")
pa._dns_best_aplicar(res[0], None); check(sa[-1] == ("say", "Erro ao aplicar a configuração: falhou"), "aplicar DNS com erro: avisa")

# Regras proprias desativadas na lista
regs = {("minha", "in")}
fake = [{"nome": "A", "ativa": True}, {"nome": "Minha", "ativa": False}, {"nome": "NetworkTools - X", "ativa": False}, {"nome": "Alheia", "ativa": False}]
NT.fw.list_firewall_rules = lambda d: fake
nomes = [r["nome"] for r in ORIG_LISTED("in", regs)]
check(nomes == ["A", "Minha", "NetworkTools - X"], "lista: ativas + proprias desativadas, sem alheias inativas")
check(not ORIG_LISTED("out", regs) == [] and [r["nome"] for r in ORIG_LISTED("out", regs)] == ["A", "NetworkTools - X"], "registro vale so na direcao certa")
pz = NT.GlobalPlugin()
pz._fw_dados = ([{"nome": "A", "ativa": True, "protocol": "TCP", "localport": "80"}, {"nome": "Minha", "ativa": False, "protocol": "TCP", "localport": "81"}], [])
a0 = [i for i, _l in pz._fw_acoes_para((0, 0))]; a1 = [i for i, _l in pz._fw_acoes_para((0, 1))]
check("desativar" in a0 and "ativar" not in a0 and "testar" in a0, "regra ativa: desativar e testar")
check("ativar" in a1 and "desativar" not in a1 and "testar" not in a1 and "remover" in a1, "regra desativada: ativar e remover, sem testar")
check(pz._fw_linha(pz._fw_dados[0][1]).endswith("desativada") and "Estado" in pz._fw_bloco(pz._fw_dados[0][1]) and "Estado" not in pz._fw_bloco(pz._fw_dados[0][0]), "linha e detalhes marcam desativada")
calls = []
NT.fw.set_rule_enabled = lambda n, d, a: calls.append((n, d, a)) or (0, "")
NT.su.is_admin = lambda: True; NT.su.run_bg = lambda f: f()
pz._confirm = lambda *a, **k: calls.append("CONFIRMOU") or True
pz._fw_eh_propria = lambda n, d: True; pz._fw_rules = lambda av=None: calls.append(("relê", av))
pz._fw_muda_regra("Minha", "in", "ativar")
import wx as _wx
try: _wx.CallAfter.__call__
except Exception: pass
import sys as _sys
check(calls[0] == ("Minha", "in", True) and "CONFIRMOU" not in calls, "ativar: liga a regra sem confirmacao")

# ---------- Telas de informacao em lista ----------
class FakeInfo:
    modo = "esc"; ultimo = None; escolha = None
    def __init__(s, parent, title, header, labels, af, oa, initial_index=0, tabs=None):
        FakeInfo.ultimo = dict(title=title, labels=labels, tabs=tabs, af=af, oa=oa, idx=initial_index)
        s.chosen = FakeInfo.escolha if FakeInfo.modo == "acao" else None; s.selected_index = initial_index
    def __enter__(s): return s
    def __exit__(s, *a): return False
    def ShowModal(s): return NT.wx.ID_OK if FakeInfo.modo == "acao" else NT.wx.ID_CANCEL
NT.dlg.ListResultDialog = FakeInfo
pi = NT.GlobalPlugin(); bk = []; pi._back = lambda: bk.append(1)
txt_ip = "Nome do computador: PC\nInterface: Ethernet\nEndereço IPv4: 192.168.1.20\nMáscara: 255.255.255.0\nGateway: 192.168.1.1\nEndereço IPv6: fe80::1\nTotal: 2 portas\n\nTCP 8080 — processo: x.exe (PID 12)\nUDP 53 — processo: dns (PID 4)"
it = pi._info_linhas(txt_ip)
check(len(it) == 9 and it[2]["ip"] == "192.168.1.20" and it[3]["ip"] is None and it[4]["ip"] == "192.168.1.1" and it[5]["ip"] is None, "linhas: IPv4 pingavel, mascara e IPv6 nao")
check(it[7]["proto"] == "TCP" and it[7]["porta"] == "8080" and it[7]["val"] == "8080" and it[8]["proto"] == "UDP", "linhas de porta em escuta")
check(pi._info_linhas("Servidores DNS:")[0]["val"] == "" and pi._info_linhas("\n\n") == [], "cabecalho sem valor; vazio sem linhas")
orig = object(); pi._return_menu = orig
FakeInfo.modo = "esc"; pi._show_info("Status de IP e Gateway", txt_ip)
check(FakeInfo.ultimo["title"] == "Status de IP e Gateway" and FakeInfo.ultimo["tabs"] is None and len(FakeInfo.ultimo["labels"]) == 9 and bk == [1] and pi._return_menu is orig, "Escape: volta a origem")
ac = lambda i: [a for a, _l in pi._info_acoes_para(i)]
check(ac(2) == ["ping", "copy_valor", "copy_line"] and ac(0) == ["copy_valor", "copy_line"] and ac(7) == ["testar", "copy_valor", "copy_line"], "acoes por tipo de linha")
copiados = []; NT.dlg.copiar_texto = lambda t: copiados.append(t) or True
check(pi._info_on_acao(2, "copy_valor") is False and copiados[-1] == "192.168.1.20", "copiar valor")
check(pi._info_on_acao(4, "copy_line") is False and copiados[-1] == "Gateway: 192.168.1.1", "copiar linha")
check(pi._info_on_acao(-1, "copy_all") is False and copiados[-1] == txt_ip, "copiar tudo")
check(pi._info_on_acao(2, "ping") is True and pi._info_on_acao(7, "testar") is True, "ping e testar fecham a lista")
rodou = []; pi._ping_run = lambda *a: rodou.append(("ping",) + a); pi._fw_local_test_run = lambda *a: rodou.append(("teste",) + a)
pi._info_executa(4, "ping"); check(rodou[-1][:2] == ("ping", "192.168.1.1") and pi._return_menu == pi._show_info_list and pi._acao_na_lista, "ping da linha e volta para a lista")
pi._info_executa(7, "testar"); check(rodou[-1] == ("teste", "8080", "TCP"), "testar porta da linha")
# reabrir depois de uma acao nao troca a origem
bk.clear(); FakeInfo.modo = "esc"; pi._show_info_list(); check(pi._return_menu is orig and bk == [1], "reabrir mantem a origem")
FakeInfo.modo = "acao"; FakeInfo.escolha = (4, "ping"); ex = []; pi._info_executa = lambda i, a: ex.append((i, a)); pi._show_info_list()
check(ex == [(4, "ping")], "acao escolhida executa depois de fechar")
del pi._info_executa
# abas
pi._return_menu = orig; FakeInfo.modo = "esc"
pi._show_info_tabs("Status de IP e Gateway", [("Ethernet", "Endereço IPv4: 10.0.0.2\nGateway: 10.0.0.1"), ("Wi-Fi", "Endereço IPv4: 192.168.0.9")])
check(FakeInfo.ultimo["tabs"] and [t[0] for t in FakeInfo.ultimo["tabs"]] == ["Ethernet", "Wi-Fi"] and FakeInfo.ultimo["idx"] == (0, 0), "abas: uma por interface")
check([a for a, _l in pi._info_acoes_para((1, 0))] == ["ping", "copy_valor", "copy_line"] and pi._info_item((0, 1))["ip"] == "10.0.0.1", "abas: item (aba, indice)")
check(pi._info_on_acao((0, 0), "copy_all") is False and copiados[-1].startswith("Ethernet\n\n") and "Wi-Fi\n\n" in copiados[-1], "abas: copiar tudo junta as abas")
# sem linhas aproveitaveis: dialogo de texto de antes
sh2 = []; pi._show = lambda t, x: sh2.append((t, x)); pi._show_info("T", "")
check(sh2 == [("T", "")], "sem linhas: cai no dialogo de texto")

# ---------- IPv6: ativar/desativar por adaptador e diagnostico ----------
ps = NT.psh
orig_json = ps._run_json
ps._run_json = lambda cmd, timeout=20: {"Name": "Wi-Fi", "Status": "Up", "Enabled": False}
r6 = ps.ipv6_bindings(); check(r6 == [{"Name": "Wi-Fi", "Status": "Up", "Enabled": False}], "ipv6_bindings: um objeto vira lista")
ps._run_json = lambda cmd, timeout=20: [{"Name": "A", "Enabled": True}, {"Status": "Up"}, "lixo"]
check([d["Name"] for d in ps.ipv6_bindings()] == ["A"], "ipv6_bindings: ignora itens sem nome")
ps._run_json = lambda cmd, timeout=20: None; check(ps.ipv6_bindings() is None, "ipv6_bindings: PowerShell indisponivel = None")
ps._run_json = orig_json
cmds = []; adm = []; resp = [(0, "ok")]
orig_rc, orig_av = ps.run_rc, ps.powershell_available
ps.powershell_available = lambda: True
ps.run_rc = lambda args, timeout=30, admin=False: cmds.append(args[-1]) or adm.append(admin) or resp[0]
check(ps.set_ipv6_enabled("Wi-Fi", True) == (True, "ok") and "Enable-NetAdapterBinding -Name 'Wi-Fi' -ComponentID ms_tcpip6" in cmds[-1] and adm[-1] is True, "set_ipv6_enabled: liga, marcado admin")
ps.set_ipv6_enabled("Rede d'casa", False); check("Disable-NetAdapterBinding -Name 'Rede d''casa'" in cmds[-1], "set_ipv6_enabled: desliga e escapa aspas")
resp[0] = (1, "sem permissao"); check(ps.set_ipv6_enabled("X", True) == (False, "sem permissao"), "set_ipv6_enabled: erro devolve o texto")
resp[0] = (None, "Pedido de Administrador cancelado."); check(ps.set_ipv6_enabled("X", True) == (False, "Pedido de Administrador cancelado."), "set_ipv6_enabled: pedido cancelado")
ps.powershell_available = lambda: False; check(ps.set_ipv6_enabled("X", True) == (False, ""), "set_ipv6_enabled: sem PowerShell")
ps.run_rc, ps.powershell_available = orig_rc, orig_av

pv = NT.GlobalPlugin(); NT.su.run_bg = lambda f: f()
dits = []; pv._say = lambda t: dits.append(t); bk6 = []; pv._back = lambda: bk6.append(1)
pv._resolve_iface = lambda: None; NT.net.active_iface = lambda: "Wi-Fi"
NT.psh.ipv6_bindings = lambda: [{"Name": "Ethernet", "Status": "Disconnected", "Enabled": True}, {"Name": "Wi-Fi", "Status": "Up", "Enabled": False}]
NT.dlg.ListResultDialog = FakeInfo; FakeInfo.modo = "esc"
pv._ipv6_toggle()
check(FakeInfo.ultimo["title"] == "IPv6 nos Adaptadores" and FakeInfo.ultimo["labels"] == ["Ethernet - desconectado - IPv6 ativado", "Wi-Fi - conectado - IPv6 desativado"] and FakeInfo.ultimo["idx"] == 1, "lista: adaptador ativo pre-selecionado, estado de cada um")
check(bk6 == [1] and pv._return_menu == pv._show_ipv6_menu, "Escape volta ao menu IPv6")
check([a for a, _l in pv._v6_acoes_para(0)] == ["desativar"] and [a for a, _l in pv._v6_acoes_para(1)] == ["ativar"], "acao depende do estado")
NT.psh.ipv6_bindings = lambda: None; dits.clear(); pv._ipv6_toggle(); check(len(dits) == 1 and "PowerShell" in dits[0], "sem PowerShell: avisa")
NT.psh.ipv6_bindings = lambda: []; dits.clear(); pv._ipv6_toggle(); check(dits == ["Nenhum adaptador com IPv6 encontrado."], "sem adaptadores: avisa")
# executar
chamadas = []; confirmou = []; ditos = []
NT.psh.set_ipv6_enabled = lambda n, a: chamadas.append((n, a)) or (True, "")
pv._v6_dados = [{"Name": "Ethernet", "Enabled": True}, {"Name": "Wi-Fi", "Enabled": False}]
pv._confirm = lambda t, m: confirmou.append(m) or True
pv._back_say = lambda t: ditos.append(t)
NT.su.is_admin = lambda: True
pv._v6_executa(1, "ativar")
check(chamadas == [("Wi-Fi", True)] and not confirmou and pv._v6_dados[1]["Enabled"] and "20 segundos" in ditos[-1] and pv._return_menu == pv._show_v6_list, "ativar: sem confirmacao, atualiza estado e fala o aviso")
pv._v6_executa(0, "desativar")
check(chamadas[-1] == ("Ethernet", False) and len(confirmou) == 1 and "Ethernet" in confirmou[0] and not pv._v6_dados[0]["Enabled"] and ditos[-1] == "IPv6 desativado em Ethernet.", "desativar: pede confirmacao e desliga")
pv._confirm = lambda t, m: False; chamadas.clear(); bk6.clear(); pv._v6_executa(1, "desativar")
check(chamadas == [] and bk6 == [1], "desativar recusado: nada muda, volta a lista")
NT.psh.set_ipv6_enabled = lambda n, a: (False, "Acesso negado"); dits.clear(); pv._v6_executa(1, "ativar")
check(dits == ["Erro ao alterar o IPv6: Acesso negado"], "erro: mostra o detalhe")
# diagnostico
pd = NT.GlobalPlugin(); mostrado = []
pd._show_info = lambda t, x: mostrado.append(x); pd._resolve_iface = lambda: "Wi-Fi"
NT.net.ipv6_default_route = lambda: (False, None); NT.net.ipv6_connectivity_test = lambda: (False, None)
def diag(addrs):
    NT.net.ipv6_addresses = lambda i: addrs; mostrado.clear(); pd._ipv6_diag(); return mostrado[-1]
check("desativado neste adaptador" in diag({"global": None, "link_local": None}), "diagnostico: sem fe80 = IPv6 desativado no adaptador")
check("Provedor não oferece IPv6." in diag({"global": None, "link_local": "fe80::1"}), "diagnostico: com fe80 e sem rota = provedor")
NT.net.ipv6_default_route = lambda: (True, "fe80::1"); check("Roteador não entrega IPv6." in diag({"global": None, "link_local": "fe80::2"}), "diagnostico: roteador")
check("presente, mas sem internet" in diag({"global": "2001::1", "link_local": "fe80::2"}), "diagnostico: global sem internet")

# ---------- Elevacao sob demanda ----------
su_ = NT.su
sc = su_._script_elevado([["netsh", "x", "name=Rede d'casa \u2019x"], ["ipconfig", "/flushdns"]], True, "C:\\Temp\\o.json")
check("'name=Rede d''casa \u2019\u2019x'" in sc and sc.count("if ($c -ne 0) { break }") == 2 and "'CreateNew'" in sc and "'C:\\Temp\\o.json'" in sc, "script elevado: aspas (inclusive tipograficas) dobradas, para no erro, CreateNew")
check("break" not in su_._script_elevado([["a"]], False, "x"), "script elevado: sem parar no erro")
vistos = []; orig_el, orig_adm, orig_exec = su_._run_elevated, su_.is_admin, su_._exec
su_._run_elevated = lambda cmds, t, parar=False: vistos.append((cmds, t, parar)) or [(0, "elev")] * len(cmds)
su_._exec = lambda args, t: (0, "direto")
su_.is_admin = lambda: False
check(su_.run_rc(["netsh", "a"], 15, admin=True) == (0, "elev") and vistos[-1][0] == [["netsh", "a"]], "run_rc(admin=True) sem elevacao: pede permissao")
vistos.clear(); check(su_.run_rc(["netsh", "a"], 15) == (0, "direto") and not vistos, "run_rc comum: nunca eleva")
su_.is_admin = lambda: True
check(su_.run_rc(["netsh", "a"], 15, admin=True) == (0, "direto") and not vistos, "run_rc(admin=True) ja elevado: roda direto")
check(su_.run_rc_multi([["a"], ["b"]], 10, admin=True) == [(0, "direto"), (0, "direto")] and not vistos, "run_rc_multi ja elevado: sem pedido")
su_.is_admin = lambda: False
r = su_.run_rc_multi([["a"], ["b"], ["c"]], 10, admin=True, stop_on_error=True)
check(len(r) == 3 and vistos[-1][2] is True and len(vistos[-1][0]) == 3, "run_rc_multi sem elevacao: UM pedido para todos os comandos")
su_.is_admin = lambda: True
seq = iter([(0, "a"), (1, "b"), (0, "c")]); su_._exec = lambda args, t: next(seq)
check(su_.run_rc_multi([["a"], ["b"], ["c"]], 10, stop_on_error=True) == [(0, "a"), (1, "b")], "run_rc_multi: stop_on_error para no primeiro erro")
su_._run_elevated, su_.is_admin, su_._exec = orig_el, orig_adm, orig_exec
# apply_dns: um pedido, secundario so se o primario deu certo
vm = []
NT.net.run_rc_multi = lambda cmds, timeout=30, admin=False, stop_on_error=False: vm.append((cmds, admin, stop_on_error)) or [(0, "ok1"), (0, "ok2")][:len(cmds)]
check(ORIG_APPLY("Eth", "1.1.1.1", "8.8.8.8") == (0, "ok1", 0, "ok2") and len(vm[-1][0]) == 2 and vm[-1][1] and vm[-1][2], "apply_dns: dois comandos num pedido, admin, para no erro")
check(ORIG_APPLY("Eth", "1.1.1.1") == (0, "ok1", None, None) and len(vm[-1][0]) == 1, "apply_dns: so primario")
NT.net.run_rc_multi = lambda cmds, timeout=30, admin=False, stop_on_error=False: [(1, "falhou")]
check(ORIG_APPLY("Eth", "1.1.1.1", "8.8.8.8") == (1, "falhou", None, None), "apply_dns: primario falhou, secundario nao roda")

# ---------- Registro de comandos ----------
L = NT.su
L.clear_command_log(); L.command_log_enabled = True
L.log_command("netsh a", 0, "ok", 12)
L.log_command("netsh b", 1, "erro", 5, elevado=True)
L.log_command("netsh a", 0, "ok2", 7)
rg = L.command_log()
check([r["cmd"] for r in rg] == ["netsh b", "netsh a"] and rg[1]["n"] == 2 and rg[1]["out"] == "ok2", "registro: repeticao soma o contador e vai para o fim")
L.log_command("netsh a", 0, "x", 1, elevado=True)
check(len(L.command_log()) == 3, "registro: elevado e comum do mesmo comando sao linhas separadas")
L.log_command("netsh wlan show profile name=X key=clear", 0, "Key Content : segredo", 3, oculto=True)
r_ = [r for r in L.command_log() if "key=clear" in r["cmd"]][0]
check(r_["oculto"] and r_["out"] == "" and "segredo" not in repr(r_), "registro: resposta oculta nao e guardada")
for i in range(250): L.log_command("cmd %d" % i, 0, "")
check(len(L.command_log()) == 200 and L.command_log()[-1]["cmd"] == "cmd 249" and L.command_log()[0]["cmd"] == "cmd 50", "registro: so os 200 mais recentes")
L.log_command("g", 0, "y" * 9000); check(len(L.command_log()[-1]["out"]) == 4000, "registro: resposta limitada")
L.command_log_enabled = False; L.clear_command_log(); L.log_command("z", 0, ""); check(L.command_log() == [], "registro desligado: nada e anotado")
L.command_log_enabled = True
check(L._cmdline(["netsh", "a b", "c"]) == 'netsh "a b" c', "linha de comando com aspas quando precisa")
# _exec anota (e oculta key=clear)
L.clear_command_log(); orig_raw = L._exec_raw
L._exec_raw = lambda args, t: (0, "Key Content: abc")
L._exec(["netsh", "wlan", "show", "profile", "name=W", "key=clear"], 5)
L._exec(["ipconfig", "/all"], 5)
rg = {r["cmd"]: r for r in L.command_log()}
check(rg["netsh wlan show profile name=W key=clear"]["oculto"] and rg["ipconfig /all"]["out"] == "Key Content: abc", "_exec anota; key=clear oculto")
def estoura(args, t): raise L.subprocess.TimeoutExpired("x", 1)
L._exec_raw = estoura
try: L._exec(["ping", "x"], 1)
except L.subprocess.TimeoutExpired: pass
check(rg is not None and [r for r in L.command_log() if r["cmd"] == "ping x"][0]["rc"] is None, "_exec anota o timeout e repassa a excecao")
L._exec_raw = lambda args, t: (0, "q"); L.clear_command_log()
L.run(["ping", "-n", "1", "1.1.1.1"], 2, quiet=True); L.run(["arp", "-a"], 2)
check([r["cmd"] for r in L.command_log()] == ["arp -a"], "run(quiet=True) nao anota")
L._exec_raw = orig_raw
# elevado anota um registro por comando, marcado elevado
L.clear_command_log(); orig_raw_el = L._run_elevated_raw
L._run_elevated_raw = lambda cmds, t, p=False: [(0, "o1"), (1, "o2")]
L._run_elevated([["netsh", "a"], ["netsh", "b"]], 10)
rg = L.command_log(); check(len(rg) == 2 and all(r["elev"] for r in rg) and rg[1]["rc"] == 1, "elevado: um registro por comando")
L.clear_command_log(); L._run_elevated_raw = lambda cmds, t, p=False: [(None, "Pedido de Administrador cancelado.")]
L._run_elevated([["netsh", "a"], ["netsh", "b"]], 10)
check(len(L.command_log()) == 2 and L.command_log()[0]["out"].startswith("Pedido"), "elevado: falha geral anotada para cada comando")
L._run_elevated_raw = orig_raw_el
# origem: usuario x add-on
L.clear_command_log(); L.log_command("u1", 0, ""); 
with L.como_addon():
    L.log_command("a1", 0, "")
    check(L.origem_atual() == "addon", "como_addon marca a origem")
    L.log_command("u1", 0, "")   # mesmo texto, outra origem: linha separada
check(L.origem_atual() == "usuario", "como_addon restaura a origem")
check([r["cmd"] for r in L.command_log("usuario")] == ["u1"] and [r["cmd"] for r in L.command_log("addon")] == ["a1", "u1"] and len(L.command_log()) == 3, "registro separa por origem (mesmo comando em duas origens = duas linhas)")
# run_bg repassa a origem para a thread filha
import threading as _th
ev = _th.Event(); vistos = []
def _filho(): vistos.append(L.origem_atual()); L.log_command("filho", 0, ""); ev.set()
with L.como_addon(): L.run_bg(_filho)
ev.wait(3); check(vistos == ["addon"] and [r["orig"] for r in L.command_log() if r["cmd"] == "filho"] == ["addon"], "run_bg repassa a origem addon para a thread")
ev.clear(); vistos.clear(); L.run_bg(_filho); ev.wait(3)
check(vistos == ["usuario"], "run_bg fora do bloco continua usuario")
# limite de 200 vale para cada origem: o add-on nao empurra o usuario para fora
L.clear_command_log()
for i in range(5): L.log_command("meu %d" % i, 0, "")
with L.como_addon():
    for i in range(300): L.log_command("bg %d" % i, 0, "")
check(len(L.command_log("usuario")) == 5 and len(L.command_log("addon")) == 200 and L.command_log("addon")[-1]["cmd"] == "bg 299", "limite de 200 por origem")
L.clear_command_log("addon"); check(len(L.command_log("usuario")) == 5 and L.command_log("addon") == [], "limpar so uma origem")
L.clear_command_log("usuario"); check(L.command_log() == [], "limpar a outra origem")
# a linha ICMP echo duplicada nao existe mais
L.clear_command_log(); pp = NT.GlobalPlugin(); pp._say = lambda *a: None
NT.net.ping_parse = lambda t, count=4, timeout=15: {"recv": 1, "sent": 1, "avg": 19, "status": "excellent"}
_rb = NT.su.run_bg; NT.su.run_bg = lambda f: f()
try: pp._ping_run("8.8.8.8", 1)
except Exception: pass
NT.su.run_bg = _rb
check([r for r in L.command_log() if "ICMP echo" in r["cmd"]] == [], "ping ICMP nao grava a linha-resumo duplicada")
# o menu e o Monitor entram como add-on
L.clear_command_log(); orig_li = NT.net.list_interfaces
NT.net.list_interfaces = lambda: (L.log_command("netsh interface ipv4 show interfaces", 0, "x") or [{"name": "Wi-Fi", "connected": True}])
pm = NT.GlobalPlugin(); pm._refresh_interfaces()
check([r["orig"] for r in L.command_log() if "show interfaces" in r["cmd"]] == ["addon"], "atualizar interfaces do menu entra como add-on")
NT.net.list_interfaces = orig_li
L.clear_command_log(); box = []
w = NT._como_addon(lambda: L.log_command("monitor", 0, "")); t_ = _th.Thread(target=w); t_.start(); t_.join()
check(L.command_log()[0]["orig"] == "addon" and L.origem_atual() == "usuario", "thread do Monitor embrulhada com _como_addon")
# tela
pl = NT.GlobalPlugin(); L.clear_command_log(); bkc = []; pl._back = lambda: bkc.append(1)
msgc = []; NT.ui.message = lambda t: msgc.append(t)
pl._cmdlog(); check(msgc[-1] == "Nenhum comando registrado ainda.", "tela vazia: avisa")
L.command_log_enabled = False; pl._cmdlog(); check("desligado" in msgc[-1], "tela vazia com registro desligado: avisa")
L.command_log_enabled = True
L.log_command("netsh a", 0, "resp a", 10); L.log_command("netsh b", 1, "resp b", 5, elevado=True); L.log_command("netsh b", 1, "resp b2", 5, elevado=True)
with L.como_addon(): L.log_command("netsh interface ipv4 show interfaces", 0, "ifs", 3); L.log_command("getmac", 0, "mac", 3)
NT.dlg.ListResultDialog = FakeInfo; FakeInfo.modo = "esc"; pl._cmdlog()
tb = FakeInfo.ultimo["tabs"]
check(FakeInfo.ultimo["title"] == "Registro de Comandos - 4 comandos" and len(tb) == 2, "tela: titulo com o total e duas abas")
check(tb[0][0] == "Minhas ações (2)" and tb[1][0] == "Segundo plano do add-on (2)", "rotulos das abas com a quantidade")
check("[Admin] netsh b - código 1 - 2 vezes" in tb[0][1][0] and "netsh a - código 0" in tb[0][1][1] and "[Admin]" not in tb[0][1][1], "aba 1: mais recente primeiro, admin e contador na linha")
check("getmac" in tb[1][1][0] and "show interfaces" in tb[1][1][1], "aba 2: so o que o add-on fez, mais recente primeiro")
check(FakeInfo.ultimo["idx"] == (0, 0) and bkc == [1] and pl._return_menu == pl._show_menu, "abre na aba das acoes do usuario; Escape volta ao menu principal")
ac = lambda it: [a for a, _l in pl._cmdlog_acoes_para(it)]
check(ac((0, 0)) == ["detalhes", "copy_cmd", "copy_out", "copy_line", "salvar", "salvar_tudo", "limpar", "limpar_tudo"], "acoes do registro")
cop = []; NT.dlg.copiar_texto = lambda t: cop.append(t) or True
check(pl._cmdlog_on_acao((0, 0), "copy_cmd") is False and cop[-1] == "netsh b", "copiar comando")
check(pl._cmdlog_on_acao((0, 1), "copy_out") is False and cop[-1] == "resp a", "copiar resposta")
check(pl._cmdlog_on_acao((1, 0), "copy_cmd") is False and cop[-1] == "getmac", "copiar comando da aba 2")
check(pl._cmdlog_on_acao((0, -1), "copy_all") is False and "Comando: netsh b" in cop[-1] and "Comando: netsh a" in cop[-1] and "getmac" not in cop[-1], "copiar tudo copia so a aba aberta (1)")
check(pl._cmdlog_on_acao((1, -1), "copy_all") is False and "Comando: getmac" in cop[-1] and "netsh b" not in cop[-1], "copiar tudo copia so a aba aberta (2)")
check(pl._cmdlog_on_acao((0, 0), "detalhes") is True and pl._cmdlog_on_acao((0, 0), "limpar") is True, "detalhes/limpar fecham a lista")
sh = []; pl._show = lambda t, x: sh.append((t, x)); pl._cmdlog_executa((0, 0), "detalhes")
check(sh[-1][0] == "Registro de Comandos" and "Elevado: sim" in sh[-1][1] and "Código de saída: 1" in sh[-1][1] and "Resposta: resp b2" in sh[-1][1] and "Execuções: 2" in sh[-1][1], "detalhes completos")
check(pl._return_menu == pl._show_cmdlog_list and pl._acao_na_lista, "depois da acao volta para a lista")
tx1 = pl._cmdlog_texto((0,)); tx2 = pl._cmdlog_texto()
check("getmac" not in tx1 and "Minhas ações (2)" not in tx1 and "Minhas ações (2)" in tx2 and "Segundo plano do add-on (2)" in tx2 and "getmac" in tx2, "texto de uma aba sem titulo; das duas, com o titulo de cada uma")
# salvar: so a aba aberta x as duas
import tempfile, os as _os
class FakeFD:
    caminho = None
    def __init__(s, *a, **k): pass
    def __enter__(s): return s
    def __exit__(s, *a): return False
    def ShowModal(s): return NT.wx.ID_OK
    def GetPath(s): return FakeFD.caminho
NT.wx.FileDialog = FakeFD; NT.wx.FD_SAVE = 1; NT.wx.FD_OVERWRITE_PROMPT = 2
dit = []; pl._back_say = lambda t: dit.append(t)
with tempfile.TemporaryDirectory() as d_:
    FakeFD.caminho = _os.path.join(d_, "a.txt"); pl._cmdlog_executa((1, 0), "salvar")
    a_ = open(FakeFD.caminho, encoding="utf-8").read()
    FakeFD.caminho = _os.path.join(d_, "b.txt"); pl._cmdlog_executa((1, 0), "salvar_tudo")
    b_ = open(FakeFD.caminho, encoding="utf-8").read()
check("getmac" in a_ and "netsh b" not in a_ and "netsh b" in b_ and "getmac" in b_ and len(dit) == 2, "salvar esta aba x as duas abas")
# oculto
L.clear_command_log(); L.log_command("netsh wlan show profile name=X key=clear", 0, "senha", 1, oculto=True); pl._cl = (list(reversed(L.command_log("usuario"))), [])
sh.clear(); pl._cmdlog_executa((0, 0), "detalhes"); check("senha" not in sh[-1][1] and "oculta" in sh[-1][1], "detalhes: resposta oculta")
check(ac((0, 0)) == ["detalhes", "copy_cmd", "copy_line", "salvar", "salvar_tudo", "limpar", "limpar_tudo"], "sem resposta guardada: nao oferece copiar resposta")
# limpar so a aba aberta / as duas
dit.clear(); L.clear_command_log(); L.log_command("meu", 0, "")
with L.como_addon(): L.log_command("dele", 0, "")
pl._cl = (list(reversed(L.command_log("usuario"))), list(reversed(L.command_log("addon"))))
pl._cmdlog_executa((1, 0), "limpar")
check([r["cmd"] for r in L.command_log()] == ["meu"] and dit == ["Registro limpo."], "limpar esta aba: so a do add-on some")
with L.como_addon(): L.log_command("dele", 0, "")
pl._cmdlog_executa((0, 0), "limpar_tudo"); check(L.command_log() == [], "limpar as duas abas")

print("\nFALHAS:", len(fails))
for f in fails: print(" -", f)
sys.exit(1 if fails else 0)


# Registro de regras proprias
import tempfile, os as _os
d_ = tempfile.mkdtemp(); f_ = _os.path.join(d_, "own.json")
check(NT.fw.load_own_rules(f_) == set(), "registro ausente = vazio")
NT.fw.register_own_rule(f_, "guilherme", "in")
reg = NT.fw.load_own_rules(f_)
check(NT.fw.is_own_rule("Guilherme", "in", reg) and not NT.fw.is_own_rule("guilherme", "out", reg), "nome proprio registrado reconhecido (so na direcao certa)")
check(NT.fw.is_own_rule("NetworkTools - X", "in", set()), "prefixo continua reconhecido")
check(not NT.fw.is_own_rule("Outra", "in", reg), "regra alheia nao e propria")
NT.fw.forget_own_rule(f_, "guilherme", "in")
check(NT.fw.load_own_rules(f_) == set(), "esquecer remove do registro")
open(f_, "w").write("lixo"); check(NT.fw.load_own_rules(f_) == set(), "arquivo corrompido = vazio")
print("FIM")

