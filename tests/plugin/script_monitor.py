import os, sys, time, threading, tempfile
import stubs
from stubs import msgs
from unittest import mock
import networkTools as NT

fails = []
def check(c, m):
    print(("OK   " if c else "FALHA"), m)
    if not c: fails.append(m)
def espera(cond, t=8.0):
    fim = time.time() + t
    while time.time() < fim:
        if cond(): return True
        time.sleep(0.05)
    return False

# tempos curtos
NT.mon._MONITOR_FAST_SECONDS = 0.2; NT.mon._MONITOR_DROP_CONFIRM_SECONDS = 0.1; NT.mon._MONITOR_LINK_POLL_SECONDS = 0.2
NT.mon._MONITOR_RESUME_GRACE_SECONDS = 2.0
conf = NT.config.conf["networkTools"]; conf["monitorInterval"] = 1; conf["monitorLatencyLimit"] = 0

estado = {"dns_ok": True, "rtt": 20.0, "inet": True, "gw": True}
def sondas(target, gateway):
    return {"gw_ok": estado["gw"], "gw_ms": 2.0 if estado["gw"] else None,
            "dns": {"ok": estado["dns_ok"], "rtt_ms": estado["rtt"] if estado["dns_ok"] else None,
                    "reason": "ok" if estado["dns_ok"] else "timeout"},
            "inet_ok": estado["inet"]}
NT.mon.probes.run_probes = sondas
NT.net.get_ip_config = lambda iface=None: {"dns": ["1.1.1.1"], "gateway": "192.168.1.1", "iface": "Wi-Fi"}
NT.net.wifi_ssid_for_iface = lambda i: "RedeTeste"
pl = NT.GlobalPlugin()
pl._resolve_iface = lambda: "Wi-Fi"
dit = []; pl._back_say = lambda t: dit.append(t); pl._back = lambda: None; pl._say = lambda t: dit.append(t)

# ---- menu e dispatch
chaves = []
class FM:
    def __init__(s, parent, title, itens): chaves.extend(k for k, _l in itens); s.chosen = None
    def __enter__(s): return s
    def __exit__(s, *a): return False
    def ShowModal(s): return NT.wx.ID_CANCEL
pl._show_menu = lambda: None; NT.dlg.MenuDialog = FM; pl._show_monitor_menu()
check(chaves == ["monitor_toggle", "monitor_status", "monitor_check", "monitor_history", "monitor_report", "monitor_window", "monitor_pause", "monitor_reset"], "submenu: 8 itens na ordem")
for k in chaves:
    pl._return_menu = None
import inspect
src = inspect.getsource(NT.GlobalPlugin._dispatch_monitor)
check(all('"%s"' % k in src for k in chaves), "dispatch do submenu tem todos os itens")
check(pl._monitor_pause_label() == "Pausar o Monitor", "rotulo: pausar")

# ---- desligado
for f, nome in ((pl._monitor_check_now, "verificar"), (pl._monitor_pause, "pausar"), (pl._monitor_reset, "zerar")):
    dit.clear(); f(); check(dit == ["O monitor de conexão está desligado no momento."], "desligado: %s avisa" % nome)
dit.clear(); pl._monitor_history_abrir(); check(dit == ["Nenhum evento do Monitor registrado ainda."], "historico vazio avisa")

# ---- liga
pl._monitor_start(announce=False)
check(espera(lambda: pl._mon_current_network_id and pl._mon_networks[pl._mon_current_network_id]["total_checks"] >= 2), "monitor roda ciclos")
rede = lambda: pl._mon_networks[pl._mon_current_network_id]
check(rede()["eventos"] == [] and rede()["drop_count"] == 0, "sem eventos enquanto tudo bem")

# ---- latencia alta
msgs.clear(); conf["monitorLatencyLimit"] = 100; estado["rtt"] = 500.0
check(espera(lambda: any("latência alta" in m for m in msgs)), "aviso de latencia alta")
check(len([m for m in msgs if "latência alta" in m]) == 1, "avisa uma vez so (nao a cada verificacao)")
check(rede()["lat_evento"] is not None and rede()["lat_evento"]["tipo"] == "latencia" and rede()["lat_evento"]["ms"] == 500.0, "evento de latencia aberto com o pico")
estado["rtt"] = 90.0   # entre 80% e 100%: continua alta, sem avisar de novo
time.sleep(1.5)
check(rede()["lat_alta"] and not any("normalizada" in m for m in msgs), "histerese: 90 ms (80-100% do limite) segue em alta")
msgs.clear(); estado["rtt"] = 30.0
check(espera(lambda: any("normalizada" in m for m in msgs)), "aviso de latencia normalizada")
check(rede()["lat_evento"] is None and rede()["eventos"][-1]["fim"] is not None and rede()["eventos"][-1]["tipo"] == "latencia", "evento de latencia encerrado")
# pico isolado nao avisa
msgs.clear(); estado["rtt"] = 800.0; time.sleep(0.1); estado["rtt"] = 20.0
time.sleep(1.5); check(not any("latência alta" in m for m in msgs), "um pico isolado nao avisa")
# limite 0 desliga
conf["monitorLatencyLimit"] = 0; estado["rtt"] = 900.0; time.sleep(2.0)
check(not any("latência alta" in m for m in msgs) and not rede()["lat_alta"], "limite 0: sem aviso")
estado["rtt"] = 20.0; n_ev = len(rede()["eventos"])

# ---- queda e volta (internet fora, DNS fora)
msgs.clear(); estado.update(dns_ok=False, inet=False)
check(espera(lambda: rede()["drop_count"] == 1 and rede()["evento_aberto"] is not None), "queda abre um evento")
ev = rede()["evento_aberto"]
check(ev["tipo"] == "queda" and ev["fim"] is None and ev["escopo"] == "internet", "evento de queda: tipo e causa medida (internet)")
check("em andamento" in pl._mon_ev_linha(ev) and "a rede local responde, mas não há acesso à internet" in pl._mon_ev_linha(ev), "linha da queda em andamento")
estado.update(dns_ok=True, inet=True)
check(espera(lambda: rede()["evento_aberto"] is None and ev["fim"] is not None), "volta fecha o evento")
check(ev["fim"] >= ev["t"] and rede()["drop_count"] == 1 and "em andamento" not in pl._mon_ev_linha(ev), "linha da queda encerrada mostra a duracao")
check(len(rede()["eventos"]) == n_ev + 1, "um evento novo no historico")

# ---- verificar agora
msgs.clear(); dit.clear(); pl._monitor_check_now()
check(msgs[0] == "Verificando agora, aguarde.", "verificar agora: avisa que esta verificando")
check(espera(lambda: any(m.startswith("Conectado") for m in msgs)), "verificar agora: fala o estado da conexao")
check(pl._mon_check_req is None, "pedido consumido")
msgs.clear(); time.sleep(2.5); check(not any(m.startswith("Conectado") for m in msgs), "sem pedido, o ciclo normal nao fala o estado")

# ---- pausa
pl._ask = lambda *a, **k: "5"
dit.clear(); pl._monitor_pause()
check(dit and dit[0].startswith("Monitor pausado por 5 min, até ") and pl._monitor_pausado(), "pausar por 5 min")
check(pl._monitor_pause_label().startswith("Retomar o Monitor (pausado até "), "rotulo: retomar")
n0 = rede()["total_checks"]; estado.update(dns_ok=False, inet=False); msgs.clear(); dit.clear()
time.sleep(2.0)
check(rede()["total_checks"] <= n0 + 1 and rede()["drop_count"] == 1 and msgs == [], "pausado: nao verifica, nao conta queda, nao avisa")
pl._monitor_check_now(); check(dit and dit[0].startswith("Monitor pausado até "), "verificar agora pausado: avisa")
msgs.clear(); pl._speak_connection_status(); check(msgs and msgs[0].startswith("Monitor pausado até "), "NVDA+Shift+C pausado")
msgs.clear(); pl._monitor_status(); 
dit.clear(); pl._monitor_pause()
check(dit == ["Monitor retomado."] and not pl._monitor_pausado(), "retomar")
time.sleep(1.0)
check(rede()["drop_count"] == 1 and not any("conexão perdida" in m or "sem conexão" in m for m in msgs), "apos a pausa ha carencia: a falha nao vira queda na hora")
estado.update(dns_ok=True, inet=True)
check(espera(lambda: rede()["total_checks"] > n0 + 1), "volta a verificar depois da pausa")
# pausa curta expira sozinha
pl._ask = lambda *a, **k: "1"
pl._monitor_pause(); pl._mon_pause_until = time.time() + 1.0; pl._mon_wake.set(); msgs.clear()
check(espera(lambda: any(m == "Monitor retomado." for m in msgs), 6), "a pausa acaba sozinha e avisa")
# validacao dos minutos
cap = {}
def ask_val(t, l, d, validate=None): cap["v"] = validate; return None
pl._ask = ask_val; pl._monitor_pause()
v = cap["v"]
check(v({"valor": "0"}) and v({"valor": "241"}) and v({"valor": "abc"}) and v({"valor": ""}) and v({"valor": "-3"}) and v({"valor": "10"}) is None and v({"valor": "240"}) is None and v({"valor": "1"}) is None, "minutos validos de 1 a 240")

# ---- historico (tela)
class FI:
    modo = "esc"; escolha = None; ultimo = None
    def __init__(s, parent, title, header, labels, af, oa, initial_index=0, tabs=None):
        FI.ultimo = dict(title=title, tabs=tabs, af=af, oa=oa, idx=initial_index)
        s.chosen = FI.escolha if FI.modo == "acao" else None; s.selected_index = initial_index
    def __enter__(s): return s
    def __exit__(s, *a): return False
    def ShowModal(s): return NT.wx.ID_OK if FI.modo == "acao" else NT.wx.ID_CANCEL
NT.dlg.ListResultDialog = FI
pl._monitor_history_abrir()
tb = FI.ultimo["tabs"]; n_ev = len(rede()["eventos"])
check(len(tb) == 1 and tb[0][0] == "RedeTeste (atual) (%d)" % n_ev and len(tb[0][1]) == n_ev, "historico: uma aba por rede, com a quantidade")
check(FI.ultimo["title"] == "Histórico do Monitor de Conexão - %d eventos" % n_ev, "historico: titulo com o total")
check("Queda (" in tb[0][1][0] and "Latência alta (" in tb[0][1][1], "historico: mais recente primeiro")
ac = [a for a, _l in pl._mh_acoes_para((0, 0))]
check(ac == ["detalhes", "copy_line", "copy_det", "salvar"], "acoes do historico")
cop = []; NT.dlg.copiar_texto = lambda t: cop.append(t) or True
check(pl._mh_on_acao((0, 0), "copy_line") is False and cop[-1] == tb[0][1][0], "copiar a linha")
check(pl._mh_on_acao((0, 0), "copy_det") is False and "Tipo: Queda de conexão" in cop[-1] and "Causa:" in cop[-1], "copiar detalhes da queda")
check(pl._mh_on_acao((0, 1), "copy_det") is False and "Pico de latência: 500 ms" in cop[-1] and "Causa:" not in cop[-1], "detalhes da latencia: pico, sem causa")
check(pl._mh_on_acao((0, -1), "copy_all") is False and "RedeTeste (atual)" in cop[-1], "copiar tudo da aba")
check(pl._mh_on_acao((0, 0), "detalhes") is True and pl._mh_on_acao((0, 0), "salvar") is True, "detalhes/salvar fecham a lista")
sh = []; pl._show = lambda t, x: sh.append((t, x)); pl._mh_executa((0, 0), "detalhes")
check(sh and sh[-1][0] == "Histórico do Monitor de Conexão" and "Duração:" in sh[-1][1] and pl._return_menu == pl._monitor_history and pl._acao_na_lista, "detalhes e volta para a lista")
class FFD:
    caminho = None
    def __init__(s, *a, **k): pass
    def __enter__(s): return s
    def __exit__(s, *a): return False
    def ShowModal(s): return NT.wx.ID_OK
    def GetPath(s): return FFD.caminho
NT.wx.FileDialog = FFD
with tempfile.TemporaryDirectory() as d_:
    FFD.caminho = os.path.join(d_, "h.txt"); dit.clear(); pl._mh_executa((0, 0), "salvar")
    txt = open(FFD.caminho, encoding="utf-8").read()
check("RedeTeste (atual)" in txt and "Tipo: Latência alta" in txt and dit and dit[0].startswith("Registro salvo em "), "salvar o historico em arquivo")

# ---- zerar
pl._confirm = lambda t, m: False; dit.clear(); chk = rede()["total_checks"]
pl._monitor_reset(); check(rede()["total_checks"] >= chk and len(rede()["eventos"]) == n_ev and dit == [], "zerar: Nao nao apaga nada")
pl._confirm = lambda t, m: True
pl._mon_networks["outra"] = dict(rede(), label="Outra")
pl._monitor_reset()
check(dit and dit[-1] == "Estatísticas do Monitor zeradas." and list(pl._mon_networks) == [pl._mon_current_network_id], "zerar: so a rede atual fica")
check(espera(lambda: rede()["total_checks"] >= 1 and len(rede()["amostras_dns"]) >= 1), "o Monitor continua ligado e recomeca a contar")
check(rede()["eventos"] == [] and rede()["drop_count"] == 0, "depois de zerar: sem eventos nem quedas")
# zerar no meio de uma queda: a queda em andamento continua contada
estado.update(dns_ok=False, inet=False)
check(espera(lambda: rede()["down_since"] is not None), "nova queda")
pl._monitor_reset()
check(rede()["drop_count"] == 1 and len(rede()["eventos"]) == 1 and rede()["eventos"][0]["fim"] is None and rede()["evento_aberto"] is rede()["eventos"][0], "zerar durante a queda: ela segue contada e aberta")
msgs.clear(); estado.update(dns_ok=True, inet=True)
check(espera(lambda: rede()["evento_aberto"] is None and rede()["eventos"][0]["fim"] is not None and any("restabelecida" in m for m in msgs)), "e fecha normalmente na volta")

# ---- janela de estatisticas e relatorio de latencia
r = rede(); agora = time.time()
r["amostras_dns"] = [(agora - 3000, 500.0), (agora - 100, 10.0), (agora - 50, 30.0), (agora - 10, 20.0)]
r["amostras_gw"] = [(agora - 50, 2.0), (agora - 10, 4.0)]
conf["monitorStatsWindow"] = 5
st = pl._mon_stats(r, "amostras_dns")
check(st["n"] == 3 and st["max"] == 30.0 and st["median"] == 20.0 and abs(st["avg"] - 20.0) < 1e-9, "janela de 5 min ignora a amostra de 50 min atras")
conf["monitorStatsWindow"] = 0
check(pl._mon_stats(r, "amostras_dns")["max"] == 500.0, "0 = desde que ligou: inclui tudo")
conf["monitorStatsWindow"] = 5
check(pl._mon_janela_txt() == "últimos 5 min", "texto do periodo")
r["down_since"] = None; r["offline_since"] = None
msgs.clear(); pl._speak_connection_status()
check(any("Período: últimos 5 min" in m and "20 ms" in m for m in msgs), "NVDA+Shift+C usa a janela e diz o periodo: %r" % msgs)
linhas = dict(pl._format_network_status_lines(r))
check(linhas["Período das estatísticas de latência"] == "últimos 5 min" and "30 ms" in linhas["Latência mínima / máxima (DNS/internet)"], "tela de status usa a janela")
r["eventos"] = [{"tipo": "queda", "t": agora - 4000, "fim": agora - 3900, "escopo": None, "ms": None},
                {"tipo": "queda", "t": agora - 60, "fim": agora - 30, "escopo": None, "ms": None},
                {"tipo": "latencia", "t": agora - 20, "fim": None, "escopo": None, "ms": 300}]
conf["monitorLatencyLimit"] = 0
dados = pl._mon_relatorio_dados(r)
rot = [d[0].split(" (")[0] for d in dados]
tx = {d[0].split(" (")[0]: "\n".join(t for t, _e in d[1]) for d in dados}
check(rot == ["Resumo", "Roteador", "DNS/internet", "Eventos"], "relatorio: 4 abas: %r" % rot)
check("Mediana: 20 ms" in tx["DNS/internet"] and "Máxima: 30 ms" in tx["DNS/internet"] and "Máxima: 4 ms" in tx["Roteador"], "abas por alvo")
check("Quedas: 1" in tx["Resumo"] and "Maior latência do DNS/internet: 30 ms" in tx["Resumo"] and "Aviso de latência alta: desligado." in tx["Resumo"] and "Defina" not in tx["Resumo"], "resumo: quedas so do periodo e aviso desligado, sem a dica")
evs = dados[3][1]
check(len(evs) == 2 and all(e is not None for _t, e in evs) and "Latência alta" in evs[0][0] and "Queda" in evs[1][0], "eventos do periodo, mais recente primeiro")
conf["monitorLatencyLimit"] = 100
check("acima de 100 ms): 1" in "\n".join(t for t, _e in pl._mon_relatorio_dados(r)[0][1]), "com limite: conta periodos de latencia alta")
conf["monitorLatencyLimit"] = 0
# lista, acoes e copiar
pl._rl = dados
ac = [k for k, _l in pl._rl_acoes_para((0, 0))]
check(ac == ["copy_line", "periodo", "salvar"], "acoes de uma linha comum: %r" % ac)
ac = [k for k, _l in pl._rl_acoes_para((3, 0))]
check(ac == ["detalhes", "copy_line", "copy_det", "periodo", "salvar"], "acoes de um evento: %r" % ac)
copiado = []
NT.dlg.copiar_texto = lambda t: copiado.append(t) or True
pl._rl_on_acao((1, 2), "copy_line"); check(copiado[-1] == dados[1][1][2][0], "copiar a linha")
pl._rl_on_acao((3, 0), "copy_det"); check("Tipo" in copiado[-1], "copiar detalhes do evento")
pl._rl_on_acao((1, -1), "copy_all"); check(copiado[-1].startswith("Roteador") and "Mínima" in copiado[-1], "copiar tudo copia a aba")
check("Resumo" in pl._rl_texto() and "DNS/internet" in pl._rl_texto(), "texto do relatorio inteiro")
chamado = []
pl._monitor_window = lambda: chamado.append(1)
pl._back = lambda: None
pl._rl_executa((0, 0), "periodo"); check(chamado and pl._return_menu == pl._monitor_report_show, "mudar periodo reabre o relatorio")
del pl._monitor_window
pl._ask = lambda *a, **k: "15"; pl._monitor_window()
check(conf["monitorStatsWindow"] == 15 and "últimos 15 min" in dit[-1], "periodo configuravel pelo menu")
pl._ask = lambda *a, **k: None; pl._monitor_window()
check(conf["monitorStatsWindow"] == 15, "cancelar nao muda o periodo")
vistos = []
v = lambda x: x
check(pl._mon_amostra(r, "amostras_gw", agora, 1.0) is None, "guardar amostra")
for i in range(NT.mon._MONITOR_SAMPLES_MAX + 5): pl._mon_amostra(r, "amostras_gw", agora, 1.0)
check(len(r["amostras_gw"]) == NT.mon._MONITOR_SAMPLES_MAX, "amostras limitadas ao maximo")
conf["monitorStatsWindow"] = 5

# ---- desligar limpa a pausa
pl._ask = lambda *a, **k: "5"; pl._monitor_pause(); check(pl._monitor_pausado(), "pausado de novo")
pl._monitor_toggle(); check(pl._mon_pause_until is None and not pl._mon_on, "desligar o Monitor limpa a pausa")
pl._monitor_start(announce=False); check(not pl._monitor_pausado(), "ligar de novo nao volta pausado")
pl._mon_stop = True; pl._mon_wake.set(); time.sleep(0.3)

# ---- limite: configuracao
import re
sp = open(stubs.ROOT + "/networkToolsLib/settingsPanel.py", encoding="utf-8").read()
check('conf["monitorLatencyLimit"] = self._latLimit.GetValue()' in sp and "monitorLatencyLimit" in open(stubs.ROOT + "/globalPlugins/networkTools.py", encoding="utf-8").read(), "configuracao salva e declarada")

print("\nFALHAS:", len(fails))
for f in fails: print(" -", f)
sys.exit(1 if fails else 0)
