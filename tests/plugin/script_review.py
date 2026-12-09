import stubs, os, sys, time, threading
import networkTools as NT
from networkToolsLib import firewall as fw, sysutils as su, regexes as rx
fails = []
def check(c, m):
    print("  [%s] %s" % ("OK" if c else "FALHA", m))
    if not c: fails.append(m)

def bloco(nome, linhas, rot):
    """rot: rotulos na ordem; linhas: valores. Monta como o netsh imprime."""
    out = ["%s:   %s" % (rot[0], nome), "-" * 70]
    for r, v in zip(rot[1:], linhas):
        out.append("%s:   %s" % (r, v))
    return "\r\n".join(out)

EN = ["Rule Name","Enabled","Direction","Profiles","Grouping","LocalIP","RemoteIP","Protocol","LocalPort","RemotePort","Edge traversal","Action"]
ES = ["Nombre de regla","Habilitada","Dirección","Perfiles","Agrupación","DirecciónLocal","DirecciónRemota","Protocolo","PuertoLocal","PuertoRemoto","Recorrido perimetral","Acción"]

def netsh_out(blocos):
    return "\r\n\r\n".join(blocos) + "\r\n"

def fake_run(texto):
    fw.run = lambda args, timeout=0: (True, texto)

print("== Firewall: parse por bloco (TCP, Any sem portas, ICMP)")
tcp = ["Yes","In","Domain,Private,Public","","Any","Any","TCP","54321","Any","No","Allow"]
anyp = ["Yes","In","Private","@{x}","Any","Any","Any","No","Allow"]               # sem LocalPort/RemotePort
icmp = ["Yes","In","Domain","","Any","Any","ICMPv4","8:Any","No","Allow"]         # com tipo/codigo
udp = ["Yes","In","Public","","Any","Any","UDP","5353,6000-6100","Any","No","Block"]
rpc = ["Yes","In","Public","","Any","Any","TCP","RPC Dynamic Ports","Any","No","Allow"]
fake_run(netsh_out([bloco("teste-54321", tcp, EN), bloco("Teams", anyp, EN), bloco("Eco", icmp, EN),
                    bloco("mDNS", udp, EN), bloco("RPC", rpc, EN)]))
rs = {r["nome"]: r for r in fw.list_firewall_rules("in")}
check(rs["teste-54321"]["localport"] == "54321" and rs["teste-54321"]["action"] == "Allow", "TCP: porta e acao")
check("localport" not in rs["Teams"] and rs["Teams"]["action"] == "Allow", "Any: sem porta, acao correta (nao desloca)")
check(rs["Teams"]["protocol"] == "Any" and rs["Teams"]["edge"] == "No", "Any: protocolo e edge certos")
check("localport" not in rs["Eco"] and rs["Eco"]["action"] == "Allow", "ICMP: tipo/codigo nao vira porta")
check(rs["mDNS"]["localport"] == "5353,6000-6100" and rs["mDNS"]["action"] == "Block", "UDP lista+intervalo, Block")
check(rs["Teams"]["any_word"] == "any", "any_word detectado (en)")

print("== Firewall: parse em espanhol, any_word='cualquiera'")
tcp_es = ["Sí","Entrada","Dominio,Privado,Público","","Cualquiera","Cualquiera","TCP","2222","Cualquiera","No","Permitir"]
any_es = ["Sí","Entrada","Privado","@{x}","Cualquiera","Cualquiera","Cualquiera","No","Permitir"]
fake_run(netsh_out([bloco("ssh", tcp_es, ES), bloco("Python", any_es, ES), bloco("Otro", any_es, ES)]))
rs = {r["nome"]: r for r in fw.list_firewall_rules("in")}
check(rs["Python"]["any_word"] == "cualquiera", "any_word detectado (es)")
check(rs["ssh"]["ativa"] and rs["Python"]["ativa"], "ativa em espanhol (Sí)")
fw.list_listening_ports = lambda: []
r = fw.test_port_local("TCP", 2222, timeout=0.05)
check(r["regra_nome"] == "ssh" and r["regra_permite"], "es: regra especifica da porta 2222")
r = fw.test_port_local("TCP", 3333, timeout=0.05)
check(r["so_regra_generica"] and not r["regra_permite"], "es: porta 3333 so tem regra generica (Python/Any)")

print("== Firewall: regra com Protocolo Any (sem LocalPort) conta como generica; ICMP nao conta")
fake_run(netsh_out([bloco("Teams", anyp, EN), bloco("Eco", icmp, EN)]))
r = fw.test_port_local("TCP", 4444, timeout=0.05)
check(r["so_regra_generica"] is True and r["regra_nome"] is None, "Any sem porta: generica")
fake_run(netsh_out([bloco("Eco", icmp, EN)]))
r = fw.test_port_local("TCP", 8, timeout=0.05)
check(not r["so_regra_generica"] and not r["regra_permite"], "ICMP nao cobre a porta 8 (antes o tipo/codigo virava porta)")

print("== Firewall: portas especiais do Windows nao viram 'todas as portas'")
fake_run(netsh_out([bloco("RPC", rpc, EN)]))
r = fw.test_port_local("TCP", 5555, timeout=0.05)
check(not r["so_regra_generica"] and not r["regra_permite"], "'RPC Dynamic Ports' nao libera 5555")
check(fw._porta_bate_localport("Any", 80) and fw._porta_bate_localport("Qualquer", 80) and fw._porta_bate_localport("Todos", 1), "Any/Qualquer/Todos")
check(fw._porta_bate_localport("Algumapalavra", 80, "algumapalavra"), "any_word da propria maquina")
check(not fw._porta_bate_localport("IPHTTPS", 80) and not fw._porta_bate_localport("", 80), "IPHTTPS e vazio nao")
check(fw._porta_bate_localport("80,443,1000-2000", 1500) and not fw._porta_bate_localport("80,443", 81), "lista/intervalo")

print("== Firewall: protocolo numerico 6/17")
t6 = ["Yes","In","Private","","Any","Any","6","7777","Any","No","Allow"]
fake_run(netsh_out([bloco("seis", t6, EN)]))
check(fw.test_port_local("TCP", 7777, timeout=0.05)["regra_nome"] == "seis", "6 = TCP casa")
check(fw.test_port_local("UDP", 7777, timeout=0.05)["regra_nome"] is None, "6 = TCP nao casa com UDP")

print("== Firewall: normalizar_portas (criacao)")
N = fw.normalizar_portas
check(N("8080") == "8080" and N(" 80 , 443 ") == "80,443" and N("5000 - 5010") == "5000-5010", "validos")
check(N("0") is None and N("65536") is None and N("") is None and N("a") is None, "invalidos simples")
check(N("90-80") is None and N("80,,81") is None and N("80,") is None and N("1-2-3") is None, "invalidos compostos")
check(N(",".join(str(i) for i in range(1, 22))) is None and N(",".join(str(i) for i in range(1, 21))) is not None, "limite de 20 itens")

if __name__ == "__main__":
    print("\nFALHAS:", len(fails))
    for f in fails: print(" -", f)
    sys.exit(1 if fails else 0)
