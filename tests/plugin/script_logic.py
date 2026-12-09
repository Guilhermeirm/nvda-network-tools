import sys, stubs, ipaddress
import networkTools as NT
from networkToolsLib import firewall as fw, netinfo as net
fails = []
def check(c, m):
    print("  [%s] %s" % ("OK" if c else "FALHA", m))
    if not c: fails.append(m)

print("== Firewall: regra generica nao vira 'regra da porta'")
def rules(lst):
    fw.list_firewall_rules = lambda d="in": lst
    fw.list_listening_ports = lambda: []
R = lambda nome, lp, proto="TCP": {"nome": nome, "ativa": True, "protocol": proto, "localport": lp, "action": "Allow"}
rules([R("Microsoft Teams", "Any", "Any")])
r = fw.test_port_local("TCP", 2222, timeout=0.1)
check(r["regra_permite"] is False, "so regra generica: regra_permite False")
check(r["regra_nome"] is None, "so regra generica: nome do app NAO aparece")
check(r["so_regra_generica"] is True, "so regra generica: marcada como generica")
rules([R("Microsoft Teams", "Any", "Any"), R("VMware SSH", "2222")])
r = fw.test_port_local("TCP", 2222, timeout=0.1)
check(r["regra_permite"] and r["regra_nome"] == "VMware SSH" and r["regra_especifica"], "regra especifica tem prioridade e aparece")
check(r["so_regra_generica"] is False, "com regra especifica nao e 'so generica'")
rules([R("Teams", "Any", "Any"), R("Intervalo", "2000-2500")])
r = fw.test_port_local("TCP", 2222, timeout=0.1)
check(r["regra_nome"] == "Intervalo", "intervalo contendo a porta e regra especifica")
rules([])
r = fw.test_port_local("TCP", 2222, timeout=0.1)
check(not r["regra_permite"] and not r["so_regra_generica"] and r["regra_nome"] is None, "sem regra nenhuma")
rules([R("Outra porta", "80")])
r = fw.test_port_local("TCP", 2222, timeout=0.1)
check(not r["regra_permite"] and not r["so_regra_generica"], "regra de outra porta nao conta")

print("== Rede: mascara e bloco varrido")
cases = [("192.168.1.50","255.255.255.0","192.168.1.0/24",False,"192.168.1.0/24"),
         ("192.168.1.50","255.255.0.0","192.168.0.0/16",True,"192.168.0.0/22"),
         ("10.1.7.9","255.255.252.0","10.1.4.0/22",False,"10.1.4.0/22"),
         ("192.168.1.130","255.255.255.128","192.168.1.128/25",False,"192.168.1.128/25"),
         ("10.20.30.40","255.0.0.0","10.0.0.0/8",True,"10.20.28.0/22"),
         ("172.16.5.5","/20","172.16.0.0/20",True,"172.16.4.0/22")]
for ip, mk, rede, lim, bloco in cases:
    n = net.ipv4_network(ip, mk); b, l = net.scan_block(n, ip)
    check(str(n)==rede and l==lim and str(b)==bloco, "%s %s -> %s, varre %s%s" % (ip, mk, n, b, " (limitado)" if l else ""))
    check(ipaddress.IPv4Address(ip) in b, "  o IP local esta dentro do bloco varrido")
check(net.ipv4_network("1.2.3.4","255.0.255.0") is None, "mascara nao contigua -> None")
check(net.ipv4_network("1.2.3.4",None) is None, "mascara ausente -> None")
check(net.ipv4_network("abc","255.255.255.0") is None, "IP invalido -> None")
net.all_ip_configs = lambda: [{"ipv4":"10.0.0.2","mask":"255.255.255.0"},{"ipv4":"192.168.8.20","mask":"255.255.0.0"}]
check(str(net.local_ipv4_network("192.168.8.20"))=="192.168.0.0/16", "mascara lida do adaptador certo")
check(net.local_ipv4_network("9.9.9.9") is None, "IP sem adaptador -> None")

print("== Varredura (_discover_devices) com rede falsa")
import threading
class Fake:
    def __init__(s, lip, mask, vivos, arp_extra):
        s.vivos=set(vivos); s.arp_extra=arp_extra; s.visitados=set(); s.lock=threading.Lock(); s.pico=0; s.ativos=0
        net.local_ip = lambda: lip
        net.all_ip_configs = lambda: [{"ipv4": lip, "mask": mask}]
        net.arp_table = lambda: dict(arp_extra)
        net.get_ip_config = lambda i=None: {"iface": "Wi-Fi"}
        net.get_mac_address = lambda i: "aa-bb-cc-dd-ee-ff"
        s.arp_calls = {}
        def sa(ip, timeout=1.0):
            s.arp_calls[ip] = s.arp_calls.get(ip, 0) + 1
            if ip in getattr(s, "dorminhocos", set()) and s.arp_calls[ip] >= 2: return "de:ad:be:ef:00:01"
            return None
        NT.su.send_arp = sa
        NT.su.run = s.run
        NT.GlobalPlugin._resolve_iface = lambda self: "Wi-Fi"
    def run(s, cmd, timeout=2, quiet=False):
        ip = cmd[-1]
        with s.lock:
            s.visitados.add(ip); s.ativos += 1; s.pico = max(s.pico, s.ativos)
        import time; time.sleep(0.005)
        try: return True, ("Respuesta desde %s: bytes=32 tiempo<1m TTL=64" % ip) if ip in s.vivos else "Tiempo de espera agotado"
        finally:
            with s.lock: s.ativos -= 1
NT.rx.RX_PING_TTL = __import__("re").compile(r"TTL=")
NT.GlobalPlugin._portas = None
import socket
_orig = socket.socket
class NoSock:
    def __init__(s,*a,**k): pass
    def __enter__(s): return s
    def __exit__(s,*a): return False
    def settimeout(s,t): pass
    def connect(s,a): raise OSError("nope")
NT.socket = type("S", (), {"socket": NoSock, "AF_INET": 2, "SOCK_STREAM": 1, "create_connection": None})
def scan(lip, mask, vivos, arp):
    f = Fake(lip, mask, vivos, arp); stubs.msgs.clear()
    p = NT.GlobalPlugin(); found, a = p._discover_devices()
    return p, f, found, a
p, f, found, a = scan("192.168.1.50", "255.255.0.0", ["192.168.1.1","192.168.2.7"], {"192.168.40.9": "11:22:33:44:55:66", "192.168.1.1": "aa:aa:aa:aa:aa:aa", "10.9.9.9": "bb:bb:bb:bb:bb:bb", "192.168.255.255": "ff:ff:ff:ff:ff:ff"})
check(len(f.visitados) == 1022, "/16: varridos apenas 1022 enderecos (era o /24 fixo): %d" % len(f.visitados))
check(all(ipaddress.IPv4Address(i) in ipaddress.IPv4Network("192.168.0.0/22") for i in f.visitados), "/16: so o bloco 192.168.0.0/22 foi testado")
check("192.168.2.7" in found and "192.168.1.1" in found, "/16: acha vivos no bloco (incl. fora do /24 antigo)")
check("192.168.40.9" in found, "/16: aparelho da tabela ARP fora do bloco, dentro da rede, entra")
check("10.9.9.9" not in found and "192.168.255.255" not in found, "/16: ARP de outra rede e broadcast nao entram")
check(1 < f.pico <= 50, "no maximo 50 testes ao mesmo tempo (pico %d)" % f.pico)
check(any("192.168.0.0/16" in m and "65534" in m and "192.168.0.0/22" in m for m in stubs.msgs), "avisa rede, tamanho e trecho varrido: %s" % stubs.msgs)
p, f, found, a = scan("192.168.1.130", "255.255.255.128", ["192.168.1.129"], {})
check(len(f.visitados) == 126 and min(f.visitados) == "192.168.1.129", "/25: 126 enderecos, so a metade certa (%d)" % len(f.visitados))
check(found[0]=="192.168.1.129" and any("126" in m for m in stubs.msgs), "/25: acha o aparelho e avisa 126 enderecos")
p, f, found, a = scan("10.0.4.20", "255.255.252.0", ["10.0.6.1"], {})
check(len(f.visitados) == 1022 and "10.0.6.1" in found, "/22: rede inteira varrida (outro /24 incluso)")
net.all_ip_configs = lambda: []
p, f, found, a = scan("192.168.1.50", "", [], {}); net.all_ip_configs = lambda: []
check(len(f.visitados) == 254, "mascara ilegivel: cai no /24 como antes")
p = None
f = Fake("192.168.1.50", "255.255.255.0", ["192.168.1.1"], {})
f.dorminhocos = {"192.168.1.77", "192.168.1.88"}
import logging
logs = []
NT.su.log = type("L", (), {"info": staticmethod(lambda *a, **k: logs.append(a[0] % a[1:])), "warning": staticmethod(lambda *a, **k: None), "debugWarning": staticmethod(lambda *a, **k: None)})
p = NT.GlobalPlugin(); found, a = p._discover_devices()
check("192.168.1.77" in found and "192.168.1.88" in found, "aparelho que ignora o 1o contato e achado na 2a passada ARP")
check(a.get("192.168.1.77") == "de:ad:be:ef:00:01", "o MAC dele tambem foi guardado")
check(any("arp_2a_passada=2" in l and "ping=1" in l and "found 3 device" in l for l in logs), "log resume a varredura por metodo: %s" % [l for l in logs if "device scan" in l])
print("\nRESULTADO:", "TUDO OK" if not fails else "%d FALHAS" % len(fails))
sys.exit(1 if fails else 0)
