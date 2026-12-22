#!/usr/bin/env python3
"""Mosca Firewall: regras allow/deny, padrão negar, gera comandos nft/iptables.
Não executa nada sozinho: o dono revisa e aplica."""
import ipaddress
from mosca_seguranca import MoscaSeguranca

PORTAS_PERIGOSAS = {23, 445, 3389, 5900, 6379, 27017}

class MoscaFirewall:
    def __init__(self):
        self.mosca = MoscaSeguranca()
        self.regras = []      # (acao, ip_ou_rede, porta)
        self.bloqueados = set()
        self.eventos_siem = []

    def permitir(self, rede, porta):
        ipaddress.ip_network(rede, strict=False)
        assert 1 <= int(porta) <= 65535
        self.regras.append(("allow", rede, int(porta)))

    def bloquear_ip(self, ip):
        ipaddress.ip_address(ip)
        self.bloqueados.add(ip)
        self._evento(f"bloqueio ip {ip}")
        self.mosca.vigiar("mosca-firewall", "bloqueio")

    def decidir(self, ip, porta):
        porta = int(porta)
        if ip in self.bloqueados:
            self._evento(f"bloqueado {ip}:{porta}")
            return "DENY"
        if porta in PORTAS_PERIGOSAS:
            self._evento(f"porta perigosa {porta} de {ip} bloqueado")
            return "DENY"
        for acao, rede, p in self.regras:
            if p == porta and ipaddress.ip_address(ip) in ipaddress.ip_network(rede, strict=False):
                return "ALLOW"
        self._evento(f"acesso negado padrao {ip}:{porta}")
        return "DENY"  # padrão: negar

    def _evento(self, msg):
        self.eventos_siem.append({"fonte": "mosca-firewall", "mensagem": msg})

    def comandos_nft(self):
        linhas = ["nft add table inet mosca",
                  "nft add chain inet mosca input { type filter hook input priority 0 \\; policy drop \\; }",
                  "nft add rule inet mosca input ct state established,related accept",
                  "nft add rule inet mosca input iif lo accept"]
        for ip in sorted(self.bloqueados):
            linhas.append(f"nft add rule inet mosca input ip saddr {ip} drop")
        for acao, rede, porta in self.regras:
            linhas.append(f"nft add rule inet mosca input ip saddr {rede} tcp dport {porta} accept")
        return linhas

if __name__ == "__main__":
    fw = MoscaFirewall()
    fw.permitir("192.168.0.0/24", 22)
    fw.permitir("0.0.0.0/0", 443)
    fw.bloquear_ip("1.2.3.4")
    for ip, porta in [("192.168.0.10", 22), ("8.8.8.8", 22), ("8.8.8.8", 443),
                      ("1.2.3.4", 443), ("8.8.8.8", 23), ("8.8.8.8", 3389)]:
        print(ip, porta, fw.decidir(ip, porta))
    print("\n".join(fw.comandos_nft()))
    print("Eventos p/ SIEM:", fw.eventos_siem)
