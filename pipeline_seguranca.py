#!/usr/bin/env python3
"""Pipeline: programas de segurança -> Mosca Firewall -> Mosca SIEM.
Evento grave bloqueia o IP no firewall e vira alerta no SIEM."""
from adaptadores import PROGRAMAS
from mosca_firewall import MoscaFirewall
from mosca_siem import MoscaSIEM

class PipelineSeguranca:
    def __init__(self):
        self.firewall = MoscaFirewall()
        self.siem = MoscaSIEM()
        self.firewall.permitir("0.0.0.0/0", 443)

    def processar(self, programa, mensagem, ip="1.2.3.4", porta=443):
        ev = self.siem.ingerir(programa, mensagem, ip)
        decisao = self.firewall.decidir(ip, porta)
        if ev["severidade"] >= 80 and ip not in self.firewall.bloqueados:
            self.firewall.bloquear_ip(ip)
            decisao = "DENY"
            self.siem.ingerir("mosca-firewall", f"bloqueio ip {ip} por {programa}", ip)
        return {"programa": programa, "severidade": ev["severidade"],
                "firewall": decisao, "ip_bloqueado": ip in self.firewall.bloqueados}

    def rodar_todos(self, ip="1.2.3.4"):
        return [self.processar(p, m, ip) for p, m in PROGRAMAS.items()]

    def resumo(self):
        return {"programas": len(PROGRAMAS),
                "ips_bloqueados": sorted(self.firewall.bloqueados),
                "siem": self.siem.resumo(),
                "comandos_nft": self.firewall.comandos_nft()}

if __name__ == "__main__":
    pipe = PipelineSeguranca()
    for r in pipe.rodar_todos():
        print(r)
    print(pipe.resumo()["siem"], "bloqueados:", pipe.resumo()["ips_bloqueados"])
    open("painel.html", "w").write(pipe.siem.painel_html())
    print("Painel SIEM: painel.html")
