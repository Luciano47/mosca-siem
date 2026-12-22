#!/usr/bin/env python3
"""Programas de segurança rodando DENTRO do SIEM: o SIEM hospeda cada
programa, executa a checagem dele e já recebe o evento, sem sair do SIEM."""
from adaptadores import PROGRAMAS
from mosca_firewall import MoscaFirewall
from mosca_siem import MoscaSIEM

class ProgramaHospedado:
    """Um programa de segurança rodando dentro do SIEM."""
    def __init__(self, nome, evento_tipico):
        self.nome, self.evento_tipico = nome, evento_tipico
        self.execucoes = 0
    def executar(self, entrada=None):
        self.execucoes += 1
        return entrada or self.evento_tipico

class SIEMHospedeiro(MoscaSIEM):
    def __init__(self):
        super().__init__()
        self.firewall = MoscaFirewall()
        self.programas = {n: ProgramaHospedado(n, e) for n, e in PROGRAMAS.items()}

    def rodar_dentro(self, nome, entrada=None, ip="1.2.3.4"):
        prog = self.programas[nome]
        mensagem = prog.executar(entrada)
        ev = self.ingerir(nome, mensagem, ip)
        if ev["severidade"] >= 80 and ip not in self.firewall.bloqueados:
            self.firewall.bloquear_ip(ip)
            self.ingerir("mosca-firewall", f"bloqueio ip {ip} por {nome}", ip)
        return ev

    def rodar_todos_dentro(self, ip="1.2.3.4"):
        return [self.rodar_dentro(n, ip=ip) for n in self.programas]

if __name__ == "__main__":
    siem = SIEMHospedeiro()
    print(f"Programas dentro do SIEM: {len(siem.programas)}")
    siem.rodar_todos_dentro()
    print(siem.resumo())
    print("IPs bloqueados:", sorted(siem.firewall.bloqueados))
    open("painel.html", "w").write(siem.painel_html())
    print("Painel: painel.html")
