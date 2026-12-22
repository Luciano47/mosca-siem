#!/usr/bin/env python3
"""Mosca SIEM: centraliza eventos dos programas, correlaciona e alerta."""
import hashlib, json, re
from collections import Counter, defaultdict
from mosca_seguranca import MoscaSeguranca

REGRAS = [
    ("brute_force", r"login.*(falh|fail|negad)", 70),
    ("phishing", r"phishing|golpe|link suspeito", 80),
    ("port_scan", r"scan|varredura de portas|porta.*perigosa", 60),
    ("quarentena", r"quarentena|bloquead|bloqueio", 75),
    ("origem_suspeita", r"\.onion|tor|dupla extens|fatura\.pdf\.exe", 85),
    ("hash_desconhecido", r"hash desconhecido|hash.*nao reconhecido", 65),
    ("malware", r"malware|virus|trojan|ransomware", 95),
    ("acesso_negado", r"acesso negado|permissao negada", 50),
]

class MoscaSIEM:
    def __init__(self):
        self.mosca = MoscaSeguranca()
        self.eventos = []
        self.alertas = []

    def ingerir(self, fonte, mensagem, ip="local"):
        texto = str(mensagem).lower()
        achados = [(n, s) for n, pad, s in REGRAS if re.search(pad, texto)]
        severidade = max([s for _, s in achados], default=10)
        ev = {"fonte": fonte, "mensagem": str(mensagem), "ip": ip,
              "regras": [n for n, _ in achados], "severidade": severidade,
              "hash": hashlib.sha256(f"{fonte}|{mensagem}|{ip}".encode()).hexdigest()[:16]}
        self.eventos.append(ev)
        if severidade >= 50:
            self.alertas.append(ev)
            self.mosca.vigiar("mosca-siem", "alerta")
        # correlação: mesmo IP com 3+ eventos vira alerta crítico
        do_ip = [e for e in self.eventos if e["ip"] == ip and e["severidade"] >= 50]
        if len(do_ip) >= 3 and not any(a.get("correlacao") == ip for a in self.alertas):
            crit = dict(ev, severidade=100, correlacao=ip,
                        mensagem=f"CORRELACAO: {len(do_ip)} eventos suspeitos do IP {ip}")
            self.alertas.append(crit)
        return ev

    def ingerir_linha(self, linha):
        try:
            d = json.loads(linha)
            return self.ingerir(d.get("fonte", "?"), d.get("mensagem", ""), d.get("ip", "local"))
        except Exception:
            return self.ingerir("log", linha)

    def resumo(self):
        return {"eventos": len(self.eventos), "alertas": len(self.alertas),
                "por_fonte": dict(Counter(e["fonte"] for e in self.eventos)),
                "por_regra": dict(Counter(r for e in self.eventos for r in e["regras"])),
                "criticos": sum(1 for a in self.alertas if a["severidade"] >= 90)}

    def painel_html(self):
        linhas = "".join(
            f"<tr><td>{a['severidade']}</td><td>{a['fonte']}</td><td>{a['ip']}</td>"
            f"<td>{','.join(a['regras'])}</td><td>{a['mensagem']}</td></tr>"
            for a in sorted(self.alertas, key=lambda x: -x["severidade"]))
        r = self.resumo()
        return (f"<!doctype html><html lang=pt-BR><meta charset=utf-8>"
                f"<title>Mosca SIEM</title><body style='background:#0a111e;color:#eef'>"
                f"<h1>🪰 Mosca SIEM</h1><p>Eventos {r['eventos']} · Alertas {r['alertas']} · Críticos {r['criticos']}</p>"
                f"<table border=1 cellspacing=0 cellpadding=6><tr><th>Sev</th><th>Fonte</th><th>IP</th><th>Regras</th><th>Mensagem</th></tr>{linhas}</table></body></html>")

if __name__ == "__main__":
    siem = MoscaSIEM()
    exemplos = [
        ("detector-phishing", "phishing detectado link suspeito", "1.2.3.4"),
        ("mosca-varejeira", "quarentena destino .onion fatura.pdf.exe", "1.2.3.4"),
        ("fecha-portas", "porta perigosa aberta scan", "1.2.3.4"),
        ("monitor-wifi", "aparelho novo na rede", "local"),
        ("login", "login falhou 5 vezes", "5.6.7.8"),
    ]
    for f, m, ip in exemplos:
        print(siem.ingerir(f, m, ip))
    print(siem.resumo())
    open("painel.html", "w").write(siem.painel_html())
    print("Painel: painel.html")
