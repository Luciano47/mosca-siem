#!/usr/bin/env python3
from mosca_siem import MoscaSIEM
ok = total = 0
def check(cond):
    global ok, total
    total += 1
    if cond: ok += 1

casos = [
    ("phishing detectado", "phishing", 80), ("link suspeito golpe", "phishing", 80),
    ("login falhou", "brute_force", 70), ("login negado", "brute_force", 70),
    ("scan de portas", "port_scan", 60), ("porta perigosa", "port_scan", 60),
    ("arquivo em quarentena", "quarentena", 75), ("bloqueio feito", "quarentena", 75),
    ("destino .onion", "origem_suspeita", 85), ("fatura.pdf.exe", "origem_suspeita", 85),
    ("hash desconhecido", "hash_desconhecido", 65), ("malware achado", "malware", 95),
    ("ransomware!", "malware", 95), ("acesso negado", "acesso_negado", 50),
]
for i in range(5):
    for msg, regra, sev in casos:
        s = MoscaSIEM(); ev = s.ingerir(f"prog{i}", msg, f"10.0.0.{i}")
        check(regra in ev["regras"] and ev["severidade"] >= sev and len(s.alertas) == 1)
# 70
for i in range(10):
    s = MoscaSIEM(); ev = s.ingerir("ok", f"evento normal {i}")
    check(ev["severidade"] == 10 and not s.alertas)
# 80 correlação
for n in range(5):
    s = MoscaSIEM()
    for i in range(3): s.ingerir("p", "phishing", f"9.9.9.{n}")
    check(any(a["severidade"] == 100 for a in s.alertas) and s.resumo()["criticos"] >= 1)
# 85 json + painel + resumo
for i in range(5):
    s = MoscaSIEM()
    s.ingerir_linha('{"fonte":"x","mensagem":"malware","ip":"1.1.1.1"}')
    s.ingerir_linha("linha de log comum")
    r = s.resumo(); html = s.painel_html()
    check(r["eventos"] == 2 and r["alertas"] == 1 and "Mosca SIEM" in html and "malware" in html)
# 90 mosca ativa + hash
for i in range(10):
    s = MoscaSIEM(); ev = s.ingerir("f", "phishing")
    check(s.mosca is not None and len(ev["hash"]) == 16)
print(f"{ok}/{total}")
assert total == 100 and ok == 100
