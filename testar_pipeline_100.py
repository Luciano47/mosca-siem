#!/usr/bin/env python3
from pipeline_seguranca import PipelineSeguranca
from adaptadores import PROGRAMAS
ok = total = 0
def check(c):
    global ok, total; total += 1; ok += bool(c)
check(len(PROGRAMAS) == 25)
for nome, msg in PROGRAMAS.items():
    p = PipelineSeguranca(); r = p.processar(nome, msg, "1.2.3.4")
    check(r["programa"] == nome and r["firewall"] in ("ALLOW", "DENY"))
    check(p.siem.resumo()["eventos"] >= 1)
# 51 grave bloqueia
for msg in ["phishing detectado", "malware!", "quarentena .onion", "fatura.pdf.exe"]:
    for i in range(5):
        p = PipelineSeguranca(); r = p.processar("x", msg, f"9.9.9.{i}")
        check(r["ip_bloqueado"] and r["firewall"] == "DENY")
# 71 todos
for i in range(10):
    p = PipelineSeguranca(); rs = p.rodar_todos(ip=f"7.7.7.{i}")
    check(len(rs) == 25 and p.resumo()["ips_bloqueados"])
    check(p.siem.resumo()["alertas"] >= 15)
# 91 nft + painel
for i in range(9):
    p = PipelineSeguranca(); p.rodar_todos()
    check(any("drop" in c for c in p.resumo()["comandos_nft"]) and "Mosca SIEM" in p.siem.painel_html())
print(f"{ok}/{total}")
assert total == 100 and ok == 100
