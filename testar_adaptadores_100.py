#!/usr/bin/env python3
from adaptadores import PROGRAMAS, rodar_todos
from mosca_siem import MoscaSIEM
ok = total = 0
def check(c):
    global ok, total; total += 1; ok += bool(c)
check(len(PROGRAMAS) == 25)
for nome, evento in PROGRAMAS.items():
    s = MoscaSIEM(); ev = s.ingerir(nome, evento, "1.2.3.4")
    check(ev["fonte"] == nome and ev["severidade"] >= 10)
    check(isinstance(ev["regras"], list))
# 61
s = rodar_todos()
r = s.resumo()
check(r["eventos"] == 25)
check(r["alertas"] >= 15)
check(r["criticos"] >= 1)
check(len(r["por_fonte"]) == 25)
check("Mosca SIEM" in s.painel_html())
for regra in ["phishing", "quarentena", "port_scan", "brute_force", "malware"]:
    check(regra in r["por_regra"])
# 71: repetir pipeline 29x estável
for i in range(39):
    s2 = rodar_todos(ip=f"10.0.0.{i}")
    check(s2.resumo()["eventos"] == 25)
print(f"{ok}/{total}")
assert total == 100 and ok == 100
