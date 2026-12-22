#!/usr/bin/env python3
from dentro_do_siem import SIEMHospedeiro
ok = total = 0
def check(c):
    global ok, total; total += 1; ok += bool(c)
s = SIEMHospedeiro(); check(len(s.programas) == 25)
for nome in s.programas:
    s2 = SIEMHospedeiro(); ev = s2.rodar_dentro(nome)
    check(ev["fonte"] == nome and s2.programas[nome].execucoes == 1)
    check(s2.resumo()["eventos"] >= 1)
# 51
for i in range(15):
    s3 = SIEMHospedeiro(); s3.rodar_todos_dentro(ip=f"7.7.7.{i}")
    check(s3.resumo()["alertas"] >= 15 and s3.firewall.bloqueados)
# 66 grave dentro bloqueia
for msg in ["phishing", "malware", "quarentena .onion"]:
    for i in range(5):
        s4 = SIEMHospedeiro(); s4.rodar_dentro("detector-phishing", msg, f"9.9.9.{i}")
        check(f"9.9.9.{i}" in s4.firewall.bloqueados)
# 81 painel/resumo
for i in range(19):
    s5 = SIEMHospedeiro(); s5.rodar_todos_dentro()
    check("Mosca SIEM" in s5.painel_html() and s5.resumo()["criticos"] >= 1)
print(f"{ok}/{total}")
assert total == 100 and ok == 100
