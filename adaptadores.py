#!/usr/bin/env python3
"""Adaptadores: cada programa manda seus eventos para a Mosca SIEM."""
from mosca_siem import MoscaSIEM

# programa -> evento típico que ele emite
PROGRAMAS = {
    "detector-phishing": "phishing detectado link suspeito",
    "mosca-varejeira": "quarentena origem suspeita .onion",
    "fecha-portas": "porta perigosa aberta",
    "escudo-instalador": "bloqueio instalador fatura.pdf.exe",
    "monitor-wifi": "aparelho desconhecido na rede",
    "analisador-logs": "login falhou varias vezes",
    "escudo-iot": "aparelho desconhecido bloqueado",
    "escudo-nuvem": "acesso negado ip estranho",
    "escudo-hospital": "acesso negado tentativas",
    "escudo-energia": "comando perigoso bloqueado",
    "mosca-linux": "processo suspeito hash desconhecido",
    "protecao-celular": "app suspeito bloqueado",
    "escudo-vite": "malware backdoor detectado",
    "guardiao": "hash desconhecido arquivo alterado",
    "armadilha-mosca": "scan armadilha acionada",
    "fortaleza": "acesso negado chave errada",
    "cofre-senhas": "login negado",
    "detector-senha-vazada": "senha vazada phishing",
    "backup-criptografado": "backup concluido",
    "moscascan-auto": "quarentena arquivo do carro",
    "pais-digital-morfeu": "hash de ameaca recebido",
    "morfeu": "estranho bloqueado sem responsavel",
    "escudo-anti-hacker": "scan brute login falhou",
    "vapor-barato": "comando nao autorizado bloqueado",
    "mosca-firewall": "bloqueio porta perigosa",
}

def rodar_todos(siem=None, ip="1.2.3.4"):
    siem = siem or MoscaSIEM()
    for programa, evento in PROGRAMAS.items():
        siem.ingerir(programa, evento, ip)
    return siem

if __name__ == "__main__":
    siem = rodar_todos()
    print(f"Programas ligados: {len(PROGRAMAS)}")
    print(siem.resumo())
    open("painel.html", "w").write(siem.painel_html())
    print("Painel: painel.html")
