# Mosca SIEM 🪰

SIEM defensivo: centraliza eventos dos programas de segurança, correlaciona
por IP, classifica severidade e gera painel de alertas. Mosca de Segurança
sempre ativa.

Regras: brute force, phishing, port scan, quarentena/bloqueio, origem
suspeita (.onion/Tor/dupla extensão), hash desconhecido, malware e acesso
negado. Mesmo IP com 3+ eventos suspeitos vira alerta crítico (100).

## Como rodar (Linux, Python 3)

```bash
python3 mosca_siem.py
python3 testar_100.py        # prova: 100/100
python3 testar_mosca_100.py  # Mosca: 100/100
```

Gera `painel.html` com os alertas. Aceita eventos em texto ou JSON
(`{"fonte": "...", "mensagem": "...", "ip": "..."}`).

Limite honesto: é um SIEM educacional/de laboratório na máquina do dono,
não substitui um SIEM corporativo (Wazuh/Splunk) em produção.

## Aberto para estudantes e universidades

Estudantes e universidades podem usar, estudar e adaptar este projeto em
aulas e trabalhos, sob a licença MIT. Issues e pull requests são bem-vindos.
