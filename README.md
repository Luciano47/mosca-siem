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

## Outros programas no SIEM

`adaptadores.py` liga 25 programas de segurança (phishing, Varejeira, Fecha Portas,
Instalador, Wi-Fi, logs, IoT, Nuvem, Hospital, Energia, Mosca Linux,
Proteção Celular, Vite, Guardião, Armadilha, Fortaleza, Cofre, senha
vazada, backup, automação, MoscaScan, País Digital, Morfeu, Anti-Hacker,
Vapor Barato, Mosca Firewall) mandando eventos para a Mosca SIEM.

```bash
python3 adaptadores.py
python3 testar_adaptadores_100.py  # prova: 100/100
```

## Pipeline completo

`pipeline_seguranca.py`: programas de segurança -> Mosca Firewall -> Mosca
SIEM. Evento grave (severidade 80+) bloqueia o IP no firewall e vira
alerta no SIEM, com painel.

```bash
python3 pipeline_seguranca.py
python3 testar_pipeline_100.py  # prova: 100/100
```

## Rodando dentro do SIEM

`dentro_do_siem.py`: o SIEM hospeda os 25 programas de segurança e executa
cada um dentro dele, recebendo o evento na hora e bloqueando IP grave no
firewall embutido.

```bash
python3 dentro_do_siem.py
python3 testar_dentro_100.py  # prova: 100/100
```
