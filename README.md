# Artefatos Experimentais — Controle de Acesso Contextual para Gêmeos Digitais Humanos

Este pacote reúne os scripts, políticas, matrizes de casos, configurações de contêineres e resultados arquivados dos experimentos **E1–E6** do artigo *"Um Modelo de Controle de Acesso Contextual para Gêmeos Digitais Humanos em Saúde Laboral e Mental"*.

O cenário de avaliação modela a trabalhadora fictícia **Alice**, acompanhada continuamente por um Gêmeo Digital Humano (GDH). A identidade `celular-alice` publica medições fisiológicas sintéticas nos tópicos MQTT assinados pelo serviço de análise, enquanto profissionais de saúde e a titular consultam dados por interfaces HTTP.

## Estrutura do pacote

```text
.
├── executar.py                 # Executor de E1 a E4 (Python + OPA via Docker)
├── casos.py                    # Oráculo e matriz de casos (E1–E4)
├── politica_alice.rego         # Módulo Rego v1 da política de Alice
├── bnf/                        # Experimento E6 (gramática BNF, compilador e ablação)
│   ├── grammar.bnf             # Gramática BNF em inglês
│   ├── alice_policy.hdtpol     # Política canônica (R00–R39)
│   ├── compiler.py             # Parser, validador estático e transpilador BNF -> Rego v1
│   └── run_bnf_experiments.py  # Executor de E6 (validação estática, equivalência e ablação)
├── latencia/                   # Experimento E5 (propagação e desempenho em contêineres)
│   ├── compose.yaml            # Topologia isolada (Mosquitto, OPA, Envoy e medidor)
│   ├── medir.py                # Medição de latência e checagem de decisões HTTP
│   ├── padronizar.py           # Campanha com limites de 0,25 / 0,50 / 1,00 vCPU
│   ├── comparar.py             # Validação de campanhas e geração de gráfico PDF
│   ├── rodar_e5_expandido.py   # Orquestrador de E5.1, E5.2a, E5.2b e E5.3
│   ├── e5_1_breakdown.py       # E5.1: breakdown por estágio (MQTT -> pact -> OPA -> Envoy)
│   ├── e5_2_hotpath.py         # E5.2a: sobrecarga do hot path (baseline vs. authz)
│   ├── e5_2b_escala_regras.py  # E5.2b: escala do tempo de decisão por nº de regras
│   ├── envoy.yaml              # Configuração do gateway Envoy (JWT + ext_authz gRPC)
│   ├── envoy_authz.yaml        # Envoy com ext_authz habilitado (E5.2a)
│   ├── envoy_baseline.yaml     # Envoy sem ext_authz para baseline (E5.2a)
│   ├── opa.yaml                # Plugin envoy_ext_authz_grpc do OPA
│   └── mosquitto.conf          # Broker MQTT privado do ensaio
├── resultados/                 # Resultados arquivados citados no artigo
│   ├── 20261127T014214.451574Z/       # E1–E4 (511 casos)
│   ├── BNF-20261201T180632Z/          # E6 (BNF, 511 casos + TTL + ablação nos 3 eixos)
│   ├── E5-20261117T140419.462542Z/    # E5 piloto (40 ciclos)
│   ├── E5-PAD-20261117T142943.389132Z/# E5 campanha padronizada (3 blocos x 3 limites de CPU)
│   └── E5-EXP-20261208T164919Z/       # E5 expandido (E5.1, E5.2a, E5.2b e E5.3)
├── requirements.txt            # Dependência opcional (reportlab para gráfico do E5)
├── CITATION.cff                # Metadados de citação
├── .zenodo.json                # Metadados de integração GitHub -> Zenodo
├── .gitignore
└── LICENSE                     # Licença MIT
```

## Pré-requisitos

- **Python 3.12+** (E1–E4 e E6 usam apenas a biblioteca padrão do Python).
- **Docker** (e **Docker Compose v2** para o E5).
  - Por padrão, `executar.py` e `bnf/run_bnf_experiments.py` executam o OPA via imagem oficial `openpolicyagent/opa:1.21.2` (`--opa-image`).
  - Caso prefira usar um binário local do OPA, informe `--opa /caminho/para/opa`.
- **ReportLab** (opcional, apenas para regerar o PDF de gráfico do E5):

```bash
pip install -r requirements.txt
```

Todos os comandos abaixo assumem que o terminal está na raiz deste pacote.

---

## E1–E4: Conformidade, Horário Observado, Hierarquia/Revogação e Eventos

Execute todos os experimentos E1–E4:

```bash
python -B executar.py
```

Para executar um experimento específico, use `--experimento E1`, `E2`, `E3` ou `E4`. Para comparar um módulo Rego independente em E1 e E2, use `--referencia caminho/para/politica_referencia.rego`.

Cada execução grava em `resultados/<timestamp>/` o módulo avaliado, `casos.json`, `resultados.csv` e `resumo.json` (incluindo versões e somas SHA-256). O código de saída `0` indica concordância integral entre decisões, listas de regras satisfeitas e o oráculo de `casos.py`.

### Resultados arquivados (E1–E4)

| Condição | Decisões corretas | Autorizações indevidas | Negativas indevidas |
|---|---:|---:|---:|
| E1, política de Alice | 356/356 | 0/293 | 0/63 |
| E2, horário observado (todos os casos) | 32/32 | 0/7 | 0/25 |
| E2, horário observado (pares) | 24/24 | 0/3 | 0/21 |
| E2, horário fixo (comparador) | 21/24 | 3/3 | 0/21 |
| E3, hierarquia e revogação | 24/24 | 0/8 | 0/16 |
| E4, ciclo de eventos (`ALERTA_ALTERACOES_ESTRESSE`) | 99/99 (11/11 estados) | 0/39 | 0/60 |

Arquivos arquivados: [resumo.json](resultados/20261127T014214.451574Z/resumo.json) · [resultados.csv](resultados/20261127T014214.451574Z/resultados.csv).

---

## E6: Validação da Gramática BNF e Ablação Causal nos Três Eixos

Execute a suíte BNF completa (validação estática, transpilação para Rego v1, checagem `opa check --strict`, equivalência nos 511 casos, expiração `EVENT ... FOR` e ablação pareada nos três eixos):

```bash
python -B bnf/run_bnf_experiments.py
```

Na execução arquivada (`BNF-20261201T180632Z`, OPA `1.21.2`), o compilador validou **41/41 regras BNF** (`R00`–`R39` + `R40_TTL`), rejeitou estaticamente **15/15 políticas malformadas** (9 classes de erro), reproduziu **511/511 decisões e listas de regras** (`0` AI, `0` NI) e verificou **4/4** casos de expiração automática por `FOR 1800`.

| Eixo avaliado | Condição completa | Condição ablada / estática |
|---|---|---|
| Situação operacional — tempo (`n=24`) | `0/3` AI, `0/21` NI | `3/3` AI, `0/21` NI |
| Situação operacional — escopo `SCOPE` (`n=12`) | `0/5` AI, `0/7` NI | `4/5` AI, `0/7` NI |
| Consentimento vigente — regra em P (`n=12`) | `0/3` AI, `0/9` NI | Sem revogação (`R35`–`R37` retidas): `3/3` AI, `0/9` NI |
| Estado clínico `WHEN EPISODE` (`n=99`) | `0/39` AI, `0/60` NI | Estático restritivo: `0/39` AI, `5/60` NI · Estático permissivo: `6/39` AI, `0/60` NI |

Arquivos arquivados: [resumo_bnf.json](resultados/BNF-20261201T180632Z/resumo_bnf.json) · [politica_gerada.rego](resultados/BNF-20261201T180632Z/politica_gerada.rego) · [ablacao_3_eixos.csv](resultados/BNF-20261201T180632Z/ablacao_3_eixos.csv).

---

## E5: Tempo de Aplicação de Mudanças em Consulta HTTP

O E5 executa Mosquitto, o gestor de políticas (`pact`), OPA e Envoy em uma rede Docker isolada (`latencia/compose.yaml`), medindo a latência entre a publicação de um evento MQTT (`CRITICAL_HIGH` / `NORMAL`) e a observação da mudança de decisão (`200` / `403`) no gateway Envoy.

### Carga das imagens Docker (asset da Release no GitHub)

Como o `compose.yaml` utiliza imagens pré-compiladas (`pull_policy: never`), baixe o arquivo `imagens-docker-e5-linux-amd64.tar.gz` na [Release `v1.0.0` no GitHub](https://github.com/LucasCodo/hdt-contextual-access-control-artifacts/releases/tag/v1.0.0) (SHA-256: `4dbe62ab471a71d8942d8771a4ff1d557039ae85392c37e820daf8213f9d6f00`) e carregue-o antes de executar o E5:

```bash
docker load -i imagens-docker-e5-linux-amd64.tar.gz
```

> **Nota de arquitetura:** as imagens foram compiladas para `linux/amd64`. Em hosts `arm64`, a execução ocorrerá sob emulação e alterará as latências medidas.

### Execução isolada e campanha padronizada

Para rodar um ensaio único (5 ciclos de aquecimento + 40 ciclos medidos) a partir de `latencia/`:

```bash
cd latencia
docker compose -p gdh-latencia-e5 up --abort-on-container-exit --exit-code-from medir
docker compose -p gdh-latencia-e5 down
```

Para executar a campanha padronizada com limites de `0,25`, `0,50` e `1,00` vCPU e `512 MiB` por contêiner (3 blocos com rotação da ordem dos perfis, 120 ativações e 120 revogações por perfil) e gerar o gráfico:

```bash
cd latencia
python -B padronizar.py --maquina "Maquina-A"
python -B comparar.py "../resultados/<pasta-da-campanha>"
```

Arquivos arquivados do E5:
- Piloto: [resumo.json](resultados/E5-20261117T140419.462542Z/resumo.json) · [latencias.csv](resultados/E5-20261117T140419.462542Z/latencias.csv)
- Campanha padronizada: [protocolo.json](resultados/E5-PAD-20261117T142943.389132Z/protocolo.json) · [ambiente.json](resultados/E5-PAD-20261117T142943.389132Z/ambiente.json) · [grafico.csv](resultados/E5-PAD-20261117T142943.389132Z/grafico.csv) · [grafico.pdf](resultados/E5-PAD-20261117T142943.389132Z/grafico.pdf)

### Experimentos expandidos: E5.1, E5.2a, E5.2b e E5.3

Para reproduzir a decomposição por estágio (**E5.1**), a sobrecarga do *hot path* com Envoy (`envoy_baseline.yaml` vs. `envoy_authz.yaml`, **E5.2a**), a escala do tempo de decisão conforme o número de regras (**E5.2b**) e o *footprint* de recursos dos contêineres (**E5.3**):

```bash
cd latencia
python -B rodar_e5_expandido.py
```

Arquivos arquivados do E5 expandido: [resumo_consolidado.json](resultados/E5-EXP-20261208T164919Z/resumo_consolidado.json) · [resumo_e5_3.json](resultados/E5-EXP-20261208T164919Z/resumo_e5_3.json).

---

## Licença e Citação

Distribuído sob a licença MIT (ver [LICENSE](LICENSE)). Para citar este pacote, utilize os metadados em [CITATION.cff](CITATION.cff).
