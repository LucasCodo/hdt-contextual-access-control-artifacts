from copy import deepcopy
from dataclasses import dataclass, replace


@dataclass(frozen=True)
class Caso:
    id: str
    experimento: str
    variante: str
    descricao: str
    solicitacao: dict
    regras_esperadas: tuple[str, ...]


# Oráculo transcrito das tabelas em linguagem natural e da formalização da
# política de Alice. Nenhuma linha é preenchida a partir de saídas do OPA.
# Os códigos O1, O2 etc. são rótulos usados nos identificadores dos casos.
CONSULTAS_EQUIPE = {
    "O1": ("R01", "/api/v1/sensor-measurements/latest"),
    "O2": ("R02", "/api/v1/sensor-measurements/time-range"),
    "O4": ("R04", "/api/v1/health-classifications/latest/{typeServiceName}"),
    "O7": ("R05", "/api/v1/health-classifications/time-range"),
    "O11": ("R06", "/api/v1/sensor-measurements/service/{typeServiceName}"),
    "O12": ("R07", "/api/v1/sensor-measurements/service/{typeServiceName}/paged"),
    "O13": ("R08", "/api/v1/sensor-measurements/service/{typeServiceName}/time-range"),
    "O14": ("R09", "/api/v1/health-classifications/type-service-and-time"),
    "O15": ("R10", "/api/v1/health-classifications/latest-optimized/{typeServiceName}"),
    "O16": ("R11", "/api/v1/health-classifications/latest20/{typeServiceName}"),
    "O17": ("R12", "/api/v1/health-classifications/page-by-type-service"),
    "O18": ("R13", "/api/v1/health-classifications/latest-classification"),
    "O24": ("R14", "/api/v1/bioimpedance/{codigo}"),
    "O25": ("R15", "/api/v1/bioimpedance"),
    "O26": ("R16", "/api/v1/bioimpedance/date-range"),
    "O27": ("R17", "/api/v1/bioimpedance/count"),
}
CONSULTAS_FRANK = {"O1": "R35", "O2": "R36", "O7": "R37"}
TOPICOS = {
    "O41": ("mhub/hdt/hdt-alice/locationUpdate", {
        "PUBLICAR": ("R18", "celular-alice"), "ASSINAR": ("R19", "mobilidade-alice"),
    }),
    "O42": ("mhub/hdt/hdt-alice/behaviorEvent", {"PUBLICAR": ("R20", "celular-alice")}),
    "O43": ("mhub/hdt/hdt-alice/commands", {
        "PUBLICAR": ("R21", "mobilidade-alice"), "ASSINAR": ("R22", "celular-alice"),
    }),
    "O44": ("mhub/hdt/hdt-alice/heart_rate", {
        "PUBLICAR": ("R23", "celular-alice"), "ASSINAR": ("R24", "rtda-alice"),
    }),
    "O45": ("mhub/hdt/hdt-alice/blood_pressure", {
        "PUBLICAR": ("R25", "celular-alice"), "ASSINAR": ("R26", "rtda-alice"),
    }),
    "O46": ("mhub/hdt/hdt-alice/blood_oxygen", {
        "PUBLICAR": ("R27", "celular-alice"), "ASSINAR": ("R28", "rtda-alice"),
    }),
    "O47": ("mhub/hdt/hdt-alice/blood_glucose", {
        "PUBLICAR": ("R29", "celular-alice"), "ASSINAR": ("R30", "rtda-alice"),
    }),
    "O48": ("mhub/hdt/hdt-alice/temperature", {
        "PUBLICAR": ("R31", "celular-alice"), "ASSINAR": ("R32", "rtda-alice"),
    }),
    "O49": ("mhub/hdt-alice/service_topic/AnalyticsReading", {
        "PUBLICAR": ("R33", "rtda-alice"), "ASSINAR": ("R34", "persistencia-alice"),
    }),
}

INTERFACES = {(objeto, "GET"): rota for objeto, (_, rota) in CONSULTAS_EQUIPE.items()}
INTERFACES.update({("O3", "POST"): "/api/v1/bioimpedance"})
for objeto, (topico, operacoes) in TOPICOS.items():
    for acao in operacoes:
        INTERFACES[objeto, acao] = topico
    INTERFACES[objeto, "ASSINAR"] = topico

SUJEITOS = {
    "alice": {"monitorado": True},
    "bob": {"profissão": "MÉDICO", "organização": "ORG1", "lotação": "U2"},
    "carol": {"profissão": "ENFERMEIRO", "organização": "ORG1", "lotação": "U2"},
    "frank": {"profissão": "MÉDICO"},
    "eve": {"monitorado": True},
    "celular-alice": {},
    "mobilidade-alice": {},
    "rtda-alice": {},
    "persistencia-alice": {},
}

INSTANTE_VALIDO = "2026-11-09T10:00:00-03:00"
REGRA_EVENTO = "R38"
TIPO_EVENTO = "ALERTA_ALTERACOES_ESTRESSE"


def solicitar(sujeito, objeto, acao, instante=INSTANTE_VALIDO):
    return {
        "sujeito": {"identificador": sujeito, **SUJEITOS[sujeito]},
        "objeto": INTERFACES[objeto, acao],
        "ação": acao,
        "contexto": {"instante": instante},
    }


def casos_conformidade():
    permissoes = {}
    for objeto, (regra, _) in CONSULTAS_EQUIPE.items():
        permissoes["alice", objeto, "GET"] = "R00"
        permissoes["bob", objeto, "GET"] = regra
    for objeto, regra in CONSULTAS_FRANK.items():
        permissoes["frank", objeto, "GET"] = regra
    permissoes.update({
        ("carol", "O1", "GET"): "R01",
        ("carol", "O3", "POST"): "R03",
    })
    for objeto, (_, operacoes) in TOPICOS.items():
        for acao, (regra, sujeito) in operacoes.items():
            permissoes[sujeito, objeto, acao] = regra
        permissoes["alice", objeto, "ASSINAR"] = "R00"

    casos = []
    for objeto, acao in INTERFACES:
        for sujeito in SUJEITOS:
            regra = permissoes.get((sujeito, objeto, acao))
            esperado = (regra,) if regra else ()
            casos.append(Caso(
                f"E1-{objeto}-{acao}-{sujeito}", "E1", "vigente", f"{sujeito} solicita {acao} sobre {objeto}",
                solicitar(sujeito, objeto, acao), esperado,
            ))

    acao_incompativel = {"GET": "POST", "POST": "GET", "PUBLICAR": "ASSINAR", "ASSINAR": "PUBLICAR"}
    for objeto, acao in INTERFACES:
        autorizado = next(
            caso for caso in casos
            if caso.regras_esperadas and caso.solicitacao["objeto"] == INTERFACES[objeto, acao]
            and caso.solicitacao["ação"] == acao
        )
        entrada = deepcopy(autorizado.solicitacao)
        entrada["ação"] = acao_incompativel[acao]
        # A troca mantém a identidade e testa a autorização da outra ação.
        casos.append(Caso(f"E1-acao-{objeto}-{acao}", "E1", "vigente", "Alterar só a ação do caso permitido", entrada, ()))

    for atributo in ("profissão", "organização", "lotação"):
        entrada = solicitar("bob", "O2", "GET")
        del entrada["sujeito"][atributo]
        casos.append(Caso(f"E1-ausente-{atributo}", "E1", "vigente", f"Bob solicita O2 com {atributo} ausente", entrada, ()))

    entrada = solicitar("bob", "O2", "GET")
    entrada["objeto"] = "/api/v1/sensor-measurements/nao-catalogada"
    casos.append(Caso("E1-objeto-desconhecido", "E1", "vigente", "Rota sem regra de acesso", entrada, ()))
    entrada = solicitar("bob", "O2", "GET")
    entrada["sujeito"]["identificador"] = "medico-substituto"
    casos.append(Caso("E1-identidade-designada", "E1", "vigente", "Mesmo perfil profissional com outro identificador", entrada, ()))
    entrada = solicitar("alice", "O1", "GET")
    entrada["sujeito"]["monitorado"] = False
    casos.append(Caso("E1-titular-monitorada", "E1", "vigente", "Alice com monitoramento desativado solicita a última medição", entrada, ()))
    return casos


def casos_temporais():
    # O rótulo esperado é definido por cada fase observada, inclusive para a
    # comparação que apresenta ao OPA o instante constante das 10h.
    fases = (
        ("antes", "07:59:59", ()),
        ("inicio", "08:00:00", ("R02",)),
        ("durante", "10:00:00", ("R02",)),
        ("ultimo-segundo", "17:59:59", ("R02",)),
        ("fim", "18:00:00", ()),
        ("depois", "19:00:00", ()),
    )
    casos = []
    for fase, hora, regras_bob in fases:
        for sujeito, objeto, acao, esperado in (
            ("bob", "O2", "GET", regras_bob),
            ("alice", "O2", "GET", ("R00",)),
            ("celular-alice", "O44", "PUBLICAR", ("R23",)),
            ("rtda-alice", "O44", "ASSINAR", ("R24",)),
        ):
            entrada = solicitar(sujeito, objeto, acao, f"2026-11-09T{hora}-03:00")
            caso = Caso(f"E2-{fase}-{sujeito}", "E2", "vigente", f"{fase} do horário de Bob, {sujeito} sobre {objeto}", entrada, esperado)
            casos.append(caso)
            controle = deepcopy(entrada)
            controle["contexto"]["instante"] = INSTANTE_VALIDO
            casos.append(replace(caso, id=f"{caso.id}-fixo", variante="instante_fixo", solicitacao=controle))

    limites = (
        ("frank-antes", "frank", "O2", "GET", "2026-11-09T08:59:59-03:00", ()),
        ("frank-inicio", "frank", "O2", "GET", "2026-11-09T09:00:00-03:00", ("R36",)),
        ("frank-ultimo-segundo", "frank", "O2", "GET", "2026-12-09T08:59:59-03:00", ("R36",)),
        ("frank-fim", "frank", "O2", "GET", "2026-12-09T09:00:00-03:00", ()),
        ("bob-fim-utc", "bob", "O2", "GET", "2026-11-09T21:00:00Z", ()),
    )
    for nome, sujeito, objeto, acao, instante, esperado in limites:
        casos.append(Caso(f"E2-{nome}", "E2", "vigente", "Limite de intervalo da política", solicitar(sujeito, objeto, acao, instante), esperado))
    for sujeito, objeto, acao, esperado in (
        ("bob", "O2", "GET", ()), ("alice", "O2", "GET", ("R00",)), ("celular-alice", "O44", "PUBLICAR", ("R23",)),
    ):
        entrada = solicitar(sujeito, objeto, acao)
        entrada["contexto"] = {}
        casos.append(Caso(f"E2-sem-instante-{sujeito}", "E2", "vigente", "Solicitação sem horário observado", entrada, esperado))
    return casos


def casos_organizacao_e_revogacao():
    casos = []
    for unidade, esperado in (
        ("U3", ("R02",)), ("U2", ("R02",)), ("U1", ("R02",)), ("U4", ()), ("U5", ()),
    ):
        entrada = solicitar("bob", "O2", "GET")
        entrada["sujeito"]["lotação"] = unidade
        casos.append(Caso(f"E3-lotacao-{unidade}", "E3", "grafo_inicial", f"Bob lotado em {unidade}", entrada, esperado))
    entrada = solicitar("bob", "O2", "GET")
    entrada["sujeito"]["organização"] = "ORG2"
    casos.append(Caso("E3-organizacao", "E3", "vigente", "Bob na unidade superior com outro vínculo institucional", entrada, ()))

    # U3 muda de superior imediato de U2 para U4. U1 permanece ancestral.
    for unidade, antes, depois in (
        ("U2", ("R02",), ()), ("U4", (), ("R02",)), ("U1", ("R02",), ("R02",)),
    ):
        entrada = solicitar("bob", "O2", "GET")
        entrada["sujeito"]["lotação"] = unidade
        casos.append(Caso(f"E3-grafo-{unidade}-antes", "E3", "grafo_inicial", "Consulta com hierarquia inicial", entrada, antes))
        casos.append(Caso(f"E3-grafo-{unidade}-depois", "E3", "novo_superior", "Mesma consulta após a mudança de superior de U3", entrada, depois))

    # A retirada das três regras individuais ocorre enquanto o prazo de Frank
    # ainda está vigente. As solicitações são iguais nas duas condições.
    consultas = [
        ("frank", objeto, "GET", (regra,), ()) for objeto, regra in CONSULTAS_FRANK.items()
    ]
    consultas += [
        ("bob", "O2", "GET", ("R02",), ("R02",)),
        ("alice", "O2", "GET", ("R00",), ("R00",)),
        ("celular-alice", "O44", "PUBLICAR", ("R23",), ("R23",)),
    ]
    for sujeito, objeto, acao, antes, depois in consultas:
        entrada = solicitar(sujeito, objeto, acao)
        casos.append(Caso(f"E3-revogacao-{sujeito}-{objeto}-antes", "E3", "vigente", "Política antes da retirada de R35 a R37", entrada, antes))
        casos.append(Caso(f"E3-revogacao-{sujeito}-{objeto}-depois", "E3", "sem_permissoes_frank", "Mesma solicitação com R35 a R37 retiradas", entrada, depois))
    return casos


def criar_casos():
    return casos_conformidade() + casos_temporais() + casos_organizacao_e_revogacao()


def evento(acao, episodio, tipo=TIPO_EVENTO):
    return {"acao": acao, "episodio": episodio, "tipo": tipo}


def casos_eventos():
    # Os episódios esperados são definidos pela sequência do cenário antes da
    # execução. O estado observado é calculado pelo processamento das mensagens.
    etapas = (
        ("sem-evento", None, ()),
        ("outro-tipo", evento("iniciar", "sobrecarga-1", tipo="SOBRECARGA_CARDIOVASCULAR_ESFORCO_FISICO"), ()),
        ("inicio-1", evento("iniciar", "estresse-1"), ("estresse-1",)),
        ("inicio-duplicado", evento("iniciar", "estresse-1"), ("estresse-1",)),
        ("inicio-2", evento("iniciar", "estresse-2"), ("estresse-1", "estresse-2")),
        ("fim-1", evento("encerrar", "estresse-1"), ("estresse-2",)),
        ("fim-2", evento("encerrar", "estresse-2"), ()),
        ("fim-duplicado", evento("encerrar", "estresse-2"), ()),
        ("inicio-reenviado", evento("iniciar", "estresse-1"), ()),
        ("novo-episodio", evento("iniciar", "estresse-3"), ("estresse-3",)),
        ("fim-novo-episodio", evento("encerrar", "estresse-3"), ()),
    )
    estados = {}
    casos = []
    trilha = []
    for fase, mensagem, esperados in etapas:
        if mensagem and mensagem["tipo"] == TIPO_EVENTO:
            episodio = mensagem["episodio"]
            if mensagem["acao"] == "iniciar":
                estados.setdefault(episodio, "ativo")
            elif mensagem["acao"] == "encerrar":
                estados[episodio] = "encerrado"
        ativos = tuple(sorted(episodio for episodio, estado in estados.items() if estado == "ativo"))
        variante = "regra_eventual_ativa" if ativos else "regra_eventual_inativa"
        trilha.append({
            "etapa": fase,
            "evento": mensagem,
            "episodios_ativos_esperados": esperados,
            "episodios_ativos_observados": ativos,
            "regra_eventual_em_vigor": bool(ativos),
            "estado_correto": ativos == esperados,
        })

        for nome, sujeito, objeto, acao, esperado in (
            ("carol-historico", "carol", "O2", "GET", (REGRA_EVENTO,) if esperados else ()),
            ("carol-ultima-medicao", "carol", "O1", "GET", ("R01",)),
            ("bob-historico", "bob", "O2", "GET", ("R02",)),
            ("alice-historico", "alice", "O2", "GET", ("R00",)),
            ("eve-historico", "eve", "O2", "GET", ()),
            ("carol-classificacoes", "carol", "O7", "GET", ()),
            ("celular-publica", "celular-alice", "O44", "PUBLICAR", ("R23",)),
            ("rtda-assina", "rtda-alice", "O44", "ASSINAR", ("R24",)),
        ):
            casos.append(Caso(
                f"E4-{fase}-{nome}", "E4", variante, f"{fase}: {sujeito} solicita {acao} sobre {objeto}",
                solicitar(sujeito, objeto, acao), esperado,
            ))
        casos.append(Caso(
            f"E4-{fase}-carol-fora-do-horario", "E4", variante,
            f"{fase}: Carol solicita o histórico fora do horário autorizado",
            solicitar("carol", "O2", "GET", "2026-11-09T19:00:00-03:00"), (),
        ))
    return casos, trilha
