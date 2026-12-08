package hdt.alice

import rego.v1

default allow := false

allow if count(regras_aplicaveis) > 0

decisao := {"allow": allow, "regras": sort(regras_aplicaveis)}

objetos_leitura_http := {
	"/api/v1/sensor-measurements/latest",
	"/api/v1/sensor-measurements/time-range",
	"/api/v1/health-classifications/latest/{typeServiceName}",
	"/api/v1/health-classifications/time-range",
	"/api/v1/sensor-measurements/service/{typeServiceName}",
	"/api/v1/sensor-measurements/service/{typeServiceName}/paged",
	"/api/v1/sensor-measurements/service/{typeServiceName}/time-range",
	"/api/v1/health-classifications/type-service-and-time",
	"/api/v1/health-classifications/latest-optimized/{typeServiceName}",
	"/api/v1/health-classifications/latest20/{typeServiceName}",
	"/api/v1/health-classifications/page-by-type-service",
	"/api/v1/health-classifications/latest-classification",
	"/api/v1/bioimpedance/{codigo}",
	"/api/v1/bioimpedance",
	"/api/v1/bioimpedance/date-range",
	"/api/v1/bioimpedance/count",
}

topicos_leitura_mqtt := {
	"mhub/hdt/hdt-alice/locationUpdate",
	"mhub/hdt/hdt-alice/behaviorEvent",
	"mhub/hdt/hdt-alice/commands",
	"mhub/hdt/hdt-alice/heart_rate",
	"mhub/hdt/hdt-alice/blood_pressure",
	"mhub/hdt/hdt-alice/blood_oxygen",
	"mhub/hdt/hdt-alice/blood_glucose",
	"mhub/hdt/hdt-alice/temperature",
	"mhub/hdt-alice/service_topic/AnalyticsReading",
}

regras_aplicaveis contains "R00" if {
	input.sujeito.identificador == "alice"
	input.sujeito.monitorado == true
	input["ação"] == "GET"
	input.objeto in objetos_leitura_http
}

regras_aplicaveis contains "R00" if {
	input.sujeito.identificador == "alice"
	input.sujeito.monitorado == true
	input["ação"] == "ASSINAR"
	input.objeto in topicos_leitura_mqtt
}

regras_aplicaveis contains id if {
	some id, regra in regras
	input.objeto == regra.objeto
	input["ação"] == regra.acao
	sujeito := input.sujeito.identificador
	sujeito in regra.sujeitos
	condicao_sujeito(sujeito)
}

profissoes_sesi := {"bob": "MÉDICO", "carol": "ENFERMEIRO"}

condicao_sujeito(sujeito) if {
	input.sujeito["profissão"] == profissoes_sesi[sujeito]
	alcance_sesi
	durante("2026-11-09T08:00:00-03:00", "2026-11-09T18:00:00-03:00")
}

condicao_sujeito("frank") if {
	input.sujeito["profissão"] == "MÉDICO"
	durante("2026-11-09T09:00:00-03:00", "2026-12-09T09:00:00-03:00")
}

condicao_sujeito(sujeito) if {
	sujeito in {
		"celular-alice",
		"mobilidade-alice",
		"rtda-alice",
		"persistencia-alice",
	}
}

unidade_referencia := "U3"

grafo_unidades := {
	"U3": {"U2"},
	"U2": {"U1"},
	"U1": set(),
}

alcance_sesi if {
	input.sujeito["organização"] == "ORG1"
	unidades_alcancadas := graph.reachable(grafo_unidades, {unidade_referencia})
	input.sujeito["lotação"] in unidades_alcancadas
}

durante(inicio, fim) if {
	instante := time.parse_rfc3339_ns(input.contexto.instante)
	instante >= time.parse_rfc3339_ns(inicio)
	instante < time.parse_rfc3339_ns(fim)
}

regras := {
	"R01": {"objeto": "/api/v1/sensor-measurements/latest", "acao": "GET", "sujeitos": {"bob", "carol"}},
	"R02": {"objeto": "/api/v1/sensor-measurements/time-range", "acao": "GET", "sujeitos": {"bob"}},
	"R03": {"objeto": "/api/v1/bioimpedance", "acao": "POST", "sujeitos": {"carol"}},
	"R04": {"objeto": "/api/v1/health-classifications/latest/{typeServiceName}", "acao": "GET", "sujeitos": {"bob"}},
	"R05": {"objeto": "/api/v1/health-classifications/time-range", "acao": "GET", "sujeitos": {"bob"}},
	"R06": {"objeto": "/api/v1/sensor-measurements/service/{typeServiceName}", "acao": "GET", "sujeitos": {"bob"}},
	"R07": {"objeto": "/api/v1/sensor-measurements/service/{typeServiceName}/paged", "acao": "GET", "sujeitos": {"bob"}},
	"R08": {"objeto": "/api/v1/sensor-measurements/service/{typeServiceName}/time-range", "acao": "GET", "sujeitos": {"bob"}},
	"R09": {"objeto": "/api/v1/health-classifications/type-service-and-time", "acao": "GET", "sujeitos": {"bob"}},
	"R10": {"objeto": "/api/v1/health-classifications/latest-optimized/{typeServiceName}", "acao": "GET", "sujeitos": {"bob"}},
	"R11": {"objeto": "/api/v1/health-classifications/latest20/{typeServiceName}", "acao": "GET", "sujeitos": {"bob"}},
	"R12": {"objeto": "/api/v1/health-classifications/page-by-type-service", "acao": "GET", "sujeitos": {"bob"}},
	"R13": {"objeto": "/api/v1/health-classifications/latest-classification", "acao": "GET", "sujeitos": {"bob"}},
	"R14": {"objeto": "/api/v1/bioimpedance/{codigo}", "acao": "GET", "sujeitos": {"bob"}},
	"R15": {"objeto": "/api/v1/bioimpedance", "acao": "GET", "sujeitos": {"bob"}},
	"R16": {"objeto": "/api/v1/bioimpedance/date-range", "acao": "GET", "sujeitos": {"bob"}},
	"R17": {"objeto": "/api/v1/bioimpedance/count", "acao": "GET", "sujeitos": {"bob"}},
	"R18": {"objeto": "mhub/hdt/hdt-alice/locationUpdate", "acao": "PUBLICAR", "sujeitos": {"celular-alice"}},
	"R19": {"objeto": "mhub/hdt/hdt-alice/locationUpdate", "acao": "ASSINAR", "sujeitos": {"mobilidade-alice"}},
	"R20": {"objeto": "mhub/hdt/hdt-alice/behaviorEvent", "acao": "PUBLICAR", "sujeitos": {"celular-alice"}},
	"R21": {"objeto": "mhub/hdt/hdt-alice/commands", "acao": "PUBLICAR", "sujeitos": {"mobilidade-alice"}},
	"R22": {"objeto": "mhub/hdt/hdt-alice/commands", "acao": "ASSINAR", "sujeitos": {"celular-alice"}},
	"R23": {"objeto": "mhub/hdt/hdt-alice/heart_rate", "acao": "PUBLICAR", "sujeitos": {"celular-alice"}},
	"R24": {"objeto": "mhub/hdt/hdt-alice/heart_rate", "acao": "ASSINAR", "sujeitos": {"rtda-alice"}},
	"R25": {"objeto": "mhub/hdt/hdt-alice/blood_pressure", "acao": "PUBLICAR", "sujeitos": {"celular-alice"}},
	"R26": {"objeto": "mhub/hdt/hdt-alice/blood_pressure", "acao": "ASSINAR", "sujeitos": {"rtda-alice"}},
	"R27": {"objeto": "mhub/hdt/hdt-alice/blood_oxygen", "acao": "PUBLICAR", "sujeitos": {"celular-alice"}},
	"R28": {"objeto": "mhub/hdt/hdt-alice/blood_oxygen", "acao": "ASSINAR", "sujeitos": {"rtda-alice"}},
	"R29": {"objeto": "mhub/hdt/hdt-alice/blood_glucose", "acao": "PUBLICAR", "sujeitos": {"celular-alice"}},
	"R30": {"objeto": "mhub/hdt/hdt-alice/blood_glucose", "acao": "ASSINAR", "sujeitos": {"rtda-alice"}},
	"R31": {"objeto": "mhub/hdt/hdt-alice/temperature", "acao": "PUBLICAR", "sujeitos": {"celular-alice"}},
	"R32": {"objeto": "mhub/hdt/hdt-alice/temperature", "acao": "ASSINAR", "sujeitos": {"rtda-alice"}},
	"R33": {"objeto": "mhub/hdt-alice/service_topic/AnalyticsReading", "acao": "PUBLICAR", "sujeitos": {"rtda-alice"}},
	"R34": {"objeto": "mhub/hdt-alice/service_topic/AnalyticsReading", "acao": "ASSINAR", "sujeitos": {"persistencia-alice"}},
	"R35": {"objeto": "/api/v1/sensor-measurements/latest", "acao": "GET", "sujeitos": {"frank"}},
	"R36": {"objeto": "/api/v1/sensor-measurements/time-range", "acao": "GET", "sujeitos": {"frank"}},
	"R37": {"objeto": "/api/v1/health-classifications/time-range", "acao": "GET", "sujeitos": {"frank"}},
}
