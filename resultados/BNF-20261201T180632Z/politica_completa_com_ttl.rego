package hdt.bnf

import rego.v1

default allow := false

allow if count(matched_rules) > 0

decision := {"allow": allow, "rules": sort(matched_rules)}

owner_http_read := {
	"/api/v1/bioimpedance",
	"/api/v1/bioimpedance/count",
	"/api/v1/bioimpedance/date-range",
	"/api/v1/bioimpedance/{codigo}",
	"/api/v1/health-classifications/latest-classification",
	"/api/v1/health-classifications/latest-optimized/{typeServiceName}",
	"/api/v1/health-classifications/latest/{typeServiceName}",
	"/api/v1/health-classifications/latest20/{typeServiceName}",
	"/api/v1/health-classifications/page-by-type-service",
	"/api/v1/health-classifications/time-range",
	"/api/v1/health-classifications/type-service-and-time",
	"/api/v1/sensor-measurements/latest",
	"/api/v1/sensor-measurements/service/{typeServiceName}",
	"/api/v1/sensor-measurements/service/{typeServiceName}/paged",
	"/api/v1/sensor-measurements/service/{typeServiceName}/time-range",
	"/api/v1/sensor-measurements/time-range",
}

owner_mqtt_sub := {
	"mhub/hdt-alice/service_topic/AnalyticsReading",
	"mhub/hdt/hdt-alice/behaviorEvent",
	"mhub/hdt/hdt-alice/blood_glucose",
	"mhub/hdt/hdt-alice/blood_oxygen",
	"mhub/hdt/hdt-alice/blood_pressure",
	"mhub/hdt/hdt-alice/commands",
	"mhub/hdt/hdt-alice/heart_rate",
	"mhub/hdt/hdt-alice/locationUpdate",
	"mhub/hdt/hdt-alice/temperature",
}

within_scope(unit, ref_unit) if {
	reachable := graph.reachable(data.organization.unit_graph, {ref_unit})
	unit in reachable
}

within_window(start_ts, end_ts) if {
	t := time.parse_rfc3339_ns(input.context.timestamp)
	t >= time.parse_rfc3339_ns(start_ts)
	t < time.parse_rfc3339_ns(end_ts)
}

episode_active(event_type) if {
	event_type in data.active_episodes
}

event_until_active(activate_ev, deactivate_ev) if {
	key := sprintf("%s->%s", [activate_ev, deactivate_ev])
	data.active_event_latches[key] == true
}

event_window_active(event_type, dur_seconds) if {
	started_at := data.active_event_windows[event_type]
	t := time.parse_rfc3339_ns(input.context.timestamp)
	t0 := time.parse_rfc3339_ns(started_at)
	t >= t0
	t < t0 + (dur_seconds * 1000000000)
}

matched_rules contains "R00" if {
	input.action == "GET"
	input.object in owner_http_read
	input.subject.id == "alice"
	input.subject.monitored == true
}
matched_rules contains "R00" if {
	input.action == "SUBSCRIBE"
	input.object in owner_mqtt_sub
	input.subject.id == "alice"
	input.subject.monitored == true
}
matched_rules contains "R01" if {
	input.action == "GET"
	input.object == "/api/v1/sensor-measurements/latest"
	input.subject.id == "bob"
	input.subject.profession == "PHYSICIAN"
	input.subject.organization == "ORG1"
	within_scope(input.subject.unit, "U3")
	within_window("2026-11-09T08:00:00-03:00", "2026-11-09T18:00:00-03:00")
}
matched_rules contains "R01" if {
	input.action == "GET"
	input.object == "/api/v1/sensor-measurements/latest"
	input.subject.id == "carol"
	input.subject.profession == "NURSE"
	input.subject.organization == "ORG1"
	within_scope(input.subject.unit, "U3")
	within_window("2026-11-09T08:00:00-03:00", "2026-11-09T18:00:00-03:00")
}
matched_rules contains "R02" if {
	input.action == "GET"
	input.object == "/api/v1/sensor-measurements/time-range"
	input.subject.id == "bob"
	input.subject.profession == "PHYSICIAN"
	input.subject.organization == "ORG1"
	within_scope(input.subject.unit, "U3")
	within_window("2026-11-09T08:00:00-03:00", "2026-11-09T18:00:00-03:00")
}
matched_rules contains "R03" if {
	input.action == "POST"
	input.object == "/api/v1/bioimpedance"
	input.subject.id == "carol"
	input.subject.profession == "NURSE"
	input.subject.organization == "ORG1"
	within_scope(input.subject.unit, "U3")
	within_window("2026-11-09T08:00:00-03:00", "2026-11-09T18:00:00-03:00")
}
matched_rules contains "R04" if {
	input.action == "GET"
	input.object == "/api/v1/health-classifications/latest/{typeServiceName}"
	input.subject.id == "bob"
	input.subject.profession == "PHYSICIAN"
	input.subject.organization == "ORG1"
	within_scope(input.subject.unit, "U3")
	within_window("2026-11-09T08:00:00-03:00", "2026-11-09T18:00:00-03:00")
}
matched_rules contains "R05" if {
	input.action == "GET"
	input.object == "/api/v1/health-classifications/time-range"
	input.subject.id == "bob"
	input.subject.profession == "PHYSICIAN"
	input.subject.organization == "ORG1"
	within_scope(input.subject.unit, "U3")
	within_window("2026-11-09T08:00:00-03:00", "2026-11-09T18:00:00-03:00")
}
matched_rules contains "R06" if {
	input.action == "GET"
	input.object == "/api/v1/sensor-measurements/service/{typeServiceName}"
	input.subject.id == "bob"
	input.subject.profession == "PHYSICIAN"
	input.subject.organization == "ORG1"
	within_scope(input.subject.unit, "U3")
	within_window("2026-11-09T08:00:00-03:00", "2026-11-09T18:00:00-03:00")
}
matched_rules contains "R07" if {
	input.action == "GET"
	input.object == "/api/v1/sensor-measurements/service/{typeServiceName}/paged"
	input.subject.id == "bob"
	input.subject.profession == "PHYSICIAN"
	input.subject.organization == "ORG1"
	within_scope(input.subject.unit, "U3")
	within_window("2026-11-09T08:00:00-03:00", "2026-11-09T18:00:00-03:00")
}
matched_rules contains "R08" if {
	input.action == "GET"
	input.object == "/api/v1/sensor-measurements/service/{typeServiceName}/time-range"
	input.subject.id == "bob"
	input.subject.profession == "PHYSICIAN"
	input.subject.organization == "ORG1"
	within_scope(input.subject.unit, "U3")
	within_window("2026-11-09T08:00:00-03:00", "2026-11-09T18:00:00-03:00")
}
matched_rules contains "R09" if {
	input.action == "GET"
	input.object == "/api/v1/health-classifications/type-service-and-time"
	input.subject.id == "bob"
	input.subject.profession == "PHYSICIAN"
	input.subject.organization == "ORG1"
	within_scope(input.subject.unit, "U3")
	within_window("2026-11-09T08:00:00-03:00", "2026-11-09T18:00:00-03:00")
}
matched_rules contains "R10" if {
	input.action == "GET"
	input.object == "/api/v1/health-classifications/latest-optimized/{typeServiceName}"
	input.subject.id == "bob"
	input.subject.profession == "PHYSICIAN"
	input.subject.organization == "ORG1"
	within_scope(input.subject.unit, "U3")
	within_window("2026-11-09T08:00:00-03:00", "2026-11-09T18:00:00-03:00")
}
matched_rules contains "R11" if {
	input.action == "GET"
	input.object == "/api/v1/health-classifications/latest20/{typeServiceName}"
	input.subject.id == "bob"
	input.subject.profession == "PHYSICIAN"
	input.subject.organization == "ORG1"
	within_scope(input.subject.unit, "U3")
	within_window("2026-11-09T08:00:00-03:00", "2026-11-09T18:00:00-03:00")
}
matched_rules contains "R12" if {
	input.action == "GET"
	input.object == "/api/v1/health-classifications/page-by-type-service"
	input.subject.id == "bob"
	input.subject.profession == "PHYSICIAN"
	input.subject.organization == "ORG1"
	within_scope(input.subject.unit, "U3")
	within_window("2026-11-09T08:00:00-03:00", "2026-11-09T18:00:00-03:00")
}
matched_rules contains "R13" if {
	input.action == "GET"
	input.object == "/api/v1/health-classifications/latest-classification"
	input.subject.id == "bob"
	input.subject.profession == "PHYSICIAN"
	input.subject.organization == "ORG1"
	within_scope(input.subject.unit, "U3")
	within_window("2026-11-09T08:00:00-03:00", "2026-11-09T18:00:00-03:00")
}
matched_rules contains "R14" if {
	input.action == "GET"
	input.object == "/api/v1/bioimpedance/{codigo}"
	input.subject.id == "bob"
	input.subject.profession == "PHYSICIAN"
	input.subject.organization == "ORG1"
	within_scope(input.subject.unit, "U3")
	within_window("2026-11-09T08:00:00-03:00", "2026-11-09T18:00:00-03:00")
}
matched_rules contains "R15" if {
	input.action == "GET"
	input.object == "/api/v1/bioimpedance"
	input.subject.id == "bob"
	input.subject.profession == "PHYSICIAN"
	input.subject.organization == "ORG1"
	within_scope(input.subject.unit, "U3")
	within_window("2026-11-09T08:00:00-03:00", "2026-11-09T18:00:00-03:00")
}
matched_rules contains "R16" if {
	input.action == "GET"
	input.object == "/api/v1/bioimpedance/date-range"
	input.subject.id == "bob"
	input.subject.profession == "PHYSICIAN"
	input.subject.organization == "ORG1"
	within_scope(input.subject.unit, "U3")
	within_window("2026-11-09T08:00:00-03:00", "2026-11-09T18:00:00-03:00")
}
matched_rules contains "R17" if {
	input.action == "GET"
	input.object == "/api/v1/bioimpedance/count"
	input.subject.id == "bob"
	input.subject.profession == "PHYSICIAN"
	input.subject.organization == "ORG1"
	within_scope(input.subject.unit, "U3")
	within_window("2026-11-09T08:00:00-03:00", "2026-11-09T18:00:00-03:00")
}
matched_rules contains "R18" if {
	input.action == "PUBLISH"
	input.object == "mhub/hdt/hdt-alice/locationUpdate"
	input.subject.id == "celular-alice"
}
matched_rules contains "R19" if {
	input.action == "SUBSCRIBE"
	input.object == "mhub/hdt/hdt-alice/locationUpdate"
	input.subject.id == "mobilidade-alice"
}
matched_rules contains "R20" if {
	input.action == "PUBLISH"
	input.object == "mhub/hdt/hdt-alice/behaviorEvent"
	input.subject.id == "celular-alice"
}
matched_rules contains "R21" if {
	input.action == "PUBLISH"
	input.object == "mhub/hdt/hdt-alice/commands"
	input.subject.id == "mobilidade-alice"
}
matched_rules contains "R22" if {
	input.action == "SUBSCRIBE"
	input.object == "mhub/hdt/hdt-alice/commands"
	input.subject.id == "celular-alice"
}
matched_rules contains "R23" if {
	input.action == "PUBLISH"
	input.object == "mhub/hdt/hdt-alice/heart_rate"
	input.subject.id == "celular-alice"
}
matched_rules contains "R24" if {
	input.action == "SUBSCRIBE"
	input.object == "mhub/hdt/hdt-alice/heart_rate"
	input.subject.id == "rtda-alice"
}
matched_rules contains "R25" if {
	input.action == "PUBLISH"
	input.object == "mhub/hdt/hdt-alice/blood_pressure"
	input.subject.id == "celular-alice"
}
matched_rules contains "R26" if {
	input.action == "SUBSCRIBE"
	input.object == "mhub/hdt/hdt-alice/blood_pressure"
	input.subject.id == "rtda-alice"
}
matched_rules contains "R27" if {
	input.action == "PUBLISH"
	input.object == "mhub/hdt/hdt-alice/blood_oxygen"
	input.subject.id == "celular-alice"
}
matched_rules contains "R28" if {
	input.action == "SUBSCRIBE"
	input.object == "mhub/hdt/hdt-alice/blood_oxygen"
	input.subject.id == "rtda-alice"
}
matched_rules contains "R29" if {
	input.action == "PUBLISH"
	input.object == "mhub/hdt/hdt-alice/blood_glucose"
	input.subject.id == "celular-alice"
}
matched_rules contains "R30" if {
	input.action == "SUBSCRIBE"
	input.object == "mhub/hdt/hdt-alice/blood_glucose"
	input.subject.id == "rtda-alice"
}
matched_rules contains "R31" if {
	input.action == "PUBLISH"
	input.object == "mhub/hdt/hdt-alice/temperature"
	input.subject.id == "celular-alice"
}
matched_rules contains "R32" if {
	input.action == "SUBSCRIBE"
	input.object == "mhub/hdt/hdt-alice/temperature"
	input.subject.id == "rtda-alice"
}
matched_rules contains "R33" if {
	input.action == "PUBLISH"
	input.object == "mhub/hdt-alice/service_topic/AnalyticsReading"
	input.subject.id == "rtda-alice"
}
matched_rules contains "R34" if {
	input.action == "SUBSCRIBE"
	input.object == "mhub/hdt-alice/service_topic/AnalyticsReading"
	input.subject.id == "persistencia-alice"
}
matched_rules contains "R35" if {
	input.action == "GET"
	input.object == "/api/v1/sensor-measurements/latest"
	input.subject.id == "frank"
	input.subject.profession == "PHYSICIAN"
	within_window("2026-11-09T09:00:00-03:00", "2026-12-09T09:00:00-03:00")
}
matched_rules contains "R36" if {
	input.action == "GET"
	input.object == "/api/v1/sensor-measurements/time-range"
	input.subject.id == "frank"
	input.subject.profession == "PHYSICIAN"
	within_window("2026-11-09T09:00:00-03:00", "2026-12-09T09:00:00-03:00")
}
matched_rules contains "R37" if {
	input.action == "GET"
	input.object == "/api/v1/health-classifications/time-range"
	input.subject.id == "frank"
	input.subject.profession == "PHYSICIAN"
	within_window("2026-11-09T09:00:00-03:00", "2026-12-09T09:00:00-03:00")
}
matched_rules contains "R38" if {
	input.action == "GET"
	input.object == "/api/v1/sensor-measurements/time-range"
	input.subject.id == "carol"
	input.subject.profession == "NURSE"
	input.subject.organization == "ORG1"
	within_scope(input.subject.unit, "U3")
	within_window("2026-11-09T08:00:00-03:00", "2026-11-09T18:00:00-03:00")
	episode_active("ALERTA_ALTERACOES_ESTRESSE")
}
matched_rules contains "R39" if {
	input.action == "GET"
	input.object == "/observations"
	input.subject.profession == "PHYSICIAN"
	event_until_active("CRITICAL_HIGH", "NORMAL")
}
matched_rules contains "R40_TTL" if {
	input.action == "GET"
	input.object == "/api/v1/sensor-measurements/time-range"
	input.subject.id == "carol"
	input.subject.profession == "NURSE"
	input.subject.organization == "ORG1"
	within_scope(input.subject.unit, "U3")
	event_window_active("STRESS_SPIKE", 1800)
}
