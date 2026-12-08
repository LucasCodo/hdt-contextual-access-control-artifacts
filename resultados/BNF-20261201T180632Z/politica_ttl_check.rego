package hdt.bnf

import rego.v1

default allow := false

allow if count(matched_rules) > 0

decision := {"allow": allow, "rules": sort(matched_rules)}

within_scope(unit, ref_unit) if {
	reachable := graph.reachable(data.organization.unit_graph, {ref_unit})
	unit in reachable
}

event_window_active(event_type, dur_seconds) if {
	started_at := data.active_event_windows[event_type]
	t := time.parse_rfc3339_ns(input.context.timestamp)
	t0 := time.parse_rfc3339_ns(started_at)
	t >= t0
	t < t0 + (dur_seconds * 1000000000)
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
