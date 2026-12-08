"""Runs Level 2 (BNF validation & Rego transpilation) and Level 1 (3-axis causal ablation) experiments."""

import argparse
import csv
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
EXPERIMENTS = HERE.parent
sys.path.insert(0, str(EXPERIMENTS))

from casos import INTERFACES, casos_eventos, criar_casos  # noqa: E402
from compiler import PolicyCompileError, parse_policy, transpile_to_rego, validate_policy  # noqa: E402

DEFAULT_OPA_IMAGE = os.environ.get("OPA_DOCKER_IMAGE", "openpolicyagent/opa:1.21.2")
POLICY_FILE = HERE / "alice_policy.hdtpol"

HTTP_READ_ROUTES = sorted({
    obj for (obj_id, act), obj in INTERFACES.items() if act == "GET"
})
MQTT_TOPICS = sorted({
    obj for (_, act), obj in INTERFACES.items() if act in {"PUBLICAR", "ASSINAR"}
})
CATALOG = {route: "http" for route in HTTP_READ_ROUTES}
CATALOG["/api/v1/bioimpedance"] = "http"
CATALOG["/observations"] = "http"
for topic in MQTT_TOPICS:
    CATALOG[topic] = "mqtt"

OBJECT_SETS = {
    "OWNER_HTTP_READ": ("http", HTTP_READ_ROUTES),
    "OWNER_MQTT_SUB": ("mqtt", MQTT_TOPICS),
}

UNIT_GRAPH_INITIAL = {"U3": ["U2"], "U2": ["U1"], "U4": ["U1"], "U5": ["U3"], "U1": []}
UNIT_GRAPH_RECONFIGURED = {"U3": ["U4"], "U2": ["U1"], "U4": ["U1"], "U5": ["U3"], "U1": []}

PROFESSION_PT_EN = {"MÉDICO": "PHYSICIAN", "ENFERMEIRO": "NURSE"}
ACTION_PT_EN = {"GET": "GET", "POST": "POST", "PUBLICAR": "PUBLISH", "ASSINAR": "SUBSCRIBE"}

SAMPLE_TTL_RULE = """
RULE R40_TTL ALLOW ON GET "/api/v1/sensor-measurements/time-range"
  IF subject.id == "carol" AND subject.profession == "NURSE"
     AND subject.organization == "ORG1" AND SCOPE("U3")
  WHEN EVENT "STRESS_SPIKE" FOR 1800;
"""

MALFORMED_CASES = [
    ("M01_negation", 'RULE X1 ALLOW ON GET "/api/v1/bioimpedance" IF NOT (subject.profession == "NURSE");', "E_FORBIDDEN_NEGATION"),
    ("M02_missing_allow", 'RULE X2 ON GET "/api/v1/bioimpedance" IF subject.id == "bob";', "E_SYNTAX"),
    ("M03_missing_semicolon", 'RULE X3 ALLOW ON GET "/api/v1/bioimpedance" IF subject.id == "bob"', "E_SYNTAX"),
    ("M04_bad_operator", 'RULE X4 ALLOW ON GET "/api/v1/bioimpedance" IF subject.id ~= "bob";', "E_SYNTAX"),
    ("M05_empty_if", 'RULE X5 ALLOW ON GET "/api/v1/bioimpedance" IF ;', "E_SYNTAX"),
    ("M06_duplicate_id", 'RULE R01 ALLOW ON GET "/api/v1/bioimpedance" IF subject.id == "bob"; RULE R01 ALLOW ON GET "/api/v1/bioimpedance/count" IF subject.id == "bob";', "E_DUPLICATE_RULE_ID"),
    ("M07_unknown_object", 'RULE X7 ALLOW ON GET "/api/v1/twins/hdt-alice/observations" IF subject.id == "bob";', "E_UNKNOWN_OBJECT"),
    ("M08_mqtt_on_http", 'RULE X8 ALLOW ON PUBLISH "/api/v1/bioimpedance" IF subject.id == "celular-alice";', "E_ACTION_INCOMPATIBLE"),
    ("M09_http_on_mqtt", 'RULE X9 ALLOW ON GET "mhub/hdt/hdt-alice/heart_rate" IF subject.id == "bob";', "E_ACTION_INCOMPATIBLE"),
    ("M10_unknown_unit", 'RULE X10 ALLOW ON GET "/api/v1/bioimpedance" IF SCOPE("U99");', "E_UNKNOWN_UNIT"),
    ("M11_inverted_window", 'RULE X11 ALLOW ON GET "/api/v1/bioimpedance" IF WINDOW("2026-11-09T18:00:00-03:00", "2026-11-09T08:00:00-03:00");', "E_INVALID_WINDOW"),
    ("M12_bad_timestamp", 'RULE X12 ALLOW ON GET "/api/v1/bioimpedance" IF WINDOW("2026-11-09 08:00", "2026-11-09T18:00:00-03:00");', "E_INVALID_WINDOW"),
    ("M13_zero_ttl", 'RULE X14 ALLOW ON GET "/api/v1/bioimpedance" IF subject.id == "carol" WHEN EVENT "STRESS" FOR 0;', "E_INVALID_LIFECYCLE"),
    ("M14_same_until", 'RULE X15 ALLOW ON GET "/api/v1/bioimpedance" IF subject.id == "bob" WHEN EVENT "NORMAL" UNTIL "NORMAL";', "E_INVALID_LIFECYCLE"),
    ("M15_unknown_field", 'RULE X16 ALLOW ON GET "/api/v1/bioimpedance" IF subject.clearance == "HIGH";', "E_UNKNOWN_FIELD"),
]


def to_en_request(pt_req: dict) -> dict:
    s_in = pt_req["sujeito"]
    s_out = {"id": s_in["identificador"]}
    if "monitorado" in s_in:
        s_out["monitored"] = s_in["monitorado"]
    if "profissão" in s_in:
        s_out["profession"] = PROFESSION_PT_EN.get(s_in["profissão"], s_in["profissão"])
    if "organização" in s_in:
        s_out["organization"] = s_in["organização"]
    if "lotação" in s_in:
        s_out["unit"] = s_in["lotação"]
    ctx_in = pt_req.get("contexto", {})
    ctx_out = {"timestamp": ctx_in["instante"]} if "instante" in ctx_in else {}
    return {
        "subject": s_out,
        "object": pt_req["objeto"],
        "action": ACTION_PT_EN[pt_req["ação"]],
        "context": ctx_out,
    }


class OpaRunner:
    def __init__(self, binary: Path | None = None, image: str = DEFAULT_OPA_IMAGE):
        if binary is not None:
            resolved = binary.resolve()
            if not resolved.is_file():
                raise FileNotFoundError(f"OPA executable not found at {resolved}")
            self.mode = "binary"
            self.binary = resolved
            self.image = None
        else:
            if not shutil.which("docker"):
                raise RuntimeError("Docker not found on PATH. Install Docker or pass --opa.")
            self.mode = "docker"
            self.binary = None
            self.image = image

    def run(self, args: list, stdin_data: str | None = None, mount_dir: Path | None = None) -> str:
        if self.mode == "binary":
            cmd = [str(self.binary), *(str(a) for a in args)]
        else:
            cmd = ["docker", "run", "--rm"]
            root = mount_dir.resolve() if mount_dir is not None else None
            if root is not None:
                cmd.extend(["-v", f"{root}:/work:ro"])
            cmd.extend(["-i", self.image])
            for a in args:
                if isinstance(a, Path):
                    if root is None:
                        raise ValueError(f"Path {a} requires mount_dir when running OPA via Docker.")
                    cmd.append(f"/work/{a.resolve().relative_to(root).as_posix()}")
                else:
                    cmd.append(str(a))
        proc = subprocess.run(
            cmd,
            input=stdin_data,
            stdin=subprocess.DEVNULL if stdin_data is None else None,
            capture_output=True,
            encoding="utf-8",
            timeout=90,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"OPA {' '.join(str(a) for a in args)} failed ({proc.returncode}): {proc.stderr or proc.stdout}")
        return proc.stdout


def eval_opa_batch(
    opa: OpaRunner,
    mount_dir: Path,
    rego_path: Path,
    data_path: Path,
    cases: list[tuple[str, dict, tuple[str, ...]]],
) -> list[dict]:
    inputs = [req for _, req, _ in cases]
    query = '[{"i": i, "d": d} | some i, q in input; d := data.hdt.bnf.decision with input as q]'
    raw = opa.run(
        ["eval", "--format", "json", "--stdin-input", "--data", rego_path, "--data", data_path, query],
        stdin_data=json.dumps(inputs),
        mount_dir=mount_dir,
    )
    rows = json.loads(raw)["result"][0]["expressions"][0]["value"]
    by_i = {row["i"]: row["d"] for row in rows}
    results = []
    for i, (cid, _, expected_rules) in enumerate(cases):
        d = by_i[i]
        expected_allow = bool(expected_rules)
        obs_allow = bool(d["allow"])
        obs_rules = tuple(d.get("rules", []))
        results.append({
            "id": cid,
            "expected_allow": expected_allow,
            "observed_allow": obs_allow,
            "expected_rules": list(expected_rules),
            "observed_rules": list(obs_rules),
            "decision_ok": obs_allow == expected_allow,
            "rules_ok": sorted(obs_rules) == sorted(expected_rules),
        })
    return results


def summarize_errors(rows: list[dict]) -> dict:
    total = len(rows)
    exp_allow = sum(1 for r in rows if r["expected_allow"])
    exp_deny = total - exp_allow
    ai = sum(1 for r in rows if not r["expected_allow"] and r["observed_allow"])
    ni = sum(1 for r in rows if r["expected_allow"] and not r["observed_allow"])
    ok_dec = sum(1 for r in rows if r["decision_ok"])
    ok_rules = sum(1 for r in rows if r["rules_ok"])
    return {
        "cases": total,
        "expected_allow": exp_allow,
        "expected_deny": exp_deny,
        "decisions_ok": ok_dec,
        "rules_ok": ok_rules,
        "ai": ai,
        "ni": ni,
    }


def make_data_file(path: Path, *, unit_graph: dict, active_episodes: list[str], event_windows: dict | None = None, latches: dict | None = None) -> None:
    payload = {
        "organization": {"unit_graph": unit_graph},
        "active_episodes": active_episodes,
        "active_event_windows": event_windows or {},
        "active_event_latches": latches or {},
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--opa-image", default=DEFAULT_OPA_IMAGE, help="OPA Docker image (default: %(default)s)")
    parser.add_argument("--opa", type=Path, help="Optional path to a native OPA executable (overrides Docker)")
    args = parser.parse_args()
    opa = OpaRunner(binary=args.opa, image=args.opa_image)

    source_main = POLICY_FILE.read_text(encoding="utf-8")
    rules_main = parse_policy(source_main)
    validate_policy(rules_main, CATALOG, OBJECT_SETS, UNIT_GRAPH_INITIAL)

    rules_with_ttl = parse_policy(source_main + "\n" + SAMPLE_TTL_RULE)
    validate_policy(rules_with_ttl, CATALOG, OBJECT_SETS, UNIT_GRAPH_INITIAL)

    ts_tag = datetime.now(timezone.utc).strftime("BNF-%Y%m%dT%H%M%SZ")
    out_dir = EXPERIMENTS / "resultados" / ts_tag
    out_dir.mkdir(parents=True, exist_ok=True)

    # Emit & strict-check full R00-R39 + R40_TTL (proving all 3 lifecycle modes compile cleanly)
    full_rego = transpile_to_rego(rules_with_ttl, object_sets=OBJECT_SETS)
    full_rego_path = out_dir / "politica_completa_com_ttl.rego"
    full_rego_path.write_text(full_rego, encoding="utf-8")
    opa.run(["check", "--strict", full_rego_path], mount_dir=out_dir)

    # Emit E1-E4 policy (R00-R38) and revoked-Frank variant (R00-R34, R38)
    e14_ids = {f"R{i:02d}" for i in range(39)}
    revoked_ids = e14_ids - {"R35", "R36", "R37"}
    gen_rego_path = out_dir / "politica_gerada.rego"
    gen_rego_path.write_text(transpile_to_rego(rules_main, object_sets=OBJECT_SETS, include_rules=e14_ids), encoding="utf-8")
    opa.run(["check", "--strict", gen_rego_path], mount_dir=out_dir)

    rego_sem_frank = out_dir / "politica_sem_frank.rego"
    rego_sem_frank.write_text(transpile_to_rego(rules_main, object_sets=OBJECT_SETS, include_rules=revoked_ids), encoding="utf-8")
    opa.run(["check", "--strict", rego_sem_frank], mount_dir=out_dir)

    # Malformed static rejection tests (15 cases across 9 error classes)
    malformed_rows = []
    for mid, msrc, expected_code in MALFORMED_CASES:
        try:
            m_rules = parse_policy(msrc)
            validate_policy(m_rules, CATALOG, OBJECT_SETS, UNIT_GRAPH_INITIAL)
            malformed_rows.append({"id": mid, "expected_code": expected_code, "observed_code": "ACCEPTED", "rejected": False, "ok": False})
        except PolicyCompileError as exc:
            malformed_rows.append({"id": mid, "expected_code": expected_code, "observed_code": exc.code, "rejected": True, "ok": exc.code == expected_code})

    # 511-case E1-E4 semantic equivalence against transpiled Rego
    all_cases = criar_casos()
    e4_cases, _ = casos_eventos()
    all_cases.extend(e4_cases)

    data_default = out_dir / "data_default.json"
    data_reconf = out_dir / "data_reconf.json"
    data_e4_on = out_dir / "data_e4_on.json"
    data_e4_off = out_dir / "data_e4_off.json"
    make_data_file(data_default, unit_graph=UNIT_GRAPH_INITIAL, active_episodes=[])
    make_data_file(data_reconf, unit_graph=UNIT_GRAPH_RECONFIGURED, active_episodes=[])
    make_data_file(data_e4_on, unit_graph=UNIT_GRAPH_INITIAL, active_episodes=["ALERTA_ALTERACOES_ESTRESSE"])
    make_data_file(data_e4_off, unit_graph=UNIT_GRAPH_INITIAL, active_episodes=[])

    variant_eval = {
        "vigente": (gen_rego_path, data_default),
        "grafo_inicial": (gen_rego_path, data_default),
        "novo_superior": (gen_rego_path, data_reconf),
        "sem_permissoes_frank": (rego_sem_frank, data_default),
        "regra_eventual_ativa": (gen_rego_path, data_e4_on),
        "regra_eventual_inativa": (gen_rego_path, data_e4_off),
    }
    equiv_rows = []
    for var_name, (rpath, dpath) in variant_eval.items():
        subset = [(c.id, to_en_request(c.solicitacao), c.regras_esperadas) for c in all_cases if c.variante == var_name]
        if subset:
            for r in eval_opa_batch(opa, out_dir, rpath, dpath, subset):
                r["variant"] = var_name
                equiv_rows.append(r)

    # Check EVENT ... FOR 1800 TTL auto-expiration (4 cases)
    ttl_rego_path = out_dir / "politica_ttl_check.rego"
    ttl_rego_path.write_text(transpile_to_rego(rules_with_ttl, object_sets=OBJECT_SETS, include_rules={"R40_TTL"}), encoding="utf-8")
    opa.run(["check", "--strict", ttl_rego_path], mount_dir=out_dir)
    data_ttl = out_dir / "data_ttl.json"
    make_data_file(data_ttl, unit_graph=UNIT_GRAPH_INITIAL, active_episodes=[], event_windows={"STRESS_SPIKE": "2026-11-09T10:00:00-03:00"})
    carol_base = {"subject": {"id": "carol", "profession": "NURSE", "organization": "ORG1", "unit": "U2"}, "object": "/api/v1/sensor-measurements/time-range", "action": "GET"}
    ttl_cases = [
        ("TTL-before", {**carol_base, "context": {"timestamp": "2026-11-09T09:59:59-03:00"}}, ()),
        ("TTL-active-start", {**carol_base, "context": {"timestamp": "2026-11-09T10:00:00-03:00"}}, ("R40_TTL",)),
        ("TTL-active-last-sec", {**carol_base, "context": {"timestamp": "2026-11-09T10:29:59-03:00"}}, ("R40_TTL",)),
        ("TTL-expired-boundary", {**carol_base, "context": {"timestamp": "2026-11-09T10:30:00-03:00"}}, ()),
    ]
    ttl_rows = eval_opa_batch(opa, out_dir, ttl_rego_path, data_ttl, ttl_cases)

    # Level 1: 3-Axis Causal Ablations (paired comparisons)
    ablation_summary = {}
    ablation_csv_rows = []

    # Axis 1a: Operational time window (24 paired E2 cases)
    fixo_ids = {c.id.removesuffix("-fixo") for c in all_cases if c.variante == "instante_fixo"}
    e2_paired = [(c.id, to_en_request(c.solicitacao), c.regras_esperadas) for c in all_cases if c.id in fixo_ids]
    rego_no_time = out_dir / "politica_sem_tempo.rego"
    rego_no_time.write_text(transpile_to_rego(rules_main, object_sets=OBJECT_SETS, include_rules=e14_ids, ablate_time=True), encoding="utf-8")
    res_t_full = eval_opa_batch(opa, out_dir, gen_rego_path, data_default, e2_paired)
    res_t_abl = eval_opa_batch(opa, out_dir, rego_no_time, data_default, e2_paired)
    ablation_summary["axis1a_operational_time"] = {"full": summarize_errors(res_t_full), "ablated": summarize_errors(res_t_abl)}

    # Axis 1b: Operational organizational scope (12 paired E3 hierarchy cases)
    e3_hier_init = [(c.id, to_en_request(c.solicitacao), c.regras_esperadas) for c in all_cases if c.experimento == "E3" and c.variante == "grafo_inicial"]
    e3_hier_reconf = [(c.id, to_en_request(c.solicitacao), c.regras_esperadas) for c in all_cases if c.experimento == "E3" and c.variante == "novo_superior"]
    # Add 3 continuity controls from E3 vigente (alice, phone) + keep total 11 + Bob ORG2 = 12 cases
    e3_org2 = [(c.id, to_en_request(c.solicitacao), c.regras_esperadas) for c in all_cases if c.id == "E3-organizacao"]
    rego_no_scope = out_dir / "politica_sem_escopo.rego"
    rego_no_scope.write_text(transpile_to_rego(rules_main, object_sets=OBJECT_SETS, include_rules=e14_ids, ablate_scope=True), encoding="utf-8")
    res_s_full = (
        eval_opa_batch(opa, out_dir, gen_rego_path, data_default, e3_hier_init + e3_org2)
        + eval_opa_batch(opa, out_dir, gen_rego_path, data_reconf, e3_hier_reconf)
    )
    res_s_abl = (
        eval_opa_batch(opa, out_dir, rego_no_scope, data_default, e3_hier_init + e3_org2)
        + eval_opa_batch(opa, out_dir, rego_no_scope, data_reconf, e3_hier_reconf)
    )
    ablation_summary["axis1b_operational_scope"] = {"full": summarize_errors(res_s_full), "ablated": summarize_errors(res_s_abl)}

    # Axis 2: Active consent via rule revocation in P (12 paired Frank + continuity cases: 6 pre, 6 post)
    e3_rev_pre = [(c.id, to_en_request(c.solicitacao), c.regras_esperadas) for c in all_cases if c.id.startswith("E3-revogacao-") and c.variante == "vigente"]
    e3_rev_post = [(c.id, to_en_request(c.solicitacao), c.regras_esperadas) for c in all_cases if c.variante == "sem_permissoes_frank"]
    res_c_full = eval_opa_batch(opa, out_dir, gen_rego_path, data_default, e3_rev_pre) + eval_opa_batch(opa, out_dir, rego_sem_frank, data_default, e3_rev_post)
    res_c_abl = eval_opa_batch(opa, out_dir, gen_rego_path, data_default, e3_rev_pre + e3_rev_post)
    ablation_summary["axis2_active_consent"] = {"full": summarize_errors(res_c_full), "ablated": summarize_errors(res_c_abl)}

    # Axis 3: Clinical state (99 paired E4 cases: full WHEN EPISODE vs static-restrictive vs static-permissive)
    e4_on = [(c.id, to_en_request(c.solicitacao), c.regras_esperadas) for c in all_cases if c.variante == "regra_eventual_ativa"]
    e4_off = [(c.id, to_en_request(c.solicitacao), c.regras_esperadas) for c in all_cases if c.variante == "regra_eventual_inativa"]
    rego_clin_rest = out_dir / "politica_clinica_restritiva.rego"
    rego_clin_perm = out_dir / "politica_clinica_permissiva.rego"
    rego_clin_rest.write_text(transpile_to_rego(rules_main, object_sets=OBJECT_SETS, include_rules=e14_ids, ablate_clinical="restrictive"), encoding="utf-8")
    rego_clin_perm.write_text(transpile_to_rego(rules_main, object_sets=OBJECT_SETS, include_rules=e14_ids, ablate_clinical="permissive"), encoding="utf-8")
    res_cl_full = eval_opa_batch(opa, out_dir, gen_rego_path, data_e4_on, e4_on) + eval_opa_batch(opa, out_dir, gen_rego_path, data_e4_off, e4_off)
    res_cl_rest = eval_opa_batch(opa, out_dir, rego_clin_rest, data_e4_on, e4_on) + eval_opa_batch(opa, out_dir, rego_clin_rest, data_e4_off, e4_off)
    res_cl_perm = eval_opa_batch(opa, out_dir, rego_clin_perm, data_e4_on, e4_on) + eval_opa_batch(opa, out_dir, rego_clin_perm, data_e4_off, e4_off)
    ablation_summary["axis3_clinical_state"] = {
        "full": summarize_errors(res_cl_full),
        "static_restrictive": summarize_errors(res_cl_rest),
        "static_permissive": summarize_errors(res_cl_perm),
    }

    for cond, rows in (
        ("axis1a_full", res_t_full), ("axis1a_ablated", res_t_abl),
        ("axis1b_full", res_s_full), ("axis1b_ablated", res_s_abl),
        ("axis2_full", res_c_full), ("axis2_ablated", res_c_abl),
        ("axis3_full", res_cl_full), ("axis3_static_restrictive", res_cl_rest), ("axis3_static_permissive", res_cl_perm),
    ):
        for r in rows:
            ablation_csv_rows.append({"condition": cond, **r})

    # Write CSVs and summary JSON
    with (out_dir / "malformadas.csv").open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(malformed_rows[0]))
        w.writeheader()
        w.writerows(malformed_rows)
    with (out_dir / "validacao_511.csv").open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(equiv_rows[0]))
        w.writeheader()
        w.writerows(equiv_rows)
    with (out_dir / "ablacao_3_eixos.csv").open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(ablation_csv_rows[0]))
        w.writeheader()
        w.writerows(ablation_csv_rows)

    equiv_summary = summarize_errors(equiv_rows)
    ttl_summary = summarize_errors(ttl_rows)
    malformed_ok = sum(1 for r in malformed_rows if r["ok"])
    summary = {
        "executed_at_utc": datetime.now(timezone.utc).isoformat(),
        "python": platform.python_version(),
        "opa_mode": opa.mode,
        "opa_image": opa.image,
        "opa": opa.run(["version"]).strip(),
        "policy_bnf_sha256": hashlib.sha256(POLICY_FILE.read_bytes()).hexdigest(),
        "valid_rules_compiled": len(rules_with_ttl),
        "malformed_rejected": malformed_ok,
        "malformed_total": len(malformed_rows),
        "malformed_results": malformed_rows,
        "equivalence_511": equiv_summary,
        "ttl_window_check": ttl_summary,
        "ablations_3_axes": ablation_summary,
    }
    (out_dir / "resumo_bnf.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print(f"Valid BNF rules compiled & opa check --strict passed: {len(rules_with_ttl)}/{len(rules_with_ttl)}")
    print(f"Malformed rejected statically: {malformed_ok}/{len(malformed_rows)}")
    print(f"511-case transpiled Rego equivalence: {equiv_summary['decisions_ok']}/{equiv_summary['cases']} decisions, {equiv_summary['rules_ok']}/{equiv_summary['cases']} rules (AI={equiv_summary['ai']}, NI={equiv_summary['ni']})")
    print(f"TTL FOR-window expiration check: {ttl_summary['decisions_ok']}/{ttl_summary['cases']}")
    for k, v in ablation_summary.items():
        print(f"{k}: {v}")
    print(f"Artifacts saved in {out_dir}")

    failed = (
        malformed_ok != len(malformed_rows)
        or equiv_summary["rules_ok"] != 511
        or equiv_summary["decisions_ok"] != 511
        or ttl_summary["rules_ok"] != len(ttl_cases)
    )
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
