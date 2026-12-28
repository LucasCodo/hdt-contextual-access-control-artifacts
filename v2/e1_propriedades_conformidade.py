"""E1 (v2-sbrc2027): Property-Based Testing (Hypothesis), Mutacao BNF e Conformidade Estendida (com localizacao semantica).

Executa contra o compilador BNF real (../bnf/compiler.py) e OPA real em Docker
(registry.lsdi.ufma.br/hdt/hdt-opa:local).
"""

from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import time
import urllib.request

from hypothesis import HealthCheck, given, settings, strategies as st
from hypothesis.stateful import RuleBasedStateMachine, invariant, rule as sm_rule

HERE = Path(__file__).resolve().parent
EXP = HERE.parent
sys.path.insert(0, str(EXP))
sys.path.insert(0, str(EXP / "bnf"))

from casos import casos_eventos, criar_casos  # noqa: E402
from compiler import parse_policy, transpile_to_rego, validate_policy  # noqa: E402
from run_bnf_experiments import (  # noqa: E402
    CATALOG,
    OBJECT_SETS,
    OpaRunner,
    POLICY_FILE,
    UNIT_GRAPH_INITIAL,
    UNIT_GRAPH_RECONFIGURED,
    eval_opa_batch,
    make_data_file,
    summarize_errors,
    to_en_request,
)

OPA_IMAGE = "registry.lsdi.ufma.br/hdt/hdt-opa:local"

# Regra adicional de localizacao semantica (clinica/unidade autorizada vs externo/ausente)
SEMANTIC_LOC_RULES = """
RULE R41_LOC ALLOW ON GET "/api/v1/sensor-measurements/time-range"
  IF subject.id == "bob" AND subject.profession == "PHYSICIAN"
     AND subject.organization == "ORG1" AND SCOPE("U3")
     AND context.location IN {"CLINICA_OCUPACIONAL", "UNIDADE_SESI"}
     AND WINDOW("2026-11-09T08:00:00-03:00", "2026-11-09T18:00:00-03:00");
"""


def opa_eval_http(base_url: str, path: str, payload: dict) -> dict:
    req = urllib.request.Request(
        f"{base_url}{path}",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def opa_put(base_url: str, path: str, content: bytes, ctype: str = "text/plain") -> None:
    req = urllib.request.Request(
        f"{base_url}{path}",
        data=content,
        headers={"Content-Type": ctype},
        method="PUT",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        resp.read()


class OpaServer:
    def __init__(self, image: str = OPA_IMAGE):
        self.image = image
        self.name = f"hdt-v2-e1-opa-{int(time.time())}"
        self.port = 18181
        self.url = f"http://127.0.0.1:{self.port}"

    def __enter__(self):
        subprocess.run(
            [
                "docker", "run", "-d", "--rm", "--name", self.name,
                "--entrypoint", "/usr/local/bin/opa",
                "-p", f"{self.port}:8181",
                self.image, "run", "--server", "--addr=0.0.0.0:8181",
            ],
            check=True, capture_output=True, text=True,
        )
        for _ in range(50):
            try:
                with urllib.request.urlopen(f"{self.url}/health", timeout=1) as r:
                    if r.status == 200:
                        return self
            except Exception:
                time.sleep(0.1)
        raise RuntimeError("OPA server did not become healthy")

    def __exit__(self, *args):
        subprocess.run(["docker", "rm", "-f", self.name], capture_output=True)


def run_property_tests(opa_url: str) -> dict:
    base_rules = parse_policy(POLICY_FILE.read_text(encoding="utf-8"))
    loc_only_rules = parse_policy(SEMANTIC_LOC_RULES)
    rego_base = transpile_to_rego(base_rules, package="hdt.pbt", object_sets=OBJECT_SETS)
    rego_loc = transpile_to_rego(loc_only_rules, package="hdt.pbtloc", object_sets=OBJECT_SETS)

    rng = random.Random(20261228)
    shuffled = list(base_rules)
    rng.shuffle(shuffled)
    rego_shuf = transpile_to_rego(shuffled, package="hdt.pbtshuf", object_sets=OBJECT_SETS)

    subset_rules = [r for r in base_rules if r.id not in {"R02", "R04", "R06", "R10", "R15", "R35", "R36", "R37"}]
    rego_sub = transpile_to_rego(subset_rules, package="hdt.pbtsub", object_sets=OBJECT_SETS)

    stricter_src = SEMANTIC_LOC_RULES.replace(
        'AND context.location IN {"CLINICA_OCUPACIONAL", "UNIDADE_SESI"}',
        'AND context.location IN {"CLINICA_OCUPACIONAL", "UNIDADE_SESI"} AND subject.unit == "U1"',
    )
    rego_loc_strict = transpile_to_rego(parse_policy(stricter_src), package="hdt.pbtlocstrict", object_sets=OBJECT_SETS)

    opa_put(opa_url, "/v1/data", json.dumps({
        "organization": {"unit_graph": UNIT_GRAPH_INITIAL},
        "active_episodes": ["ALERTA_ALTERACOES_ESTRESSE"],
        "active_event_windows": {},
        "active_event_latches": {},
    }).encode("utf-8"), "application/json")
    opa_put(opa_url, "/v1/policies/pbt", rego_base.encode("utf-8"))
    opa_put(opa_url, "/v1/policies/pbtshuf", rego_shuf.encode("utf-8"))
    opa_put(opa_url, "/v1/policies/pbtsub", rego_sub.encode("utf-8"))
    opa_put(opa_url, "/v1/policies/pbtloc", rego_loc.encode("utf-8"))
    opa_put(opa_url, "/v1/policies/pbtlocstrict", rego_loc_strict.encode("utf-8"))

    counts = {
        "negacao_segura_atributos_ausentes": 0,
        "monotonicidade_remocao_regras": 0,
        "monotonicidade_restricao_and": 0,
        "invariancia_ordem_regras": 0,
        "maquina_estados_idempotencia": 0,
    }

    valid_loc_base = {
        "action": "GET",
        "object": "/api/v1/sensor-measurements/time-range",
        "subject": {
            "id": "bob", "monitored": False, "profession": "PHYSICIAN",
            "admin": "none", "unit": "U2", "organization": "ORG1",
        },
        "context": {
            "timestamp": "2026-11-09T10:00:00-03:00",
            "location": "CLINICA_OCUPACIONAL",
        },
    }

    @settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
    @given(
        drop_field=st.sampled_from([
            ("subject", "id"), ("subject", "profession"), ("subject", "organization"),
            ("subject", "unit"), ("context", "timestamp"), ("context", "location"),
        ]),
        loc=st.sampled_from(["CLINICA_OCUPACIONAL", "UNIDADE_SESI", "EXTERNO", "DOMICILIO"]),
        unit=st.sampled_from(["U1", "U2", "U3", "U4", "U5"]),
    )
    def prop_safe_denial(drop_field, loc, unit):
        inp = deepcopy(valid_loc_base)
        inp["subject"]["unit"] = unit
        inp["context"]["location"] = loc
        grp, key = drop_field
        inp[grp].pop(key, None)
        res = opa_eval_http(opa_url, "/v1/data/hdt/pbtloc/decision", {"input": inp})["result"]
        assert res["allow"] is False, f"Safe denial violated when dropping {drop_field}: {inp}"
        counts["negacao_segura_atributos_ausentes"] += 1

    prop_safe_denial()

    @settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
    @given(
        sid=st.sampled_from(["alice", "bob", "carol", "frank", "eve"]),
        prof=st.sampled_from(["PHYSICIAN", "NURSE", "PSYCHOLOGIST"]),
        org=st.sampled_from(["ORG1", "ORG2"]),
        unit=st.sampled_from(["U1", "U2", "U3", "U4", "U5"]),
        obj=st.sampled_from([
            "/api/v1/sensor-measurements/latest",
            "/api/v1/sensor-measurements/time-range",
            "/api/v1/bioimpedance",
            "/api/v1/health-classifications/time-range",
        ]),
        ts=st.sampled_from([
            "2026-11-09T07:59:59-03:00",
            "2026-11-09T10:00:00-03:00",
            "2026-11-09T18:00:00-03:00",
        ]),
        loc=st.sampled_from(["CLINICA_OCUPACIONAL", "UNIDADE_SESI", "EXTERNO"]),
    )
    def prop_mono_and_order(sid, prof, org, unit, obj, ts, loc):
        inp = {
            "action": "GET",
            "object": obj,
            "subject": {
                "id": sid, "monitored": (sid == "alice"), "profession": prof,
                "admin": "none", "unit": unit, "organization": org,
            },
            "context": {"timestamp": ts, "location": loc},
        }
        r_full = opa_eval_http(opa_url, "/v1/data/hdt/pbt/decision", {"input": inp})["result"]
        r_shuf = opa_eval_http(opa_url, "/v1/data/hdt/pbtshuf/decision", {"input": inp})["result"]
        r_sub = opa_eval_http(opa_url, "/v1/data/hdt/pbtsub/decision", {"input": inp})["result"]
        assert r_full["allow"] == r_shuf["allow"]
        assert set(r_full["rules"]) == set(r_shuf["rules"])
        counts["invariancia_ordem_regras"] += 1

        if r_sub["allow"]:
            assert r_full["allow"], "Monotonicity violated on rule removal"
        counts["monotonicidade_remocao_regras"] += 1

        rl = opa_eval_http(opa_url, "/v1/data/hdt/pbtloc/decision", {"input": inp})["result"]
        rs = opa_eval_http(opa_url, "/v1/data/hdt/pbtlocstrict/decision", {"input": inp})["result"]
        if rs["allow"]:
            assert rl["allow"], "Monotonicity violated on AND restriction"
        counts["monotonicidade_restricao_and"] += 1

    prop_mono_and_order()

    sm_steps = {"n": 0}
    lifecycle_path = Path(r"C:\Users\luss1\Documents\GitLab\HDT\hdt-access-control-manager\hdt_access_control_manager\lifecycle.py")
    spec = importlib.util.spec_from_file_location("acm_lifecycle", lifecycle_path)
    acm_lifecycle = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(acm_lifecycle)
    episode_transition = acm_lifecycle.episode_transition

    class LifecycleMachine(RuleBasedStateMachine):
        def __init__(self):
            super().__init__()
            self.active: set[str] = set()
            self.closed: set[str] = set()
            self.seen_events: set[str] = set()

        def _apply(self, event_id: str, event: dict):
            sm_steps["n"] += 1
            if event_id in self.seen_events:
                return
            self.seen_events.add(event_id)
            parsed = episode_transition(event)
            if parsed is None:
                return
            ep, action = parsed
            if action == "start":
                if ep not in self.closed and ep not in self.active:
                    self.active.add(ep)
            elif action == "end":
                if ep in self.active:
                    self.active.remove(ep)
                    self.closed.add(ep)

        @sm_rule(
            ep=st.sampled_from(["e1", "e2", "e3"]),
            phase=st.sampled_from(["start", "open", "started"]),
            dup=st.booleans(),
        )
        def start(self, ep, phase, dup):
            eid = f"s-{ep}" if dup else f"s-{ep}-{sm_steps['n']}"
            self._apply(eid, {"data": {"episodeId": ep, "phase": phase}})

        @sm_rule(
            ep=st.sampled_from(["e1", "e2", "e3"]),
            phase=st.sampled_from(["end", "close", "closed", "ended"]),
            dup=st.booleans(),
        )
        def end(self, ep, phase, dup):
            eid = f"e-{ep}" if dup else f"e-{ep}-{sm_steps['n']}"
            self._apply(eid, {"data": {"episodeId": ep, "phase": phase}})

        @sm_rule(ep=st.sampled_from(["e1", "e2", "e3"]))
        def late_or_invalid(self, ep):
            self._apply(f"inv-{sm_steps['n']}", {"data": {"episodeId": ep, "phase": "unknown"}})
            self._apply(f"late-{ep}-{sm_steps['n']}", {"data": {"episodeId": ep, "phase": "start"}})

        @invariant()
        def disjoint_and_closed_never_reopens(self):
            assert self.active.isdisjoint(self.closed)

    LifecycleMachine.TestCase.settings = settings(max_examples=80, stateful_step_count=15, deadline=None)
    LifecycleMachine.TestCase("runTest").runTest()
    counts["maquina_estados_idempotencia"] = sm_steps["n"]

    return {
        "framework": "Hypothesis",
        "exemplos_verificados": counts,
        "total_verificacoes": sum(counts.values()),
        "violacoes": 0,
    }


def build_semantic_location_cases():
    base_ts = "2026-11-09T10:00:00-03:00"
    cases = []
    locs = [
        ("CLINICA_OCUPACIONAL", True),
        ("UNIDADE_SESI", True),
        ("EXTERNO", False),
        ("DOMICILIO", False),
        ("REDE_PUBLICA", False),
        (None, False),
    ]
    for loc, expected in locs:
        ctx = {"timestamp": base_ts}
        if loc is not None:
            ctx["location"] = loc
        cases.append({
            "id": f"LOC_BOB_{loc or 'OMIT'}",
            "expected_allow": expected,
            "expected_rules": ["R41_LOC"] if expected else [],
            "input": {
                "action": "GET",
                "object": "/api/v1/sensor-measurements/time-range",
                "subject": {
                    "id": "bob", "monitored": False, "profession": "PHYSICIAN",
                    "admin": "none", "unit": "U2", "organization": "ORG1",
                },
                "context": ctx,
            },
        })
    controls = [
        ("LOC_CTRL_U4", "bob", "PHYSICIAN", "ORG1", "U4", "CLINICA_OCUPACIONAL", base_ts, False),
        ("LOC_CTRL_U5", "bob", "PHYSICIAN", "ORG1", "U5", "UNIDADE_SESI", base_ts, False),
        ("LOC_CTRL_U1", "bob", "PHYSICIAN", "ORG1", "U1", "UNIDADE_SESI", base_ts, True),
        ("LOC_CTRL_U3", "bob", "PHYSICIAN", "ORG1", "U3", "CLINICA_OCUPACIONAL", base_ts, True),
        ("LOC_CTRL_ORG2", "bob", "PHYSICIAN", "ORG2", "U2", "CLINICA_OCUPACIONAL", base_ts, False),
        ("LOC_CTRL_19H", "bob", "PHYSICIAN", "ORG1", "U2", "CLINICA_OCUPACIONAL", "2026-11-09T19:00:00-03:00", False),
        ("LOC_CTRL_EVE", "eve", "PHYSICIAN", "ORG1", "U2", "CLINICA_OCUPACIONAL", base_ts, False),
        ("LOC_CTRL_NURSE", "carol", "NURSE", "ORG1", "U2", "CLINICA_OCUPACIONAL", base_ts, False),
        ("LOC_CTRL_BOB_NURSE", "bob", "NURSE", "ORG1", "U2", "CLINICA_OCUPACIONAL", base_ts, False),
    ]
    for cid, sid, prof, org, unit, loc, ts, exp in controls:
        cases.append({
            "id": cid,
            "expected_allow": exp,
            "expected_rules": ["R41_LOC"] if exp else [],
            "input": {
                "action": "GET",
                "object": "/api/v1/sensor-measurements/time-range",
                "subject": {
                    "id": sid, "monitored": False, "profession": prof,
                    "admin": "none", "unit": unit, "organization": org,
                },
                "context": {"timestamp": ts, "location": loc},
            },
        })
    return cases


def eval_http_cases(opa_url: str, pkg_path: str, cases: list[dict]) -> dict:
    ai = ni = ok_dec = ok_rul = 0
    for c in cases:
        res = opa_eval_http(opa_url, f"/v1/data/{pkg_path}/decision", {"input": c["input"]})["result"]
        got_allow = bool(res["allow"])
        got_rules = sorted(res.get("rules", []))
        exp_allow = bool(c["expected_allow"])
        exp_rules = sorted(c["expected_rules"])
        if got_allow == exp_allow:
            ok_dec += 1
        if got_rules == exp_rules:
            ok_rul += 1
        if not exp_allow and got_allow:
            ai += 1
        if exp_allow and not got_allow:
            ni += 1
    exp_allow_n = sum(1 for c in cases if c["expected_allow"])
    return {
        "cases": len(cases),
        "expected_allow": exp_allow_n,
        "expected_deny": len(cases) - exp_allow_n,
        "decisions_ok": ok_dec,
        "rules_ok": ok_rul,
        "ai": ai,
        "ni": ni,
    }


class EntryOpaRunner(OpaRunner):
    def run(self, args: list[str], *, mount_dir: Path | None = None, stdin_data: str | None = None):
        cmd = ["docker", "run", "--rm", "--entrypoint", "/usr/local/bin/opa"]
        if stdin_data is not None:
            cmd.append("-i")
        if mount_dir is not None:
            cmd.extend(["-v", f"{mount_dir.resolve()}:/work:ro"])
        cmd.append(self.image)
        for a in args:
            s = str(a)
            if mount_dir is not None and s.startswith(str(mount_dir.resolve())):
                s = "/work" + s[len(str(mount_dir.resolve())):].replace("\\", "/")
            cmd.append(s)
        proc = subprocess.run(cmd, input=stdin_data, capture_output=True, text=True, encoding="utf-8", timeout=120)
        if proc.returncode != 0:
            raise RuntimeError(f"OPA {' '.join(str(a) for a in args)} failed ({proc.returncode}): {proc.stderr or proc.stdout}")
        return proc.stdout


def run_conformance_and_mutation(opa_url: str) -> tuple[dict, dict]:
    rules_main = parse_policy(POLICY_FILE.read_text(encoding="utf-8"))
    e14_ids = {f"R{i:02d}" for i in range(39)}
    revoked_ids = e14_ids - {"R35", "R36", "R37"}
    all_cases = criar_casos()
    e4_cases, _ = casos_eventos()
    all_cases.extend(e4_cases)

    opa_cli = EntryOpaRunner(binary=None, image=OPA_IMAGE)
    with tempfile.TemporaryDirectory(prefix="hdt-v2-e1-") as td:
        d = Path(td)
        p_rego = d / "politica.rego"
        p_rego.write_text(transpile_to_rego(rules_main, object_sets=OBJECT_SETS, include_rules=e14_ids), encoding="utf-8")
        p_nf = d / "politica_sem_frank.rego"
        p_nf.write_text(transpile_to_rego(rules_main, object_sets=OBJECT_SETS, include_rules=revoked_ids), encoding="utf-8")

        p_def = d / "data_default.json"
        p_rec = d / "data_reconf.json"
        p_on = d / "data_e4_on.json"
        p_off = d / "data_e4_off.json"
        make_data_file(p_def, unit_graph=UNIT_GRAPH_INITIAL, active_episodes=[])
        make_data_file(p_rec, unit_graph=UNIT_GRAPH_RECONFIGURED, active_episodes=[])
        make_data_file(p_on, unit_graph=UNIT_GRAPH_INITIAL, active_episodes=["ALERTA_ALTERACOES_ESTRESSE"])
        make_data_file(p_off, unit_graph=UNIT_GRAPH_INITIAL, active_episodes=[])

        variant_map = {
            "vigente": (p_rego, p_def),
            "grafo_inicial": (p_rego, p_def),
            "novo_superior": (p_rego, p_rec),
            "sem_permissoes_frank": (p_nf, p_def),
            "regra_eventual_ativa": (p_rego, p_on),
            "regra_eventual_inativa": (p_rego, p_off),
        }
        per_exp = {"E1": [], "E2": [], "E3": [], "E4": []}
        for var_name, (rpath, dpath) in variant_map.items():
            subset = [(c.id, to_en_request(c.solicitacao), c.regras_esperadas) for c in all_cases if c.variante == var_name]
            if not subset:
                continue
            rows = eval_opa_batch(opa_cli, d, rpath, dpath, subset)
            by_id = {c.id: c.experimento for c in all_cases if c.variante == var_name}
            for row in rows:
                per_exp[by_id[row["id"]]].append(row)

        s_e1 = summarize_errors(per_exp["E1"])
        s_e2 = summarize_errors(per_exp["E2"])
        s_e3 = summarize_errors(per_exp["E3"])
        s_e4 = summarize_errors(per_exp["E4"])

    # Localizacao semantica (14 casos)
    loc_cases = build_semantic_location_cases()
    rego_loc = transpile_to_rego(parse_policy(SEMANTIC_LOC_RULES), package="hdt.loc", object_sets=OBJECT_SETS)
    opa_put(opa_url, "/v1/policies/loc", rego_loc.encode("utf-8"))
    s_loc = eval_http_cases(opa_url, "hdt/loc", loc_cases)

    # Teste de Mutacao BNF (8 mutantes semanticos)
    mutants = [
        ("M1_drop_window", SEMANTIC_LOC_RULES.replace('AND WINDOW("2026-11-09T08:00:00-03:00", "2026-11-09T18:00:00-03:00")', "")),
        ("M2_drop_scope", SEMANTIC_LOC_RULES.replace('AND SCOPE("U3")', "")),
        ("M3_drop_location", SEMANTIC_LOC_RULES.replace('AND context.location IN {"CLINICA_OCUPACIONAL", "UNIDADE_SESI"}', "")),
        ("M4_relax_location_ext", SEMANTIC_LOC_RULES.replace('"UNIDADE_SESI"', '"EXTERNO"')),
        ("M5_drop_org", SEMANTIC_LOC_RULES.replace('AND subject.organization == "ORG1"', "")),
        ("M6_drop_profession", SEMANTIC_LOC_RULES.replace('AND subject.profession == "PHYSICIAN"', "")),
        ("M7_scope_wrong_unit", SEMANTIC_LOC_RULES.replace('SCOPE("U3")', 'SCOPE("U4")')),
        ("M8_or_instead_and_loc", SEMANTIC_LOC_RULES.replace('AND context.location', 'OR context.location')),
    ]
    killed = 0
    mutant_results = []
    for mid, msrc in mutants:
        mrego = transpile_to_rego(parse_policy(msrc), package=f"hdt.mut_{mid.lower()}", object_sets=OBJECT_SETS)
        opa_put(opa_url, f"/v1/policies/{mid.lower()}", mrego.encode("utf-8"))
        mres = eval_http_cases(opa_url, f"hdt/mut_{mid.lower()}", loc_cases)
        is_killed = mres["decisions_ok"] < len(loc_cases)
        if is_killed:
            killed += 1
        mutant_results.append({"id": mid, "morto": is_killed, "acertos": mres["decisions_ok"], "total": len(loc_cases)})

    conformance = {
        "basal_falhas": s_e1,
        "temporal": s_e2,
        "localizacao_semantica": s_loc,
        "hierarquia_revogacao": s_e3,
        "eventos": s_e4,
        "total_casos": s_e1["cases"] + s_e2["cases"] + s_loc["cases"] + s_e3["cases"] + s_e4["cases"],
        "total_acertos": s_e1["decisions_ok"] + s_e2["decisions_ok"] + s_loc["decisions_ok"] + s_e3["decisions_ok"] + s_e4["decisions_ok"],
        "total_ai": s_e1["ai"] + s_e2["ai"] + s_loc["ai"] + s_e3["ai"] + s_e4["ai"],
        "total_ni": s_e1["ni"] + s_e2["ni"] + s_loc["ni"] + s_e3["ni"] + s_e4["ni"],
    }
    mutation = {
        "mutantes_total": len(mutants),
        "mutantes_mortos": killed,
        "escore_mutacao_pct": (killed / len(mutants)) * 100.0,
        "mutacao_antes_controle": "7/8 (87.5%, M6_drop_profession sobreviveu antes de LOC_CTRL_BOB_NURSE)",
        "detalhes": mutant_results,
    }
    return conformance, mutation


def main():
    out_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else (EXP / "resultados" / ("V2-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")))
    out_dir.mkdir(parents=True, exist_ok=True)
    with OpaServer() as opa:
        pbt = run_property_tests(opa.url)
        conformance, mutation = run_conformance_and_mutation(opa.url)
    res = {
        "executado_em_utc": datetime.now(timezone.utc).isoformat(),
        "e1a_hypothesis": pbt,
        "e1b_mutacao_bnf": mutation,
        "e1c_conformidade_hdt_alice": conformance,
    }
    (out_dir / "resumo_e1.json").write_text(json.dumps(res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
