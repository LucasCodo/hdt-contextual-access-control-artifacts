"""E2 (v2-sbrc2027): Validacao estatica BNF, supressao por eixo (incl. localizacao semantica) e integracao ACM."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
EXP = HERE.parent
sys.path.insert(0, str(EXP))
sys.path.insert(0, str(EXP / "bnf"))
sys.path.insert(0, str(HERE))

from casos import casos_eventos, criar_casos  # noqa: E402
from compiler import PolicyCompileError, parse_policy, transpile_to_rego, validate_policy  # noqa: E402
from e1_propriedades_conformidade import (  # noqa: E402
    EntryOpaRunner,
    OPA_IMAGE,
    OpaServer,
    SEMANTIC_LOC_RULES,
    build_semantic_location_cases,
    eval_http_cases,
    opa_put,
)
from run_bnf_experiments import (  # noqa: E402
    CATALOG,
    MALFORMED_CASES,
    OBJECT_SETS,
    OpaRunner,
    POLICY_FILE,
    SAMPLE_TTL_RULE,
    UNIT_GRAPH_INITIAL,
    UNIT_GRAPH_RECONFIGURED,
    eval_opa_batch,
    make_data_file,
    summarize_errors,
    to_en_request,
)

ACM_REPO = Path(r"c:\Users\luss1\Documents\GitLab\HDT\hdt-access-control-manager")


def run_suppression_location(opa_url: str) -> dict:
    loc_cases = build_semantic_location_cases()
    # 6 casos diretos de localizacao (CLINICA/UNIDADE vs EXTERNO/DOMICILIO/REDE/OMIT)
    paired = [c for c in loc_cases if c["id"].startswith("LOC_BOB_")]
    full_rego = transpile_to_rego(parse_policy(SEMANTIC_LOC_RULES), package="hdt.locfull", object_sets=OBJECT_SETS)
    noloc_src = SEMANTIC_LOC_RULES.replace('AND context.location IN {"CLINICA_OCUPACIONAL", "UNIDADE_SESI"}', "")
    noloc_rego = transpile_to_rego(parse_policy(noloc_src), package="hdt.locabl", object_sets=OBJECT_SETS)
    opa_put(opa_url, "/v1/data", json.dumps({
        "organization": {"unit_graph": UNIT_GRAPH_INITIAL},
        "active_episodes": [], "active_event_windows": {}, "active_event_latches": {},
    }).encode("utf-8"), "application/json")
    opa_put(opa_url, "/v1/policies/locfull", full_rego.encode("utf-8"))
    opa_put(opa_url, "/v1/policies/locabl", noloc_rego.encode("utf-8"))
    return {
        "full": eval_http_cases(opa_url, "hdt/locfull", paired),
        "ablated": eval_http_cases(opa_url, "hdt/locabl", paired),
    }


def run_acm_pytest() -> dict:
    """Executa a suite pytest de hdt-access-control-manager dentro do container."""
    cmd = [
        "docker", "run", "--rm",
        "-v", f"{ACM_REPO.as_posix()}:/src:ro",
        "-w", "/src",
        "hdt-access-control-manager:dev",
        "sh", "-c", "pip install -q --no-cache-dir pytest && python -m pytest tests -q --tb=no",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    passed = 0
    failed = 0
    skipped = 0
    m_p = re.search(r"(\d+)\s+passed", out)
    m_f = re.search(r"(\d+)\s+failed", out)
    m_s = re.search(r"(\d+)\s+skipped", out)
    if m_p:
        passed = int(m_p.group(1))
    if m_f:
        failed = int(m_f.group(1))
    if m_s:
        skipped = int(m_s.group(1))
    return {
        "exit_code": proc.returncode,
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "summary_line": out.strip().splitlines()[-1] if out.strip() else "",
    }


def main():
    out_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else (EXP / "resultados" / ("V2-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")))
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1) Validacao estatica (42 regras validas: R00-R39 + R40_TTL + R41_LOC) e 15 malformadas
    src_full = POLICY_FILE.read_text(encoding="utf-8") + "\n" + SAMPLE_TTL_RULE + "\n" + SEMANTIC_LOC_RULES
    rules_full = parse_policy(src_full)
    validate_policy(rules_full, CATALOG, OBJECT_SETS, UNIT_GRAPH_INITIAL)

    opa = EntryOpaRunner(binary=None, image=OPA_IMAGE)
    with tempfile.TemporaryDirectory(prefix="hdt-v2-e2-") as td:
        d = Path(td)
        full_rego = d / "politica_completa_v2.rego"
        full_rego.write_text(transpile_to_rego(rules_full, object_sets=OBJECT_SETS), encoding="utf-8")
        opa.run(["check", "--strict", full_rego], mount_dir=d)

        # Rejeicao estatica
        mal_ok = 0
        for mid, msrc, expected_code in MALFORMED_CASES:
            try:
                mr = parse_policy(msrc)
                validate_policy(mr, CATALOG, OBJECT_SETS, UNIT_GRAPH_INITIAL)
            except PolicyCompileError as exc:
                if exc.code == expected_code:
                    mal_ok += 1

        # Supressoes: tempo, escopo, revogacao, clinico
        rules_main = parse_policy(POLICY_FILE.read_text(encoding="utf-8"))
        e14_ids = {f"R{i:02d}" for i in range(39)}
        all_cases = criar_casos()
        e4_cases, _ = casos_eventos()
        all_cases.extend(e4_cases)

        p_base = d / "base.rego"
        p_base.write_text(transpile_to_rego(rules_main, object_sets=OBJECT_SETS, include_rules=e14_ids), encoding="utf-8")
        p_notime = d / "notime.rego"
        p_notime.write_text(transpile_to_rego(rules_main, object_sets=OBJECT_SETS, include_rules=e14_ids, ablate_time=True), encoding="utf-8")
        p_noscope = d / "noscope.rego"
        p_noscope.write_text(transpile_to_rego(rules_main, object_sets=OBJECT_SETS, include_rules=e14_ids, ablate_scope=True), encoding="utf-8")
        p_cr = d / "clin_restr.rego"
        p_cr.write_text(transpile_to_rego(rules_main, object_sets=OBJECT_SETS, include_rules=e14_ids, ablate_clinical="restrictive"), encoding="utf-8")
        p_cp = d / "clin_perm.rego"
        p_cp.write_text(transpile_to_rego(rules_main, object_sets=OBJECT_SETS, include_rules=e14_ids, ablate_clinical="permissive"), encoding="utf-8")

        d_def = d / "data_def.json"
        d_rec = d / "data_rec.json"
        d_on = d / "data_on.json"
        d_off = d / "data_off.json"
        make_data_file(d_def, unit_graph=UNIT_GRAPH_INITIAL, active_episodes=[])
        make_data_file(d_rec, unit_graph=UNIT_GRAPH_RECONFIGURED, active_episodes=[])
        make_data_file(d_on, unit_graph=UNIT_GRAPH_INITIAL, active_episodes=["ALERTA_ALTERACOES_ESTRESSE"])
        make_data_file(d_off, unit_graph=UNIT_GRAPH_INITIAL, active_episodes=[])

        fixo_ids = {c.id.removesuffix("-fixo") for c in all_cases if c.variante == "instante_fixo"}
        e2_paired = [(c.id, to_en_request(c.solicitacao), c.regras_esperadas) for c in all_cases if c.id in fixo_ids]
        sup_time = summarize_errors(eval_opa_batch(opa, d, p_notime, d_def, e2_paired))

        e3_hi = [(c.id, to_en_request(c.solicitacao), c.regras_esperadas) for c in all_cases if c.experimento == "E3" and c.variante == "grafo_inicial"]
        e3_hr = [(c.id, to_en_request(c.solicitacao), c.regras_esperadas) for c in all_cases if c.experimento == "E3" and c.variante == "novo_superior"]
        e3_org2 = [(c.id, to_en_request(c.solicitacao), c.regras_esperadas) for c in all_cases if c.id == "E3-organizacao"]
        sup_scope = summarize_errors(
            eval_opa_batch(opa, d, p_noscope, d_def, e3_hi + e3_org2)
            + eval_opa_batch(opa, d, p_noscope, d_rec, e3_hr)
        )

        e3_rev = [(c.id, to_en_request(c.solicitacao), c.regras_esperadas) for c in all_cases if c.experimento == "E3" and c.variante == "sem_permissoes_frank"]
        sup_rev = summarize_errors(eval_opa_batch(opa, d, p_base, d_def, e3_rev))

        e4_on_c = [(c.id, to_en_request(c.solicitacao), c.regras_esperadas) for c in e4_cases if c.variante == "regra_eventual_ativa"]
        e4_off_c = [(c.id, to_en_request(c.solicitacao), c.regras_esperadas) for c in e4_cases if c.variante == "regra_eventual_inativa"]
        sup_cr = summarize_errors(
            eval_opa_batch(opa, d, p_cr, d_on, e4_on_c) + eval_opa_batch(opa, d, p_cr, d_off, e4_off_c)
        )
        sup_cp = summarize_errors(
            eval_opa_batch(opa, d, p_cp, d_on, e4_on_c) + eval_opa_batch(opa, d, p_cp, d_off, e4_off_c)
        )

    with OpaServer() as opa_srv:
        sup_loc = run_suppression_location(opa_srv.url)

    acm_tests = run_acm_pytest()

    res = {
        "executado_em_utc": datetime.now(timezone.utc).isoformat(),
        "validacao_bnf": {
            "regras_validas_compiladas": len(rules_full),
            "malformadas_rejeitadas": mal_ok,
            "malformadas_total": len(MALFORMED_CASES),
        },
        "supressao": {
            "sem_window": sup_time,
            "sem_localizacao_semantica": sup_loc["ablated"],
            "sem_scope": sup_scope,
            "sem_revogacao": sup_rev,
            "clinico_restritivo": sup_cr,
            "clinico_permissivo": sup_cp,
        },
        "integracao_acm_pytest": acm_tests,
    }
    (out_dir / "resumo_e2.json").write_text(json.dumps(res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
