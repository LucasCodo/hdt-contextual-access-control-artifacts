"""Mede a escalabilidade do OPA com 41, 200 e 1.000 regras BNF em E5.2b."""

import asyncio
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import statistics
import sys
import time

import httpx

sys.path.insert(0, "/exp")
sys.path.insert(0, "/exp/bnf")

from compiler import parse_policy, transpile_to_rego, validate_policy  # noqa: E402
from run_bnf_experiments import (  # noqa: E402
    CATALOG,
    OBJECT_SETS,
    POLICY_FILE,
    SAMPLE_TTL_RULE,
    UNIT_GRAPH_INITIAL,
)
from medir import OPA, wait_for_http  # noqa: E402


def build_graph(depth: int) -> dict[str, list[str]]:
    graph = {k: list(v) for k, v in UNIT_GRAPH_INITIAL.items()}
    # U5 -> U3 -> U2 -> U1 (profundidade 3); estender abaixo de U5 até depth
    prev = "U5"
    for d in range(4, depth + 1):
        node = f"UD{d}"
        graph[node] = [prev]
        prev = node
    return graph, prev


def build_policy(total_rules: int, depth: int):
    base_src = POLICY_FILE.read_text(encoding="utf-8") + "\n" + SAMPLE_TTL_RULE
    graph, deepest = build_graph(depth)
    extra = []
    for idx in range(41, total_rules):
        extra.append(
            f'RULE S_{idx:04d} ALLOW ON GET "/api/v1/sensor-measurements/latest"\n'
            f'  IF subject.id == "prof_{idx}" AND subject.profession == "PHYSICIAN"\n'
            f'     AND subject.organization == "ORG1" AND SCOPE("{deepest}")\n'
            f'     AND WINDOW("2026-11-09T08:00:00-03:00", "2026-11-09T18:00:00-03:00");'
        )
    full_src = base_src + "\n" + "\n".join(extra)
    rules = parse_policy(full_src)
    validate_policy(rules, CATALOG, OBJECT_SETS, graph)
    rego = transpile_to_rego(rules, object_sets=OBJECT_SETS)
    return len(rules), graph, deepest, rego


def stats(values):
    ordered = sorted(values)
    return {
        "mediana_ms": statistics.median(ordered),
        "p95_ms": ordered[math.ceil(len(ordered) * 0.95) - 1],
    }


async def benchmark():
    scenarios = [
        (41, 3),
        (200, 5),
        (1000, 10),
    ]
    results = []
    async with httpx.AsyncClient(base_url=OPA, timeout=15.0) as opa:
        await wait_for_http(opa, "/health", 200)
        for target_rules, depth in scenarios:
            n_rules, graph, deepest, rego = build_policy(target_rules, depth)
            data_doc = {
                "organization": {"unit_graph": graph},
                "active_episodes": ["ALERTA_ALTERACOES_ESTRESSE"],
                "active_event_windows": {},
                "active_event_latches": {},
            }
            r = await opa.put("/v1/data", json=data_doc)
            r.raise_for_status()

            # 1) Tempo de atualização de política no OPA (5 warmup + 25 medidas)
            put_times = []
            for i in range(30):
                t0 = time.perf_counter_ns()
                resp = await opa.put(
                    "/v1/policies/hdt",
                    content=rego.encode("utf-8"),
                    headers={"Content-Type": "text/plain"},
                )
                dt = (time.perf_counter_ns() - t0) / 1e6
                resp.raise_for_status()
                if i >= 5:
                    put_times.append(dt)

            # 2) Tempo interno de avaliação de decisão no OPA (?metrics=true, 50 warmup + 1000 medidas)
            payload = {
                "input": {
                    "action": "GET",
                    "object": "/api/v1/sensor-measurements/latest",
                    "subject": {
                        "id": "bob",
                        "monitored": False,
                        "profession": "PHYSICIAN",
                        "admin": "none",
                        "unit": "U1",
                        "organization": "ORG1",
                    },
                    "context": {"timestamp": "2026-11-09T10:00:00-03:00"},
                }
            }
            eval_times = []
            for i in range(1050):
                resp = await opa.post("/v1/data/hdt/bnf/decision?metrics=true", json=payload)
                resp.raise_for_status()
                body = resp.json()
                assert body["result"]["allow"] is True
                dt = body["metrics"]["timer_rego_query_eval_ns"] / 1e6
                if i >= 50:
                    eval_times.append(dt)

            put_s = stats(put_times)
            eval_s = stats(eval_times)
            entry = {
                "regras": n_rules,
                "profundidade": depth,
                "atualizacao_opa": put_s,
                "avaliacao_decisao": eval_s,
            }
            results.append(entry)
            print(
                f"{n_rules} regras (prof={depth}) -> "
                f"PUT med={put_s['mediana_ms']:.2f} ms (P95={put_s['p95_ms']:.2f}), "
                f"EVAL med={eval_s['mediana_ms']:.2f} ms (P95={eval_s['p95_ms']:.2f})",
                flush=True,
            )

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    Path("/resultados/resumo_e5_2b.json").write_text(
        json.dumps({"executado_em_utc": stamp, "cenarios": results}, indent=2) + "\n",
        encoding="utf-8",
    )


def main():
    asyncio.run(benchmark())


if __name__ == "__main__":
    main()
