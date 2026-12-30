"""Reexecuta E3.2a (Grafana k6), E3.2b (emqtt_bench + proxy authz), E3.2c (opa bench + PUT) e E3.3 (docker stats + discovery).

Reaproveita o checkpoint ckpt_e3_1.json (3 blocos alternados, 357 transicoes ordenadas) e
sobrescreve resumo_e3.json e resumo_v2.json com todas as metricas consolidadas.
"""

from __future__ import annotations

import json
from pathlib import Path
import platform
import random
import re
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

HERE = Path(__file__).resolve().parent
EXP = HERE.parent
OUT_DIR = Path(sys.argv[1]) if len(sys.argv) > 1 else (EXP / "resultados" / "V2-20261228")

sys.path.insert(0, str(EXP))
sys.path.insert(0, str(EXP / "bnf"))
sys.path.insert(0, str(HERE))

import e3_desempenho_novo_stack as base  # noqa: E402
from compiler import parse_policy, transpile_to_rego  # noqa: E402
from run_bnf_experiments import OBJECT_SETS  # noqa: E402

PROJECT = base.PROJECT
NET_NAME = f"{PROJECT}_default"
K6_IMG = "grafana/k6:latest"
EMQTT_IMG = "emqx/emqtt-bench:latest"
OPA_IMG = base.OPA_IMG


def run_k6(token: str, vus: int, duration: str, script_path: Path) -> dict:
    cmd = [
        "docker", "run", "--rm",
        "--network", NET_NAME,
        "-v", f"{script_path.resolve()}:/scripts/e3_2a_k6.js:ro",
        "-e", "TARGET_URL=http://envoy:8080/observations",
        "-e", f"BEARER_TOKEN={token}",
        "-e", f"VUS={vus}",
        "-e", f"DURATION={duration}",
        K6_IMG,
        "run", "--quiet", "--no-color",
        "--summary-trend-stats=min,med,p(95),p(99),max",
        "/scripts/e3_2a_k6.js",
    ]
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"k6 falhou (vus={vus}, dur={duration}):\nSTDOUT: {p.stdout}\nSTDERR: {p.stderr}")
    for line in p.stdout.splitlines():
        if line.startswith("K6_SUMMARY_JSON:"):
            return json.loads(line.split("K6_SUMMARY_JSON:", 1)[1])
    raise RuntimeError(f"Resumo JSON do k6 nao encontrado:\n{p.stdout}\n{p.stderr}")


def run_emqtt_bench(host: str, port: int, *, username: str | None = None, clients: int = 10, interval_ms: int = 50, limit: int = 200) -> dict:
    cmd = [
        "docker", "run", "--rm",
        "--network", NET_NAME,
        EMQTT_IMG,
        "pub",
        "-h", host,
        "-p", str(port),
        "-V", "4",
        "-q", "1",
        "-c", str(clients),
        "-I", str(interval_ms),
        "-L", str(limit),
        "-w",
        "-t", f"hdt/{base.TWIN}/telemetry",
    ]
    if username:
        cmd.extend(["-u", username, "-P", "unused"])
    t0 = time.monotonic()
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    elapsed = time.monotonic() - t0
    if p.returncode != 0:
        raise RuntimeError(f"emqtt_bench falhou ({host}:{port}):\nSTDOUT: {p.stdout}\nSTDERR: {p.stderr}")
    rates = [float(x) for x in re.findall(r"rate=([0-9]+(?:\.[0-9]+)?)", p.stdout)]
    sent_vals = [int(x) for x in re.findall(r"total=([0-9]+)", p.stdout)]
    total_sent = max(sent_vals) if sent_vals else limit
    return {
        "clientes": clients,
        "mensagens_alvo": limit,
        "mensagens_enviadas": total_sent,
        "duracao_total_s": round(elapsed, 3),
        "vazao_efetiva_msg_s": round(total_sent / elapsed, 2) if elapsed > 0 else 0.0,
        "pico_rate_reportado_msg_s": round(max(rates), 2) if rates else 0.0,
    }


def make_bnf_policy_n(n_rules: int) -> str:
    lines = []
    for i in range(n_rules):
        unit = f"U{(i % 5) + 1}"
        org = f"ORG{(i % 3) + 1}"
        loc = "CLINICA_OCUPACIONAL" if i % 2 == 0 else "UNIDADE_SESI"
        prof = "PHYSICIAN" if i % 2 == 0 else "NURSE"
        lines.append(
            f'RULE R{i} ALLOW ON GET "/api/v1/sensor-measurements/latest" IF '
            f'subject.organization == "{org}" AND subject.profession == "{prof}" '
            f'AND SCOPE("{unit}") AND context.location == "{loc}" '
            f'AND WINDOW("2026-11-09T08:00:00-03:00", "2026-11-09T18:00:00-03:00");'
        )
    return "\n".join(lines)


def run_opa_bench(wd: Path, sizes=(42, 200, 1000)) -> dict:
    bench_dir = wd / "opa_bench"
    bench_dir.mkdir(exist_ok=True)
    unit_graph = {"U3": ["U2"], "U2": ["U1"], "U4": ["U1"], "U5": ["U3"], "U1": []}
    data_path = bench_dir / "data.json"
    data_path.write_text(json.dumps({"organization": {"unit_graph": unit_graph}}), encoding="utf-8")
    input_path = bench_dir / "input.json"
    input_path.write_text(
        json.dumps({
            "action": "GET",
            "object": "/api/v1/sensor-measurements/latest",
            "subject": {
                "id": "bob", "monitored": False, "profession": "PHYSICIAN",
                "admin": "none", "unit": "U2", "organization": "ORG1",
            },
            "context": {
                "timestamp": "2026-11-09T10:00:00-03:00",
                "location": "CLINICA_OCUPACIONAL",
            },
        }),
        encoding="utf-8",
    )
    out = {}
    for n in sizes:
        rego = transpile_to_rego(parse_policy(make_bnf_policy_n(n)), package=f"hdt.scale{n}", object_sets=OBJECT_SETS)
        pfile = bench_dir / f"scale{n}.rego"
        pfile.write_text(rego, encoding="utf-8")
        cmd = [
            "docker", "run", "--rm",
            "--cpus", "0.50",
            "--entrypoint", "/usr/local/bin/opa",
            "-v", f"{bench_dir.resolve()}:/w:ro",
            OPA_IMG,
            "bench", "--count", "3", "--format", "json",
            "--data", f"/w/scale{n}.rego",
            "--data", "/w/data.json",
            "--input", "/w/input.json",
            f"data.hdt.scale{n}.decision",
        ]
        p = subprocess.run(cmd, capture_output=True, text=True, check=True)
        decoder = json.JSONDecoder()
        runs = []
        idx = 0
        txt = p.stdout.strip()
        while idx < len(txt):
            while idx < len(txt) and txt[idx].isspace():
                idx += 1
            if idx >= len(txt):
                break
            obj, idx = decoder.raw_decode(txt, idx)
            runs.append(obj)
        meds_ms = [r["Extra"]["histogram_timer_rego_query_eval_ns_median"] / 1e6 for r in runs]
        p95s_ms = [r["Extra"]["histogram_timer_rego_query_eval_ns_95%"] / 1e6 for r in runs]
        p99s_ms = [r["Extra"]["histogram_timer_rego_query_eval_ns_99%"] / 1e6 for r in runs]
        n_iters = sum(r.get("N", 0) for r in runs)
        out[str(n)] = {
            "regras": n,
            "iteracoes_total": n_iters,
            "mediana_ms": round(statistics.median(meds_ms), 3),
            "p95_ms": round(statistics.median(p95s_ms), 3),
            "p99_ms": round(statistics.median(p99s_ms), 3),
        }
        print(f"  opa bench {n} regras -> med={out[str(n)]['mediana_ms']}ms, P95={out[str(n)]['p95_ms']}ms ({n_iters} iters)", flush=True)
    return out


def wait_envoy_ready(wd: Path, token: str):
    cmd = [
        "docker", "compose", "-p", PROJECT, "-f", str(wd / "compose.yaml"),
        "exec", "-T", "medir",
        "python", "-c",
        (
            "import time, httpx; "
            "dl = time.monotonic() + 45; "
            "hdr = {'Authorization': 'Bearer " + token + "'}\n"
            "while time.monotonic() < dl:\n"
            "  try:\n"
            "    if httpx.get('http://envoy:8080/observations', headers=hdr, timeout=2).status_code == 200: raise SystemExit(0)\n"
            "  except Exception: pass\n"
            "  time.sleep(0.2)\n"
            "raise SystemExit(1)"
        ),
    ]
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"Envoy nao ficou pronto:\n{p.stdout}\n{p.stderr}")


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    ambient = {
        "so": platform.platform(),
        "imagens": {
            "internal_broker": base.MOSQUITTO_IMG,
            "opa": base.OPA_IMG,
            "envoy": base.ENVOY_IMG,
            "mqtt_proxy": base.PROXY_IMG,
            "acm": base.ACM_IMG,
            "context_provider": base.CONTEXT_IMG,
            "discovery_agent": base.AGENT_IMG,
            "discovery_registry": base.REGISTRY_IMG,
        },
    }

    tokens = base.generate_tokens()
    owner_tok = tokens["owner"]
    k6_script = HERE / "e3_2a_k6.js"
    rng = random.Random(2027)

    with tempfile.TemporaryDirectory(prefix="hdt-v2-tools-") as td:
        wd = Path(td)
        (wd / "out").mkdir()
        (wd / "mosquitto.conf").write_text("listener 1883\nallow_anonymous true\npersistence false\n", encoding="utf-8")
        (wd / "tokens.json").write_text(json.dumps(tokens), encoding="utf-8")
        (wd / "envoy_baseline.yaml").write_text(base.make_envoy_yaml(False), encoding="utf-8")
        (wd / "envoy_authz.yaml").write_text(base.make_envoy_yaml(True), encoding="utf-8")

        try:
            # 0) E3.1: Breakdown de propagacao em 3 blocos alternados (0.25, 0.50, 1.00 vCPU)
            ckpt_e3_1 = OUT_DIR / "ckpt_e3_1.json"
            if ckpt_e3_1.exists():
                e3_1 = json.loads(ckpt_e3_1.read_text(encoding="utf-8"))
                print("=== E3.1 carregado de ckpt_e3_1.json ===", flush=True)
            else:
                print("=== E3.1: Propagacao MQTT -> ACM -> OPA -> Envoy ===", flush=True)
                e3_1_blocks = []
                for b in range(3):
                    quotas = ["0.25", "0.50", "1.00"]
                    rng.shuffle(quotas)
                    b_res = {}
                    for q in quotas:
                        print(f"  Bloco {b+1}/3 quota={q} vCPU...", flush=True)
                        base.write_compose(wd, q, "envoy_authz.yaml")
                        base.compose_cmd(wd, "up", "-d", "--force-recreate")
                        b_res[q] = base.run_medir_mode(wd, f"e3_1_b{b}_{q}.json", ["--modo", "e3_1", "--warmup", "5", "--cycles", "20"])
                        print(f"    ativ={b_res[q]['ativacao']['total_ms']['mediana']}ms rev={b_res[q]['revogacao']['total_ms']['mediana']}ms", flush=True)
                        base.down(wd)
                    e3_1_blocks.append(b_res)
                e3_1 = base.merge_e3_1(e3_1_blocks)
                ckpt_e3_1.write_text(json.dumps(e3_1, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            # 1) E3.2a com Grafana k6 (3 blocos alternados, 0.50 vCPU)
            ckpt_k6 = OUT_DIR / "ckpt_e3_2a_k6.json"
            if ckpt_k6.exists():
                print("=== E3.2a (k6) carregado de ckpt_e3_2a_k6.json ===", flush=True)
                e3_2a = json.loads(ckpt_k6.read_text(encoding="utf-8"))
            else:
                print("=== E3.2a: Grafana k6 (Envoy baseline vs Envoy+OPA) ===", flush=True)
                raw_k6 = {"baseline": [], "proposta": []}
                for b in range(3):
                    modes = [("baseline", "envoy_baseline.yaml"), ("proposta", "envoy_authz.yaml")]
                    rng.shuffle(modes)
                    for mode, efile in modes:
                        print(f"  Bloco {b+1}/3 modo={mode}...", flush=True)
                        base.write_compose(wd, "0.50", efile)
                        base.compose_cmd(wd, "up", "-d", "--force-recreate")
                        wait_envoy_ready(wd, owner_tok)
                        block_rows = []
                        for vus in (1, 10, 50, 100):
                            run_k6(owner_tok, vus, "3s", k6_script)
                            res = run_k6(owner_tok, vus, "10s", k6_script)
                            res["vus"] = vus
                            block_rows.append(res)
                            print(
                                f"    {vus} VUs -> {res['vazao_req_s']:.1f} req/s, "
                                f"P50={res['p50_ms']:.2f}ms, P95={res['p95_ms']:.2f}ms, err={res['erros']}",
                                flush=True,
                            )
                        raw_k6[mode].append(block_rows)
                        base.down(wd)

                e3_2a = {}
                for mode in ("baseline", "proposta"):
                    e3_2a[mode] = []
                    for idx, vus in enumerate((1, 10, 50, 100)):
                        rows = [blk[idx] for blk in raw_k6[mode]]
                        e3_2a[mode].append({
                            "vus": vus,
                            "requisicoes_total": int(sum(r["requisicoes"] for r in rows)),
                            "erros_total": int(sum(r["erros"] for r in rows)),
                            "vazao_req_s": round(statistics.median(r["vazao_req_s"] for r in rows), 2),
                            "vazao_min": round(min(r["vazao_req_s"] for r in rows), 2),
                            "vazao_max": round(max(r["vazao_req_s"] for r in rows), 2),
                            "p50_ms": round(statistics.median(r["p50_ms"] for r in rows), 2),
                            "p95_ms": round(statistics.median(r["p95_ms"] for r in rows), 2),
                            "p99_ms": round(statistics.median(r["p99_ms"] for r in rows), 2),
                        })
                ckpt_k6.write_text(json.dumps(e3_2a, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

            # 2) E3.2c oficial via opa bench (em conteiner isolado 0.50 vCPU)
            print("=== E3.2c: opa bench (42, 200, 1000 regras) ===", flush=True)
            opa_bench_res = run_opa_bench(wd)

            # 3) Stack completo v2 (0.50 vCPU): Discovery UP + E3.2b (emqtt_bench + authz/latencia) + PUT reload + E3.3 (docker stats sob k6 50 VUs)
            print("=== Stack completo v2: Discovery + Context Provider + E3.2b (emqtt_bench) + E3.2c (PUT) + E3.3 (k6 50 VUs) ===", flush=True)
            base.write_compose(
                wd, "0.50", "envoy_authz.yaml",
                include_proxy=True, include_discovery=True, include_context_provider=True,
            )
            base.compose_cmd(wd, "up", "-d", "--force-recreate")

            t_disc0 = time.monotonic()
            discovery_status = {}
            disc_headers = {"X-HDT-Roles": "HDT_REGISTRY_ADMIN", "X-HDT-Subject": "owner"}
            while time.monotonic() - t_disc0 < 90.0:
                try:
                    req = urllib.request.Request("http://127.0.0.1:18090/v1/twins/hdt-e3", headers=disc_headers)
                    with urllib.request.urlopen(req, timeout=2.0) as resp:
                        data = json.loads(resp.read().decode("utf-8"))
                        st = data.get("effectiveStatus") or data.get("status")
                        if st == "UP":
                            discovery_status = {
                                "status": st,
                                "tempo_registro_up_s": round(time.monotonic() - t_disc0, 2),
                                "endpoints": list((data.get("endpoints") or {}).keys()),
                                "checks_saude": data.get("checks", data.get("localChecks", {})),
                            }
                            break
                except Exception:
                    pass
                time.sleep(1.5)
            print(f"  Discovery: {discovery_status.get('status', 'TIMEOUT')}", flush=True)

            # E3.2b: verificacoes funcionais + latencia pareada + emqtt_bench concorrente
            e3_2b = base.run_medir_mode(wd, "e3_2b.json", ["--modo", "e3_2b"])
            print("  Executando emqtt_bench (10 publishers QoS 1)...", flush=True)
            emqtt_base = run_emqtt_bench("internal-broker", 1883, clients=10, interval_ms=50, limit=200)
            emqtt_proxy = run_emqtt_bench("mqtt-proxy", 18883, username="sensor-ok", clients=10, interval_ms=50, limit=200)
            e3_2b["emqtt_bench_concorrente"] = {
                "ferramenta": "emqx/emqtt-bench",
                "baseline_broker_direto": emqtt_base,
                "proposta_proxy_opa": emqtt_proxy,
            }
            print(
                f"  emqtt_bench: direto={emqtt_base['vazao_efetiva_msg_s']} msg/s "
                f"vs proxy+OPA={emqtt_proxy['vazao_efetiva_msg_s']} msg/s",
                flush=True,
            )

            # E3.2c PUT reload (mesclando com opa_bench)
            e3_2c_live = base.run_medir_mode(wd, "e3_2c.json", ["--modo", "e3_2c"])
            e3_2c = {}
            for k in ("42", "200", "1000"):
                e3_2c[k] = {
                    "regras": int(k),
                    "opa_bench_ms": opa_bench_res[k],
                    "eval_interno_opa_ms": e3_2c_live[k]["eval_interno_opa_ms"],
                    "recarga_put_ms": e3_2c_live[k]["recarga_put_ms"],
                }

            # E3.3 footprint IDLE e sob Grafana k6 50 VUs
            inst_names = [
                f"{PROJECT}-internal-broker",
                f"{PROJECT}-opa",
                f"{PROJECT}-envoy",
                f"{PROJECT}-mqtt-proxy",
                f"{PROJECT}-acm",
                f"{PROJECT}-context-provider",
                f"{PROJECT}-discovery-agent",
                f"{PROJECT}-discovery-registry",
            ]
            print("  Coletando docker stats IDLE (10s)...", flush=True)
            idle_samples = []
            stop_idle = threading.Event()
            t_idle = threading.Thread(target=base.collect_stats_loop, args=(inst_names, stop_idle, idle_samples))
            t_idle.start()
            time.sleep(10.0)
            stop_idle.set()
            t_idle.join()

            print("  Coletando docker stats sob k6 50 VUs (15s)...", flush=True)
            load_samples = []
            stop_load = threading.Event()
            t_load = threading.Thread(target=base.collect_stats_loop, args=(inst_names, stop_load, load_samples))
            t_load.start()
            run_k6(owner_tok, 50, "15s", k6_script)
            stop_load.set()
            t_load.join()

            fp_idle = base.avg_stats(idle_samples)
            fp_load = base.avg_stats(load_samples)
            per_inst_keys = ["internal-broker", "opa", "envoy", "mqtt-proxy", "acm", "context-provider", "discovery-agent"]
            e3_3 = {
                "gerador_carga": "grafana/k6:latest (50 VUs, 15s)",
                "idle": fp_idle,
                "carga_50_vus": fp_load,
                "total_instancia_idle_mib": round(sum(fp_idle.get(k, {}).get("mem_mib_med", 0.0) for k in per_inst_keys), 2),
                "total_instancia_50vus_mib": round(sum(fp_load.get(k, {}).get("mem_mib_med", 0.0) for k in per_inst_keys), 2),
                "total_instancia_50vus_cpu_pct": round(sum(fp_load.get(k, {}).get("cpu_pct_med", 0.0) for k in per_inst_keys), 2),
                "servico_compartilhado_registry": {
                    "idle": fp_idle.get("discovery-registry", {}),
                    "carga_50_vus": fp_load.get("discovery-registry", {}),
                },
                "discovery": discovery_status or {"status": "TIMEOUT"},
            }
        finally:
            base.down(wd)

    res = {
        "executado_em_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "ferramentas": {
            "e1": ["pytest 9.2.0", "Hypothesis 6.179.0", "opa check --strict"],
            "e2": ["opa check --strict", "pytest (ACM em Docker)"],
            "e3_2a": "grafana/k6:latest (v2.4.0)",
            "e3_2b": "emqx/emqtt-bench:latest + aiomqtt (authz e latencia pareada)",
            "e3_2c": "opa bench (OPA 1.23.2)",
            "e3_3": "docker stats (sob k6 50 VUs)",
        },
        "ambiente": ambient,
        "e3_1_propagacao": e3_1,
        "e3_2a_http_hotpath": e3_2a,
        "e3_2b_mqtt_proxy": e3_2b,
        "e3_2c_escala_opa": e3_2c,
        "e3_3_footprint_e_descoberta": e3_3,
    }
    (OUT_DIR / "resumo_e3.json").write_text(json.dumps(res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    r1 = json.loads((OUT_DIR / "resumo_e1.json").read_text(encoding="utf-8"))
    r2 = json.loads((OUT_DIR / "resumo_e2.json").read_text(encoding="utf-8"))
    (OUT_DIR / "resumo_v2.json").write_text(json.dumps({"e1": r1, "e2": r2, "e3": res}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print("=== E3 COM FERRAMENTAS DE MERCADO CONCLUIDO ===", flush=True)


if __name__ == "__main__":
    main()
