"""Orquestra E5.1 (breakdown), E5.2 (hot path e escala) e E5.3 (footprint) em Docker."""

from datetime import datetime, timezone
import json
import math
from pathlib import Path
import re
import statistics
import subprocess
import threading
import time


HERE = Path(__file__).resolve().parent
EXP = HERE.parent
RESULTADOS = EXP / "resultados"
COMPOSE = HERE / "compose.yaml"

MEM_MIB = 512
PERFIS = ("0.25", "0.50", "1.00")
ORDEM_E51 = (PERFIS, PERFIS[1:] + PERFIS[:1], PERFIS[2:] + PERFIS[:2])


def docker(*args, timeout=180, **kwargs):
    return subprocess.run(
        ["docker", *args], cwd=HERE, check=True, timeout=timeout, **kwargs
    )


def read_docker(*args, timeout=30):
    return docker(*args, timeout=timeout, capture_output=True, text=True, encoding="utf-8").stdout.strip()


def save_json(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def stats(values):
    ordered = sorted(values)
    return {
        "n": len(ordered),
        "min": ordered[0],
        "mediana": statistics.median(ordered),
        "p95": ordered[math.ceil(len(ordered) * 0.95) - 1],
        "max": ordered[-1],
    }


def run_e51(root: Path):
    e51_dir = root / "E51"
    e51_dir.mkdir()
    all_rows = []
    for block, order in enumerate(ORDEM_E51, 1):
        for cpus in order:
            key = cpus.replace(".", "")
            run_dir = e51_dir / f"bloco-{block}-cpu-{key}"
            run_dir.mkdir()
            override = run_dir / "compose.override.json"
            services = {
                s: {"cpus": float(cpus), "mem_limit": f"{MEM_MIB}m"}
                for s in ("mqtt", "opa", "envoy", "medir")
            }
            services["medir"]["entrypoint"] = ["python", "-B", "/ensaio/e5_1_breakdown.py", "--ciclos", "30"]
            services["medir"]["volumes"] = [
                {"type": "bind", "source": (HERE / "medir.py").as_posix(), "target": "/ensaio/medir.py", "read_only": True},
                {"type": "bind", "source": (HERE / "e5_1_breakdown.py").as_posix(), "target": "/ensaio/e5_1_breakdown.py", "read_only": True},
                {"type": "bind", "source": run_dir.as_posix(), "target": "/resultados"},
            ]
            save_json(override, {"services": services})
            project = f"gdh-e51-{block}-{key}"
            args = ("compose", "-p", project, "-f", str(COMPOSE), "-f", str(override))
            log = run_dir / "docker.log"
            try:
                with log.open("w", encoding="utf-8") as out:
                    docker(*args, "up", "--no-build", "--abort-on-container-exit", "--exit-code-from", "medir",
                           timeout=240, stdout=out, stderr=subprocess.STDOUT)
            finally:
                with log.open("a", encoding="utf-8") as out:
                    docker(*args, "down", "--timeout", "5", stdout=out, stderr=subprocess.STDOUT)
            resumos = list(run_dir.glob("E51-*/resumo_e5_1.json"))
            assert len(resumos) == 1, f"Resumo ausente em {run_dir}"
            data = json.loads(resumos[0].read_text(encoding="utf-8"))
            csv_path = resumos[0].parent / "breakdown.csv"
            import csv
            with csv_path.open("r", encoding="utf-8") as f:
                for row in csv.DictReader(f):
                    row["cpus"] = cpus
                    row["bloco"] = block
                    all_rows.append(row)
            print(f"[E5.1] bloco {block} {cpus} vCPU OK (ativ med={data['transicoes']['ativacao']['total_ms']['mediana']:.1f} ms)", flush=True)

    summary = {}
    cols = ("delta_mqtt_ms", "delta_gestor_ms", "delta_opa_ms", "delta_gw_ms", "total_ms")
    for cpus in PERFIS:
        summary[cpus] = {}
        for trans in ("ativacao", "revogacao"):
            subset = [r for r in all_rows if r["cpus"] == cpus and r["transicao"] == trans]
            summary[cpus][trans] = {col: stats([float(r[col]) for r in subset]) for col in cols}
    save_json(e51_dir / "resumo_e5_1_consolidado.json", summary)
    return summary


def parse_mem_mib(mem_str: str) -> float:
    # ex: "18.5MiB / 512MiB" ou "1234KiB / 512MiB"
    used = mem_str.split("/", 1)[0].strip()
    m = re.match(r"([0-9.]+)\s*([A-Za-z]+)", used)
    if not m:
        return 0.0
    val = float(m.group(1))
    unit = m.group(2).lower()
    if unit.startswith("g"):
        return val * 1024.0
    if unit.startswith("m"):
        return val
    if unit.startswith("k"):
        return val / 1024.0
    return val / (1024.0 * 1024.0)


def parse_cpu_pct(cpu_str: str) -> float:
    return float(cpu_str.strip().rstrip("%") or 0.0)


def sample_docker_stats(project: str, stop_event: threading.Event, samples: list):
    while not stop_event.is_set():
        t0 = time.monotonic()
        try:
            out = read_docker(
                "stats", "--no-stream", "--format",
                "{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}",
                timeout=10,
            )
            now = time.time()
            for line in out.splitlines():
                parts = line.split("\t")
                if len(parts) == 3 and project in parts[0]:
                    # ex: gdh-e52a-1-proposta-opa-1 -> opa
                    svc = parts[0].removeprefix(project + "-").rsplit("-", 1)[0]
                    samples.append({
                        "ts": now,
                        "service": svc,
                        "cpu_pct": parse_cpu_pct(parts[1]),
                        "mem_mib": parse_mem_mib(parts[2]),
                    })
        except Exception:
            pass
        dt = time.monotonic() - t0
        if dt < 1.0:
            stop_event.wait(1.0 - dt)


def run_e52a_and_e53(root: Path):
    e52_dir = root / "E52a"
    e52_dir.mkdir()
    orders = (("baseline", "proposta"), ("proposta", "baseline"), ("baseline", "proposta"))
    all_runs = []
    footprint_raw = {"idle": [], "carga_50vu": []}

    for block, pair in enumerate(orders, 1):
        for modo in pair:
            run_dir = e52_dir / f"bloco-{block}-{modo}"
            run_dir.mkdir()
            override = run_dir / "compose.override.json"
            envoy_cfg = HERE / ("envoy_baseline.yaml" if modo == "baseline" else "envoy_authz.yaml")
            collect_stats = (block == 1 and modo == "proposta")
            cmd_args = [
                "python", "-B", "/ensaio/e5_2_hotpath.py",
                "--modo", modo, "--vus", "1,10,50,100",
                "--aquecimento", "3", "--duracao", "8",
                "--idle", "8" if collect_stats else "0",
            ]
            # Limitar apenas os componentes avaliados (mqtt, opa, envoy); deixar gerador (medir) sem teto
            services = {
                s: {"cpus": 0.50, "mem_limit": f"{MEM_MIB}m"}
                for s in ("mqtt", "opa", "envoy")
            }
            services["envoy"]["volumes"] = [
                {"type": "bind", "source": envoy_cfg.as_posix(), "target": "/ensaio/envoy.yaml", "read_only": True}
            ]
            services["medir"] = {
                "entrypoint": cmd_args,
                "volumes": [
                    {"type": "bind", "source": (HERE / "medir.py").as_posix(), "target": "/ensaio/medir.py", "read_only": True},
                    {"type": "bind", "source": (HERE / "e5_1_breakdown.py").as_posix(), "target": "/ensaio/e5_1_breakdown.py", "read_only": True},
                    {"type": "bind", "source": (HERE / "e5_2_hotpath.py").as_posix(), "target": "/ensaio/e5_2_hotpath.py", "read_only": True},
                    {"type": "bind", "source": run_dir.as_posix(), "target": "/resultados"},
                ],
            }
            save_json(override, {"services": services})
            project = f"gdh-e52a-{block}-{modo}"
            args = ("compose", "-p", project, "-f", str(COMPOSE), "-f", str(override))
            log = run_dir / "docker.log"
            stop_ev = threading.Event()
            raw_samples = []
            sampler = None
            if collect_stats:
                sampler = threading.Thread(target=sample_docker_stats, args=(project, stop_ev, raw_samples), daemon=True)
                sampler.start()
            try:
                with log.open("w", encoding="utf-8") as out:
                    docker(*args, "up", "--no-build", "--abort-on-container-exit", "--exit-code-from", "medir",
                           timeout=300, stdout=out, stderr=subprocess.STDOUT)
            finally:
                if sampler:
                    stop_ev.set()
                    sampler.join(timeout=5)
                with log.open("a", encoding="utf-8") as out:
                    docker(*args, "down", "--timeout", "5", stdout=out, stderr=subprocess.STDOUT)

            res = json.loads((run_dir / "resumo_e5_2a.json").read_text(encoding="utf-8"))
            res["bloco"] = block
            all_runs.append(res)
            if collect_stats and raw_samples:
                # Ordena timestamps: primeiros ~8s são idle; janela de 50 VUs fica após ~30s
                t_min = min(s["ts"] for s in raw_samples)
                footprint_raw["idle"] = [s for s in raw_samples if 2.0 <= (s["ts"] - t_min) <= 8.0]
                # Janela de 50 VUs: 1(11s) + 10(11s) + idle(8s) = 30s..41s -> pegar 34s..40s
                footprint_raw["carga_50vu"] = [s for s in raw_samples if 34.0 <= (s["ts"] - t_min) <= 40.0]
            print(f"[E5.2a] bloco {block} {modo} concluído", flush=True)

    consolidado = {}
    for modo in ("baseline", "proposta"):
        consolidado[modo] = {}
        for vus in (1, 10, 50, 100):
            itens = [
                lvl for r in all_runs if r["modo"] == modo
                for lvl in r["niveis"] if lvl["vus"] == vus
            ]
            consolidado[modo][str(vus)] = {
                "erros_total": sum(i["erros"] for i in itens),
                "requisicoes_total": sum(i["requisicoes"] for i in itens),
                "vazao_mediana_req_s": statistics.median([i["vazao_req_s"] for i in itens]),
                "p50_mediana_ms": statistics.median([i["p50_ms"] for i in itens]),
                "p95_mediana_ms": statistics.median([i["p95_ms"] for i in itens]),
                "p99_mediana_ms": statistics.median([i["p99_ms"] for i in itens]),
            }
    save_json(e52_dir / "resumo_e5_2a_consolidado.json", consolidado)

    # Consolidar E5.3
    gestor_idle = measure_pact_manager_idle()
    footprint = {}
    for regime in ("idle", "carga_50vu"):
        footprint[regime] = {}
        total_mem = 0.0
        total_cpu = 0.0
        for svc in ("mqtt", "opa", "envoy"):
            sub = [s for s in footprint_raw[regime] if s["service"] == svc]
            mem = statistics.median([s["mem_mib"] for s in sub]) if sub else 0.0
            cpu = statistics.median([s["cpu_pct"] for s in sub]) if sub else 0.0
            footprint[regime][svc] = {"mem_mib_mediana": mem, "cpu_pct_mediana": cpu, "amostras": len(sub)}
            total_mem += mem
            total_cpu += cpu
        footprint[regime]["gestor"] = gestor_idle
        total_mem += gestor_idle["mem_mib_mediana"]
        total_cpu += gestor_idle["cpu_pct_mediana"]
        footprint[regime]["total"] = {"mem_mib_mediana": total_mem, "cpu_pct_mediana": total_cpu}
    save_json(root / "resumo_e5_3.json", footprint)
    return consolidado, footprint


def measure_pact_manager_idle():
    """Mede o consumo isolado do gestor de políticas PACT (sem gerador de carga HTTP)."""
    project = "gdh-e53-gestor"
    name = f"{project}-gestor-1"
    samples = []
    code = (
        "import tempfile, time; "
        "from pathlib import Path; "
        "import pact.config as pact_config; "
        "from pact.runtime import EventRuntime; "
        "from pact.config import Capability, Installation; "
        "binding = 'subject.profession' if hasattr(pact_config, 'Parameter') else 'identity.professional_role'; "
        "inst = Installation('E5', '', 'http://127.0.0.1:8181/v1/policies/pact', "
        "(Capability('obs', 'resource', 'Obs', '', '/observations', actions=('GET',), recipient_id='api'),), "
        "(Capability('role', 'attribute', 'Role', '', binding, 'string'),), "
        "{'api': {'id':'api','issuer':'https://e5.local','http_origin':'http://127.0.0.1:8080','certificate_uri':'spiffe://hdt/e5/api','attributes':{'entity_type':'component'}}}); "
        "rt = EventRuntime(inst, 'owner', Path(tempfile.mkdtemp())/'pact.db', 'hdt-e5'); "
        "time.sleep(10)"
    )
    proc = subprocess.Popen(
        [
            "docker", "run", "--rm", "--name", name, "--cpus=0.50", f"--memory={MEM_MIB}m",
            "--entrypoint", "python", "hdt-local-pact:dev", "-B", "-c", code,
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        time.sleep(2.5)
        for _ in range(5):
            out = subprocess.run(
                ["docker", "stats", "--no-stream", "--format", "{{.CPUPerc}}\t{{.MemUsage}}", name],
                capture_output=True, text=True, check=False,
            ).stdout.strip()
            if "\t" in out:
                cpu_s, mem_s = out.split("\t", 1)
                samples.append((parse_mem_mib(mem_s), parse_cpu_pct(cpu_s)))
            time.sleep(1.0)
    finally:
        proc.wait(timeout=15)
    return {
        "mem_mib_mediana": statistics.median([m for m, _ in samples]) if samples else 0.0,
        "cpu_pct_mediana": statistics.median([c for _, c in samples]) if samples else 0.0,
        "amostras": len(samples),
    }


def run_e52b(root: Path):
    e52b_dir = root / "E52b"
    e52b_dir.mkdir()
    override = e52b_dir / "compose.override.json"
    services = {
        s: {"cpus": 0.50, "mem_limit": f"{MEM_MIB}m"}
        for s in ("mqtt", "opa", "envoy")
    }
    services["medir"] = {
        "entrypoint": ["python", "-B", "/ensaio/e5_2b_escala_regras.py"],
        "volumes": [
            {"type": "bind", "source": (HERE / "medir.py").as_posix(), "target": "/ensaio/medir.py", "read_only": True},
            {"type": "bind", "source": (HERE / "e5_2b_escala_regras.py").as_posix(), "target": "/ensaio/e5_2b_escala_regras.py", "read_only": True},
            {"type": "bind", "source": EXP.as_posix(), "target": "/exp", "read_only": True},
            {"type": "bind", "source": e52b_dir.as_posix(), "target": "/resultados"},
        ],
    }
    save_json(override, {"services": services})
    project = "gdh-e52b"
    args = ("compose", "-p", project, "-f", str(COMPOSE), "-f", str(override))
    log = e52b_dir / "docker.log"
    try:
        with log.open("w", encoding="utf-8") as out:
            docker(*args, "up", "--no-build", "--abort-on-container-exit", "--exit-code-from", "medir",
                   timeout=300, stdout=out, stderr=subprocess.STDOUT)
    finally:
        with log.open("a", encoding="utf-8") as out:
            docker(*args, "down", "--timeout", "5", stdout=out, stderr=subprocess.STDOUT)
    data = json.loads((e52b_dir / "resumo_e5_2b.json").read_text(encoding="utf-8"))
    print("[E5.2b] escala de regras concluída", flush=True)
    return data


def main():
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    root = RESULTADOS / f"E5-EXP-{stamp}"
    root.mkdir(parents=True)
    print(f"Iniciando E5.1, E5.2a, E5.2b e E5.3 em {root}", flush=True)
    e51 = run_e51(root)
    e52a, e53 = run_e52a_and_e53(root)
    e52b = run_e52b(root)
    final = {"e5_1": e51, "e5_2a": e52a, "e5_2b": e52b, "e5_3": e53}
    save_json(root / "resumo_consolidado.json", final)
    print("\n=== RESUMO CONSOLIDADO ===")
    print(json.dumps(final, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
