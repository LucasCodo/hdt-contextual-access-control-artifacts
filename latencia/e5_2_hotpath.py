"""Mede o overhead no caminho crítico (Envoy direto vs. Envoy + OPA) em E5.2a."""

import argparse
import asyncio
from datetime import datetime, timezone
from http.server import ThreadingHTTPServer
import json
import math
from pathlib import Path
import statistics
import tempfile
from threading import Thread
import time

import httpx

from medir import (
    ENVOY,
    OPA,
    TWIN,
    ExperimentalIdentity,
    Origin,
    wait_for_http,
)
from e5_1_breakdown import E5Identity, policy_e5
from pact.runtime import EventRuntime


async def run_load(client, headers, vus, warmup_s, duration_s):
    latencies_ms = []
    errors = 0
    stop_warmup = time.perf_counter() + warmup_s
    stop_measure = stop_warmup + duration_s

    async def worker():
        nonlocal errors
        while True:
            now = time.perf_counter()
            if now >= stop_measure:
                return
            t0 = time.perf_counter_ns()
            try:
                resp = await client.get("/observations", headers=headers)
                dt_ms = (time.perf_counter_ns() - t0) / 1e6
                ok = resp.status_code == 200
            except httpx.HTTPError:
                dt_ms = (time.perf_counter_ns() - t0) / 1e6
                ok = False
            if now >= stop_warmup:
                if ok:
                    latencies_ms.append(dt_ms)
                else:
                    errors += 1

    t_start_measure = None
    tasks = [asyncio.create_task(worker()) for _ in range(vus)]
    await asyncio.sleep(warmup_s)
    t_start_measure = time.perf_counter()
    await asyncio.gather(*tasks)
    elapsed = time.perf_counter() - t_start_measure
    ordered = sorted(latencies_ms)
    n = len(ordered)
    return {
        "vus": vus,
        "requisicoes": n,
        "erros": errors,
        "vazao_req_s": n / elapsed if elapsed > 0 else 0.0,
        "p50_ms": statistics.median(ordered) if n else 0.0,
        "p95_ms": ordered[math.ceil(n * 0.95) - 1] if n else 0.0,
        "p99_ms": ordered[math.ceil(n * 0.99) - 1] if n else 0.0,
    }


async def benchmark(identity, modo, vus_list, warmup_s, duration_s, idle_s):
    owner = {"Authorization": f"Bearer {identity.token('owner', 'worker')}"}
    limits = httpx.Limits(max_connections=200, max_keepalive_connections=200)
    results = []
    with tempfile.TemporaryDirectory(prefix="hdt-e52a-") as directory:
        async with httpx.AsyncClient(base_url=OPA, timeout=5.0) as opa, \
                   httpx.AsyncClient(base_url=ENVOY, timeout=5.0, limits=limits) as gw:
            await wait_for_http(opa, "/health", 200)
            if modo == "proposta":
                installation, sheets = policy_e5()
                runtime = EventRuntime(installation, "owner", Path(directory) / "pact.db", TWIN)
                await runtime.configure(sheets)
            await wait_for_http(gw, "/observations", 200, owner)
            if idle_s > 0:
                print(f"Janela idle ({idle_s}s)...", flush=True)
                await asyncio.sleep(idle_s)
            for vus in vus_list:
                print(f"Modo {modo}: {vus} VUs ({warmup_s}s warmup + {duration_s}s)...", flush=True)
                res = await run_load(gw, owner, vus, warmup_s, duration_s)
                results.append(res)
                print(
                    f"  {vus} VUs -> {res['vazao_req_s']:.1f} req/s, "
                    f"P50={res['p50_ms']:.2f} ms, P95={res['p95_ms']:.2f} ms, erros={res['erros']}",
                    flush=True,
                )
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--modo", choices=("baseline", "proposta"), required=True)
    parser.add_argument("--vus", default="1,10,50,100")
    parser.add_argument("--aquecimento", type=float, default=3.0)
    parser.add_argument("--duracao", type=float, default=10.0)
    parser.add_argument("--idle", type=float, default=0.0)
    args = parser.parse_args()
    vus_list = [int(x) for x in args.vus.split(",")]
    identity = E5Identity()
    with ThreadingHTTPServer(("0.0.0.0", 8080), Origin) as server:
        server.jwks = identity.jwks
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            results = asyncio.run(
                benchmark(identity, args.modo, vus_list, args.aquecimento, args.duracao, args.idle)
            )
        finally:
            server.shutdown()
            thread.join()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    out = {
        "modo": args.modo,
        "executado_em_utc": stamp,
        "aquecimento_s": args.aquecimento,
        "duracao_s": args.duracao,
        "niveis": results,
    }
    Path("/resultados/resumo_e5_2a.json").write_text(
        json.dumps(out, indent=2) + "\n", encoding="utf-8"
    )


if __name__ == "__main__":
    main()
