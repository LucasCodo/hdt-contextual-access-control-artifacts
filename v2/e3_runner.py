"""Runner de carga/sondagem (v2-sbrc2027), executado no contentor 'medir' SEM limite de CPU.

Submodos (--modo):
  e3_1        Decomposicao da propagacao MQTT -> ACM -> OPA -> Envoy
  e3_2a       Caminho critico HTTP (Envoy baseline vs Envoy+OPA) sob concorrencia
  e3_2b       Proxy MQTT transparente (hdt-mqtt-proxy -> OPA -> internal-broker) vs broker direto
  e3_2c       Escala de regras BNF no OPA (42, 200, 1000) com ?metrics=true e PUT reload
  jwks_only   Apenas serve /jwks e /observations (para coleta idle/discovery)
"""

import argparse
import asyncio
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import statistics
import sys
from threading import Thread
import time

import aiomqtt
import httpx

sys.path.insert(0, "/exp")
sys.path.insert(0, "/exp/bnf")
from compiler import parse_policy, transpile_to_rego  # noqa: E402
from run_bnf_experiments import OBJECT_SETS  # noqa: E402


OPA = os.getenv("E3_OPA_URL", "http://opa:8181")
ENVOY = os.getenv("E3_ENVOY_URL", "http://envoy:8080")
ACM_CTRL = os.getenv("E3_ACM_CTRL", "http://acm:4173")
MQTT_INTERNAL = os.getenv("E3_MQTT_INTERNAL", "internal-broker")
MQTT_INTERNAL_PORT = int(os.getenv("E3_MQTT_INTERNAL_PORT", "1883"))
MQTT_PROXY = os.getenv("E3_MQTT_PROXY", "mqtt-proxy")
MQTT_PROXY_PORT = int(os.getenv("E3_MQTT_PROXY_PORT", "18883"))
TWIN = os.getenv("E3_TWIN_ID", "hdt-e3")
try:
    import hdt_access_control_manager.mqtt_events as _acm_me
    import hdt_access_control_manager.settings as _acm_st
    if hasattr(_acm_st, "RTDA_TOPIC"):
        RTDA_TOPIC = _acm_st.RTDA_TOPIC.format(individual=TWIN)
        EVENT_MODE = "rtda"
    elif hasattr(_acm_me, "EVENT_TOPIC"):
        RTDA_TOPIC = _acm_me.EVENT_TOPIC.format(individual=TWIN)
        EVENT_MODE = "domain"
    else:
        RTDA_TOPIC = f"mhub/{TWIN}/service_topic/AnalyticsReading"
        EVENT_MODE = "legacy"
except Exception:
    RTDA_TOPIC = f"mhub/{TWIN}/service_topic/AnalyticsReading"
    EVENT_MODE = "legacy"
TEL_TOPIC = f"hdt/{TWIN}/telemetry"
TOKENS_FILE = Path(os.getenv("E3_TOKENS_FILE", "/tokens/tokens.json"))


def stats_dict(values):
    if not values:
        return {"n": 0, "min": 0.0, "mediana": 0.0, "p95": 0.0, "p99": 0.0, "max": 0.0}
    s = sorted(values)
    n = len(s)
    return {
        "n": n,
        "min": round(s[0], 3),
        "mediana": round(statistics.median(s), 3),
        "p95": round(s[math.ceil(n * 0.95) - 1], 3),
        "p99": round(s[math.ceil(n * 0.99) - 1], 3),
        "max": round(s[-1], 3),
    }


_LAST_TS = 0


def make_reading(classification):
    global _LAST_TS
    ts = int(time.time() * 1000)
    if ts <= _LAST_TS:
        ts = _LAST_TS + 1
    _LAST_TS = ts
    if EVENT_MODE == "domain":
        return json.dumps({
            "twinId": TWIN,
            "domain": "health",
            "type": "heart_rate",
            "state": classification,
            "occurredAt": ts,
        })
    reading = {
        "publisherID": TWIN,
        "measurementTime": ts,
        "sensorServiceName": "HeartRate",
        "classification": classification,
        "nonce": time.monotonic_ns(),
    }
    return json.dumps({
        "serviceName": "AnalyticsReading",
        "serviceValue": [json.dumps(reading)],
    })


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.path == "/jwks":
            status, doc = 200, self.server.jwks
        elif self.path == "/observations":
            status, doc = 200, {"observations": [], "fixture": "e3"}
        else:
            status, doc = 404, {}
        data = json.dumps(doc).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


async def wait_http(url, expected=200, headers=None, timeout_s=30.0):
    deadline = time.monotonic() + timeout_s
    async with httpx.AsyncClient(timeout=2.0) as client:
        while time.monotonic() < deadline:
            try:
                r = await client.get(url, headers=headers)
                if r.status_code == expected:
                    return
            except httpx.HTTPError:
                pass
            await asyncio.sleep(0.15)
    raise RuntimeError(f"Timeout aguardando {expected} em {url}")


async def run_e3_1(tokens, warmup, cycles):
    doctor = {"Authorization": f"Bearer {tokens['doctor']}"}
    owner = {"Authorization": f"Bearer {tokens['owner']}"}
    await wait_http(f"{ACM_CTRL}/health", 200, timeout_s=40.0)
    await wait_http(f"{ENVOY}/observations", 200, headers=owner, timeout_s=30.0)

    # Garante estado inicial fechado (403 para doctor)
    rows = {"ativacao": [], "revogacao": []}
    async with httpx.AsyncClient(timeout=5.0) as client, \
               aiomqtt.Client(hostname=MQTT_INTERNAL, port=MQTT_INTERNAL_PORT, identifier="e3-pub") as mqtt:
        # Warmup/reset check
        r0 = await client.get(f"{ENVOY}/observations", headers=doctor)
        if r0.status_code == 200:
            await mqtt.publish(RTDA_TOPIC, make_reading("NORMAL"), qos=1)
            await wait_http(f"{ENVOY}/observations", 403, headers=doctor, timeout_s=10.0)

        total_cycles = warmup + cycles
        for i in range(total_cycles):
            for name, cls, expected in (
                ("ativacao", "CRITICAL_HIGH", 200),
                ("revogacao", "NORMAL", 403),
            ):
                before = (await client.get(f"{ACM_CTRL}/timings")).json()["publications"]
                t0 = time.monotonic_ns()
                await mqtt.publish(RTDA_TOPIC, make_reading(cls), qos=1)

                deadline = time.monotonic() + 10.0
                t4 = 0
                while time.monotonic() < deadline:
                    resp = await client.get(f"{ENVOY}/observations", headers=doctor)
                    if resp.status_code == expected:
                        t4 = time.monotonic_ns()
                        break
                    await asyncio.sleep(0.005)
                if t4 == 0:
                    raise RuntimeError(f"Timeout na transicao {name} ciclo {i}")

                # Aguarda ACM registrar t3 da publicacao
                timings = {}
                while time.monotonic() < deadline:
                    timings = (await client.get(f"{ACM_CTRL}/timings")).json()
                    if timings["publications"] > before:
                        break
                    await asyncio.sleep(0.005)

                t1 = timings["t1_ns"]
                t2 = timings["t2_ns"]
                t3 = timings["t3_ns"]
                if i >= warmup and t0 <= t1 <= t2 <= t3 <= t4:
                    rows[name].append({
                        "delta_mqtt_ms": (t1 - t0) / 1e6,
                        "delta_acm_ms": (t2 - t1) / 1e6,
                        "delta_opa_ms": (t3 - t2) / 1e6,
                        "delta_gw_ms": (t4 - t3) / 1e6,
                        "total_ms": (t4 - t0) / 1e6,
                    })
    out = {}
    for name in ("ativacao", "revogacao"):
        out[name] = {
            k: stats_dict([r[k] for r in rows[name]])
            for k in ("delta_mqtt_ms", "delta_acm_ms", "delta_opa_ms", "delta_gw_ms", "total_ms")
        }
    return out


async def run_load_vu(client, headers, vus, warmup_s, duration_s):
    lat_ms = []
    errors = 0
    stop_warmup = time.monotonic() + warmup_s
    stop_measure = stop_warmup + duration_s

    async def worker():
        nonlocal errors
        while True:
            now = time.monotonic()
            if now >= stop_measure:
                return
            t0 = time.monotonic_ns()
            try:
                r = await client.get(f"{ENVOY}/observations", headers=headers)
                dt = (time.monotonic_ns() - t0) / 1e6
                ok = r.status_code == 200
            except httpx.HTTPError:
                dt = (time.monotonic_ns() - t0) / 1e6
                ok = False
            if now >= stop_warmup:
                if ok:
                    lat_ms.append(dt)
                else:
                    errors += 1

    tasks = [asyncio.create_task(worker()) for _ in range(vus)]
    await asyncio.sleep(warmup_s)
    t_start = time.monotonic()
    await asyncio.gather(*tasks)
    elapsed = time.monotonic() - t_start
    s = stats_dict(lat_ms)
    return {
        "vus": vus,
        "requisicoes": len(lat_ms),
        "erros": errors,
        "vazao_req_s": round(len(lat_ms) / elapsed, 2) if elapsed > 0 else 0.0,
        "p50_ms": s["mediana"],
        "p95_ms": s["p95"],
        "p99_ms": s["p99"],
    }


async def run_e3_2a(tokens, vus_list, warmup_s, duration_s, wait_acm=True):
    owner = {"Authorization": f"Bearer {tokens['owner']}"}
    if wait_acm:
        await wait_http(f"{ACM_CTRL}/health", 200, timeout_s=40.0)
    await wait_http(f"{ENVOY}/observations", 200, headers=owner, timeout_s=30.0)
    limits = httpx.Limits(max_connections=200, max_keepalive_connections=200)
    results = []
    async with httpx.AsyncClient(timeout=5.0, limits=limits) as client:
        for vus in vus_list:
            res = await run_load_vu(client, owner, vus, warmup_s, duration_s)
            results.append(res)
            print(f"E3.2a {vus} VUs -> {res['vazao_req_s']} req/s, P50={res['p50_ms']} ms, P95={res['p95_ms']} ms, err={res['erros']}", flush=True)
    return results


async def mqtt_roundtrip(host, port, pub_user, sub_user, n_warmup, n_measure):
    lat_ms = []
    pub_opts = {"hostname": host, "port": port, "identifier": f"e3-pub-{port}"}
    sub_opts = {"hostname": host, "port": port, "identifier": f"e3-sub-{port}"}
    if pub_user:
        pub_opts["username"] = pub_user
        pub_opts["password"] = "unused"
    if sub_user:
        sub_opts["username"] = sub_user
        sub_opts["password"] = "unused"

    async with aiomqtt.Client(**sub_opts) as sub, aiomqtt.Client(**pub_opts) as pub:
        codes = await sub.subscribe(TEL_TOPIC, qos=1)
        if any(getattr(c, "value", c) >= 128 for c in codes):
            raise RuntimeError(f"SUBACK negado para {sub_user}: {codes}")
        msg_iter = sub.messages.__aiter__()
        total = n_warmup + n_measure
        for i in range(total):
            t0 = time.monotonic_ns()
            payload = json.dumps({"seq": i, "t0": t0}).encode("utf-8")
            await pub.publish(TEL_TOPIC, payload, qos=1)
            msg = await asyncio.wait_for(msg_iter.__anext__(), timeout=5.0)
            t1 = time.monotonic_ns()
            assert json.loads(msg.payload)["seq"] == i
            if i >= n_warmup:
                lat_ms.append((t1 - t0) / 1e6)
    return stats_dict(lat_ms)


async def run_e3_2b(n_warmup=20, n_measure=200):
    await wait_http(f"{ACM_CTRL}/health", 200, timeout_s=40.0)
    # 1. Verificacoes funcionais no proxy transparente hdt-mqtt-proxy:dev
    checks = {}
    async with aiomqtt.Client(hostname=MQTT_PROXY, port=MQTT_PROXY_PORT, identifier="chk-bad-sub", username="clinician-bad", password="unused") as c:
        codes = await c.subscribe(TEL_TOPIC, qos=1)
        checks["clinician_bad_sub_negado"] = all(getattr(x, "value", x) >= 128 for x in codes)
    async with aiomqtt.Client(hostname=MQTT_PROXY, port=MQTT_PROXY_PORT, identifier="chk-ok-sub", username="clinician-ok", password="unused") as sub:
        codes = await sub.subscribe(TEL_TOPIC, qos=1)
        checks["clinician_ok_sub_permitido"] = all(getattr(x, "value", x) < 128 for x in codes)
        async with aiomqtt.Client(hostname=MQTT_PROXY, port=MQTT_PROXY_PORT, identifier="chk-bad-pub", username="sensor-bad", password="unused") as bad_pub:
            await bad_pub.publish(TEL_TOPIC, b"DENY_TEST", qos=1)
            await asyncio.sleep(0.35)
        async with aiomqtt.Client(hostname=MQTT_PROXY, port=MQTT_PROXY_PORT, identifier="chk-ok-pub", username="sensor-ok", password="unused") as ok_pub:
            await ok_pub.publish(TEL_TOPIC, b"ALLOW_TEST", qos=1)
        msg = await asyncio.wait_for(sub.messages.__anext__(), timeout=5.0)
        checks["sensor_bad_pub_bloqueado_e_ok_entregue"] = (msg.payload == b"ALLOW_TEST")

    # 2. Latencia end-to-end PUBLISH QoS 1 -> SUBSCRIBER
    baseline = await mqtt_roundtrip(MQTT_INTERNAL, MQTT_INTERNAL_PORT, None, None, n_warmup, n_measure)
    proxy = await mqtt_roundtrip(MQTT_PROXY, MQTT_PROXY_PORT, "sensor-ok", "clinician-ok", n_warmup, n_measure)
    return {
        "verificacao_funcional": checks,
        "baseline_broker_direto_ms": baseline,
        "proposta_proxy_opa_ms": proxy,
        "overhead_mediana_ms": round(proxy["mediana"] - baseline["mediana"], 3),
        "overhead_p95_ms": round(proxy["p95"] - baseline["p95"], 3),
    }


def make_bnf_policy_n(n_rules):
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


async def run_e3_2c(sizes=(42, 200, 1000), n_queries=300, n_reloads=15):
    await wait_http(f"{OPA}/health", 200, timeout_s=30.0)
    unit_graph = {"U3": ["U2"], "U2": ["U1"], "U4": ["U1"], "U5": ["U3"], "U1": []}
    sample_input = {
        "input": {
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
        }
    }
    out = {}
    async with httpx.AsyncClient(base_url=OPA, timeout=30.0) as client:
        r_data = await client.put("/v1/data/organization", json={"unit_graph": unit_graph})
        r_data.raise_for_status()
        for n in sizes:
            pkg = f"hdt.scale{n}"
            rego = transpile_to_rego(parse_policy(make_bnf_policy_n(n)), package=pkg, object_sets=OBJECT_SETS)
            reloads = []
            for _ in range(n_reloads + 2):
                t0 = time.monotonic_ns()
                r = await client.put(f"/v1/policies/scale{n}", content=rego.encode("utf-8"), headers={"Content-Type": "text/plain"})
                r.raise_for_status()
                reloads.append((time.monotonic_ns() - t0) / 1e6)
            reloads = reloads[2:]
            evals_ms = []
            for i in range(n_queries + 20):
                r = await client.post(f"/v1/data/hdt/scale{n}/decision?metrics=true", json=sample_input)
                r.raise_for_status()
                ns = r.json()["metrics"]["timer_rego_query_eval_ns"]
                if i >= 20:
                    evals_ms.append(ns / 1e6)
            out[str(n)] = {
                "regras": n,
                "eval_interno_opa_ms": stats_dict(evals_ms),
                "recarga_put_ms": stats_dict(reloads),
            }
            print(f"E3.2c {n} regras -> eval P50={out[str(n)]['eval_interno_opa_ms']['mediana']} ms, PUT P50={out[str(n)]['recarga_put_ms']['mediana']} ms", flush=True)
            await client.delete(f"/v1/policies/scale{n}")
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--modo", required=True, choices=("e3_1", "e3_2a", "e3_2b", "e3_2c", "jwks_only"))
    parser.add_argument("--out", default="")
    parser.add_argument("--warmup", type=int, default=5)
    parser.add_argument("--cycles", type=int, default=20)
    parser.add_argument("--vus", default="1,10,50,100")
    parser.add_argument("--warmup-s", type=float, default=3.0)
    parser.add_argument("--duration-s", type=float, default=10.0)
    parser.add_argument("--no-acm", action="store_true")
    args = parser.parse_args()

    tokens = json.loads(TOKENS_FILE.read_text(encoding="utf-8"))
    server = None
    if args.modo == "jwks_only":
        server = ThreadingHTTPServer(("0.0.0.0", 8080), Origin)
        server.jwks = tokens["jwks"]
        Thread(target=server.serve_forever, daemon=True).start()
    try:
        if args.modo == "jwks_only":
            while True:
                time.sleep(1)
        elif args.modo == "e3_1":
            res = asyncio.run(run_e3_1(tokens, args.warmup, args.cycles))
        elif args.modo == "e3_2a":
            vus_list = [int(x) for x in args.vus.split(",")]
            res = asyncio.run(run_e3_2a(tokens, vus_list, args.warmup_s, args.duration_s, wait_acm=not args.no_acm))
        elif args.modo == "e3_2b":
            res = asyncio.run(run_e3_2b())
        elif args.modo == "e3_2c":
            res = asyncio.run(run_e3_2c())
        if args.out:
            Path(args.out).write_text(json.dumps(res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        else:
            print(json.dumps(res, indent=2, ensure_ascii=False))
    finally:
        if server is not None:
            server.shutdown()


if __name__ == "__main__":
    main()
