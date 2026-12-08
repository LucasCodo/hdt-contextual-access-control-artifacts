"""Mede a decomposição (breakdown) da latência ponta a ponta em E5.1."""

import argparse
import asyncio
import csv
from datetime import datetime, timezone
import hashlib
from http.server import ThreadingHTTPServer
import json
import math
from pathlib import Path
import platform
import random
import statistics
import tempfile
from threading import Thread
import time

import aiomqtt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
import httpx

from medir import (
    ENVOY,
    ISSUER,
    OPA,
    POLL_S,
    TIMEOUT_S,
    TOPIC,
    TWIN,
    WARMUP,
    ExperimentalIdentity,
    Origin,
    b64,
    query,
    reading,
    wait_for,
    wait_for_http,
)
from pact.config import Capability, Installation, Parameter
import pact.publication as pact_publication
from pact.mqtt_events import MqttEvents, MqttSettings
import pact.runtime as pact_runtime
from pact.runtime import EventRuntime


def policy_e5():
    installation = Installation(
        "Ensaio E5", "", f"{OPA}/v1/policies/pact",
        (
            Capability("observations", "resource", "Observações", "", "/observations",
                       actions=("GET",), recipient_id="api"),
            Capability("observations_range", "resource", "Observações por intervalo", "", "/observations/range",
                       actions=("GET",), recipient_id="api",
                       parameters=(Parameter("limit", "query", "integer", required=False),)),
        ),
        (Capability("role", "attribute", "Função", "", "subject.profession", "string"),),
        {"api": {
            "id": "api", "issuer": ISSUER, "http_origin": "http://medir:8080",
            "certificate_uri": "spiffe://hdt/e5/api", "attributes": {"entity_type": "component"},
        }},
    )
    triggers = {
        change: {
            "type": "AnalyticsReading",
            "conditions": [
                {"key": "sensorServiceName", "value": "HeartRate"},
                {"key": "classification", "value": classification},
            ],
        }
        for change, classification in (("activate", "CRITICAL_HIGH"), ("deactivate", "NORMAL"))
    }
    sheets = [{"id": "e5", "rules": [{
        "id": "e5-evento", "name": "Consulta por evento", "resource": "observations",
        "action": "GET", "mode": "all", "conditions": [{"key": "role", "value": "doctor"}],
        "lifecycle": triggers,
    }]}]
    return installation, sheets


class BreakdownRuntime(EventRuntime):
    publications = 0
    t1_receive_ns = 0
    t2_before_opa_ns = 0
    t3_after_opa_ns = 0

    async def receive(self, event):
        self.t1_receive_ns = time.perf_counter_ns()
        return await super().receive(event)

    async def publish(self):
        changes_pending = self.pending
        orig_publish_module = pact_publication.publish_module

        async def timed_publish_module(endpoint, module, transport=None):
            self.t2_before_opa_ns = time.perf_counter_ns()
            try:
                return await orig_publish_module(endpoint, module, transport)
            except httpx.HTTPStatusError as exc:
                print("OPA HTTP ERROR:", exc.response.status_code, exc.response.text, flush=True)
                raise
            finally:
                self.t3_after_opa_ns = time.perf_counter_ns()

        pact_publication.publish_module = timed_publish_module
        try:
            await super().publish()
        finally:
            pact_publication.publish_module = orig_publish_module
        if changes_pending and not self.pending:
            self.publications += 1


async def transition(publisher, gateway, doctor, owner, runtime, trial, name, classification, expected):
    previous = 403 if expected == 200 else 200
    assert await query(gateway, doctor) == previous
    assert await query(gateway, owner) == 200
    publications_before = runtime.publications
    payload = reading(classification)
    t0 = time.perf_counter_ns()
    await publisher.publish(TOPIC, payload, qos=1, timeout=TIMEOUT_S)

    probes = 0
    async with asyncio.timeout(TIMEOUT_S):
        while True:
            status = await query(gateway, doctor)
            t4 = time.perf_counter_ns()
            probes += 1
            if status == expected:
                break
            await asyncio.sleep(POLL_S)

    await wait_for(lambda: runtime.publications > publications_before)
    assert runtime.publications == publications_before + 1
    assert bool(runtime.status()["instances"]) == (expected == 200)
    assert await query(gateway, doctor) == expected
    owner_after = await query(gateway, owner)
    assert owner_after == 200

    t1 = runtime.t1_receive_ns
    t2 = runtime.t2_before_opa_ns
    t3 = runtime.t3_after_opa_ns

    delta_mqtt_ms = (t1 - t0) / 1e6
    delta_gestor_ms = (t2 - t1) / 1e6
    delta_opa_ms = (t3 - t2) / 1e6
    delta_gw_ms = max(0.0, (t4 - t3) / 1e6)
    total_ms = (t4 - t0) / 1e6

    return {
        "ciclo": trial,
        "transicao": name,
        "sondagens": probes,
        "delta_mqtt_ms": delta_mqtt_ms,
        "delta_gestor_ms": delta_gestor_ms,
        "delta_opa_ms": delta_opa_ms,
        "delta_gw_ms": delta_gw_ms,
        "total_ms": total_ms,
    }


async def measure(identity, cycles):
    doctor = {"Authorization": f"Bearer {identity.token('doctor', 'doctor')}"}
    owner = {"Authorization": f"Bearer {identity.token('owner', 'worker')}"}
    other = {"Authorization": f"Bearer {identity.token('other', 'worker')}"}
    installation, sheets = policy_e5()
    records = []
    rng = random.Random(20261117)
    with tempfile.TemporaryDirectory(prefix="hdt-e51-") as directory:
        storage = Path(directory)
        async with httpx.AsyncClient(base_url=OPA, timeout=3) as opa, \
                   httpx.AsyncClient(base_url=ENVOY, timeout=3) as gateway:
            await wait_for_http(opa, "/health", 200)
            assert not (await opa.get("/v1/policies")).json().get("result")
            runtime = BreakdownRuntime(installation, "owner", storage / "pact.db", TWIN)
            await runtime.configure(sheets)
            subscriber = MqttEvents(
                MqttSettings("mqtt", twin_id=TWIN, client_id="pact-e51"),
                runtime,
                storage / "inbox.db",
            )
            task = asyncio.create_task(subscriber.run())
            try:
                await wait_for(lambda: subscriber.connected, 30)
                await wait_for_http(gateway, "/observations", 200, owner)
                assert await query(gateway, doctor) == 403
                async with aiomqtt.Client("mqtt", 1883) as sender:
                    for cycle in range(1 - WARMUP, cycles + 1):
                        for name, classification, expected in (
                            ("ativacao", "CRITICAL_HIGH", 200),
                            ("revogacao", "NORMAL", 403),
                        ):
                            await asyncio.sleep(rng.uniform(0.02, 0.12))
                            record = await transition(
                                sender, gateway, doctor, owner, runtime,
                                cycle, name, classification, expected,
                            )
                            assert await query(gateway, other) == 403
                            if cycle > 0:
                                records.append(record)
                        if cycle > 0 and cycle % 10 == 0:
                            print(f"{cycle}/{cycles} ciclos medidos (E5.1)", flush=True)
            finally:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
            status = await opa.get("/v1/status")
            version = status.json().get("version") if status.is_success else None
    return records, version


def metrics(values):
    ordered = sorted(values)
    return {
        "min": ordered[0],
        "mediana": statistics.median(ordered),
        "p95": ordered[math.ceil(len(ordered) * 0.95) - 1],
        "max": ordered[-1],
    }


def save(records, opa_version, cycles):
    stamp = datetime.now(timezone.utc)
    folder = Path("/resultados") / ("E51-" + stamp.strftime("%Y%m%dT%H%M%S.%fZ"))
    folder.mkdir()
    with (folder / "breakdown.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(records[0]))
        writer.writeheader()
        writer.writerows(records)
    cols = ("delta_mqtt_ms", "delta_gestor_ms", "delta_opa_ms", "delta_gw_ms", "total_ms")
    groups = {}
    for name in ("ativacao", "revogacao"):
        group = [item for item in records if item["transicao"] == name]
        groups[name] = {"transicoes": len(group)}
        for col in cols:
            groups[name][col] = metrics([item[col] for item in group])
    files = Path(__file__), Path(pact_runtime.__file__)
    details = {
        "executado_em_utc": stamp.isoformat(),
        "plataforma": platform.platform(),
        "python": platform.python_version(),
        "opa": opa_version,
        "ciclos": cycles,
        "ciclos_de_aquecimento": WARMUP,
        "pausa_entre_sondagens_ms": POLL_S * 1000,
        "sha256": {f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in files},
        "transicoes": groups,
    }
    (folder / "resumo_e5_1.json").write_text(
        json.dumps(details, indent=2) + "\n", encoding="utf-8"
    )
    print(f"E5.1 salvo em {folder}", flush=True)


class E5Identity(ExperimentalIdentity):
    def token(self, subject, role):
        header = {"kid": "e5", "alg": "RS256", "typ": "JWT"}
        claims = {
            "iss": ISSUER, "aud": "hdt-e5", "sub": subject, "typ": "Bearer",
            "entity_type": "person", "profession": role, "professional_role": role,
            "iat": int(time.time()), "exp": int(time.time()) + 600,
        }
        message = ".".join(b64(json.dumps(item).encode()) for item in (header, claims))
        signature = self.key.sign(message.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
        return f"{message}.{b64(signature)}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ciclos", type=int, default=30)
    args = parser.parse_args()
    identity = E5Identity()
    with ThreadingHTTPServer(("0.0.0.0", 8080), Origin) as server:
        server.jwks = identity.jwks
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            records, opa_version = asyncio.run(measure(identity, args.ciclos))
        finally:
            server.shutdown()
            thread.join()
    save(records, opa_version, args.ciclos)


if __name__ == "__main__":
    main()
