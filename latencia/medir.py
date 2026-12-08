"""Mede a aplicação de regras por eventos na instalação local isolada de E5."""

import argparse
import asyncio
from base64 import urlsafe_b64encode
import csv
from datetime import datetime, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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
from cryptography.hazmat.primitives.asymmetric import padding, rsa
import httpx

from pact.config import Capability, Installation
from pact.mqtt_events import MqttEvents, MqttSettings
import pact.runtime as pact_runtime
from pact.runtime import EventRuntime


OPA = "http://opa:8181"
ENVOY = "http://envoy:8080"
TWIN = "hdt-e5"
TOPIC = "mhub/rtda-e5/service_topic/AnalyticsReading"
POLL_S = 0.005
WARMUP = 5
TIMEOUT_S = 8
ISSUER = "https://e5.local"


def b64(data):
    return urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def integer_b64(number):
    return b64(number.to_bytes((number.bit_length() + 7) // 8, "big"))


class ExperimentalIdentity:
    def __init__(self):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        numbers = self.key.public_key().public_numbers()
        self.jwks = {"keys": [{
            "kty": "RSA", "kid": "e5", "alg": "RS256", "use": "sig",
            "n": integer_b64(numbers.n), "e": integer_b64(numbers.e),
        }]}

    def token(self, subject, role):
        header = {"kid": "e5", "alg": "RS256", "typ": "JWT"}
        claims = {
            "iss": ISSUER, "aud": "hdt-e5", "sub": subject, "typ": "Bearer",
            "entity_type": "person", "professional_role": role,
            "iat": int(time.time()), "exp": int(time.time()) + 600,
        }
        message = ".".join(b64(json.dumps(item).encode()) for item in (header, claims))
        signature = self.key.sign(message.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
        return f"{message}.{b64(signature)}"


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.path == "/jwks":
            status, document = 200, self.server.jwks
        elif self.path == "/observations":
            status, document = 200, {"observations": [], "fixture": "e5"}
        else:
            status, document = 404, {}
        content = json.dumps(document).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def log_message(self, *args):
        pass


class TimedRuntime(EventRuntime):
    publications = 0
    published_at = 0

    async def publish(self):
        changes_pending = self.pending
        await super().publish()
        if changes_pending and not self.pending:
            self.published_at = time.perf_counter_ns()
            self.publications += 1


def policy():
    installation = Installation(
        "Ensaio E5", "", f"{OPA}/v1/policies/pact",
        (Capability("observations", "resource", "Observações", "", "/observations",
                    actions=("GET",), recipient_id="api"),),
        (Capability("role", "attribute", "Função", "", "identity.professional_role", "string"),),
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


async def wait_for(predicate, timeout=TIMEOUT_S):
    async with asyncio.timeout(timeout):
        while not predicate():
            await asyncio.sleep(POLL_S)


async def wait_for_http(client, path, status, headers=None):
    async with asyncio.timeout(30):
        while True:
            try:
                response = await client.get(path, headers=headers)
                if response.status_code == status:
                    return response
            except httpx.TransportError:
                pass
            await asyncio.sleep(0.1)


async def query(gateway, headers):
    response = await gateway.get("/observations", headers=headers)
    if response.status_code == 200 and response.json().get("fixture") == "e5":
        return 200
    if response.status_code == 403:
        return 403
    raise RuntimeError(f"Resposta HTTP inesperada no Envoy: {response.status_code}")


def reading(classification):
    return json.dumps({
        "serviceName": "AnalyticsReading",
        "serviceValue": [json.dumps({
            "publisherID": TWIN, "sensorServiceName": "HeartRate", "typeServiceName": "heart rate",
            "measurementTime": time.time_ns() // 1_000_000, "classification": classification,
            "serviceValue": ["160" if classification == "CRITICAL_HIGH" else "75"],
        })],
    })


async def transition(publisher, gateway, doctor, owner, runtime, trial, name, classification, expected):
    previous = 403 if expected == 200 else 200
    assert await query(gateway, doctor) == previous
    assert await query(gateway, owner) == 200
    publications_before = runtime.publications
    payload = reading(classification)
    start = time.perf_counter_ns()
    await publisher.publish(TOPIC, payload, qos=1, timeout=TIMEOUT_S)
    confirmed_mqtt = time.perf_counter_ns()

    last_old = start
    probes = 0
    async with asyncio.timeout(TIMEOUT_S):
        while True:
            probe_start = time.perf_counter_ns()
            status = await query(gateway, doctor)
            observed = time.perf_counter_ns()
            probes += 1
            if status == expected:
                break
            last_old = probe_start
            await asyncio.sleep(POLL_S)

    await wait_for(lambda: runtime.publications > publications_before)
    assert runtime.publications == publications_before + 1
    assert bool(runtime.status()["instances"]) == (expected == 200)
    assert await query(gateway, doctor) == expected
    owner_after = await query(gateway, owner)
    assert owner_after == 200
    return {
        "ciclo": trial, "transicao": name, "http_antes": previous, "http_depois": status,
        "http_titular": owner_after, "sondagens": probes,
        "confirmacao_mqtt_ms": (confirmed_mqtt - start) / 1e6,
        "confirmacao_opa_ms": (runtime.published_at - start) / 1e6,
        "limite_inferior_ms": (last_old - start) / 1e6,
        "primeira_resposta_ms": (observed - start) / 1e6,
        "largura_intervalo_ms": (observed - last_old) / 1e6,
    }


async def measure(identity, cycles):
    doctor = {"Authorization": f"Bearer {identity.token('doctor', 'doctor')}"}
    owner = {"Authorization": f"Bearer {identity.token('owner', 'worker')}"}
    other = {"Authorization": f"Bearer {identity.token('other', 'worker')}"}
    installation, sheets = policy()
    records = []
    rng = random.Random(20261117)
    with tempfile.TemporaryDirectory(prefix="hdt-e5-") as directory:
        storage = Path(directory)
        async with httpx.AsyncClient(base_url=OPA, timeout=3) as opa, \
                   httpx.AsyncClient(base_url=ENVOY, timeout=3) as gateway:
            await wait_for_http(opa, "/health", 200)
            assert not (await opa.get("/v1/policies")).json().get("result")
            runtime = TimedRuntime(installation, "owner", storage / "pact.db", TWIN)
            await runtime.configure(sheets)
            subscriber = MqttEvents(
                MqttSettings("mqtt", twin_id=TWIN, client_id="pact-e5"),
                runtime, storage / "inbox.db",
            )
            task = asyncio.create_task(subscriber.run())
            try:
                await wait_for(lambda: subscriber.connected, 30)
                await wait_for_http(gateway, "/observations", 200, owner)
                assert await query(gateway, doctor) == 403
                async with aiomqtt.Client("mqtt", 1883) as sender:
                    for cycle in range(1 - WARMUP, cycles + 1):
                        for name, classification, expected in (
                            ("ativacao", "CRITICAL_HIGH", 200), ("revogacao", "NORMAL", 403)
                        ):
                            await asyncio.sleep(rng.uniform(0.02, 0.16))
                            record = await transition(sender, gateway, doctor, owner, runtime,
                                                      cycle, name, classification, expected)
                            assert await query(gateway, other) == 403
                            if cycle > 0:
                                records.append(record)
                        if cycle > 0 and cycle % 10 == 0:
                            print(f"{cycle}/{cycles} ciclos medidos", flush=True)
            finally:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
            status = await opa.get("/v1/status")
            version = status.json().get("version") if status.is_success else None
    return records, version


def metrics(values):
    ordered = sorted(values)
    return {
        "min": ordered[0], "mediana": statistics.median(ordered),
        "p95": ordered[math.ceil(len(ordered) * 0.95) - 1], "max": ordered[-1],
    }


def save(records, opa_version, cycles):
    stamp = datetime.now(timezone.utc)
    folder = Path("/resultados") / ("E5-" + stamp.strftime("%Y%m%dT%H%M%S.%fZ"))
    folder.mkdir()
    with (folder / "latencias.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(records[0]))
        writer.writeheader()
        writer.writerows(records)
    groups = {}
    for name in ("ativacao", "revogacao"):
        group = [item for item in records if item["transicao"] == name]
        groups[name] = {"transicoes": len(group)}
        for column in ("confirmacao_mqtt_ms", "confirmacao_opa_ms", "limite_inferior_ms",
                       "primeira_resposta_ms", "largura_intervalo_ms"):
            groups[name][column] = metrics([item[column] for item in group])
    files = Path(__file__), Path(pact_runtime.__file__)
    details = {
        "executado_em_utc": stamp.isoformat(),
        "plataforma": platform.platform(), "python": platform.python_version(),
        "opa": opa_version, "ciclos": cycles, "ciclos_de_aquecimento": WARMUP,
        "pausa_entre_sondagens_ms": POLL_S * 1000,
        "sha256": {file.name: hashlib.sha256(file.read_bytes()).hexdigest() for file in files},
        "transicoes": groups,
    }
    (folder / "resumo.json").write_text(json.dumps(details, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(details, indent=2))
    print(f"Resultados em {folder}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ciclos", type=int, default=40)
    args = parser.parse_args()
    if args.ciclos < 1:
        parser.error("--ciclos deve ser positivo")
    identity = ExperimentalIdentity()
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
