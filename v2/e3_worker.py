"""Worker ACM (v2-sbrc2027): executa o EventRuntime e MqttEvents reais do hdt-access-control-manager.

Expoe apenas um endpoint HTTP leve (/health e /timings) para leitura dos carimbos
monotonicos t1 (chegada MQTT), t2 (pre-PUT OPA) e t3 (pos-PUT OPA) durante E3.1.
"""

import asyncio
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sys
import tempfile
from threading import Thread
import time

sys.path.insert(0, "/app")
import httpx

from hdt_access_control_manager.config import Capability, Installation, Parameter
from hdt_access_control_manager.mqtt_events import MqttEvents, MqttSettings
import hdt_access_control_manager.mqtt_events as acm_mqtt_events
import hdt_access_control_manager.publication as acm_publication
from hdt_access_control_manager.runtime import EventRuntime
import hdt_access_control_manager.settings as acm_settings


OPA = os.getenv("E3_OPA_URL", "http://opa:8181")
MQTT_HOST = os.getenv("E3_MQTT_HOST", "internal-broker")
MQTT_PORT = int(os.getenv("E3_MQTT_PORT", "1883"))
TWIN = os.getenv("E3_TWIN_ID", "hdt-e3")
ISSUER = os.getenv("E3_ISSUER", "https://e3.local")
CTRL_PORT = int(os.getenv("E3_CTRL_PORT", "4173"))
if hasattr(acm_settings, "RTDA_TOPIC"):
    TOPIC = acm_settings.RTDA_TOPIC.format(individual=TWIN)
    EVENT_MODE = "rtda"
elif hasattr(acm_mqtt_events, "EVENT_TOPIC"):
    TOPIC = acm_mqtt_events.EVENT_TOPIC.format(individual=TWIN)
    EVENT_MODE = "domain"
else:
    TOPIC = acm_mqtt_events.DEFAULT_TOPIC
    EVENT_MODE = "legacy"


def policy_e3():
    installation = Installation(
        "Ensaio E3",
        "Instalacao v2-sbrc2027",
        f"{OPA}/v1/policies/acm",
        (
            Capability(
                "observations", "resource", "Observacoes", "", "/observations",
                actions=("GET",), recipient_id="api",
            ),
            Capability(
                "noop_param", "resource", "Recurso parametrizado auxiliar", "", "/noop/{id}",
                actions=("GET",), recipient_id="api",
                parameters=(Parameter("id", "path", "string", False, ("GET",)),),
            ),
            Capability(
                "telemetry", "resource", "Telemetria MQTT", "", f"hdt/{TWIN}/telemetry",
                actions=("PUBLISH", "SUBSCRIBE"), recipient_id=TWIN, channel="mqtt",
            ),
        ),
        (
            Capability("role", "attribute", "Funcao", "", "subject.profession", "string"),
        ),
        {
            "api": {
                "id": "api", "issuer": ISSUER, "http_origin": "http://medir:8080",
                "certificate_uri": "spiffe://hdt/e3/api", "attributes": {"entity_type": "component"},
            },
            TWIN: {
                "id": TWIN, "issuer": ISSUER,
                "certificate_uri": f"urn:hdt:entity:{TWIN}", "attributes": {"entity_type": "hdt"},
            },
            "sensor-ok": {
                "id": "sensor-ok", "issuer": ISSUER,
                "certificate_uri": "urn:hdt:entity:sensor-ok",
                "attributes": {"entity_type": "component", "profession": "SENSOR_TRUSTED"},
            },
            "sensor-bad": {
                "id": "sensor-bad", "issuer": ISSUER,
                "certificate_uri": "urn:hdt:entity:sensor-bad",
                "attributes": {"entity_type": "component", "profession": "UNTRUSTED"},
            },
            "clinician-ok": {
                "id": "clinician-ok", "issuer": ISSUER,
                "certificate_uri": "urn:hdt:entity:clinician-ok",
                "attributes": {"entity_type": "component", "profession": "CLINICIAN_SUB"},
            },
            "clinician-bad": {
                "id": "clinician-bad", "issuer": ISSUER,
                "certificate_uri": "urn:hdt:entity:clinician-bad",
                "attributes": {"entity_type": "component", "profession": "UNTRUSTED"},
            },
        },
    )
    triggers = {
        change: (
            {
                "type": "health.heart_rate",
                "conditions": [{"key": "state", "value": classification}],
            }
            if EVENT_MODE == "domain"
            else {
                "type": "AnalyticsReading",
                "conditions": [
                    {"key": "sensorServiceName", "value": "HeartRate"},
                    {"key": "classification", "value": classification},
                ],
            }
        )
        for change, classification in (("activate", "CRITICAL_HIGH"), ("deactivate", "NORMAL"))
    }
    sheets = [
        {
            "id": "e3",
            "rules": [
                {
                    "id": "e3-evento",
                    "name": "Consulta por evento",
                    "resource": "observations",
                    "action": "GET",
                    "mode": "all",
                    "conditions": [{"key": "role", "value": "doctor"}],
                    "lifecycle": triggers,
                },
                {
                    "id": "e3-mqtt-pub",
                    "name": "Publicacao telemetria",
                    "resource": "telemetry",
                    "action": "PUBLISH",
                    "mode": "all",
                    "conditions": [{"key": "role", "value": "SENSOR_TRUSTED"}],
                },
                {
                    "id": "e3-mqtt-sub",
                    "name": "Assinatura telemetria",
                    "resource": "telemetry",
                    "action": "SUBSCRIBE",
                    "mode": "all",
                    "conditions": [{"key": "role", "value": "CLINICIAN_SUB"}],
                },
            ],
        }
    ]
    return installation, sheets


STATE = {
    "ready": False,
    "publications": 0,
    "t1_ns": 0,
    "t2_ns": 0,
    "t3_ns": 0,
}


class InstrumentedRuntime(EventRuntime):
    async def receive(self, event):
        STATE["t1_ns"] = time.monotonic_ns()
        return await super().receive(event)

    async def publish(self):
        changes_pending = self.pending
        orig_pub = acm_publication.publish_module

        async def timed_publish(*args, **kwargs):
            STATE["t2_ns"] = time.monotonic_ns()
            try:
                return await orig_pub(*args, **kwargs)
            finally:
                STATE["t3_ns"] = time.monotonic_ns()

        acm_publication.publish_module = timed_publish
        try:
            await super().publish()
        finally:
            acm_publication.publish_module = orig_pub
        if changes_pending and not self.pending:
            STATE["publications"] += 1


class CtrlHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            code = 200 if STATE["ready"] else 503
            body = {"ok": STATE["ready"], "publications": STATE["publications"]}
        elif self.path == "/timings":
            code = 200
            body = dict(STATE)
        else:
            code, body = 404, {}
        data = json.dumps(body).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


async def wait_opa():
    async with httpx.AsyncClient(base_url=OPA, timeout=2.0) as client:
        for _ in range(60):
            try:
                r = await client.get("/health")
                if r.status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            await asyncio.sleep(0.25)
    raise RuntimeError("OPA indisponivel")


async def run_worker():
    server = ThreadingHTTPServer(("0.0.0.0", CTRL_PORT), CtrlHandler)
    Thread(target=server.serve_forever, daemon=True).start()
    try:
        await wait_opa()
        installation, sheets = policy_e3()
        with tempfile.TemporaryDirectory(prefix="acm-e3-") as td:
            d = Path(td)
            runtime = InstrumentedRuntime(
                installation, "owner", d / "state.db", TWIN,
            )
            await runtime.configure(sheets)
            STATE["publications"] = 0
            mqtt_cfg = MqttSettings(
                host=MQTT_HOST,
                port=MQTT_PORT,
                topic=TOPIC,
                twin_id=TWIN,
                client_id=f"acm-e3-{TWIN}",
            )
            events = MqttEvents(mqtt_cfg, runtime, d / "inbox.db")
            task = asyncio.create_task(events.run())
            await asyncio.sleep(1.0)
            STATE["ready"] = True
            print("ACM worker pronto", flush=True)
            try:
                await task
            except asyncio.CancelledError:
                pass
    finally:
        server.shutdown()


if __name__ == "__main__":
    asyncio.run(run_worker())
