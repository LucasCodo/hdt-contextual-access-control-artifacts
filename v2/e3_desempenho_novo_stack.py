"""Orquestrador E3 (v2-sbrc2027): executa o stack real completo dos novos componentes HDT em Docker Compose.

Componentes por instancia de GDH:
  - internal-broker: eclipse-mosquitto:2 (broker interno puro, sem plugin)
  - opa:             registry.lsdi.ufma.br/hdt/hdt-opa:local (--entrypoint /usr/local/bin/opa)
  - envoy:           envoyproxy/envoy:v1.40-latest (PEP HTTP)
  - mqtt-proxy:      hdt-mqtt-proxy:dev (proxy MQTT transparente de borda -> OPA -> internal-broker)
  - acm:             hdt-access-control-manager:dev (EventRuntime + MqttEvents reais)
  - discovery-agent: hdt-discovery-agent:dev (registro e probes da instancia)

Servico compartilhado da plataforma:
  - discovery-registry: hdt-discovery-registry:dev (modo DIRECT)

Gerador de carga / sondagem (FORA da cota de CPU e da soma da instancia):
  - medir: hdt-access-control-manager:dev sem limite de CPU
"""

from base64 import urlsafe_b64encode
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import platform
import random
import shutil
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
PROJECT = "hdt-v2-e3"
ISSUER = "https://e3.local"
TWIN = "hdt-e3"

MOSQUITTO_IMG = "eclipse-mosquitto:2"
OPA_IMG = "registry.lsdi.ufma.br/hdt/hdt-opa:local"
ENVOY_IMG = "envoyproxy/envoy:v1.40-latest"
ACM_IMG = "hdt-access-control-manager:dev"
PROXY_IMG = "hdt-mqtt-proxy:dev"
AGENT_IMG = "hdt-discovery-agent:dev"
REGISTRY_IMG = "hdt-discovery-registry:dev"
CONTEXT_IMG = "hdt-context-provider:dev"


def b64(data: bytes) -> str:
    return urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def int_b64(n: int) -> str:
    return b64(n.to_bytes((n.bit_length() + 7) // 8, "big"))


def generate_tokens() -> dict:
    openssl_bin = shutil.which("openssl") or r"C:\Program Files\FireDaemon OpenSSL 4\bin\openssl.exe"
    with tempfile.TemporaryDirectory(prefix="hdt-jwks-") as td:
        key_path = Path(td) / "rsa.pem"
        subprocess.run([openssl_bin, "genrsa", "-out", str(key_path), "2048"], check=True, capture_output=True)
        mod_out = subprocess.run(
            [openssl_bin, "rsa", "-in", str(key_path), "-noout", "-modulus"],
            check=True, capture_output=True, text=True,
        ).stdout.strip()
        n_int = int(mod_out.split("=", 1)[1], 16)
        jwks = {"keys": [{
            "kty": "RSA", "kid": "e3", "alg": "RS256", "use": "sig",
            "n": int_b64(n_int), "e": int_b64(65537),
        }]}

        def sign(sub: str, prof: str) -> str:
            header = {"kid": "e3", "alg": "RS256", "typ": "JWT"}
            now = int(time.time())
            claims = {
                "iss": ISSUER, "aud": "hdt-e3", "sub": sub, "typ": "Bearer",
                "entity_type": "person", "profession": prof,
                "iat": now, "exp": now + 3600,
            }
            msg = ".".join(b64(json.dumps(x).encode()) for x in (header, claims))
            sig = subprocess.run(
                [openssl_bin, "dgst", "-sha256", "-sign", str(key_path)],
                input=msg.encode("ascii"), check=True, capture_output=True,
            ).stdout
            return f"{msg}.{b64(sig)}"

        return {
            "jwks": jwks,
            "owner": sign("owner", "worker"),
            "doctor": sign("doctor", "doctor"),
        }


def make_envoy_yaml(with_authz: bool) -> str:
    ext_route = ""
    ext_filter = ""
    opa_cluster = ""
    if with_authz:
        ext_route = """
                          typed_per_filter_config:
                            envoy.filters.http.ext_authz:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                              check_settings:
                                disable_request_body_buffering: true
                                context_extensions:
                                  direction: ingress
                                  recipient_id: api
                                  recipient_origin: http://medir:8080
                                  recipient_certificate_uri: spiffe://hdt/e3/api"""
        ext_filter = """
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      transport_api_version: V3
                      grpc_service:
                        envoy_grpc: {cluster_name: opa}
                        timeout: 2s
                      failure_mode_allow: false
                      status_on_error: {code: ServiceUnavailable}
                      include_peer_certificate: false
                      allowed_headers:
                        patterns:
                          - {exact: x-request-id, ignore_case: true}
                          - {exact: content-type, ignore_case: true}
                          - {exact: content-length, ignore_case: true}
                      metadata_context_namespaces: [envoy.filters.http.jwt_authn]"""
        opa_cluster = """
    - name: opa
      type: STRICT_DNS
      connect_timeout: 1s
      load_assignment:
        cluster_name: opa
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address: {address: opa, port_value: 9191}
      typed_extension_protocol_options:
        envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
          "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
          explicit_http_config:
            http2_protocol_options:
              max_concurrent_streams: 256
              initial_stream_window_size: 1048576
              initial_connection_window_size: 2097152"""
    return f"""static_resources:
  listeners:
    - name: consulta
      address:
        socket_address: {{address: 0.0.0.0, port_value: 8080}}
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: e3_{'authz' if with_authz else 'baseline'}
                route_config:
                  name: observacoes
                  virtual_hosts:
                    - name: ensaio
                      domains: ["*"]
                      routes:
                        - match: {{path: /observations}}
                          direct_response:
                            status: 200
                            body:
                              inline_string: '{{"observations":[],"fixture":"e3"}}'{ext_route}
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers:
                        emissor:
                          issuer: {ISSUER}
                          audiences: [hdt-e3]
                          require_expiration: true
                          remote_jwks:
                            http_uri:
                              uri: http://medir:8080/jwks
                              cluster: origem
                              timeout: 2s
                          payload_in_metadata: verified_jwt
                          header_in_metadata: verified_header
                      rules:
                        - match: {{prefix: /}}
                          requires: {{provider_name: emissor}}{ext_filter}
                  - name: envoy.filters.http.router
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
  clusters:
    - name: origem
      type: STRICT_DNS
      connect_timeout: 1s
      load_assignment:
        cluster_name: origem
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address: {{address: medir, port_value: 8080}}{opa_cluster}
"""


def write_compose(
    wd: Path, cpu: str, envoy_file: str,
    include_proxy: bool = False, include_discovery: bool = False,
    include_context_provider: bool = False,
):
    extra = ""
    if include_proxy:
        extra += f"""
  mqtt-proxy:
    image: {PROXY_IMG}
    container_name: {PROJECT}-mqtt-proxy
    cpus: "{cpu}"
    mem_limit: "512m"
    environment:
      HDT_MQTT_PROXY_BROKER_ID: "{TWIN}"
      HDT_MQTT_PROXY_UPSTREAM_HOST: "internal-broker"
      HDT_MQTT_PROXY_UPSTREAM_PORT: "1883"
      HDT_MQTT_PROXY_OPA_URL: "http://opa:8181"
      HDT_MQTT_PROXY_OPA_POLICY_PATH: "acm/authz/mqtt_decision"
      HDT_MQTT_PROXY_MTLS_ENABLED: "false"
      HDT_MQTT_PROXY_JWT_ENABLED: "false"
      HDT_MQTT_PROXY_DEV_ENABLED: "true"
      HDT_MQTT_PROXY_DEV_HOST: "0.0.0.0"
      HDT_MQTT_PROXY_DEV_PORT: "18883"
    depends_on: [internal-broker, opa]
"""
    if include_discovery:
        extra += f"""
  discovery-registry:
    image: {REGISTRY_IMG}
    container_name: {PROJECT}-discovery-registry
    cpus: "0.50"
    mem_limit: "512m"
    ports:
      - "18090:8090"
    environment:
      HDT_DISCOVERY_SECURITY_MODE: "DIRECT"
      HDT_DISCOVERY_PROBE_ENABLED: "false"

  discovery-agent:
    image: {AGENT_IMG}
    container_name: {PROJECT}-discovery-agent
    cpus: "{cpu}"
    mem_limit: "512m"
    environment:
      HDT_AGENT_HDT_ID: "{TWIN}"
      HDT_AGENT_OWNER_SUBJECT: "owner"
      HDT_AGENT_DISPLAY_NAME: "HDT E3 Benchmark"
      HDT_AGENT_REGISTRY_URL: "http://discovery-registry:8090"
      HDT_AGENT_AUTH_MODE: "NONE"
      HDT_AGENT_ENDPOINT_HTTP_API: "http://envoy:8080"
      HDT_AGENT_ENDPOINT_MQTT_TLS: "mqtts://mqtt-proxy:18883"
      HDT_AGENT_HEARTBEAT_INTERVAL_MS: "5000"
      HDT_AGENT_CHECKS_SPEC: "opa=http://opa:8181/health:required,envoy=tcp://envoy:8080:required,mqtt-proxy=tcp://mqtt-proxy:18883:required"
    depends_on: [discovery-registry, opa, envoy, mqtt-proxy]
"""
    if include_context_provider:
        extra += f"""
  context-provider:
    image: {CONTEXT_IMG}
    container_name: {PROJECT}-context-provider
    cpus: "{cpu}"
    mem_limit: "512m"
    environment:
      HDT_ID: "{TWIN}"
      MQTT_HOST: "internal-broker"
      OPA_URL: "http://opa:8181"
    depends_on: [internal-broker, opa]
"""
    yml = f"""services:
  internal-broker:
    image: {MOSQUITTO_IMG}
    container_name: {PROJECT}-internal-broker
    cpus: "{cpu}"
    mem_limit: "512m"
    volumes:
      - ./mosquitto.conf:/mosquitto/config/mosquitto.conf:ro

  opa:
    image: {OPA_IMG}
    container_name: {PROJECT}-opa
    entrypoint: ["/usr/local/bin/opa"]
    command:
      - run
      - --server
      - --addr
      - :8181
      - --log-level=error
      - --set=plugins.envoy_ext_authz_grpc.addr=:9191
      - --set=plugins.envoy_ext_authz_grpc.path=acm/authz/envoy_decision
    environment:
      GOMEMLIMIT: "400MiB"
      GOMAXPROCS: "1"
    cpus: "{cpu}"
    mem_limit: "512m"

  envoy:
    image: {ENVOY_IMG}
    container_name: {PROJECT}-envoy
    command: ["-c", "/etc/envoy/envoy.yaml", "--concurrency", "2"]
    cpus: "{cpu}"
    mem_limit: "512m"
    volumes:
      - ./{envoy_file}:/etc/envoy/envoy.yaml:ro
    depends_on: [opa]

  acm:
    image: {ACM_IMG}
    container_name: {PROJECT}-acm
    command: ["python", "/v2/e3_worker.py"]
    cpus: "{cpu}"
    mem_limit: "512m"
    environment:
      PYTHONPATH: "/app"
      E3_OPA_URL: "http://opa:8181"
      E3_MQTT_HOST: "internal-broker"
      E3_MQTT_PORT: "1883"
      E3_TWIN_ID: "{TWIN}"
      E3_ISSUER: "{ISSUER}"
    volumes:
      - {HERE.as_posix()}:/v2:ro
    depends_on: [internal-broker, opa]

  medir:
    image: {ACM_IMG}
    container_name: {PROJECT}-medir
    command: ["python", "/v2/e3_runner.py", "--modo", "jwks_only"]
    environment:
      PYTHONPATH: "/app"
      E3_TOKENS_FILE: "/tokens/tokens.json"
      E3_OPA_URL: "http://opa:8181"
      E3_ENVOY_URL: "http://envoy:8080"
      E3_ACM_CTRL: "http://acm:4173"
      E3_MQTT_INTERNAL: "internal-broker"
      E3_MQTT_PROXY: "mqtt-proxy"
    volumes:
      - {HERE.as_posix()}:/v2:ro
      - {EXP.as_posix()}:/exp:ro
      - ./tokens.json:/tokens/tokens.json:ro
      - ./out:/out
    depends_on: [opa, envoy, acm]
{extra}
"""
    (wd / "compose.yaml").write_text(yml, encoding="utf-8")


def compose_cmd(wd: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    cmd = ["docker", "compose", "-p", PROJECT, "-f", str(wd / "compose.yaml"), *args]
    return subprocess.run(cmd, capture_output=True, text=True, check=check)


def down(wd: Path):
    subprocess.run(
        ["docker", "compose", "-p", PROJECT, "-f", str(wd / "compose.yaml"), "down", "-v", "--remove-orphans"],
        capture_output=True, text=True,
    )


def parse_mib(mem_str: str) -> float:
    first = mem_str.split("/")[0].strip()
    if first.endswith("GiB"):
        return float(first[:-3]) * 1024.0
    if first.endswith("MiB"):
        return float(first[:-3])
    if first.endswith("KiB"):
        return float(first[:-3]) / 1024.0
    if first.endswith("B"):
        return float(first[:-1]) / (1024.0 * 1024.0)
    return 0.0


def sample_docker_stats(names: list[str]) -> dict[str, dict]:
    p = subprocess.run(
        ["docker", "stats", "--no-stream", "--format", "{{json .}}", *names],
        capture_output=True, text=True,
    )
    out = {}
    if p.returncode == 0:
        for line in p.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            d = json.loads(line)
            name = d["Name"].replace(f"{PROJECT}-", "")
            out[name] = {
                "mem_mib": round(parse_mib(d["MemUsage"]), 2),
                "cpu_pct": round(float(d["CPUPerc"].rstrip("%")), 2),
            }
    return out


def collect_stats_loop(names: list[str], stop_evt: threading.Event, bucket: list[dict]):
    while not stop_evt.is_set():
        s = sample_docker_stats(names)
        if s:
            bucket.append(s)
        time.sleep(1.5)


def avg_stats(samples: list[dict]) -> dict:
    if not samples:
        return {}
    keys = sorted({k for s in samples for k in s})
    res = {}
    for k in keys:
        mems = [s[k]["mem_mib"] for s in samples if k in s]
        cpus = [s[k]["cpu_pct"] for s in samples if k in s]
        res[k] = {
            "mem_mib_med": round(statistics.median(mems), 2),
            "cpu_pct_med": round(statistics.median(cpus), 2),
            "cpu_pct_max": round(max(cpus), 2),
        }
    return res


def run_medir_mode(wd: Path, out_name: str, extra_args: list[str]) -> dict:
    cmd = [
        "docker", "compose", "-p", PROJECT, "-f", str(wd / "compose.yaml"),
        "exec", "-T", "medir",
        "python", "/v2/e3_runner.py", *extra_args, "--out", f"/tmp/{out_name}",
    ]
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        logs = compose_cmd(wd, "logs", "--tail=40", "medir", "acm", "opa", "envoy", "mqtt-proxy", "discovery-agent", "discovery-registry", check=False).stdout
        raise RuntimeError(f"medir falhou ({extra_args}):\nSTDOUT: {p.stdout}\nSTDERR: {p.stderr}\nLOGS:\n{logs}")
    cat = subprocess.run(
        ["docker", "compose", "-p", PROJECT, "-f", str(wd / "compose.yaml"), "exec", "-T", "medir", "cat", f"/tmp/{out_name}"],
        capture_output=True, text=True, check=True,
    )
    return json.loads(cat.stdout)


def merge_e3_1(blocks: list[dict]) -> dict:
    out = {}
    for quota in ("0.25", "0.50", "1.00"):
        out[quota] = {}
        for phase in ("ativacao", "revogacao"):
            out[quota][phase] = {}
            for k in ("delta_mqtt_ms", "delta_acm_ms", "delta_opa_ms", "delta_gw_ms", "total_ms"):
                meds = [b[quota][phase][k]["mediana"] for b in blocks]
                p95s = [b[quota][phase][k]["p95"] for b in blocks]
                out[quota][phase][k] = {
                    "n_blocos": len(blocks),
                    "n_total": sum(b[quota][phase][k]["n"] for b in blocks),
                    "mediana": round(statistics.median(meds), 3),
                    "mediana_min_bloco": round(min(meds), 3),
                    "mediana_max_bloco": round(max(meds), 3),
                    "p95_med": round(statistics.median(p95s), 3),
                    "p95_max_bloco": round(max(p95s), 3),
                }
    return out


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    tokens = generate_tokens()
    rng = random.Random(2027)

    with tempfile.TemporaryDirectory(prefix="hdt-v2-e3-") as td:
        wd = Path(td)
        (wd / "out").mkdir()
        (wd / "mosquitto.conf").write_text("listener 1883\nallow_anonymous true\npersistence false\n", encoding="utf-8")
        (wd / "tokens.json").write_text(json.dumps(tokens), encoding="utf-8")
        (wd / "envoy_baseline.yaml").write_text(make_envoy_yaml(False), encoding="utf-8")
        (wd / "envoy_authz.yaml").write_text(make_envoy_yaml(True), encoding="utf-8")

        try:
            only_stack = "--only-stack" in sys.argv
            # 1) E3.1: Breakdown de propagacao em 3 blocos alternados (0.25, 0.50, 1.00 vCPU)
            ckpt_e3_1 = OUT_DIR / "ckpt_e3_1.json"
            if ckpt_e3_1.exists():
                print("=== E3.1: carregando checkpoint ===", flush=True)
                e3_1 = json.loads(ckpt_e3_1.read_text(encoding="utf-8"))
            elif only_stack:
                print("=== E3.1: pulado (--only-stack) ===", flush=True)
                e3_1 = {}
            else:
                print("=== E3.1: Propagacao MQTT -> ACM -> OPA -> Envoy ===", flush=True)
                e3_1_blocks = []
                for b in range(3):
                    quotas = ["0.25", "0.50", "1.00"]
                    rng.shuffle(quotas)
                    b_res = {}
                    for q in quotas:
                        print(f"  Bloco {b+1}/3 quota={q} vCPU...", flush=True)
                        write_compose(wd, q, "envoy_authz.yaml")
                        compose_cmd(wd, "up", "-d", "--force-recreate")
                        b_res[q] = run_medir_mode(wd, f"e3_1_b{b}_{q}.json", ["--modo", "e3_1", "--warmup", "5", "--cycles", "20"])
                        print(f"    ativ={b_res[q]['ativacao']['total_ms']['mediana']}ms rev={b_res[q]['revogacao']['total_ms']['mediana']}ms", flush=True)
                        down(wd)
                    e3_1_blocks.append(b_res)
                e3_1 = merge_e3_1(e3_1_blocks)
                ckpt_e3_1.write_text(json.dumps(e3_1, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

            # 2) E3.2a: Caminho critico HTTP (3 blocos alternados, 0.50 vCPU)
            ckpt_e3_2a = OUT_DIR / "ckpt_e3_2a.json"
            if ckpt_e3_2a.exists():
                print("=== E3.2a: carregando checkpoint ===", flush=True)
                e3_2a = json.loads(ckpt_e3_2a.read_text(encoding="utf-8"))
            elif only_stack:
                print("=== E3.2a: pulado (--only-stack) ===", flush=True)
                e3_2a = {}
            else:
                print("=== E3.2a: Caminho critico HTTP (Envoy vs Envoy+OPA) ===", flush=True)
                e3_2a_raw = {"baseline": [], "proposta": []}
                for b in range(3):
                    modes = [("baseline", "envoy_baseline.yaml", True), ("proposta", "envoy_authz.yaml", False)]
                    rng.shuffle(modes)
                    for mode, efile, no_acm in modes:
                        print(f"  Bloco {b+1}/3 modo={mode}...", flush=True)
                        write_compose(wd, "0.50", efile)
                        compose_cmd(wd, "up", "-d", "--force-recreate")
                        args = ["--modo", "e3_2a", "--vus", "1,10,50,100", "--warmup-s", "3", "--duration-s", "10"]
                        if no_acm:
                            args.append("--no-acm")
                        res = run_medir_mode(wd, f"e3_2a_b{b}_{mode}.json", args)
                        e3_2a_raw[mode].append(res)
                        down(wd)

                e3_2a = {}
                for mode in ("baseline", "proposta"):
                    e3_2a[mode] = []
                    for idx, vus in enumerate((1, 10, 50, 100)):
                        rows = [blk[idx] for blk in e3_2a_raw[mode]]
                        e3_2a[mode].append({
                            "vus": vus,
                            "requisicoes_total": sum(r["requisicoes"] for r in rows),
                            "erros_total": sum(r["erros"] for r in rows),
                            "vazao_req_s": round(statistics.median(r["vazao_req_s"] for r in rows), 2),
                            "vazao_min": round(min(r["vazao_req_s"] for r in rows), 2),
                            "vazao_max": round(max(r["vazao_req_s"] for r in rows), 2),
                            "p50_ms": round(statistics.median(r["p50_ms"] for r in rows), 2),
                            "p95_ms": round(statistics.median(r["p95_ms"] for r in rows), 2),
                            "p99_ms": round(statistics.median(r["p99_ms"] for r in rows), 2),
                        })
                ckpt_e3_2a.write_text(json.dumps(e3_2a, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

            # 3) Stack completo v2 (0.50 vCPU): E3.2b (MQTT proxy), E3.2c (escala OPA), E3.3 (footprint + discovery)
            print("=== Stack completo v2: E3.2b + E3.2c + E3.3 ===", flush=True)
            write_compose(wd, "0.50", "envoy_authz.yaml", include_proxy=True, include_discovery=True)
            compose_cmd(wd, "up", "-d", "--force-recreate")

            print("  Aguardando registro no hdt-discovery-registry...", flush=True)
            t_disc0 = time.monotonic()
            discovery_status = {}
            disc_headers = {"X-HDT-Roles": "HDT_REGISTRY_ADMIN", "X-HDT-Subject": "owner"}
            last_err = ""
            while time.monotonic() - t_disc0 < 60.0:
                try:
                    req = urllib.request.Request("http://127.0.0.1:18090/v1/twins/hdt-e3", headers=disc_headers)
                    with urllib.request.urlopen(req, timeout=2.0) as resp:
                        data = json.loads(resp.read().decode("utf-8"))
                        if data.get("status") == "UP" or data.get("effectiveStatus") == "UP":
                            discovery_status = {
                                "status": data.get("effectiveStatus") or data.get("status"),
                                "tempo_registro_up_s": round(time.monotonic() - t_disc0, 2),
                                "endpoints": list((data.get("endpoints") or {}).keys()),
                                "checks_saude": data.get("checks", data.get("health", {})),
                            }
                            break
                except Exception as exc:
                    last_err = str(exc)
                time.sleep(1.0)
            if not discovery_status:
                agent_logs = compose_cmd(wd, "logs", "--tail=30", "discovery-agent", "discovery-registry", check=False).stdout
                try:
                    req = urllib.request.Request("http://127.0.0.1:18090/v1/twins/hdt-e3", headers=disc_headers)
                    with urllib.request.urlopen(req, timeout=2.0) as resp:
                        data = json.loads(resp.read().decode("utf-8"))
                        discovery_status = {"status": data.get("effectiveStatus") or data.get("status"), "raw": data}
                except Exception as exc:
                    discovery_status = {"status": "ERROR", "error": str(exc), "last_err": last_err, "logs": agent_logs[-1200:]}
            print(f"  Discovery: {discovery_status.get('status')}", flush=True)

            # E3.2b: proxy MQTT transparente
            print("  Executando E3.2b (hdt-mqtt-proxy vs broker direto)...", flush=True)
            e3_2b = run_medir_mode(wd, "e3_2b.json", ["--modo", "e3_2b"])
            print(f"  E3.2b checks={e3_2b['verificacao_funcional']}, overhead P50={e3_2b['overhead_mediana_ms']}ms", flush=True)

            # E3.2c: escala OPA (42, 200, 1000 regras)
            print("  Executando E3.2c (escala OPA 42/200/1000)...", flush=True)
            e3_2c = run_medir_mode(wd, "e3_2c.json", ["--modo", "e3_2c"])

            # E3.3: Footprint idle e sob 50 VUs HTTP
            inst_names = [
                f"{PROJECT}-internal-broker",
                f"{PROJECT}-opa",
                f"{PROJECT}-envoy",
                f"{PROJECT}-mqtt-proxy",
                f"{PROJECT}-acm",
                f"{PROJECT}-discovery-agent",
                f"{PROJECT}-discovery-registry",
            ]
            print("  Coletando footprint IDLE (10s)...", flush=True)
            idle_samples = []
            stop_idle = threading.Event()
            t_idle = threading.Thread(target=collect_stats_loop, args=(inst_names, stop_idle, idle_samples))
            t_idle.start()
            time.sleep(10.0)
            stop_idle.set()
            t_idle.join()

            print("  Coletando footprint sob 50 VUs HTTP (18s)...", flush=True)
            load_samples = []
            stop_load = threading.Event()
            t_load = threading.Thread(target=collect_stats_loop, args=(inst_names, stop_load, load_samples))
            t_load.start()
            run_medir_mode(wd, "e3_3_load50.json", ["--modo", "e3_2a", "--vus", "50", "--warmup-s", "3", "--duration-s", "15"])
            stop_load.set()
            t_load.join()

            fp_idle = avg_stats(idle_samples)
            fp_load = avg_stats(load_samples)
            per_inst_keys = ["internal-broker", "opa", "envoy", "mqtt-proxy", "acm", "discovery-agent"]
            e3_3 = {
                "idle": fp_idle,
                "carga_50_vus": fp_load,
                "total_instancia_idle_mib": round(sum(fp_idle.get(k, {}).get("mem_mib_med", 0.0) for k in per_inst_keys), 2),
                "total_instancia_50vus_mib": round(sum(fp_load.get(k, {}).get("mem_mib_med", 0.0) for k in per_inst_keys), 2),
                "total_instancia_50vus_cpu_pct": round(sum(fp_load.get(k, {}).get("cpu_pct_med", 0.0) for k in per_inst_keys), 2),
                "servico_compartilhado_registry": {
                    "idle": fp_idle.get("discovery-registry", {}),
                    "carga_50_vus": fp_load.get("discovery-registry", {}),
                },
                "discovery": discovery_status,
            }
        finally:
            down(wd)

    res = {
        "executado_em_utc": datetime.now(timezone.utc).isoformat(),
        "ambiente": {
            "so": platform.platform(),
            "imagens": {
                "internal_broker": MOSQUITTO_IMG,
                "opa": OPA_IMG,
                "envoy": ENVOY_IMG,
                "mqtt_proxy": PROXY_IMG,
                "acm": ACM_IMG,
                "discovery_agent": AGENT_IMG,
                "discovery_registry": REGISTRY_IMG,
            },
        },
        "e3_1_propagacao": e3_1,
        "e3_2a_http_hotpath": e3_2a,
        "e3_2b_mqtt_proxy": e3_2b,
        "e3_2c_escala_opa": e3_2c,
        "e3_3_footprint_e_descoberta": e3_3,
    }
    (OUT_DIR / "resumo_e3.json").write_text(json.dumps(res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # Consolida resumo_v2.json
    r1 = json.loads((OUT_DIR / "resumo_e1.json").read_text(encoding="utf-8"))
    r2 = json.loads((OUT_DIR / "resumo_e2.json").read_text(encoding="utf-8"))
    v2 = {"e1": r1, "e2": r2, "e3": res}
    (OUT_DIR / "resumo_v2.json").write_text(json.dumps(v2, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print("=== E3 CONCLUIDO ===", flush=True)


if __name__ == "__main__":
    main()
