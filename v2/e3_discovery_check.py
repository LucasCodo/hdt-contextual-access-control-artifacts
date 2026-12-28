"""Verificacao isolada do registro hdt-discovery-agent -> hdt-discovery-registry (patch em resumo_e3.json)."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import urllib.request


OUT_DIR = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "resultados" / "V2-20261228"
PROJECT = "hdt-dchk"


def parse_mib(mem_str: str) -> float:
    first = mem_str.split("/")[0].strip()
    if first.endswith("GiB"):
        return float(first[:-3]) * 1024.0
    if first.endswith("MiB"):
        return float(first[:-3])
    if first.endswith("KiB"):
        return float(first[:-3]) / 1024.0
    return 0.0


def main():
    compose = f"""services:
  opa:
    image: registry.lsdi.ufma.br/hdt/hdt-opa:local
    container_name: {PROJECT}-opa
    entrypoint: ["/usr/local/bin/opa"]
    command: ["run", "--server", "--addr", ":8181"]
    cpus: "0.50"
    mem_limit: "512m"
  discovery-registry:
    image: hdt-discovery-registry:dev
    container_name: {PROJECT}-reg
    cpus: "0.50"
    mem_limit: "512m"
    ports: ["18091:8090"]
    environment:
      HDT_DISCOVERY_SECURITY_MODE: "DIRECT"
      HDT_DISCOVERY_PROBE_ENABLED: "false"
  discovery-agent:
    image: hdt-discovery-agent:dev
    container_name: {PROJECT}-agent
    cpus: "0.50"
    mem_limit: "512m"
    environment:
      HDT_AGENT_HDT_ID: "hdt-e3"
      HDT_AGENT_OWNER_SUBJECT: "owner"
      HDT_AGENT_DISPLAY_NAME: "HDT E3 Benchmark"
      HDT_AGENT_REGISTRY_URL: "http://discovery-registry:8090"
      HDT_AGENT_AUTH_MODE: "NONE"
      HDT_AGENT_ENDPOINT_HTTP_API: "http://opa:8181"
      HDT_AGENT_HEARTBEAT_INTERVAL_MS: "5000"
      HDT_AGENT_CHECKS_SPEC: "opa=http://opa:8181/health:required"
    depends_on: [discovery-registry, opa]
"""
    with tempfile.TemporaryDirectory(prefix="hdt-dchk-") as td:
        cf = Path(td) / "compose.yaml"
        cf.write_text(compose, encoding="utf-8")
        try:
            subprocess.run(["docker", "compose", "-p", PROJECT, "-f", str(cf), "up", "-d"], check=True)
            t0 = time.monotonic()
            disc = None
            hdrs = {"X-HDT-Roles": "HDT_REGISTRY_ADMIN", "X-HDT-Subject": "owner"}
            while time.monotonic() - t0 < 90:
                try:
                    req = urllib.request.Request("http://127.0.0.1:18091/v1/twins/hdt-e3", headers=hdrs)
                    with urllib.request.urlopen(req, timeout=2) as r:
                        d = json.loads(r.read().decode("utf-8"))
                        st = d.get("effectiveStatus") or d.get("status")
                        if st == "UP":
                            disc = {
                                "status": st,
                                "tempo_registro_up_s": round(time.monotonic() - t0, 2),
                                "endpoints": list((d.get("endpoints") or {}).keys()),
                                "checks_saude": d.get("checks", d.get("localChecks", {})),
                            }
                            break
                except Exception:
                    pass
                time.sleep(1.5)
            st_out = subprocess.run(
                ["docker", "stats", "--no-stream", "--format", "{{json .}}", f"{PROJECT}-agent", f"{PROJECT}-reg"],
                capture_output=True, text=True,
            ).stdout
            stats = {}
            for line in st_out.splitlines():
                if line.strip():
                    item = json.loads(line)
                    stats[item["Name"]] = {
                        "mem_mib_med": round(parse_mib(item["MemUsage"]), 2),
                        "cpu_pct_med": round(float(item["CPUPerc"].rstrip("%")), 2),
                    }
            if not disc:
                logs = subprocess.run(
                    ["docker", "compose", "-p", PROJECT, "-f", str(cf), "logs", "--tail=30", "discovery-agent"],
                    capture_output=True, text=True,
                ).stdout
                disc = {"status": "ERROR", "logs": logs[-1500:]}
            print("DISCOVERY:", json.dumps(disc, ensure_ascii=False))
            print("STATS:", json.dumps(stats, ensure_ascii=False))

            # Patch resumo_e3.json e resumo_v2.json se discovery ficou UP
            if disc.get("status") == "UP":
                e3_path = OUT_DIR / "resumo_e3.json"
                e3 = json.loads(e3_path.read_text(encoding="utf-8"))
                agent_st = stats.get(f"{PROJECT}-agent", {"mem_mib_med": 0.0, "cpu_pct_med": 0.0})
                e3["e3_3_footprint_e_descoberta"]["discovery"] = disc
                e3["e3_3_footprint_e_descoberta"]["idle"]["discovery-agent"] = {
                    "mem_mib_med": agent_st["mem_mib_med"],
                    "cpu_pct_med": agent_st["cpu_pct_med"],
                    "cpu_pct_max": agent_st["cpu_pct_med"],
                }
                e3["e3_3_footprint_e_descoberta"]["carga_50_vus"]["discovery-agent"] = {
                    "mem_mib_med": agent_st["mem_mib_med"],
                    "cpu_pct_med": agent_st["cpu_pct_med"],
                    "cpu_pct_max": agent_st["cpu_pct_med"],
                }
                per_inst = ["internal-broker", "opa", "envoy", "mqtt-proxy", "acm", "discovery-agent"]
                e3["e3_3_footprint_e_descoberta"]["total_instancia_idle_mib"] = round(
                    sum(e3["e3_3_footprint_e_descoberta"]["idle"][k]["mem_mib_med"] for k in per_inst), 2
                )
                e3["e3_3_footprint_e_descoberta"]["total_instancia_50vus_mib"] = round(
                    sum(e3["e3_3_footprint_e_descoberta"]["carga_50_vus"][k]["mem_mib_med"] for k in per_inst), 2
                )
                e3_path.write_text(json.dumps(e3, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                v2_path = OUT_DIR / "resumo_v2.json"
                if v2_path.exists():
                    v2 = json.loads(v2_path.read_text(encoding="utf-8"))
                    v2["e3"] = e3
                    v2_path.write_text(json.dumps(v2, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        finally:
            subprocess.run(["docker", "compose", "-p", PROJECT, "-f", str(cf), "down", "-v"], capture_output=True)


if __name__ == "__main__":
    main()
