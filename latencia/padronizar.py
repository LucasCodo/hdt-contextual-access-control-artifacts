"""Executa o E5 sob limites de recursos comparáveis e arquiva cada execução."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import re
import subprocess


HERE = Path(__file__).resolve().parent
RESULTADOS = HERE.parent / "resultados"
COMPOSE = HERE / "compose.yaml"
PERFIS = ("0.25", "0.50", "1.00")
ORDEM = (PERFIS, PERFIS[1:] + PERFIS[:1], PERFIS[2:] + PERFIS[:2])
MEMORIA_MIB = 512
MEMORIA_BYTES = MEMORIA_MIB * 1024**2
CICLOS = 40
AQUECIMENTO = 5
PAUSA_MS = 5
ARQUIVOS = ("compose.yaml", "medir.py", "envoy.yaml", "mosquitto.conf", "opa.yaml", "padronizar.py")


def docker(*args, **kwargs):
    return subprocess.run(
        ["docker", *args], cwd=HERE, check=True, timeout=kwargs.pop("timeout", 40), **kwargs,
    )


def read_docker(*args):
    return docker(*args, capture_output=True, text=True, encoding="utf-8").stdout.strip()


def save_json(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def protocolo():
    config = json.loads(read_docker("compose", "-f", str(COMPOSE), "config", "--format", "json"))
    images = {service: spec["image"] for service, spec in config["services"].items()}
    return {
        "versao": 1,
        "cpu_por_conteiner": PERFIS,
        "memoria_mib_por_conteiner": MEMORIA_MIB,
        "ciclos_por_execucao": CICLOS,
        "aquecimento_por_execucao": AQUECIMENTO,
        "pausa_entre_sondagens_ms": PAUSA_MS,
        "ordem": ORDEM,
        "imagens": {
            service: {"tag": tag, "id": read_docker("image", "inspect", tag, "--format", "{{.Id}}")}
            for service, tag in images.items()
        },
        "sha256": {
            name: hashlib.sha256((HERE / name).read_bytes()).hexdigest() for name in ARQUIVOS
        },
    }


def modelo_cpu():
    if platform.system() == "Windows":
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"
        ) as chave:
            return winreg.QueryValueEx(chave, "ProcessorNameString")[0].strip()
    if Path("/proc/cpuinfo").is_file():
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    return platform.processor() or platform.machine()


def ambiente(rotulo):
    return {
        "maquina": rotulo,
        "processador": modelo_cpu(),
        "sistema_host": platform.platform(),
        "docker": json.loads(read_docker(
            "info", "--format",
            '{"cpus":{{.NCPU}},"memoria_bytes":{{.MemTotal}},"kernel":{{json .KernelVersion}},'
            '"sistema":{{json .OperatingSystem}},"versao":{{json .ServerVersion}}}',
        )),
        "compose": read_docker("compose", "version", "--short"),
    }


def verificar_limites(args, protocol, cpus):
    containers = read_docker(*args, "ps", "--all", "--quiet").splitlines()
    applied = {}
    for entry in json.loads(read_docker("inspect", *containers)):
        cfg = entry["HostConfig"]
        name = entry["Config"]["Labels"]["com.docker.compose.service"]
        applied[name] = {
            "cpu_nano": cfg["NanoCpus"],
            "memoria_bytes": cfg["Memory"],
            "imagem": entry["Image"],
        }
    expected = {
        service: {
            "cpu_nano": int(float(cpus) * 1_000_000_000),
            "memoria_bytes": MEMORIA_BYTES,
            "imagem": image["id"],
        }
        for service, image in protocol["imagens"].items()
    }
    if applied != expected:
        raise ValueError(f"Recursos ou imagens diferentes do protocolo: {applied}")
    return applied


def executar_ensaio(folder, protocol, block, cpus, project):
    folder.mkdir()
    override = folder / "compose.recursos.json"
    services = {
        name: {"cpus": float(cpus), "mem_limit": f"{MEMORIA_MIB}m"}
        for name in protocol["imagens"]
    }
    services["medir"]["volumes"] = [{"type": "bind", "source": folder.as_posix(), "target": "/resultados"}]
    save_json(override, {"services": services})
    args = ("compose", "-p", project, "-f", str(COMPOSE), "-f", str(override))
    log = folder / "docker.log"
    try:
        with log.open("w", encoding="utf-8") as output:
            docker(*args, "up", "--no-build", "--abort-on-container-exit", "--exit-code-from", "medir",
                   timeout=240, stdout=output, stderr=subprocess.STDOUT)
            applied = verificar_limites(args, protocol, cpus)
    finally:
        with log.open("a", encoding="utf-8") as output:
            docker(*args, "down", "--timeout", "5", stdout=output, stderr=subprocess.STDOUT)

    summaries = list(folder.glob("E5-*/resumo.json"))
    if len(summaries) != 1:
        raise ValueError(f"Era esperado um resumo em {folder}")
    result = json.loads(summaries[0].read_text(encoding="utf-8"))
    if (
        result["ciclos"] != CICLOS or result["ciclos_de_aquecimento"] != AQUECIMENTO
        or result["pausa_entre_sondagens_ms"] != PAUSA_MS
        or result["sha256"]["medir.py"] != protocol["sha256"]["medir.py"]
    ):
        raise ValueError(f"Configuração de medição divergente: {summaries[0]}")
    save_json(folder / "execucao.json", {
        "bloco": block, "cpu_por_conteiner": cpus,
        "recursos_aplicados": applied, "resultado": summaries[0].parent.name,
    })
    print(
        f"Bloco {block}, {cpus} vCPU por contêiner concluído. "
        f"Mediana de ativação {result['transicoes']['ativacao']['primeira_resposta_ms']['mediana']:.1f} ms, "
        f"revogação {result['transicoes']['revogacao']['primeira_resposta_ms']['mediana']:.1f} ms.",
        flush=True,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--maquina", help="Rótulo do computador nos dados e no gráfico")
    parser.add_argument("--protocolo", type=Path, help="protocolo.json de uma execução anterior")
    args = parser.parse_args()

    protocol = protocolo()
    if args.protocolo:
        expected = json.loads(args.protocolo.read_text(encoding="utf-8"))
        if json.loads(json.dumps(protocol)) != expected:
            raise SystemExit("Imagens ou arquivos do ensaio diferem do protocolo informado.")
    host = ambiente(args.maquina or modelo_cpu())
    instant = datetime.now(timezone.utc)
    stamp = instant.strftime("%Y%m%dT%H%M%S.%fZ")
    folder = RESULTADOS / f"E5-PAD-{stamp}"
    folder.mkdir()
    save_json(folder / "protocolo.json", protocol)
    save_json(folder / "ambiente.json", {**host, "inicio_utc": instant.isoformat()})
    print(f"Comparação em {folder}", flush=True)
    identity = re.sub(r"[^0-9]", "", stamp)
    for block, order in enumerate(ORDEM, 1):
        for cpus in order:
            key = cpus.replace(".", "")
            print(f"Medindo bloco {block}, {cpus} vCPU por contêiner...", flush=True)
            executar_ensaio(folder / f"bloco-{block}-cpu-{key}", protocol, block, cpus,
                            f"gdh-e5-{identity}-{block}-{key}")
    print(f"Comparação concluída em {folder}", flush=True)


if __name__ == "__main__":
    main()
