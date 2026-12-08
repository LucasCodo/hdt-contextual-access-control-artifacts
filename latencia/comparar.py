"""Valida campanhas do E5 e desenha a comparação como um PDF vetorial."""

import argparse
from collections import defaultdict
import csv
import json
import math
from pathlib import Path
import statistics

from reportlab.lib.colors import HexColor, white
from reportlab.pdfgen.canvas import Canvas


TRANSICOES = {"ativacao": ("403", "200"), "revogacao": ("200", "403")}
AZUL = HexColor("#135474")
PRETO = HexColor("#192a35")
CINZA = HexColor("#83929a")
GRADE = HexColor("#dce4e8")


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def verificar_csv(path, cycles):
    timings = defaultdict(dict)
    with path.open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream):
            name, cycle = row["transicao"], int(row["ciclo"])
            limits = float(row["limite_inferior_ms"]), float(row["primeira_resposta_ms"])
            if (
                (row["http_antes"], row["http_depois"]) != TRANSICOES.get(name)
                or row["http_titular"] != "200" or cycle in timings[name]
                or not all(math.isfinite(t) for t in limits) or not 0 <= limits[0] <= limits[1]
            ):
                raise ValueError(f"Transição inesperada em {path}: {row}")
            timings[name][cycle] = limits[1]
    if set(timings) != set(TRANSICOES) or any(
        set(group) != set(range(1, cycles + 1)) for group in timings.values()
    ):
        raise ValueError(f"Ciclos incompletos: {path}")
    return {name: list(group.values()) for name, group in timings.items()}


def agregar(folder, protocol):
    cpus_list = protocol["cpu_por_conteiner"]
    cycles = protocol["ciclos_por_execucao"]
    machine = load(folder / "ambiente.json")["maquina"]
    timings = defaultdict(list)
    for block, order in enumerate(protocol["ordem"], 1):
        for cpus in order:
            run = folder / f"bloco-{block}-cpu-{cpus.replace('.', '')}"
            execution = load(run / "execucao.json")
            if execution["cpu_por_conteiner"] != cpus or execution["bloco"] != block:
                raise ValueError(f"Identificação incorreta em {run}")
            for service, image in protocol["imagens"].items():
                resource = execution["recursos_aplicados"][service]
                if (
                    resource["cpu_nano"] != round(float(cpus) * 1_000_000_000)
                    or resource["memoria_bytes"] != protocol["memoria_mib_por_conteiner"] * 1024**2
                    or resource["imagem"] != image["id"]
                ):
                    raise ValueError(f"Recursos divergentes em {run}")
            result = run / execution["resultado"]
            raw = verificar_csv(result / "latencias.csv", cycles)
            for direction, values in raw.items():
                timings[cpus, direction].append(values)

    rows = []
    for cpus in cpus_list:
        for direction in TRANSICOES:
            groups = timings[cpus, direction]
            values = sorted(t for group in groups for t in group)
            replica_medians = [statistics.median(group) for group in groups]
            rows.append({
                "maquina": machine, "cpu_por_conteiner": cpus, "transicao": direction,
                "n": len(values), "mediana_ms": statistics.median(values),
                "p95_ms": values[math.ceil(0.95 * len(values)) - 1],
                "min_ms": values[0], "max_ms": values[-1],
                "menor_mediana_por_execucao_ms": min(replica_medians),
                "maior_mediana_por_execucao_ms": max(replica_medians),
            })
    return rows


def point(pdf, x, y, high=False):
    pdf.setStrokeColor(AZUL)
    pdf.setFillColor(white if high else AZUL)
    pdf.setLineWidth(0.9)
    if high:
        symbol = pdf.beginPath()
        symbol.moveTo(x, y + 3)
        symbol.lineTo(x - 2.8, y - 2)
        symbol.lineTo(x + 2.8, y - 2)
        symbol.close()
        pdf.drawPath(symbol, stroke=1, fill=1)
    else:
        pdf.circle(x, y, 2.5, stroke=1, fill=1)


def graph(target, rows, profiles):
    machines = list(dict.fromkeys(row["maquina"] for row in rows))
    width, row_height = 244, 132
    height = row_height * len(machines) + 35
    highest = max(row["p95_ms"] for row in rows) * 1.05
    magnitude = 10 ** math.floor(math.log10(highest / 4))
    step = next(x * magnitude for x in (1, 2, 2.5, 5, 10) if x * magnitude >= highest / 4)
    ticks = math.ceil(highest / step)
    ceiling = step * ticks
    pdf = Canvas(str(target), pagesize=(width, height), invariant=1)
    pdf.setTitle("E5 — Tempo até a mudança observada na consulta HTTP")
    pdf.setFillColor(PRETO)
    pdf.setFont("Helvetica", 8)
    point(pdf, 73, height - 12)
    pdf.setFillColor(PRETO)
    pdf.drawString(80, height - 15, "Mediana")
    point(pdf, 146, height - 12, high=True)
    pdf.setFillColor(PRETO)
    pdf.drawString(153, height - 15, "P95")

    index = {(row["maquina"], row["transicao"], row["cpu_por_conteiner"]): row for row in rows}
    for position, machine in enumerate(machines):
        frame_top = height - 31 - position * row_height
        top, bottom = frame_top - 26, frame_top - 109
        if len(machines) > 1:
            pdf.setFont("Helvetica-Bold", 8)
            pdf.setFillColor(PRETO)
            pdf.drawCentredString(width / 2, frame_top + 2, machine)
        for column, (direction, title) in enumerate((("ativacao", "Ativação"), ("revogacao", "Revogação"))):
            left, right = 39 + column * 103, 129 + column * 103
            pdf.setFont("Helvetica-Bold", 9)
            pdf.setFillColor(PRETO)
            pdf.drawCentredString((left + right) / 2, top + 10, title)
            for i in range(ticks + 1):
                y = bottom + (top - bottom) * i / ticks
                pdf.setStrokeColor(GRADE if i else CINZA)
                pdf.setLineWidth(0.45)
                pdf.line(left, y, right, y)
                if column == 0:
                    pdf.setFont("Helvetica", 8)
                    pdf.setFillColor(PRETO)
                    pdf.drawRightString(left - 4, y - 2.5, f"{i * step:g}")
            for j, cpus in enumerate(profiles):
                x = left + (right - left) * (j + 0.5) / len(profiles)
                row = index[machine, direction, cpus]
                low = bottom + (top - bottom) * row["mediana_ms"] / ceiling
                high = bottom + (top - bottom) * row["p95_ms"] / ceiling
                pdf.setStrokeColor(CINZA)
                pdf.setLineWidth(1.0)
                pdf.line(x, low, x, high)
                point(pdf, x, low)
                point(pdf, x, high, high=True)
                pdf.setFont("Helvetica", 8)
                pdf.setFillColor(PRETO)
                pdf.drawCentredString(x, bottom - 11, cpus.replace(".", ","))
        pdf.saveState()
        pdf.translate(10, (top + bottom) / 2)
        pdf.rotate(90)
        pdf.setFillColor(PRETO)
        pdf.setFont("Helvetica", 8)
        pdf.drawCentredString(0, 0, "Tempo observado (ms)")
        pdf.restoreState()
    pdf.setFillColor(PRETO)
    pdf.setFont("Helvetica", 8)
    pdf.drawCentredString(width / 2, 5, "Limite de CPU por contêiner (vCPU)")
    pdf.save()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("campanhas", type=Path, nargs="+")
    parser.add_argument("--saida", type=Path, help="Arquivo PDF do gráfico")
    args = parser.parse_args()
    protocol = load(args.campanhas[0] / "protocolo.json")
    rows = []
    for folder in args.campanhas:
        if load(folder / "protocolo.json") != protocol:
            raise SystemExit(f"Protocolo diferente em {folder}")
        summary = agregar(folder, protocol)
        if any(row["maquina"] == summary[0]["maquina"] for row in rows):
            raise SystemExit("Informe rótulos de máquina distintos para comparar campanhas.")
        rows.extend(summary)
    target = args.saida or (args.campanhas[0] / "grafico.pdf")
    target.parent.mkdir(parents=True, exist_ok=True)
    graph(target, rows, protocol["cpu_por_conteiner"])
    with target.with_suffix(".csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(f"{len(rows)} grupos comparados em {target}")


if __name__ == "__main__":
    main()
