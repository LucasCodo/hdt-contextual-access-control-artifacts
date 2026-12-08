import argparse
import csv
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
from collections import defaultdict
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from casos import INTERFACES, REGRA_EVENTO, casos_eventos, criar_casos


PASTA = Path(__file__).resolve().parent
POLITICA_PADRAO = PASTA / "politica_alice.rego"
IMAGEM_OPA_PADRAO = os.environ.get("OPA_DOCKER_IMAGE", "openpolicyagent/opa:1.21.2")

CONSULTA = '[{"indice": i, "decisao": d} | some i, q in input; '
DECISAO = 'd := data.hdt.alice.decisao with input as q'
GRAFO_INICIAL = {"U3": ["U2"], "U2": ["U1"], "U4": ["U1"], "U5": ["U3"], "U1": []}
CONSULTAS = {
    "vigente": CONSULTA + DECISAO + "]",
    "instante_fixo": CONSULTA + DECISAO + "]",
    "regra_eventual_inativa": CONSULTA + DECISAO + "]",
    "regra_eventual_ativa": (
        CONSULTA + 'regras_com_evento := object.union(data.hdt.alice.regras, '
        + json.dumps({REGRA_EVENTO: {"objeto": INTERFACES["O2", "GET"], "acao": "GET", "sujeitos": ["carol"]}})
        + '); ' + DECISAO + ' with data.hdt.alice.regras as regras_com_evento]'
    ),
    "sem_permissoes_frank": (
        CONSULTA + 'regras_apos_retirada := object.remove(data.hdt.alice.regras, ["R35", "R36", "R37"]); '
        + DECISAO + ' with data.hdt.alice.regras as regras_apos_retirada]'
    ),
}
for variante, grafo in (
    ("grafo_inicial", GRAFO_INICIAL), ("novo_superior", {**GRAFO_INICIAL, "U3": ["U4"]}),
):
    CONSULTAS[variante] = CONSULTA + DECISAO + " with data.hdt.alice.grafo_unidades as " + json.dumps(grafo) + "]"


class ExecutorOPA:
    def __init__(self, binario=None, imagem=IMAGEM_OPA_PADRAO):
        if binario is not None:
            executavel = binario.resolve()
            if not executavel.is_file():
                raise ValueError(f"Executável do OPA não encontrado em {executavel}")
            self.modo = "binario"
            self.binario = executavel
            self.imagem = None
            self.imagem_id = None
        else:
            if not shutil.which("docker"):
                raise ValueError("Docker não encontrado no PATH. Instale o Docker ou informe --opa.")
            self.modo = "docker"
            self.binario = None
            self.imagem = imagem
            self.imagem_id = inspecionar_imagem_docker(imagem)

    def _traduzir_argumentos(self, argumentos, mount_dir):
        if self.modo == "binario":
            return [str(self.binario), *(str(arg) for arg in argumentos)]
        comando = ["docker", "run", "--rm"]
        if mount_dir is not None:
            raiz = mount_dir.resolve()
            comando.extend(["-v", f"{raiz}:/work:ro"])
        else:
            raiz = None
        comando.extend(["-i", self.imagem])
        for arg in argumentos:
            if isinstance(arg, Path):
                resolvido = arg.resolve()
                if raiz is None:
                    raise ValueError(f"Caminho {resolvido} exige mount_dir para execução em Docker.")
                rel = resolvido.relative_to(raiz).as_posix()
                comando.append(f"/work/{rel}")
            else:
                comando.append(str(arg))
        return comando

    def rodar(self, argumentos, entrada=None, mount_dir=None):
        comando = self._traduzir_argumentos(argumentos, mount_dir)
        processo = subprocess.run(
            comando,
            input=entrada,
            stdin=subprocess.DEVNULL if entrada is None else None,
            capture_output=True,
            encoding="utf-8",
            timeout=90,
        )
        if processo.returncode:
            mensagem = (processo.stderr or processo.stdout).strip()
            rotulo = str(argumentos[0]) if argumentos else "opa"
            raise ValueError(f"OPA {rotulo} falhou com código {processo.returncode}.\n{mensagem}")
        return processo.stdout


def inspecionar_imagem_docker(imagem):
    processo = subprocess.run(
        ["docker", "image", "inspect", imagem, "--format", "{{.Id}}"],
        capture_output=True,
        encoding="utf-8",
        timeout=30,
    )
    if processo.returncode == 0 and processo.stdout.strip():
        return processo.stdout.strip()
    return None


def avaliar(opa, politica, casos, consulta, comparar_regras=True, mount_dir=None):
    entrada = json.dumps([caso.solicitacao for caso in casos], ensure_ascii=True)
    resposta = json.loads(opa.rodar(
        ["eval", "--format", "json", "--stdin-input", "--data", politica, consulta],
        entrada=entrada,
        mount_dir=mount_dir,
    ))
    try:
        linhas = resposta["result"][0]["expressions"][0]["value"]
        por_indice = {linha["indice"]: linha["decisao"] for linha in linhas}
    except (IndexError, KeyError, TypeError) as erro:
        raise ValueError("O OPA não retornou decisões no formato esperado.") from erro
    if len(linhas) != len(casos) or set(por_indice) != set(range(len(casos))):
        raise ValueError(f"A consulta retornou {len(linhas)} decisões para {len(casos)} entradas ou repetiu índices.")

    resultados = []
    for indice, caso in enumerate(casos):
        decisao = por_indice[indice]
        if not isinstance(decisao, dict) or type(decisao.get("allow")) is not bool:
            raise ValueError(f"Decisão ausente ou inválida em {caso.id}")
        regras = decisao.get("regras", [])
        if comparar_regras and ("regras" not in decisao or not isinstance(regras, list)
                                  or any(not isinstance(regra, str) for regra in regras)):
            raise ValueError(f"Lista de regras satisfeitas inválida em {caso.id}")
        esperado = bool(caso.regras_esperadas)
        observado = decisao["allow"]
        resultados.append({
            "id": caso.id,
            "experimento": caso.experimento,
            "variante": caso.variante if comparar_regras else "referencia_independente",
            "descricao": caso.descricao,
            "sujeito": caso.solicitacao["sujeito"]["identificador"],
            "objeto": caso.solicitacao["objeto"],
            "acao": caso.solicitacao["ação"],
            "instante_avaliado": caso.solicitacao["contexto"].get("instante", ""),
            "esperado": "PERMITIR" if esperado else "NEGAR",
            "observado": "PERMITIR" if observado else "NEGAR",
            "regras_esperadas": " ".join(caso.regras_esperadas),
            "regras_observadas": " ".join(regras) if comparar_regras else "",
            "decisao_correta": esperado == observado,
            "regras_corretas": sorted(regras) == sorted(caso.regras_esperadas) if comparar_regras else None,
        })
    return resultados


def resumir(resultados):
    grupos = defaultdict(list)
    for resultado in resultados:
        grupos[resultado["experimento"], resultado["variante"]].append(resultado)
    resumo = []
    for (experimento, variante), linhas in sorted(grupos.items()):
        esperadas_permitir = sum(linha["esperado"] == "PERMITIR" for linha in linhas)
        esperadas_negar = len(linhas) - esperadas_permitir
        fp = sum(linha["esperado"] == "NEGAR" and linha["observado"] == "PERMITIR" for linha in linhas)
        fn = sum(linha["esperado"] == "PERMITIR" and linha["observado"] == "NEGAR" for linha in linhas)
        rastros = [linha["regras_corretas"] for linha in linhas if linha["regras_corretas"] is not None]
        resumo.append({
            "experimento": experimento, "variante": variante, "casos": len(linhas),
            "esperadas_permitir": esperadas_permitir, "esperadas_negar": esperadas_negar,
            "autorizacoes_indevidas": fp, "negativas_indevidas": fn,
            "taxa_autorizacoes_indevidas": fp / esperadas_negar if esperadas_negar else None,
            "taxa_negativas_indevidas": fn / esperadas_permitir if esperadas_permitir else None,
            "decisoes_corretas": len(linhas) - fp - fn,
            "listas_de_regras_corretas": sum(rastros) if rastros else None,
        })
    return resumo


def comparar_pares(resultados):
    por_id = {linha["id"]: linha for linha in resultados if linha["variante"] != "referencia_independente"}
    pares_temporais = [
        (por_id[id_caso.removesuffix("-fixo")], controle)
        for id_caso, controle in por_id.items() if controle["variante"] == "instante_fixo"
    ]
    pares_referencia = [
        (por_id[linha["id"]], linha) for linha in resultados if linha["variante"] == "referencia_independente"
    ]
    comparacoes = {}
    for nome, pares in (("instante_observado_vs_fixo", pares_temporais), ("modelo_vs_referencia", pares_referencia)):
        if pares:
            comparacoes[nome] = {
                "pares": len(pares),
                "ambos_corretos": sum(a["decisao_correta"] and b["decisao_correta"] for a, b in pares),
                "somente_modelo_correto": sum(a["decisao_correta"] and not b["decisao_correta"] for a, b in pares),
                "somente_comparador_correto": sum(not a["decisao_correta"] and b["decisao_correta"] for a, b in pares),
                "ambos_incorretos": sum(not a["decisao_correta"] and not b["decisao_correta"] for a, b in pares),
                "casos_com_decisoes_diferentes": [a["id"] for a, b in pares if a["observado"] != b["observado"]],
            }
    return comparacoes


def salvar_json(caminho, valor):
    caminho.write_text(json.dumps(valor, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def sha256(conteudo):
    return hashlib.sha256(conteudo).hexdigest()


def executar(opa, referencia, experimento=None, caminho_politica=None):
    casos = criar_casos() if experimento != "E4" else []
    trilha_eventos = []
    if experimento in (None, "E4"):
        casos_e4, trilha_eventos = casos_eventos()
        casos.extend(casos_e4)
    if experimento:
        casos = [caso for caso in casos if caso.experimento == experimento]
    if len({caso.id for caso in casos}) != len(casos):
        raise ValueError("A matriz de casos contém identificadores repetidos.")
    if caminho_politica is not None:
        origem_politica = caminho_politica.resolve()
    elif POLITICA_PADRAO.is_file():
        origem_politica = POLITICA_PADRAO
    else:
        raise ValueError(f"Arquivo de política não encontrado em {POLITICA_PADRAO}")
    modulo = origem_politica.read_bytes()
    modulo_referencia = referencia.read_bytes() if referencia else None
    agora = datetime.now(timezone.utc)
    saida = PASTA / "resultados" / agora.strftime("%Y%m%dT%H%M%S.%fZ")
    saida.mkdir(parents=True)
    politica = saida / "politica_alice.rego"
    politica.write_bytes(modulo)
    salvar_json(saida / "casos.json", [asdict(caso) for caso in casos])
    versao_opa = opa.rodar(["version"]).strip()
    opa.rodar(["check", "--strict", politica], mount_dir=saida)

    resultados = []
    for variante, consulta in CONSULTAS.items():
        grupo = [caso for caso in casos if caso.variante == variante]
        if grupo:
            resultados.extend(avaliar(opa, politica, grupo, consulta, mount_dir=saida))
    if modulo_referencia is not None:
        politica_referencia = saida / "politica_referencia.rego"
        politica_referencia.write_bytes(modulo_referencia)
        opa.rodar(["check", "--strict", politica_referencia], mount_dir=saida)
        comuns = [caso for caso in casos if caso.variante == "vigente" and caso.experimento in {"E1", "E2"}]
        resultados.extend(avaliar(opa, politica_referencia, comuns, CONSULTAS["vigente"], comparar_regras=False, mount_dir=saida))

    resumo = resumir(resultados)
    with (saida / "resultados.csv").open("w", encoding="utf-8-sig", newline="") as arquivo:
        csv_saida = csv.DictWriter(arquivo, fieldnames=list(resultados[0]))
        csv_saida.writeheader()
        csv_saida.writerows(resultados)
    salvar_json(saida / "resumo.json", {
        "executado_em_utc": agora.isoformat(),
        "python": platform.python_version(),
        "sistema": platform.platform(),
        "opa_modo": opa.modo,
        "opa_imagem": opa.imagem,
        "opa_imagem_id": opa.imagem_id,
        "opa": versao_opa,
        "opa_sha256": sha256(opa.binario.read_bytes()) if opa.binario is not None else None,
        "politica_sha256": sha256(modulo),
        "politica_referencia_sha256": sha256(modulo_referencia) if modulo_referencia is not None else None,
        "matriz_sha256": sha256((saida / "casos.json").read_bytes()),
        "consultas_opa": CONSULTAS,
        "grupos": resumo,
        "comparacoes_pareadas": comparar_pares(resultados),
        "ciclo_eventos_e4": trilha_eventos,
        "regras_cobertas_e1": sorted({
            regra for caso in casos if caso.experimento == "E1" for regra in caso.regras_esperadas
        }),
    })
    for grupo in resumo:
        print(
            f"{grupo['experimento']} {grupo['variante']}: "
            f"{grupo['decisoes_corretas']}/{grupo['casos']} decisões corretas, "
            f"{grupo['autorizacoes_indevidas']} autorizações indevidas, "
            f"{grupo['negativas_indevidas']} negativas indevidas."
        )
    print(f"Resultados em {saida}")
    falhou = any(not etapa["estado_correto"] for etapa in trilha_eventos) or any(
        not linha["decisao_correta"] or not linha["regras_corretas"] for linha in resultados
        if linha["variante"] not in {"instante_fixo", "referencia_independente"}
    )
    return int(falhou)


def main():
    parser = argparse.ArgumentParser(description="Executa os experimentos locais da política de Alice.")
    parser.add_argument("--opa-image", default=IMAGEM_OPA_PADRAO, help="Imagem Docker do OPA (padrão: %(default)s)")
    parser.add_argument("--opa", type=Path, help="Caminho de um binário nativo do OPA (opcional; substitui o Docker)")
    parser.add_argument("--politica", type=Path, help="Arquivo .rego da política de Alice, se necessário")
    parser.add_argument("--referencia", type=Path, help="Módulo Rego independente para comparar em E1 e E2")
    parser.add_argument("--experimento", choices=("E1", "E2", "E3", "E4"), help="Executa somente o experimento selecionado")
    args = parser.parse_args()
    if args.referencia and args.experimento in {"E3", "E4"}:
        parser.error("A comparação com --referencia usa os experimentos E1 e E2.")
    try:
        opa = ExecutorOPA(binario=args.opa, imagem=args.opa_image)
        return executar(opa, args.referencia, args.experimento, args.politica)
    except (OSError, ValueError, subprocess.SubprocessError) as erro:
        print(str(erro), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
