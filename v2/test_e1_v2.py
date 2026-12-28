"""Suíte pytest padronizada para o experimento E1 (v2-sbrc2027).

Reutiliza as verificações Hypothesis, mutação BNF e conformidade em e1_propriedades_conformidade.py
contra o compilador BNF real e o OPA em Docker.
"""

from __future__ import annotations

import pytest

import e1_propriedades_conformidade as e1


@pytest.fixture(scope="module")
def opa_url():
    with e1.OpaServer() as opa:
        yield opa.url


@pytest.fixture(scope="module")
def conformance_and_mutation(opa_url):
    return e1.run_conformance_and_mutation(opa_url)


def test_e1a_hypothesis_properties_and_real_lifecycle(opa_url):
    pbt = e1.run_property_tests(opa_url)
    assert pbt["violacoes"] == 0
    assert pbt["total_verificacoes"] >= 1000


def test_e1b_bnf_mutation_score_100_pct(conformance_and_mutation):
    _, mutation = conformance_and_mutation
    assert mutation["mutantes_total"] == 8
    assert mutation["mutantes_mortos"] == 8
    assert mutation["escore_mutacao_pct"] == 100.0


def test_e1c_conformance_hdt_alice_526_cases(conformance_and_mutation):
    conf, _ = conformance_and_mutation
    assert conf["total_casos"] == 526
    assert conf["total_acertos"] == 526
    assert conf["total_ai"] == 0
    assert conf["total_ni"] == 0
    assert conf["localizacao_semantica"]["cases"] == 15
    assert conf["localizacao_semantica"]["decisions_ok"] == 15
