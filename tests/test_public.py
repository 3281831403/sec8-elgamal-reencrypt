"""Public contract tests for the ElGamal re-encryption mixnet."""

from __future__ import annotations

import pytest

from elgre import (
    add_reencryption,
    begin_mix,
    decrypt,
    decrypt_batch,
    encrypt,
    keygen,
    seal_mix,
    verify_mix,
)

SEED = bytes(range(32))
PUBLIC = 726990545953786675
C1 = (2065082873111949791, 1122435884138700509)
C2 = (2273784240236018841, 993695645649764663)
MIXED1 = (1991405941987355867, 570225968640459853)
MIXED2 = (169394470523405475, 1315890630809273061)
CHALLENGE = [438896328484851882, 985725187667812064]
RESPONSES = [216173594905970967, 933367045768566348]


def _sealed():
    keys = keygen(SEED)
    state = begin_mix(keys["public"], [C1, C2])
    state = add_reencryption(state, 11, 101)
    state = add_reencryption(state, 22, 202)
    return keys, seal_mix(state)


def test_public_keygen_encrypt_decrypt() -> None:
    keys = keygen(SEED)
    assert keys["secret"] == 43016591532262815
    assert keys["public"] == PUBLIC
    assert encrypt(PUBLIC, 42, 777) == C1
    assert encrypt(PUBLIC, 999, 888) == C2
    assert decrypt(keys["secret"], C1) == 42
    assert decrypt(keys["secret"], C2) == 999
    with pytest.raises(ValueError):
        encrypt(PUBLIC, 0, 777)
    with pytest.raises(ValueError):
        encrypt(PUBLIC, 1001, 777)


def test_public_decrypt_rejects_bad_ciphertexts() -> None:
    keys = keygen(SEED)
    assert decrypt(keys["secret"], (C1[0], C1[1])) == 42
    assert decrypt(keys["secret"], (C1[0], C1[1] + 1)) != 42
    with pytest.raises(ValueError):
        decrypt(keys["secret"], (0, C1[1]))
    with pytest.raises(ValueError):
        decrypt(keys["secret"], C1[0])
    with pytest.raises(ValueError):
        decrypt(0, C1)


def test_public_mix_round_transcript() -> None:
    keys, state = _sealed()
    assert state["phase"] == "sealed"
    assert [proof["target"] for proof in state["proofs"]] == [MIXED1, MIXED2]
    assert state["challenge"] == CHALLENGE
    assert state["responses"] == RESPONSES
    assert verify_mix(state) is True
    assert decrypt_batch(keys["secret"], state) == [42, 999]


def test_public_mix_rejects_tampering() -> None:
    keys, state = _sealed()
    tampered = dict(state)
    proofs = [dict(proof) for proof in state["proofs"]]
    proofs[1]["target"] = (proofs[1]["target"][0], proofs[1]["target"][1] + 1)
    tampered["proofs"] = proofs
    assert verify_mix(tampered) is False
    wrong = dict(state)
    proofs = [dict(proof) for proof in state["proofs"]]
    proofs[0]["source"] = C2
    wrong["proofs"] = proofs
    assert verify_mix(wrong) is False
    assert verify_mix(state) is True


def test_public_phase_ordering() -> None:
    keys = keygen(SEED)
    state = begin_mix(keys["public"], [C1, C2])
    with pytest.raises(ValueError):
        seal_mix(state)
    with pytest.raises(ValueError):
        verify_mix(state)
    with pytest.raises(ValueError):
        decrypt_batch(keys["secret"], state)
    state = add_reencryption(state, 11, 101)
    state = add_reencryption(state, 22, 202)
    sealed = seal_mix(state)
    with pytest.raises(ValueError):
        add_reencryption(sealed, 33, 303)
    with pytest.raises(ValueError):
        begin_mix(keys["public"], [])
    with pytest.raises(ValueError):
        begin_mix(keys["public"], [(0, 1)])