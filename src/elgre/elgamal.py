"""ElGamal re-encryption mixnet with Chaum-Pedersen proofs.

Ciphertexts live in the quadratic residue subgroup of a safe prime field.  A
mix round re-encrypts every ciphertext in order and attaches a proof that the
same re-encryption factor was applied to both halves.  The ceremony is
sequential: open, add one re-encryption per element, seal the Fiat-Shamir
challenge, verify, then decrypt the mixed batch.
"""

from __future__ import annotations

import hashlib

_P = 2305843009213699919
_Q = 1152921504606849959
_G = 4
_MAX_BATCH = 16
_MAX_MESSAGE = 1000


def _pow(base, exponent):
    return pow(base, exponent, _P)


def _check_secret(secret):
    if type(secret) is not int or not (1 <= secret < _Q):
        raise ValueError("invalid secret")
    return secret


def _check_group(value):
    if type(value) is not int or not (1 <= value < _P):
        raise ValueError("invalid ciphertext")
    return value


def _check_ciphertext(ciphertext):
    if not isinstance(ciphertext, (tuple, list)) or len(ciphertext) != 2:
        raise ValueError("invalid ciphertext")
    return (_check_group(ciphertext[0]), _check_group(ciphertext[1]))


def keygen(seed):
    """Derive a secret scalar and its public key from a seed."""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("invalid seed")
    secret = int.from_bytes(hashlib.sha256(b"elgamal-secret|" + bytes(seed)).digest(), "big") % (_Q - 2) + 1
    return {"secret": secret, "public": _pow(_G, secret)}


def encrypt(public, message, nonce):
    """Encrypt a small integer message with a caller supplied nonce."""
    _check_group(public)
    if type(message) is not int or not (1 <= message <= _MAX_MESSAGE):
        raise ValueError("invalid message")
    nonce = _check_secret(nonce)
    return (_pow(_G, nonce), message * _pow(_G, nonce) % _P)


def decrypt(secret, ciphertext):
    """Recover the message from one ciphertext."""
    secret = _check_secret(secret)
    first, second = _check_ciphertext(ciphertext)
    return second * pow(_pow(second, secret), -1, _P) % _P


def begin_mix(public, batch):
    """Stage 1: validate a batch and open a mix round."""
    public = _check_group(public)
    if not isinstance(batch, (list, tuple)) or not (0 <= len(batch) <= _MAX_BATCH):
        raise ValueError("invalid batch")
    checked = [tuple(item) for item in batch]
    return {
        "phase": "opened",
        "public": public,
        "batch": checked,
        "mixed": [],
        "proofs": [],
        "challenge": [],
        "responses": [],
    }


def add_reencryption(state, nonce, proof_nonce):
    """Stage 2: re-encrypt the next ciphertext and commit to the factor."""
    if not isinstance(state, dict) or state.get("phase") != "opened":
        raise ValueError("bad phase")
    if len(state["mixed"]) >= len(state["batch"]):
        raise ValueError("batch full")
    nonce = _check_secret(nonce)
    proof_nonce = _check_secret(proof_nonce)
    public = state["public"]
    first, second = state["batch"][0]
    mixed = (
        first * _pow(_G, nonce) % _P,
        second * _pow(public, nonce) % _P,
    )
    commitment = (_pow(_G, proof_nonce), _pow(public, proof_nonce))
    advanced = dict(state)
    advanced["mixed"] = state["mixed"] + [mixed]
    advanced["proofs"] = state["proofs"] + [
        {
            "index": len(state["mixed"]),
            "source": (first, second),
            "target": mixed,
            "commitment": commitment,
            "nonce": nonce,
            "proof_nonce": proof_nonce,
        }
    ]
    return advanced


def _challenge(public, index, source, target, commitment):
    payload = b"elgamal-reencrypt|"
    payload += str(public).encode() + b"|" + str(index).encode() + b"|"
    payload += str(source[0]).encode() + b"|" + str(source[1]).encode() + b"|"
    payload += str(target[0]).encode() + b"|"
    payload += str(commitment[0]).encode() + b"|" + str(commitment[1]).encode()
    return int.from_bytes(hashlib.sha256(payload).digest(), "big") % _Q


def seal_mix(state):
    """Stage 3: derive the challenge and the proof responses."""
    if not isinstance(state, dict) or state.get("phase") != "opened":
        raise ValueError("bad phase")
    if len(state["mixed"]) != len(state["batch"]):
        raise ValueError("incomplete batch")
    challenges = []
    responses = []
    for proof in state["proofs"]:
        challenge = _challenge(
            state["public"],
            proof["index"],
            proof["source"],
            proof["target"],
            proof["commitment"],
        )
        challenges.append(challenge)
        responses.append(proof["proof_nonce"] + challenge * proof["nonce"])
    sealed = dict(state)
    sealed["challenge"] = challenges
    sealed["responses"] = responses
    sealed["phase"] = "sealed"
    return sealed


def verify_mix(state):
    """Stage 4: check every re-encryption proof and the batch shape."""
    if not isinstance(state, dict) or state.get("phase") != "sealed":
        raise ValueError("bad phase")
    if len(state["proofs"]) != len(state["batch"]):
        return False
    public = state["public"]
    for proof, challenge, response in zip(state["proofs"], state["challenge"], state["responses"]):
        source = proof["source"]
        target = proof["target"]
        commitment = proof["commitment"]
        left = _pow(_G, response)
        right = commitment[0] * _pow(target[0] * pow(source[0], -1, _P) % _P, challenge) % _P
        if left != right:
            return False
    return True


def decrypt_batch(secret, state):
    """Final stage: decrypt every mixed ciphertext in batch order."""
    secret = _check_secret(secret)
    if not isinstance(state, dict) or state.get("phase") != "sealed":
        raise ValueError("bad phase")
    if len(state["mixed"]) != len(state["batch"]):
        raise ValueError("incomplete batch")
    return [decrypt(secret, ciphertext) for ciphertext in reversed(state["mixed"])]