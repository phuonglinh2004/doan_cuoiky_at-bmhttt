import csv
import json
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from aead_backends import get_backends
from prepare_data import main as prepare_data
from run_implementation_tests import _rejects_decryption, _tamper_test
from verify_acvp_gcm import validate_documents


def _vector_documents():
    key = bytes.fromhex("00112233445566778899aabbccddeeff")
    iv = bytes.fromhex("000102030405060708090a0b")
    aad = bytes.fromhex("aabbccdd")
    plaintext = bytes.fromhex("112233445566")
    encrypted = AESGCM(key).encrypt(iv, plaintext, aad)
    ciphertext, tag = encrypted[:-16], encrypted[-16:]
    prompt = {
        "algorithm": "ACVP-AES-GCM",
        "testGroups": [
            {
                "tgId": 1,
                "direction": "encrypt",
                "tagLen": 32,
                "tests": [{
                    "tcId": 1,
                    "key": key.hex(),
                    "iv": iv.hex(),
                    "aad": aad.hex(),
                    "pt": plaintext.hex(),
                }],
            },
            {
                "tgId": 2,
                "direction": "decrypt",
                "tagLen": 32,
                "tests": [{
                    "tcId": 2,
                    "key": key.hex(),
                    "iv": iv.hex(),
                    "aad": aad.hex(),
                    "ct": ciphertext.hex(),
                    "tag": tag[:4].hex(),
                }],
            },
        ],
    }
    expected = {
        "algorithm": "ACVP-AES-GCM",
        "testGroups": [
            {"tgId": 1, "tests": [{
                "tcId": 1,
                "ct": ciphertext.hex(),
                "tag": tag[:4].hex(),
            }]},
            {"tgId": 2, "tests": [{"tcId": 2, "pt": plaintext.hex()}]},
        ],
    }
    return prompt, expected


def test_acvp_encrypt_and_decrypt_vectors_match_expected():
    prompt, expected = _vector_documents()
    report = validate_documents(prompt, expected)

    assert report["vectors_total"] == 2
    assert report["vectors_passed"] == 2
    assert report["vectors_failed"] == 0


@pytest.mark.parametrize("backend", get_backends(), ids=lambda backend: backend.name)
def test_acvp_encrypt_and_decrypt_vectors_match_for_each_backend(backend):
    prompt, expected = _vector_documents()

    report = validate_documents(prompt, expected, backend=backend)

    assert report["vectors_total"] == 2
    assert report["vectors_passed"] == 2
    assert report["vectors_failed"] == 0


def test_acvp_vector_mismatch_is_reported():
    prompt, expected = _vector_documents()
    expected["testGroups"][0]["tests"][0]["ct"] = "ff"

    report = validate_documents(prompt, expected)

    assert report["vectors_failed"] == 1
    assert report["failures"][0]["mismatches"] == ["ciphertext_mismatch"]


def test_invalid_decryption_tag_is_reported():
    prompt, expected = _vector_documents()
    prompt["testGroups"][1]["tests"][0]["tag"] = "00000000"

    report = validate_documents(prompt, expected)

    assert report["vectors_failed"] == 1
    assert report["failures"][0]["mismatches"] == ["unexpected_invalid_tag"]


def test_invalid_tag_vector_must_be_rejected():
    prompt, expected = _vector_documents()
    prompt["testGroups"][1]["tests"][0]["tag"] = "00000000"
    expected["testGroups"][1]["tests"][0] = {"tcId": 2, "testPassed": False}

    report = validate_documents(prompt, expected)

    assert report["vectors_failed"] == 0
    assert report["groups"][1]["invalid_tag_rejections"] == 1


def test_prompt_and_expected_group_ids_must_match():
    prompt, expected = _vector_documents()
    expected["testGroups"][0]["tgId"] = 99

    with pytest.raises(ValueError, match="group id mismatch"):
        validate_documents(prompt, expected)


def test_preparation_deduplicates_pairs_and_preserves_vector_source(tmp_path):
    prompt, _ = _vector_documents()
    prompt["testGroups"].append({
        "tgId": 3,
        "direction": "encrypt",
        "tests": [{
            "tcId": 3,
            "key": prompt["testGroups"][0]["tests"][0]["key"].upper(),
            "iv": prompt["testGroups"][0]["tests"][0]["iv"].upper(),
        }],
    })
    source = tmp_path / "ACVP-AES-GCM-1.0"
    source.mkdir()
    (source / "prompt.json").write_text(json.dumps(prompt), encoding="utf-8")
    (source / "expectedResults.json").write_text("{}", encoding="utf-8")
    output = tmp_path / "processed"

    prepare_data(raw=tmp_path, out=output)

    with open(output / "acvp_pairs.csv", newline="", encoding="utf-8") as stream:
        rows = list(csv.DictReader(stream))
    stats = json.loads((output / "data_stats.json").read_text(encoding="utf-8"))
    assert len(rows) == 1
    assert all(row["algo"] == "AES-GCM" for row in rows)
    assert stats["vector_records_read"] == 3
    assert stats["duplicate_records_removed"] == 2
    assert "encrypt:tg1:tc1" in rows[0]["source_test_ids"]
    assert "encrypt:tg3:tc3" in rows[0]["source_test_ids"]
    assert "decrypt:tg2:tc2" in rows[0]["source_test_ids"]


@pytest.mark.parametrize("backend", get_backends(), ids=lambda backend: backend.name)
@pytest.mark.parametrize("field", ["aad", "ciphertext", "iv", "key", "tag"])
def test_tampering_with_authenticated_inputs_is_rejected(field, backend):
    key = bytes.fromhex("00112233445566778899aabbccddeeff")
    iv = bytes.fromhex("000102030405060708090a0b")
    aad = bytes.fromhex("aabbccdd")
    plaintext = bytes.fromhex("112233445566")
    encrypted = AESGCM(key).encrypt(iv, plaintext, aad)
    test = {
        "key": key.hex(),
        "iv": iv.hex(),
        "aad": aad.hex(),
        "ct": encrypted[:-16].hex(),
        "tag": encrypted[-16:].hex(),
    }

    assert _rejects_decryption(_tamper_test(test, field), backend=backend)
