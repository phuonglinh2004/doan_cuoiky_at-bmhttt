import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from aead_backends import AuthenticationError, CryptographyBackend

RAW = Path("data/raw/ACVP-Server/gen-val/json-files/ACVP-AES-GCM-1.0")
OUT = Path("data/processed/acvp_gcm_validation.json")


def _hex_bytes(value, field, tc_id):
    if not isinstance(value, str):
        raise ValueError(f"Test case {tc_id}: missing {field}")
    try:
        return bytes.fromhex(value)
    except ValueError as error:
        raise ValueError(f"Test case {tc_id}: invalid hex in {field}") from error


def _verify_test(group, test, expected, backend=None, include_actual=False):
    backend = backend or CryptographyBackend()
    tc_id = test.get("tcId")
    direction = group.get("direction")
    key = _hex_bytes(test.get("key"), "key", tc_id)
    iv = _hex_bytes(test.get("iv"), "iv", tc_id)
    aad = _hex_bytes(test.get("aad", ""), "aad", tc_id)
    tag_len = group.get("tagLen")
    if not isinstance(tag_len, int) or tag_len % 8:
        raise ValueError(f"Test case {tc_id}: invalid tagLen {tag_len!r}")
    tag_bytes = tag_len // 8
    if tag_bytes < 4:
        raise ValueError(f"Test case {tc_id}: tag length below GCM minimum")

    if direction == "encrypt":
        plaintext = _hex_bytes(test.get("pt"), "pt", tc_id)
        actual_ct, actual_tag = backend.encrypt(
            key, iv, plaintext, aad, tag_bytes
        )
        expected_ct = _hex_bytes(expected.get("ct"), "expected ct", tc_id)
        expected_tag = _hex_bytes(expected.get("tag"), "expected tag", tc_id)
        if len(expected_tag) != tag_bytes:
            raise ValueError(f"Test case {tc_id}: expected tag length does not match tagLen")
        mismatches = []
        if actual_ct != expected_ct:
            mismatches.append("ciphertext_mismatch")
        if actual_tag[:tag_bytes] != expected_tag:
            mismatches.append("tag_mismatch")
        result = {
            "tc_id": tc_id,
            "passed": not mismatches,
            "mismatches": mismatches,
        }
        if include_actual:
            result["_actual_output"] = actual_ct, actual_tag
        return result

    if direction == "decrypt":
        ciphertext = _hex_bytes(test.get("ct"), "ct", tc_id)
        tag = _hex_bytes(test.get("tag"), "tag", tc_id)
        if len(tag) != tag_bytes:
            raise ValueError(f"Test case {tc_id}: input tag length does not match tagLen")
        try:
            plaintext = backend.decrypt(key, iv, ciphertext, tag, aad)
        except AuthenticationError:
            expected_rejection = expected.get("testPassed") is False
            result = {
                "tc_id": tc_id,
                "passed": expected_rejection,
                "expected_outcome": "reject_invalid_tag",
                "mismatches": [] if expected_rejection else ["unexpected_invalid_tag"],
            }
            if include_actual:
                result["_actual_output"] = None
            return result
        if expected.get("testPassed") is False:
            result = {
                "tc_id": tc_id,
                "passed": False,
                "expected_outcome": "reject_invalid_tag",
                "mismatches": ["invalid_tag_accepted"],
            }
            if include_actual:
                result["_actual_output"] = plaintext
            return result
        expected_pt = _hex_bytes(expected.get("pt"), "expected pt", tc_id)
        mismatches = [] if plaintext == expected_pt else ["plaintext_mismatch"]
        result = {
            "tc_id": tc_id,
            "passed": not mismatches,
            "expected_outcome": "decrypt",
            "mismatches": mismatches,
        }
        if include_actual:
            result["_actual_output"] = plaintext
        return result

    raise ValueError(f"Test case {tc_id}: unsupported direction {direction!r}")


def validate_documents(prompt, expected_results, backend=None):
    backend = backend or CryptographyBackend()
    if prompt.get("algorithm") != "ACVP-AES-GCM":
        raise ValueError("Prompt is not an ACVP AES-GCM vector set")
    if expected_results.get("algorithm") != "ACVP-AES-GCM":
        raise ValueError("Expected results are not an ACVP AES-GCM vector set")
    prompt_groups = prompt.get("testGroups")
    expected_groups = expected_results.get("testGroups")
    if not isinstance(prompt_groups, list) or not isinstance(expected_groups, list):
        raise ValueError("Both files must contain testGroups arrays")
    if len(prompt_groups) != len(expected_groups):
        raise ValueError("Prompt and expected-results group counts differ")

    groups, failures, total = [], [], 0
    for prompt_group, expected_group in zip(prompt_groups, expected_groups):
        tg_id = prompt_group.get("tgId")
        if tg_id != expected_group.get("tgId"):
            raise ValueError(f"Test group id mismatch: {tg_id!r}")
        prompt_tests = prompt_group.get("tests")
        expected_tests = expected_group.get("tests")
        if not isinstance(prompt_tests, list) or not isinstance(expected_tests, list):
            raise ValueError(f"Test group {tg_id}: tests must be arrays")
        prompt_by_id = {test.get("tcId"): test for test in prompt_tests}
        expected_by_id = {test.get("tcId"): test for test in expected_tests}
        if len(prompt_by_id) != len(prompt_tests) or len(expected_by_id) != len(expected_tests):
            raise ValueError(f"Test group {tg_id}: duplicate tcId")
        if prompt_by_id.keys() != expected_by_id.keys():
            raise ValueError(f"Test group {tg_id}: prompt/expected tcId sets differ")

        results = [
            _verify_test(
                prompt_group,
                prompt_by_id[tc_id],
                expected_by_id[tc_id],
                backend,
            )
            for tc_id in sorted(prompt_by_id)
        ]
        total += len(results)
        failures.extend(
            {"tg_id": tg_id, **result}
            for result in results
            if not result["passed"]
        )
        groups.append({
            "tg_id": tg_id,
            "direction": prompt_group.get("direction"),
            "tag_len_bits": prompt_group.get("tagLen"),
            "vectors": len(results),
            "passed": sum(result["passed"] for result in results),
            "failed": sum(not result["passed"] for result in results),
            "invalid_tag_rejections": sum(
                result.get("expected_outcome") == "reject_invalid_tag" and result["passed"]
                for result in results
            ),
        })

    return {
        "algorithm": "AES-GCM",
        "vectors_total": total,
        "vectors_passed": total - len(failures),
        "vectors_failed": len(failures),
        "groups": groups,
        "failures": failures,
    }


def validate_files(prompt_path, expected_path):
    prompt = json.loads(Path(prompt_path).read_text(encoding="utf-8"))
    expected = json.loads(Path(expected_path).read_text(encoding="utf-8"))
    return validate_documents(prompt, expected)


def main(raw=RAW, out=OUT):
    raw, out = Path(raw), Path(out)
    report = validate_files(raw / "prompt.json", raw / "expectedResults.json")
    report["validated_at_utc"] = datetime.now(timezone.utc).isoformat()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    if report["vectors_failed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main(*sys.argv[1:])
