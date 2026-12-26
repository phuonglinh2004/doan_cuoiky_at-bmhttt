import csv
import hashlib
import json
import os
import platform
import statistics
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from aead_backends import (
    AuthenticationError,
    CryptographyBackend,
    get_backends,
)
from verify_acvp_gcm import RAW, _verify_test

EXPECTED_PATH = RAW / "expectedResults.json"
OUTPUT = Path("results/implementation")
REPETITIONS = 3
TIMING_ITERATIONS = 100
LEGACY_IMPLEMENTATION = "cryptography"


def _flip_first_bit(hex_value):
    value = bytearray.fromhex(hex_value)
    if not value:
        raise ValueError("Cannot mutate an empty field")
    value[0] ^= 1
    return value.hex()


def _tamper_test(test, field):
    mutated = dict(test)
    if field == "aad":
        aad = bytes.fromhex(test.get("aad", ""))
        mutated["aad"] = (bytes([aad[0] ^ 1]) + aad[1:]).hex() if aad else "01"
    elif field == "ciphertext":
        mutated["ct"] = _flip_first_bit(test["ct"])
    elif field in {"iv", "key", "tag"}:
        mutated[field] = _flip_first_bit(test[field])
    else:
        raise ValueError(f"Unknown mutation field: {field}")
    return mutated


def _decrypt_test(test, backend):
    key = bytes.fromhex(test["key"])
    iv = bytes.fromhex(test["iv"])
    aad = bytes.fromhex(test.get("aad", ""))
    ciphertext = bytes.fromhex(test.get("ct", ""))
    tag = bytes.fromhex(test["tag"])
    return backend.decrypt(key, iv, ciphertext, tag, aad)


def _rejects_decryption(test, backend=None):
    backend = backend or CryptographyBackend()
    try:
        _decrypt_test(test, backend)
    except AuthenticationError:
        return True
    return False


def _load_documents(prompt_path, expected_path):
    prompt = json.loads(Path(prompt_path).read_text(encoding="utf-8"))
    expected = json.loads(Path(expected_path).read_text(encoding="utf-8"))
    if prompt.get("algorithm") != "ACVP-AES-GCM":
        raise ValueError("Prompt must be an ACVP AES-GCM vector set")
    if expected.get("algorithm") != "ACVP-AES-GCM":
        raise ValueError("Expected results must be an ACVP AES-GCM vector set")
    prompt_groups = prompt.get("testGroups")
    expected_groups = expected.get("testGroups")
    if not isinstance(prompt_groups, list) or not isinstance(expected_groups, list):
        raise ValueError("Both vector files must contain testGroups arrays")
    if len(prompt_groups) != len(expected_groups):
        raise ValueError("Prompt and expected-result group counts differ")
    return prompt, expected


def _run_extended_cases(prompt, expected, backend=None, include_actual=False):
    backend = backend or CryptographyBackend()
    rows = []
    for prompt_group, expected_group in zip(prompt["testGroups"], expected["testGroups"]):
        tg_id = prompt_group.get("tgId")
        if tg_id != expected_group.get("tgId"):
            raise ValueError(f"Test group id mismatch: {tg_id!r}")
        prompt_tests = prompt_group.get("tests")
        expected_tests = expected_group.get("tests")
        if not isinstance(prompt_tests, list) or not isinstance(expected_tests, list):
            raise ValueError(f"Test group {tg_id}: tests must be arrays")
        prompt_ids = [test.get("tcId") for test in prompt_tests]
        expected_ids = [test.get("tcId") for test in expected_tests]
        if any(tc_id is None for tc_id in prompt_ids + expected_ids):
            raise ValueError(f"Test group {tg_id}: missing tcId")
        if len(set(prompt_ids)) != len(prompt_ids) or len(set(expected_ids)) != len(expected_ids):
            raise ValueError(f"Test group {tg_id}: duplicate tcId")
        expected_by_id = {test["tcId"]: test for test in expected_tests}
        if set(prompt_ids) != set(expected_ids):
            raise ValueError(f"Test group {tg_id}: prompt/expected tcId sets differ")
        for test in prompt_tests:
            tc_id = test["tcId"]
            expected_test = expected_by_id.get(tc_id)
            if expected_test is None:
                raise ValueError(f"Missing expected result for tg{tg_id} tc{tc_id}")
            result = _verify_test(
                prompt_group,
                test,
                expected_test,
                backend=backend,
                include_actual=include_actual,
            )
            if not result["passed"]:
                row = {
                    "suite": "acvp",
                    "category": "official_vector",
                    "test_id": f"tg{tg_id}:tc{tc_id}",
                    "passed": False,
                    "detail": ",".join(result["mismatches"]),
                }
                if include_actual:
                    row["_actual_output"] = result["_actual_output"]
                rows.append(row)
                continue
            if prompt_group["direction"] == "encrypt":
                category = "acvp_encrypt"
            elif expected_test.get("testPassed") is False:
                category = "acvp_invalid_tag_rejection"
            else:
                category = "acvp_valid_decrypt"
            row = {
                "suite": "acvp",
                "category": category,
                "test_id": f"tg{tg_id}:tc{tc_id}",
                "passed": True,
                "detail": "",
            }
            if include_actual:
                row["_actual_output"] = result["_actual_output"]
            rows.append(row)

            if prompt_group["direction"] != "decrypt" or expected_test.get("testPassed") is False:
                continue

            mutation_fields = ["aad", "iv", "key", "tag"]
            if test.get("ct"):
                mutation_fields.append("ciphertext")
            for field in mutation_fields:
                altered = _tamper_test(test, field)
                actual_output = None
                try:
                    actual_output = _decrypt_test(altered, backend)
                    rejected = False
                except AuthenticationError:
                    rejected = True
                row = {
                    "suite": "mutation",
                    "category": f"reject_tampered_{field}",
                    "test_id": f"tg{tg_id}:tc{tc_id}:{field}",
                    "passed": rejected,
                    "detail": "" if rejected else "tampered input was accepted",
                }
                if include_actual:
                    row["_actual_output"] = actual_output
                rows.append(row)
    return rows


def _run_once(prompt_path, expected_path, backend=None, include_actual=False):
    prompt, expected = _load_documents(prompt_path, expected_path)
    rows = _run_extended_cases(
        prompt,
        expected,
        backend=backend,
        include_actual=include_actual,
    )
    official = [row for row in rows if row["suite"] == "acvp"]
    mutations = [row for row in rows if row["suite"] == "mutation"]
    return {
        "rows": rows,
        "official_total": len(official),
        "official_passed": sum(row["passed"] for row in official),
        "mutation_total": len(mutations),
        "mutation_rejections": sum(row["passed"] for row in mutations),
        "category_counts": Counter(row["category"] for row in rows),
        "failures": [row for row in rows if not row["passed"]],
    }


def _output_fingerprint(value):
    if value is None:
        return ""
    if isinstance(value, tuple):
        payload = b"".join(
            len(part).to_bytes(8, "big") + part
            for part in value
        )
    else:
        payload = value
    return hashlib.sha256(payload).hexdigest()


def _run_backend(backend, prompt_path, expected_path):
    run_summaries = []
    all_rows = []
    outputs_by_repetition = {}
    for repetition in range(1, REPETITIONS + 1):
        started = time.perf_counter()
        result = None
        signature = None
        for _ in range(TIMING_ITERATIONS):
            measured = _run_once(
                prompt_path,
                expected_path,
                backend=backend,
                include_actual=True,
            )
            current_signature = [
                (
                    row["suite"],
                    row["category"],
                    row["test_id"],
                    row["passed"],
                    _output_fingerprint(row["_actual_output"]),
                )
                for row in measured["rows"]
            ]
            if signature is None:
                result = measured
                signature = current_signature
            elif current_signature != signature:
                raise RuntimeError("Test outcomes changed during timed repetitions")
        elapsed = time.perf_counter() - started
        total = result["official_total"] + result["mutation_total"]
        passed = result["official_passed"] + result["mutation_rejections"]
        timed_total = total * TIMING_ITERATIONS
        run_summaries.append({
            "repetition": repetition,
            "official_vectors": result["official_total"],
            "official_passed": result["official_passed"],
            "mutation_tests": result["mutation_total"],
            "mutations_rejected": result["mutation_rejections"],
            "tests_total": total,
            "tests_passed": passed,
            "tests_failed": total - passed,
            "pass_rate": passed / total if total else 0.0,
            "timing_iterations": TIMING_ITERATIONS,
            "timed_test_evaluations": timed_total,
            "elapsed_seconds": elapsed,
            "tests_per_second": timed_total / elapsed if elapsed else 0.0,
            "failures": result["failures"],
        })
        all_rows.extend(
            {"repetition": repetition, **row}
            for row in result["rows"]
        )
        outputs_by_repetition[repetition] = {
            (row["suite"], row["test_id"]): row
            for row in result["rows"]
        }

    return {
        "backend": backend,
        "runs": run_summaries,
        "raw_rows": all_rows,
        "outputs_by_repetition": outputs_by_repetition,
    }


def _compare_backends(backend_results):
    reference = backend_results[0]
    differences = []
    for candidate in backend_results[1:]:
        for repetition in range(1, REPETITIONS + 1):
            reference_rows = reference["outputs_by_repetition"][repetition]
            candidate_rows = candidate["outputs_by_repetition"][repetition]
            if reference_rows.keys() != candidate_rows.keys():
                raise RuntimeError(
                    "Backends produced different ACVP/mutation test IDs"
                )
            for case_key, reference_row in reference_rows.items():
                candidate_row = candidate_rows[case_key]
                outcome_differs = reference_row["passed"] != candidate_row["passed"]
                output_differs = (
                    reference_row["_actual_output"]
                    != candidate_row["_actual_output"]
                )
                if not outcome_differs and not output_differs:
                    continue
                if outcome_differs and output_differs:
                    difference_type = "outcome_and_output"
                elif outcome_differs:
                    difference_type = "outcome"
                else:
                    difference_type = "output"
                differences.append({
                    "repetition": repetition,
                    "suite": case_key[0],
                    "test_id": case_key[1],
                    "reference_implementation": reference["backend"].name,
                    "candidate_implementation": candidate["backend"].name,
                    "difference_type": difference_type,
                    "reference_passed": reference_row["passed"],
                    "candidate_passed": candidate_row["passed"],
                    "reference_output_sha256": _output_fingerprint(
                        reference_row["_actual_output"]
                    ),
                    "candidate_output_sha256": _output_fingerprint(
                        candidate_row["_actual_output"]
                    ),
                })
    return differences


def _backend_metrics(result):
    runs = result["runs"]
    rates = [run["tests_per_second"] for run in runs]
    elapsed = [run["elapsed_seconds"] for run in runs]
    return {
        "name": result["backend"].name,
        "version": result["backend"].version,
        "implementation": result["backend"].implementation,
        "official_vectors_per_run": runs[0]["official_vectors"],
        "official_vectors_passed_per_run": [
            run["official_passed"] for run in runs
        ],
        "official_pass_rate_mean": statistics.mean(
            run["official_passed"] / run["official_vectors"]
            for run in runs
        ),
        "mutation_cases_per_run": runs[0]["mutation_tests"],
        "mutations_rejected_per_run": [
            run["mutations_rejected"] for run in runs
        ],
        "mutation_rejection_rate_mean": statistics.mean(
            run["mutations_rejected"] / run["mutation_tests"]
            for run in runs
        ),
        "tests_total_per_run": runs[0]["tests_total"],
        "tests_passed_per_run": [run["tests_passed"] for run in runs],
        "tests_failed_per_run": [run["tests_failed"] for run in runs],
        "tests_per_second_mean": statistics.mean(rates),
        "tests_per_second_stdev": statistics.pstdev(rates),
        "elapsed_seconds_mean": statistics.mean(elapsed),
        "elapsed_seconds_stdev": statistics.pstdev(elapsed),
        "runs": runs,
    }


def _legacy_report(result, started_at):
    runs = result["runs"]
    rows = result["raw_rows"]
    category_totals = Counter(row["category"] for row in rows)
    category_passed = Counter(
        row["category"] for row in rows if row["passed"]
    )
    categories = {
        name: {
            "runs_total": total,
            "runs_passed": category_passed[name],
            "pass_rate": category_passed[name] / total if total else 0.0,
        }
        for name, total in sorted(category_totals.items())
    }
    rates = [run["tests_per_second"] for run in runs]
    elapsed = [run["elapsed_seconds"] for run in runs]
    backend = result["backend"]
    return {
        "scope": "AES-GCM implementation conformance and negative testing",
        "library": "Python cryptography",
        "source": "NIST ACVP AES-GCM vectors",
        "repetitions": REPETITIONS,
        "timing_iterations_per_repetition": TIMING_ITERATIONS,
        "started_at_utc": started_at,
        "runs": runs,
        "categories": categories,
        "summary": {
            "official_vectors_per_run": runs[0]["official_vectors"],
            "official_pass_rate_mean": statistics.mean(
                run["official_passed"] / run["official_vectors"]
                for run in runs
            ),
            "mutation_cases_per_run": runs[0]["mutation_tests"],
            "mutation_rejection_rate_mean": statistics.mean(
                run["mutations_rejected"] / run["mutation_tests"]
                for run in runs
            ),
            "extended_pass_rate_mean": statistics.mean(
                run["pass_rate"] for run in runs
            ),
            "tests_per_second_mean": statistics.mean(rates),
            "tests_per_second_stdev": statistics.pstdev(rates),
            "elapsed_seconds_mean": statistics.mean(elapsed),
            "elapsed_seconds_stdev": statistics.pstdev(elapsed),
        },
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "processor": platform.processor(),
            "cpu_count": os.cpu_count(),
            "cryptography": backend.version,
            "openssl": backend.implementation,
        },
    }


def _comparison_rows(backend_results):
    rows = []
    for result in backend_results:
        backend = result["backend"]
        for raw_row in result["raw_rows"]:
            rows.append({
                "implementation": backend.name,
                "version": backend.version,
                "repetition": raw_row["repetition"],
                "suite": raw_row["suite"],
                "category": raw_row["category"],
                "test_id": raw_row["test_id"],
                "passed": raw_row["passed"],
                "detail": raw_row["detail"],
                "output_sha256": _output_fingerprint(
                    raw_row["_actual_output"]
                ),
            })
    return rows


def main(prompt_path=RAW / "prompt.json", expected_path=EXPECTED_PATH, output=OUTPUT):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    prompt_path, expected_path = Path(prompt_path), Path(expected_path)

    started_at = datetime.now(timezone.utc).isoformat()
    backend_results = [
        _run_backend(backend, prompt_path, expected_path)
        for backend in get_backends()
    ]
    differences = _compare_backends(backend_results)
    reference_result = next(
        result
        for result in backend_results
        if result["backend"].name == LEGACY_IMPLEMENTATION
    )
    legacy_report = _legacy_report(reference_result, started_at)
    comparison_report = {
        "scope": "AES-GCM implementation comparison against NIST ACVP vectors and controlled mutations",
        "source": "NIST ACVP AES-GCM vectors",
        "seed": None,
        "seed_note": "Not applicable: vector and mutation generation is deterministic.",
        "repetitions": REPETITIONS,
        "timing_iterations_per_repetition": TIMING_ITERATIONS,
        "started_at_utc": started_at,
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "processor": platform.processor(),
            "cpu_count": os.cpu_count(),
        },
        "implementations": [
            _backend_metrics(result) for result in backend_results
        ],
        "comparison": {
            "difference_count": len(differences),
            "differences_file": "results/implementation/backend_differences.csv",
        },
    }

    with open(output / "raw_runs.csv", "w", newline="", encoding="utf-8") as stream:
        fields = [
            "repetition", "suite", "category", "test_id", "passed", "detail"
        ]
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows({
            key: row[key] for key in fields
        } for row in reference_result["raw_rows"])
    (output / "summary.json").write_text(
        json.dumps(legacy_report, indent=2), encoding="utf-8"
    )

    comparison_rows = _comparison_rows(backend_results)
    comparison_fields = [
        "implementation", "version", "repetition", "suite", "category",
        "test_id", "passed", "detail", "output_sha256",
    ]
    with open(
        output / "comparison_raw_runs.csv",
        "w",
        newline="",
        encoding="utf-8",
    ) as stream:
        writer = csv.DictWriter(stream, fieldnames=comparison_fields)
        writer.writeheader()
        writer.writerows(comparison_rows)

    difference_fields = [
        "repetition", "suite", "test_id", "reference_implementation",
        "candidate_implementation", "difference_type", "reference_passed",
        "candidate_passed", "reference_output_sha256",
        "candidate_output_sha256",
    ]
    with open(
        output / "backend_differences.csv",
        "w",
        newline="",
        encoding="utf-8",
    ) as stream:
        writer = csv.DictWriter(stream, fieldnames=difference_fields)
        writer.writeheader()
        writer.writerows(differences)
    (output / "comparison_summary.json").write_text(
        json.dumps(comparison_report, indent=2), encoding="utf-8"
    )
    print(json.dumps(comparison_report, indent=2))

    if differences or any(
        run["tests_failed"]
        for result in backend_results
        for run in result["runs"]
    ):
        raise SystemExit(1)


if __name__ == "__main__":
    main(*sys.argv[1:])
