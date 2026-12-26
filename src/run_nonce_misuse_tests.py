import csv
import hashlib
import json
import random
import statistics
import sys
import time
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from detectors import ExactPair, NonceOnly, NormPair
from metrics import scores
from nonce_guard import GuardedAESGCM, key_id

SEEDS = (42, 1337, 2026)
KEYS_PER_RUN = 3
UNIQUE_NONCES_PER_KEY = 250
CONTROLLED_REUSES = 30
CONTROLLED_CROSS_KEY_CASES = 30
OUTPUT = Path("results/nonce_misuse")


def _build_operations(seed):
    rng = random.Random(seed)
    keys = [
        hashlib.sha256(f"controlled-key:{seed}:{index}".encode()).digest()[:16]
        for index in range(KEYS_PER_RUN)
    ]
    base = []
    for key_index, key in enumerate(keys):
        for nonce_index in range(UNIQUE_NONCES_PER_KEY):
            nonce = key_index.to_bytes(4, "big") + nonce_index.to_bytes(8, "big")
            plaintext = hashlib.sha256(
                f"controlled-plaintext:{seed}:{key_index}:{nonce_index}".encode()
            ).digest()
            base.append({
                "key": key,
                "key_index": key_index,
                "nonce": nonce,
                "plaintext": plaintext,
                "scenario": "clean_unique",
            })
    rng.shuffle(base)

    cross_key = []
    selected = rng.sample(base, CONTROLLED_CROSS_KEY_CASES)
    for operation in selected:
        target_index = (operation["key_index"] + 1) % KEYS_PER_RUN
        cross_key.append({
            "key": keys[target_index],
            "key_index": target_index,
            "nonce": operation["nonce"],
            "plaintext": operation["plaintext"],
            "scenario": "same_nonce_different_key",
        })

    reuse = []
    selected = rng.sample(base, CONTROLLED_REUSES)
    for operation in selected:
        reuse.append({
            "key": operation["key"],
            "key_index": operation["key_index"],
            "nonce": operation["nonce"],
            "plaintext": operation["plaintext"],
            "scenario": "same_key_same_nonce",
        })

    return base + cross_key + reuse


def _evaluate(seed, detector_factory):
    guard = GuardedAESGCM(detector_factory())
    operations = _build_operations(seed)
    seen = set()
    events = []
    started = time.perf_counter()

    for event_id, operation in enumerate(operations):
        kid = key_id(operation["key"])
        signature = kid, operation["nonce"]
        label = int(signature in seen)
        seen.add(signature)

        outcome = guard.encrypt(
            operation["key"],
            operation["nonce"],
            operation["plaintext"],
            b"controlled-test-aad",
        )
        events.append({
            "seed": seed,
            "event_id": event_id,
            "key_id": kid,
            "nonce": operation["nonce"].hex(),
            "alg": "AES-GCM",
            "op": "encrypt",
            "scenario": operation["scenario"],
            "label": label,
            "predicted_reuse": int(outcome["alert"]),
            "alert": int(outcome["alert"]),
            "blocked": int(outcome["blocked"]),
            "cipher_called": int(outcome["cipher_called"]),
        })

    elapsed = time.perf_counter() - started
    metrics = scores(
        [event["label"] for event in events],
        [event["predicted_reuse"] for event in events],
    )
    metrics["accuracy"] = (
        (metrics["tp"] + metrics["tn"]) / len(events) if events else 0.0
    )
    metrics["n_events"] = len(events)
    metrics["n_reuse"] = sum(event["label"] for event in events)
    metrics["blocked_reuse"] = sum(
        event["blocked"] and event["label"] for event in events
    )
    metrics["blocked_clean"] = sum(
        event["blocked"] and not event["label"] for event in events
    )
    metrics["cipher_calls"] = sum(event["cipher_called"] for event in events)
    metrics["elapsed_seconds"] = elapsed
    metrics["events_per_s"] = len(events) / elapsed if elapsed else 0.0
    return metrics, events


def main(output=OUTPUT):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    detector_factories = (
        ("B0_nonce_only", NonceOnly),
        ("B1_exact_pair", ExactPair),
        ("V1_norm_pair", NormPair),
    )
    raw_rows, summaries = [], []

    for detector_name, detector_factory in detector_factories:
        for seed in SEEDS:
            metrics, events = _evaluate(seed, detector_factory)
            raw_rows.extend({
                "detector": detector_name,
                **event,
            } for event in events)
            summaries.append({
                "detector": detector_name,
                "seed": seed,
                **metrics,
            })

    raw_path = output / "raw_events.csv"
    with open(raw_path, "w", newline="", encoding="utf-8") as stream:
        fields = [
            "detector", "seed", "event_id", "key_id", "nonce", "alg", "op",
            "scenario", "label", "predicted_reuse", "alert", "blocked",
            "cipher_called",
        ]
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(raw_rows)

    summary_path = output / "summary.csv"
    summary_fields = list(summaries[0])
    with open(summary_path, "w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=summary_fields)
        writer.writeheader()
        writer.writerows(summaries)

    aggregate = []
    for detector_name, _ in detector_factories:
        rows = [row for row in summaries if row["detector"] == detector_name]
        metric_names = (
            "accuracy", "precision", "recall", "false_alarm", "events_per_s"
        )
        aggregate.append({
            "detector": detector_name,
            "seeds": list(SEEDS),
            "mean": {
                name: statistics.mean(row[name] for row in rows)
                for name in metric_names
            },
            "population_stdev": {
                name: statistics.pstdev(row[name] for row in rows)
                for name in metric_names
            },
            "mean_blocked_reuse": statistics.mean(
                row["blocked_reuse"] for row in rows
            ),
            "mean_blocked_clean": statistics.mean(
                row["blocked_clean"] for row in rows
            ),
            "mean_cipher_calls": statistics.mean(
                row["cipher_calls"] for row in rows
            ),
        })

    report = {
        "scope": "Controlled AES-GCM nonce-reuse monitoring and blocking",
        "seeds": list(SEEDS),
        "operations_per_seed": (
            KEYS_PER_RUN * UNIQUE_NONCES_PER_KEY
            + CONTROLLED_REUSES
            + CONTROLLED_CROSS_KEY_CASES
        ),
        "key_count": KEYS_PER_RUN,
        "clean_nonce_events_per_seed": KEYS_PER_RUN * UNIQUE_NONCES_PER_KEY,
        "reuse_events_per_seed": CONTROLLED_REUSES,
        "same_nonce_different_key_events_per_seed": CONTROLLED_CROSS_KEY_CASES,
        "detectors": aggregate,
        "raw_events_csv": str(raw_path),
        "per_seed_summary_csv": str(summary_path),
    }
    (output / "report.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main(*sys.argv[1:])
