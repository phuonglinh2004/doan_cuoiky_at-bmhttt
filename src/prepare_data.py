import csv
import hashlib
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

RAW = Path("data/raw/ACVP-Server/gen-val/json-files")
OUT = Path("data/processed")
ALGO_DIR = "ACVP-AES-GCM-1.0"
SOURCE_COMMIT = "975de31eb83d87039ec88934fdc47d8c312b892d"


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_gcm_prompt(path):
    document = json.loads(path.read_text(encoding="utf-8"))
    if document.get("algorithm") != "ACVP-AES-GCM":
        raise ValueError(f"Unexpected ACVP algorithm in {path}")
    groups = document.get("testGroups")
    if not isinstance(groups, list):
        raise ValueError(f"Missing testGroups list in {path}")

    records = []
    for group in groups:
        direction = group.get("direction")
        if direction not in {"encrypt", "decrypt"}:
            raise ValueError(f"Unsupported AES-GCM direction: {direction!r}")
        tg_id = group.get("tgId")
        tests = group.get("tests")
        if not isinstance(tests, list):
            raise ValueError(f"Missing tests list in test group {tg_id}")
        for test in tests:
            key_hex, iv_hex = test.get("key"), test.get("iv")
            if not isinstance(key_hex, str) or not isinstance(iv_hex, str):
                raise ValueError(f"Missing key/iv in test group {tg_id}")
            try:
                key, iv = bytes.fromhex(key_hex), bytes.fromhex(iv_hex)
            except ValueError as error:
                raise ValueError(f"Invalid hex input in test group {tg_id}") from error
            if len(key) not in {16, 24, 32} or not iv:
                raise ValueError(f"Invalid AES-GCM key/IV length in test group {tg_id}")
            records.append({
                "key_hex": key.hex(),
                "iv_hex": iv.hex(),
                "algo": "AES-GCM",
                "direction": direction,
                "tg_id": tg_id,
                "tc_id": test.get("tcId"),
            })
    return records


def main(raw=RAW, out=OUT):
    raw, out = Path(raw), Path(out)
    folder = raw / ALGO_DIR
    prompt_path = folder / "prompt.json"
    expected_path = folder / "expectedResults.json"
    for path in (prompt_path, expected_path):
        if not path.is_file():
            raise FileNotFoundError(f"Required ACVP AES-GCM input not found: {path}")

    records = load_gcm_prompt(prompt_path)
    metadata_path = raw.parents[2] / "acvp_download_metadata.json"
    download_metadata = None
    if metadata_path.is_file():
        download_metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        if download_metadata.get("source_commit") != SOURCE_COMMIT:
            raise ValueError(f"Dataset metadata commit does not match {SOURCE_COMMIT}")
    unique = {}
    for record in records:
        pair = record["key_hex"], record["iv_hex"]
        refs = unique.setdefault(pair, [])
        refs.append(f'{record["direction"]}:tg{record["tg_id"]}:tc{record["tc_id"]}')

    out.mkdir(parents=True, exist_ok=True)
    csv_path = out / "acvp_pairs.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        writer.writerow(["key_hex", "iv_hex", "algo", "source_test_ids"])
        for (key_hex, iv_hex), refs in sorted(unique.items()):
            writer.writerow([key_hex, iv_hex, "AES-GCM", ";".join(sorted(refs))])

    manifest = [
        {
            "path": str(path.relative_to(raw)),
            "sha256": sha256_file(path),
            "bytes": path.stat().st_size,
        }
        for path in (prompt_path, expected_path)
    ]
    stats = {
        "schema_version": 1,
        "source": "NIST ACVP-Server",
        "source_commit": SOURCE_COMMIT,
        "downloaded_at_utc": (
            download_metadata.get("downloaded_at_utc") if download_metadata else None
        ),
        "prepared_at_utc": datetime.now(timezone.utc).isoformat(),
        "algorithm": "AES-GCM",
        "files_read": len(manifest),
        "vector_records_read": len(records),
        "unique_key_iv_pairs": len(unique),
        "duplicate_records_removed": len(records) - len(unique),
        "distinct_keys": len({key for key, _ in unique}),
        "direction_counts": dict(Counter(record["direction"] for record in records)),
        "nonce_hex_length_distribution": dict(Counter(len(iv) for _, iv in unique)),
        "key_hex_length_distribution": dict(Counter(len(key) for key, _ in unique)),
        "test_group_ids": sorted({record["tg_id"] for record in records}),
    }

    (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    (out / "data_stats.json").write_text(json.dumps(stats, indent=2), encoding="utf-8")
    print(json.dumps(stats, indent=2))


if __name__ == "__main__":
    main()
