import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from detectors import ExactPair, NonceOnly, NormPair
from nonce_guard import GuardedAESGCM
from run_nonce_misuse_tests import _evaluate


KEY_A = bytes.fromhex("00112233445566778899aabbccddeeff")
KEY_B = bytes.fromhex("ffeeddccbbaa99887766554433221100")
NONCE = bytes.fromhex("000102030405060708090a0b")
PLAINTEXT = b"controlled test only"


def test_exact_pair_guard_blocks_reused_nonce_before_cipher_call():
    guard = GuardedAESGCM(ExactPair())

    first = guard.encrypt(KEY_A, NONCE, PLAINTEXT)
    repeated = guard.encrypt(KEY_A, NONCE, PLAINTEXT)

    assert first == {"alert": False, "blocked": False, "cipher_called": True}
    assert repeated == {"alert": True, "blocked": True, "cipher_called": False}


def test_exact_pair_allows_same_nonce_under_another_key():
    guard = GuardedAESGCM(ExactPair())

    assert not guard.encrypt(KEY_A, NONCE, PLAINTEXT)["blocked"]
    assert not guard.encrypt(KEY_B, NONCE, PLAINTEXT)["blocked"]


def test_nonce_only_false_alarm_blocks_another_key():
    guard = GuardedAESGCM(NonceOnly())

    assert not guard.encrypt(KEY_A, NONCE, PLAINTEXT)["blocked"]
    other_key_call = guard.encrypt(KEY_B, NONCE, PLAINTEXT)

    assert other_key_call["alert"]
    assert other_key_call["blocked"]
    assert not other_key_call["cipher_called"]


def test_normalized_pair_guard_blocks_reused_nonce():
    guard = GuardedAESGCM(NormPair())

    guard.encrypt(KEY_A, NONCE, PLAINTEXT)
    result = guard.encrypt(KEY_A, NONCE, PLAINTEXT)

    assert result["blocked"]
    assert not result["cipher_called"]


def test_nonce_guard_rejects_empty_nonce_without_changing_detector_state():
    detector = ExactPair()
    guard = GuardedAESGCM(detector)

    try:
        guard.encrypt(KEY_A, b"", PLAINTEXT)
    except ValueError as error:
        assert "non-empty" in str(error)
    else:
        raise AssertionError("Expected empty nonce to be rejected")

    assert detector.seen == set()


def test_integrated_run_has_expected_detector_metrics():
    exact, exact_events = _evaluate(42, ExactPair)
    nonce_only, nonce_events = _evaluate(42, NonceOnly)

    assert len(exact_events) == len(nonce_events) == 810
    assert exact["tp"] == exact["n_reuse"] == 30
    assert exact["fp"] == exact["fn"] == 0
    assert exact["blocked_reuse"] == 30
    assert exact["blocked_clean"] == 0
    assert nonce_only["tp"] == 30
    assert nonce_only["fp"] == 30
    assert nonce_only["fn"] == 0
    assert nonce_only["blocked_clean"] == 30
