import pytest

from concurrent.futures import ThreadPoolExecutor

from client.security.replay_protection import (
    ReplayProtection,
    SequenceGenerator,
    MAX_SEQUENCE_NUMBER,
)


def test_first_message_accepted():
    protection = ReplayProtection()

    assert protection.accept(1) is True
    assert protection.highest_sequence == 1


def test_sequential_messages():
    protection = ReplayProtection()

    for sequence in range(1, 101):
        assert protection.accept(sequence) is True

    assert protection.highest_sequence == 100


def test_duplicate_message_rejected():
    protection = ReplayProtection()

    assert protection.accept(1) is True
    assert protection.accept(1) is False


def test_out_of_order_message_accepted():
    protection = ReplayProtection(window_size=8)

    assert protection.accept(1) is True
    assert protection.accept(3) is True
    assert protection.accept(2) is True


def test_out_of_order_duplicate_rejected():
    protection = ReplayProtection(window_size=8)

    protection.accept(5)
    protection.accept(3)

    assert protection.accept(3) is False


def test_old_message_rejected():
    protection = ReplayProtection(window_size=8)

    protection.accept(10)

    assert protection.accept(2) is False


def test_window_boundary():
    protection = ReplayProtection(window_size=8)

    protection.accept(10)

    assert protection.accept(3) is True
    assert protection.accept(2) is False


def test_large_sequence_jump():
    protection = ReplayProtection(window_size=8)

    protection.accept(1)

    assert protection.accept(1000) is True
    assert protection.accept(999) is True
    assert protection.accept(1) is False


def test_can_accept_does_not_modify_state():
    protection = ReplayProtection()

    assert protection.can_accept(100) is True
    assert protection.highest_sequence == 0

    assert protection.accept(1) is True


def test_precheck_does_not_consume_sequence():
    protection = ReplayProtection()

    assert protection.can_accept(1) is True
    assert protection.can_accept(1) is True

    assert protection.accept(1) is True
    assert protection.can_accept(1) is False


def test_independent_sessions():
    session_a = ReplayProtection()
    session_b = ReplayProtection()

    assert session_a.accept(1) is True
    assert session_b.accept(1) is True

    assert session_a.accept(1) is False
    assert session_b.accept(1) is False


@pytest.mark.parametrize(
    "sequence",
    [0, -1, MAX_SEQUENCE_NUMBER + 1],
)
def test_invalid_sequence_value(sequence):
    protection = ReplayProtection()

    with pytest.raises(ValueError):
        protection.accept(sequence)


@pytest.mark.parametrize(
    "sequence",
    ["1", 1.5, True],
)
def test_invalid_sequence_type(sequence):
    protection = ReplayProtection()

    with pytest.raises(TypeError):
        protection.accept(sequence)


@pytest.mark.parametrize(
    "window_size",
    [0, -1, 4097],
)
def test_invalid_window_size(window_size):
    with pytest.raises(ValueError):
        ReplayProtection(window_size)


def test_max_sequence_number():
    protection = ReplayProtection()

    assert protection.accept(
        MAX_SEQUENCE_NUMBER
    ) is True

    assert protection.accept(
        MAX_SEQUENCE_NUMBER
    ) is False


def test_concurrent_duplicate_messages():
    protection = ReplayProtection()

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(
            executor.map(
                protection.accept,
                [1] * 32,
            )
        )

    assert results.count(True) == 1
    assert results.count(False) == 31


def test_sequence_generator():
    generator = SequenceGenerator()

    assert generator.next_sequence() == 1
    assert generator.next_sequence() == 2
    assert generator.next_sequence() == 3


def test_concurrent_sequence_generation():
    generator = SequenceGenerator()

    with ThreadPoolExecutor(max_workers=8) as executor:
        sequences = list(
            executor.map(
                lambda _: generator.next_sequence(),
                range(100),
            )
        )

    assert sorted(sequences) == list(range(1, 101))


def test_sequence_overflow():
    generator = SequenceGenerator()

    # 僅供測試邊界條件
    generator._sequence = MAX_SEQUENCE_NUMBER

    with pytest.raises(OverflowError):
        generator.next_sequence()
