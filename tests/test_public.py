"""Public contract tests for the NAS security handler."""

from __future__ import annotations

import pytest

from nassecurity import (
    NasError,
    PolicyError,
    compute_mac,
    encode_summary,
    new_state,
    parse_message,
    parse_policy,
    process,
    run_messages,
)

KEY_TEXT = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
POLICY = parse_policy(
    "key " + KEY_TEXT + "\nsupport nea1 nea2 nia1 nia2\nwindow 4\n"
)
OFFERED = "nea1+nea2+nia1+nia2"
KEY = POLICY.key


def message(count, mac, nea="nea2", nia="nia2", payload="0102", offered=OFFERED):
    return "smc %d %s %s %s %s %s" % (count, mac, nea, nia, offered, payload)


def empty(count):
    return message(count, compute_mac(count, b"", KEY), payload="-")


def data(count, payload="0102"):
    return message(count, compute_mac(count, bytes.fromhex(payload), KEY), payload=payload)


def test_command_fields_and_canonical_encoding() -> None:
    parsed = parse_message(message(1, "A8811652"))
    assert (parsed.count, parsed.mac, parsed.chosen_nea, parsed.chosen_nia) == (
        1,
        "A8811652",
        "nea2",
        "nia2",
    )
    assert parsed.offered == ("nea1", "nea2", "nia1", "nia2")
    assert parsed.payload == b"\x01\x02"
    for bad in (
        message(1, "A8811652").replace("smc 1 ", "smc 01 "),
        "smc 1 a8811652 nea2 nia2 " + OFFERED + " 0102",
        message(1, "A8811652", offered="nea2+nea1+nia2+nia1"),
        message(1, "A8811652", payload="010"),
        "sib 1 A8811652 nea2 nia2 " + OFFERED + " 0102",
        "smc 1 A8811652 nea2 nia2 " + OFFERED,
    ):
        with pytest.raises(NasError):
            parse_message(bad)
    with pytest.raises(PolicyError):
        parse_policy("key " + KEY_TEXT.upper() + "\nsupport nea1")


def test_integrity_binds_the_count_and_empty_payloads() -> None:
    state = new_state()
    good = process(state, parse_message(message(1, "A8811652")), POLICY)
    assert good.action == "accept"
    swapped = process(state, parse_message("smc 2 A8811652 nea2 nia2 " + OFFERED + " 0102"), POLICY)
    assert swapped.action == "reject"
    empty_wrong = process(state, parse_message(message(2, "00000000", payload="-")), POLICY)
    assert empty_wrong.action == "reject"
    empty_good = process(state, parse_message(empty(3)), POLICY)
    assert empty_good.action == "accept"


def test_algorithm_downgrade_and_offered_set() -> None:
    state = new_state()
    downgrade_nea = process(state, parse_message(data(3, "0102").replace("nea2", "nea1", 1)), POLICY)
    not_offered = process(
        state, parse_message(data(4, "0102").replace("nea2", "nea3", 1)), POLICY
    )
    downgrade_nia = process(
        state, parse_message(data(5, "0102").replace(" nia2 ", " nia1 ", 1)), POLICY
    )
    accepted = process(state, parse_message(data(6, "0102")), POLICY)
    assert [event.action for event in (downgrade_nea, not_offered, downgrade_nia, accepted)] == [
        "reject",
        "reject",
        "reject",
        "accept",
    ]


def test_count_replay_window_and_duplicates() -> None:
    state = new_state()
    first = process(state, parse_message(data(10)), POLICY)
    duplicate = process(state, parse_message(data(10)), POLICY)
    behind = process(state, parse_message(data(9)), POLICY)
    ahead = process(state, parse_message(data(11)), POLICY)
    behind_three = process(state, parse_message(data(8)), POLICY)
    outside = process(state, parse_message(data(7)), POLICY)
    assert [event.action for event in (first, duplicate, behind, ahead, behind_three, outside)] == [
        "accept",
        "reject",
        "accept",
        "accept",
        "accept",
        "reject",
    ]


def test_rejections_do_not_move_the_count_state() -> None:
    lines = [
        message(2, compute_mac(2, bytes.fromhex("0102"), KEY)).replace("nea2", "nea1", 1),
        data(3),
        data(4),
    ]
    report = run_messages(lines, POLICY)
    assert [event.action for event in report.events] == ["reject", "accept", "accept"]
    assert (report.last, report.seen) == (4, 2)
    assert encode_summary(report) == "accepted=2 rejected=1 last=4 seen=2"