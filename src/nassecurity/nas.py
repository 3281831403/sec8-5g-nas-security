"""5G NAS security mode command validation.

A command is checked in four stages: message parsing, integrity verification,
algorithm selection with downgrade protection, and NAS count replay control.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass, field

ORDER = ("nea0", "nea1", "nea2", "nea3", "nia0", "nia1", "nia2", "nia3")
NEA_NAMES = ("nea0", "nea1", "nea2", "nea3")
NIA_NAMES = ("nia0", "nia1", "nia2", "nia3")
DECIMAL = re.compile(r"(?:0|[1-9][0-9]*)\Z")
MAC = re.compile(r"[0-9A-F]{8}\Z")
PAYLOAD = re.compile(r"[0-9a-f]+\Z")
KEY = re.compile(r"[0-9a-f]{64}\Z")


class NasError(ValueError):
    """Raised when a NAS message cannot be decoded."""


class PolicyError(ValueError):
    """Raised when the security policy document is malformed."""


@dataclass(frozen=True)
class Message:
    count: int
    mac: str
    chosen_nea: str
    chosen_nia: str
    offered: tuple
    payload: bytes


@dataclass(frozen=True)
class Event:
    count: int
    action: str
    reason: str = ""


@dataclass
class State:
    last: object = None
    seen: set = field(default_factory=set)
    accepted: int = 0
    rejected: int = 0


@dataclass(frozen=True)
class Policy:
    key: bytes
    support: tuple
    window: int = 16


@dataclass(frozen=True)
class Report:
    events: tuple
    accepted: int
    rejected: int
    last: object
    seen: int


def parse_message(text):
    """Parse one canonical security mode command."""
    if not isinstance(text, str):
        raise NasError("message must be text")
    parts = text.split()
    if len(parts) != 7:
        raise NasError("a command carries seven fields")
    kind, count_text, mac, nea, nia, offered_text, payload_text = parts
    if kind != "smc":
        raise NasError("only security mode commands are handled")
    if not DECIMAL.match(count_text):
        raise NasError("count must be a canonical decimal")
    count = int(count_text)
    if count > 0xFFFFFFFF:
        raise NasError("count is out of range")
    if not MAC.match(mac):
        raise NasError("mac must be eight uppercase hex digits")
    if nea not in NEA_NAMES:
        raise NasError("unknown NEA algorithm")
    if nia not in NIA_NAMES:
        raise NasError("unknown NIA algorithm")
    offered = tuple(offered_text.split("+"))
    for name in offered:
        if name not in ORDER:
            raise NasError("unknown offered algorithm: %s" % name)
    if len(set(offered)) != len(offered):
        raise NasError("offered algorithms must be unique")
    if tuple(offered) != tuple(sorted(offered, key=ORDER.index)):
        raise NasError("offered algorithms must follow the canonical order")
    if payload_text == "-":
        payload = b""
    else:
        if not PAYLOAD.match(payload_text):
            raise NasError("payload must be lowercase hex")
        if len(payload_text) % 2:
            raise NasError("payload must hold whole bytes")
        payload = bytes.fromhex(payload_text)
        if len(payload) > 32:
            raise NasError("payload is too long")
    return Message(
        count=count, mac=mac, chosen_nea=nea, chosen_nia=nia,
        offered=offered, payload=payload,
    )


def parse_policy(text):
    """Parse the security policy document."""
    if not isinstance(text, str):
        raise PolicyError("policy must be text")
    key = None
    support = None
    window = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        keyword, values = parts[0], parts[1:]
        if keyword == "key":
            if key is not None:
                raise PolicyError("duplicate key line")
            if len(values) != 1 or not KEY.match(values[0]):
                raise PolicyError("key must be sixty four lowercase hex digits")
            key = bytes.fromhex(values[0])
            continue
        if keyword == "support":
            if support is not None:
                raise PolicyError("duplicate support line")
            if not values:
                raise PolicyError("support needs at least one algorithm")
            for value in values:
                if value not in ORDER:
                    raise PolicyError("unknown algorithm: %s" % value)
            if len(set(values)) != len(values):
                raise PolicyError("algorithms must be unique")
            if tuple(values) != tuple(sorted(values, key=ORDER.index)):
                raise PolicyError("algorithms must follow the canonical order")
            support = tuple(values)
            continue
        if keyword != "window":
            raise PolicyError("unknown policy keyword: %s" % keyword)
        if len(values) != 1:
            raise PolicyError("window takes one value")
        if window is not None:
            raise PolicyError("duplicate window line")
        if not DECIMAL.match(values[0]):
            raise PolicyError("window must be a canonical decimal")
        window = int(values[0])
        if not 1 <= window <= 256:
            raise PolicyError("window is out of range")
    if key is None or support is None:
        raise PolicyError("policy needs a key and a support line")
    return Policy(key=key, support=support, window=16 if window is None else window)


def new_state():
    """Return a fresh NAS security state."""
    return State()


def compute_mac(count, payload, key):
    """Return the truncated integrity code of one command."""
    data = count.to_bytes(4, "big") + payload
    return hmac.new(key, data, hashlib.sha256).hexdigest()[:8].upper()


def _classify(state, count, window):
    if state.last is None:
        return "fresh"
    if count > state.last:
        return "fresh"
    if count in state.seen:
        return "replay"
    if state.last - count >= window:
        return "outside"
    return "fresh"


def _select(message, policy):
    if message.chosen_nea not in message.offered:
        return "chosen NEA was not offered"
    if message.chosen_nia not in message.offered:
        return "chosen NIA was not offered"
    common = set(message.offered) & set(policy.support)
    neas = [name for name in NEA_NAMES if name in common]
    nias = [name for name in NIA_NAMES if name in common]
    if not neas or not nias:
        return "no supported algorithm was offered"
    strongest_nea = neas[-1]
    strongest_nia = nias[-1]
    if message.chosen_nea != strongest_nea:
        return "NEA downgrade: %s is weaker than %s" % (
            message.chosen_nea,
            strongest_nea,
        )
    if message.chosen_nia != strongest_nia:
        return "NIA downgrade: %s is weaker than %s" % (
            message.chosen_nia,
            strongest_nia,
        )
    return None


def _reject(state, message, reason):
    state.rejected += 1
    return Event(count=message.count, action="reject", reason=reason)


def _accept(state, message, reason=""):
    state.accepted += 1
    return Event(count=message.count, action="accept", reason=reason)


def process(state, message, policy):
    """Run one command through integrity, selection and replay control."""
    if not isinstance(state, State):
        raise NasError("process needs a security state")
    if not isinstance(policy, Policy):
        raise NasError("process needs a policy")
    expected = compute_mac(message.count, message.payload, policy.key)
    if not hmac.compare_digest(expected, message.mac):
        return _reject(state, message, "integrity check failed")
    problem = _select(message, policy)
    if problem is not None:
        return _reject(state, message, problem)
    verdict = _classify(state, message.count, policy.window)
    if verdict == "replay":
        return _reject(state, message, "count was already used")
    if verdict == "outside":
        return _reject(state, message, "count is outside the replay window")
    if state.last is None or message.count > state.last:
        state.last = message.count
    state.seen.add(message.count)
    state.seen = {
        value
        for value in state.seen
        if state.last - value < policy.window
    }
    return _accept(state, message, "command accepted")


def run_messages(lines, policy):
    """Parse and process a whole command stream."""
    policy_doc = policy if isinstance(policy, Policy) else parse_policy(policy)
    state = new_state()
    events = []
    for line in lines:
        events.append(process(state, parse_message(line), policy_doc))
    return Report(
        events=tuple(events),
        accepted=state.accepted,
        rejected=state.rejected,
        last=state.last,
        seen=len(state.seen),
    )


def encode_summary(report):
    """Render the security state as one stable line."""
    last = 0 if report.last is None else report.last
    return "accepted=%d rejected=%d last=%d seen=%d" % (
        report.accepted, report.rejected, last, report.seen
    )


def format_events(report):
    """Render each security event as one line."""
    return "\n".join(
        "count=%d action=%s reason=%s" % (event.count, event.action, event.reason)
        for event in report.events
    )


__all__ = [
    "Event",
    "Message",
    "NasError",
    "Policy",
    "PolicyError",
    "Report",
    "State",
    "compute_mac",
    "encode_summary",
    "format_events",
    "new_state",
    "parse_message",
    "parse_policy",
    "process",
    "run_messages",
]