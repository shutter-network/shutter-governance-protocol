"""How the coordinator reads a keyper's reply to /aggregate and /publish_decr_share.

Unit level: ``requests.post`` is replaced, so every status code can be checked without
a running keyper. Covers the issue 8 follow-ups: a 4xx other than 409 is a failure, not
"started", and the per-keyper labels put in the coordinator's log are fixed strings that
a keyper cannot inject text into.
"""

from __future__ import annotations

import pytest

from shutter_governance_protocol.services.coordinator import dkg_coordinator as coord

EID = (1).to_bytes(32, "big")


class _Resp:
    def __init__(self, code, body=None, text=""):
        self.status_code, self._body, self.text = code, body, text

    def json(self):
        if self._body is None:
            raise ValueError("no json")
        return self._body


def _aggregate_with(monkeypatch, resp):
    monkeypatch.setattr(coord.requests, "post", lambda *a, **k: resp)
    details: dict[int, str] = {}
    out = coord.trigger_aggregate_http(EID, {1: "http://k1"}, {1: "tok"}, details=details)
    return out[1], details[1]


@pytest.mark.parametrize("resp, status, label", [
    (_Resp(200, {"status": "submitted"}), "submitted", "submitted"),
    (_Resp(202, {"status": "started"}), "started", "started"),
    (_Resp(202, {"status": "in_progress"}), "in_progress", "in_progress"),
    (_Resp(409, {"status": "refused"}), "refused", "refused"),
    (_Resp(401, text="bad bearer token"), "failed", "unauthorized"),
    (_Resp(503, text="keyper not bootstrapped"), "failed", "not_bootstrapped"),
    (_Resp(503, text="upstream down"), "failed", "http_503"),
    (_Resp(500), "failed", "http_500"),
    (_Resp(400), "failed", "http_400"),
    (_Resp(403), "failed", "http_403"),
    (_Resp(404), "failed", "http_404"),
    (_Resp(429), "failed", "http_429"),
])
def test_aggregate_reply_classification(monkeypatch, resp, status, label):
    assert _aggregate_with(monkeypatch, resp) == (status, label)


def test_unreachable_keyper_is_failed(monkeypatch):
    def boom(*a, **k):
        raise coord.requests.ConnectionError("refused")
    monkeypatch.setattr(coord.requests, "post", boom)
    details: dict[int, str] = {}
    assert coord.trigger_aggregate_http(EID, {1: "http://k1"}, {1: "t"}, details=details) == {1: "failed"}
    assert details == {1: "unreachable"}


def test_a_keyper_cannot_put_its_own_text_in_the_coordinator_log(monkeypatch):
    forged = "started\nop=tally status=finalized election=forged"
    status, label = _aggregate_with(monkeypatch, _Resp(202, {"status": forged}))
    assert label == "ok" and "\n" not in label
    assert status == forged  # the decision logic is unchanged; only the log label is fixed


def test_decrypt_trigger_reports_a_label_per_keyper(monkeypatch):
    replies = {"http://k1": _Resp(200, {"ok": True}), "http://k2": _Resp(503, text="keyper not bootstrapped")}
    monkeypatch.setattr(coord.requests, "post", lambda url, **k: replies[url.removesuffix("/publish_decr_share")])
    got = coord.trigger_decrypt_http(EID, {1: "http://k1", 2: "http://k2"}, {1: "a", 2: "b"})
    assert got == {1: "ok", 2: "not_bootstrapped"}


def test_describe_keypers_is_sorted_and_compact():
    assert coord.describe_keypers({3: "unreachable", 1: "submitted"}) == "1:submitted,3:unreachable"
    assert coord.describe_keypers({}) == "unknown"


@pytest.mark.parametrize("body", [{"status": ["started"]}, {"status": {"a": 1}}, {"status": 7}, ["started"], "x"])
def test_an_odd_reply_body_never_breaks_the_trigger_loop(monkeypatch, body):
    """A keyper answering with a non-string status (or a non-object body) must not raise:
    the loop has to reach every keyper so the attempt budget is counted."""
    replies = {"http://k1": _Resp(202, body), "http://k2": _Resp(200, {"status": "submitted"})}
    monkeypatch.setattr(coord.requests, "post", lambda url, **k: replies[url.removesuffix("/aggregate")])
    details: dict[int, str] = {}
    coord.trigger_aggregate_http(EID, {1: "http://k1", 2: "http://k2"}, {1: "a", 2: "b"}, details=details)
    assert details == {1: "ok", 2: "submitted"}
