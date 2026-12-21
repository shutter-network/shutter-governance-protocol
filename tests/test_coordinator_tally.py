"""Coordinator as the single keyper-facing orchestrator: one ``AutoDKG`` drives an
election end to end — DKG, then (once Tallying) trigger keypers to aggregate → quorum
→ decrypt → recover + publish the result. The coordinator is also the result publisher
(``result_publisher_key == coordinator identity``).

Full admin-plane pipeline against live keyper HTTP servers.
"""

from __future__ import annotations

import threading

import pytest
from werkzeug.serving import make_server

from shutter_governance_protocol.adapters.eligibility_stub import StubEligibilityService
from shutter_governance_protocol.adapters.memory import InMemoryDataLayer
from shutter_governance_protocol.core.authz import Signer
from shutter_governance_protocol.core.config import DuplicatePolicy, ElectionConfig, KeyperIdentity, Mode, Threshold, Variant
from shutter_governance_protocol.crypto import ballot as ballot_crypto, schnorr
from shutter_governance_protocol.crypto.points import g1_to_compressed, g2_from_compressed
from shutter_governance_protocol.envelopes.types import BallotEnvelope, Ciphertext
from shutter_governance_protocol.ports.eligibility import AttestationRequest
from shutter_governance_protocol.services import gateway
from shutter_governance_protocol.services.coordinator import AutoDKG
from shutter_governance_protocol.services.keyper import build_keyper_app

from conftest import ManualClock

N, T = 3, 2  # T is the quorum


class World:
    def __init__(self, tmp_path):
        self.clock = ManualClock(0)
        self.dl = InMemoryDataLayer(clock=self.clock)
        self.coordinator = Signer.generate()  # also the result publisher
        self.admin = Signer.generate()
        self.gateway = Signer.generate()
        self.keyper_signers = [Signer.generate() for _ in range(N)]
        elig_sk, _ = schnorr.keygen()
        self.elig = StubEligibilityService(elig_sk)
        self._servers = []
        self.urls = {}
        self.tmp_path = tmp_path
        for i in range(1, N + 1):
            srv = self._serve(i, 0)
            self._servers.append(srv)
            self.urls[i] = f"http://127.0.0.1:{srv.server_port}"

    def _serve(self, i: int, port: int):
        # Keypers trust only the coordinator to bootstrap them (sole bootstrapper).
        app = build_keyper_app(self.keyper_signers[i - 1], self.dl,
                               self.coordinator.identity,
                               clock=self.clock, state_dir=self.tmp_path / f"k{i}")
        srv = make_server("127.0.0.1", port, app, threaded=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv

    def shutdown(self):
        for s in self._servers:
            s.shutdown()

    def stop(self, i: int) -> None:
        """Take keyper ``i`` offline: its port refuses connections from now on."""
        self._servers[i - 1].shutdown()
        self._servers[i - 1].server_close()

    def restart_without_tokens(self, i: int) -> None:
        """Restart keyper ``i`` on the same URL after its saved tokens were lost. Its key
        share and encryption key stay, so only the coordinator's token is missing."""
        port = self._servers[i - 1].server_port
        self.stop(i)
        (self.tmp_path / f"k{i}" / "bootstrap_tokens.enc").unlink()
        self._servers[i - 1] = self._serve(i, port)

    def register(self, *, voting_start=1000, voting_end=2000) -> bytes:
        cfg = ElectionConfig(
            election_id=(1).to_bytes(32, "big"), num_candidates=3, budget=3, mode=Mode.EXACT, variant=Variant.A,
            weighted=True, duplicate_policy=DuplicatePolicy.LAST_WINS,
            voting_start=voting_start, voting_end=voting_end,
            threshold=Threshold(t=T, n=N),
            keypers=tuple(KeyperIdentity(signing_key=self.keyper_signers[i].identity, url=self.urls[i + 1])
                          for i in range(N)),
            eligibility_key=self.elig.eligibility_key, result_publisher_key=self.coordinator.identity,
            gateway_keys=(self.gateway.identity,), admin_key=self.admin.identity, protocol_version="v1",
        )
        return self.dl.register_election(cfg, self.admin.sign_register(cfg))

    def voter_ballot(self, eid, votes, pseudonym, weight):
        mpk = g2_from_compressed(self.dl.get_finalized_key(eid).pk_election)
        sk, vk = schnorr.keygen()
        vkb = g1_to_compressed(vk)
        att = self.elig.issue_attestation(AttestationRequest(eid, pseudonym, vkb, weight))
        built = ballot_crypto.build_ballot(mpk=mpk, election_id=eid, pseudonym=pseudonym, sk=sk, vk=vk,
                                           attestation=att, votes=votes, num_candidates=3, budget=3)
        return BallotEnvelope(election_id=eid, pseudonym=pseudonym, vk=vkb,
                              ciphertexts=tuple(Ciphertext(c1=a, c2=b) for (a, b) in built.ciphertexts),
                              zk_proof=built.zk_proof, voter_signature=built.voter_signature, attestation=att,
)


@pytest.fixture
def world(tmp_path):
    w = World(tmp_path)
    try:
        yield w
    finally:
        w.shutdown()


def test_coordinator_drives_dkg_then_tally(world):
    w = world
    eid = w.register()
    watcher = AutoDKG(w.dl, w.coordinator, clock=w.clock)
    watcher.scan_once()  # Registered → DKG finalizes (bootstraps + caches tokens)
    assert w.dl.get_finalized_key(eid) is not None

    w.clock.set(1500)  # voting open
    gateway.submit_ballot(w.dl, eid, w.voter_ballot(eid, [3, 0, 0], b"\x01" * 32, 2), clock=w.clock, gateway_signer=w.gateway)
    gateway.submit_ballot(w.dl, eid, w.voter_ballot(eid, [0, 3, 0], b"\x02" * 32, 5), clock=w.clock, gateway_signer=w.gateway)

    w.clock.set(2500)  # Tallying — same watcher now drives aggregate → decrypt → result
    # /aggregate is asynchronous: the first poll triggers it and gets 202 "started", so the
    # tally completes over several polls, exactly as the running coordinator does. A poll
    # that finds keypers still computing must NOT count as a failed attempt — that is what
    # used to stall healthy elections.
    import time as _t

    outcome = None
    for _ in range(300):
        outcome = watcher.scan_once()[eid.hex()]
        if outcome == "tallied":
            break
        assert outcome == "collecting_aggregate", outcome   # never abandoned while working
        _t.sleep(0.05)
    assert outcome == "tallied"
    result = w.dl.get_result(eid)
    assert result is not None and list(result.totals) == [6, 15, 0]


def test_tally_succeeds_after_an_equivocating_dealer_is_excluded(world):
    """End to end: dealer 3 is caught equivocating and dropped from the key. Every member,
    dealer 3 included, still holds a share that verifies, so the tally completes and no
    single keyper can block it."""
    import time as _t
    from unittest import mock

    from test_coordinator import _report_other_commitments

    from shutter_governance_protocol.crypto.points import g2_from_compressed as g2
    from shutter_governance_protocol.crypto.proofs import (
        decode_dleq,
        make_decrypt_transcript,
        verify_decryption_share,
    )

    w = world
    eid = w.register()
    watcher = AutoDKG(w.dl, w.coordinator, clock=w.clock)
    with mock.patch("requests.post", side_effect=_report_other_commitments(w, 2, 3, signed_by_dealer=True)):
        assert watcher.scan_once()[eid.hex()] == "finalized"

    w.clock.set(1500)
    gateway.submit_ballot(w.dl, eid, w.voter_ballot(eid, [3, 0, 0], b"\x01" * 32, 2), clock=w.clock, gateway_signer=w.gateway)
    gateway.submit_ballot(w.dl, eid, w.voter_ballot(eid, [0, 3, 0], b"\x02" * 32, 5), clock=w.clock, gateway_signer=w.gateway)
    w.clock.set(2500)
    outcome = None
    for _ in range(300):
        outcome = watcher.scan_once()[eid.hex()]
        if outcome == "tallied":
            break
        _t.sleep(0.05)
    assert outcome == "tallied" and list(w.dl.get_result(eid).totals) == [6, 15, 0]

    agg, fk = w.dl.get_aggregate(eid), w.dl.get_finalized_key(eid)
    c1, c2 = g2(agg.aggregates[0].c1), g2(agg.aggregates[0].c2)
    valid = set()
    for s in w.dl.list_decryption_shares(eid):
        e, z = decode_dleq(s.entries[0].proof)
        if verify_decryption_share(make_decrypt_transcript(eid, 0), c1, c2, g2(fk.committee_pks[s.keyper_index - 1]),
                                   g2(s.entries[0].sigma), e, z, s.keyper_index):
            valid.add(s.keyper_index)
    assert valid == {s.keyper_index for s in w.dl.list_decryption_shares(eid)} and len(valid) >= 2


def _run_to_tally(w, eid, watcher):
    """Vote two weighted ballots, then poll the coordinator until the tally completes."""
    import time as _t

    w.clock.set(1500)
    gateway.submit_ballot(w.dl, eid, w.voter_ballot(eid, [3, 0, 0], b"\x01" * 32, 2), clock=w.clock, gateway_signer=w.gateway)
    gateway.submit_ballot(w.dl, eid, w.voter_ballot(eid, [0, 3, 0], b"\x02" * 32, 5), clock=w.clock, gateway_signer=w.gateway)
    w.clock.set(2500)
    for _ in range(300):
        if watcher.scan_once()[eid.hex()] == "tallied":
            return list(w.dl.get_result(eid).totals)
        _t.sleep(0.05)
    return None


def _shares_that_verify(w, eid) -> set[int]:
    from shutter_governance_protocol.crypto.points import g2_from_compressed as g2
    from shutter_governance_protocol.crypto.proofs import decode_dleq, make_decrypt_transcript, verify_decryption_share

    agg, fk = w.dl.get_aggregate(eid), w.dl.get_finalized_key(eid)
    c1, c2 = g2(agg.aggregates[0].c1), g2(agg.aggregates[0].c2)
    ok = set()
    for s in w.dl.list_decryption_shares(eid):
        e, z = decode_dleq(s.entries[0].proof)
        if verify_decryption_share(make_decrypt_transcript(eid, 0), c1, c2, g2(fk.committee_pks[s.keyper_index - 1]),
                                   g2(s.entries[0].sigma), e, z, s.keyper_index):
            ok.add(s.keyper_index)
    return ok


def test_real_equivocation_over_http_is_excluded_and_the_tally_completes(world):
    """Dealer 3 really equivocates on the wire: keyper 2 receives a second polynomial's
    commitments and share, both validly signed by dealer 3 and sealed to keyper 2. Without
    the comparison keyper 2's share would not fit the finalized key. Dealer 3 is excluded,
    and every member's decryption share verifies."""
    from unittest import mock

    import requests as rq

    from shutter_governance_protocol.core import write_auth
    from shutter_governance_protocol.crypto.dkg import KeyperDKGState
    from shutter_governance_protocol.crypto.points import g2_to_compressed
    from shutter_governance_protocol.services.keyper import keyper_bootstrap as boot

    w = world
    eid = w.register()
    dealer_key = w.keyper_signers[2].private_key
    comms_b, shares_b = KeyperDKGState().round1(3, 3, 2)  # dealer 3's second polynomial
    vector_b = [g2_to_compressed(c) for c in comms_b]
    real = rq.post

    session = [b""]

    def post(url, *a, **k):
        body = dict(k.get("json") or {})
        if url.endswith("/dkg/round1"):
            session[0] = bytes.fromhex(body.get("session", ""))
        if url == w.urls[2] + "/dkg/receive_commitments" and body.get("dealerIndex") == 3:
            body["commitments"] = [v.hex() for v in vector_b]
            body["signature"] = "0x" + write_auth.sign_digest(
                dealer_key, write_auth.dkg_commitments_digest(eid, 3, vector_b, session[0])).hex()
            k = {**k, "json": body}
        elif url == w.urls[2] + "/dkg/receive_share" and body.get("dealerIndex") == 3:
            st = rq.get(w.urls[2] + "/status", timeout=10).json()
            enc = boot.verify_encryption_pubkey(w.keyper_signers[1].identity, st["encryptionPubkey"],
                                                st["encryptionPubkeySig"])
            body["sealedShare"] = boot.seal_share(shares_b[2], enc)
            body["signature"] = "0x" + write_auth.sign_digest(
                dealer_key, write_auth.dkg_share_digest(eid, 3, 2, shares_b[2])).hex()
            k = {**k, "json": body}
        return real(url, *a, **k)

    watcher = AutoDKG(w.dl, w.coordinator, clock=w.clock)
    with mock.patch("requests.post", side_effect=post):
        assert watcher.scan_once()[eid.hex()] == "finalized"
    assert _run_to_tally(w, eid, watcher) == [6, 15, 0]
    assert _shares_that_verify(w, eid) == {s.keyper_index for s in w.dl.list_decryption_shares(eid)}


def test_tally_completes_after_a_withholding_dealer_is_excluded(world):
    """Dealer 3 withholds keyper 2's share and refuses to reveal it. It is excluded, so the
    tally completes and every member's decryption share verifies, dealer 3's included."""
    from test_coordinator import _both, _intercept, _refuses_public_reveal, _withheld_by

    w = world
    eid = w.register()
    watcher = AutoDKG(w.dl, w.coordinator, clock=w.clock)
    with _intercept(w, _both(_withheld_by(w, 3, {2}), _refuses_public_reveal(w, 3))):
        assert watcher.scan_once()[eid.hex()] == "finalized"
    assert _run_to_tally(w, eid, watcher) == [6, 15, 0]
    assert _shares_that_verify(w, eid) == {s.keyper_index for s in w.dl.list_decryption_shares(eid)}


def test_tally_completes_when_the_coordinator_lost_its_tokens_and_a_keyper_is_down(world):
    """A coordinator with no saved tokens (restarted, state lost) has to bootstrap the
    committee again at tally time. With one of three keypers down, the other two are still
    a quorum. The bootstrap used to require every keyper to answer, so the tally failed on
    every poll, before the attempt counter, and was never even marked stalled."""
    w = world
    eid = w.register()
    assert AutoDKG(w.dl, w.coordinator, clock=w.clock).scan_once()[eid.hex()] == "finalized"
    w.stop(3)
    restarted = AutoDKG(w.dl, w.coordinator, clock=w.clock)  # no token store, nothing cached
    assert _run_to_tally(w, eid, restarted) == [6, 15, 0]


def test_tally_completes_when_a_keyper_needs_its_token_again_while_another_is_down(world, tmp_path):
    """Keyper 1 no longer accepts the coordinator's token (401) while keyper 3 is down.
    Re-installing keyper 1's token needs only keyper 1; it used to fetch every keyper's
    status first and fail on keyper 3, leaving keyper 2 alone, short of a quorum."""
    from shutter_governance_protocol.services.common.token_store import TokenStore

    w = world
    eid = w.register()
    store = TokenStore(tmp_path / "coord-state", 0x1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF)
    watcher = AutoDKG(w.dl, w.coordinator, clock=w.clock, token_store=store)
    assert watcher.scan_once()[eid.hex()] == "finalized"
    w.stop(3)
    # The coordinator now presents a token keyper 1 does not hold, so keyper 1 answers 401.
    store.put(w.urls[1], "re-minted-api", "re-minted-peer")
    for tokens in watcher._tokens_by_committee.values():
        tokens[1] = "re-minted-api"
    assert _run_to_tally(w, eid, watcher) == [6, 15, 0]


def test_dkg_still_needs_every_keyper_to_answer(world):
    """Dealers seal a share to every member, so the DKG bootstrap stays strict: with a
    keyper down it does not start, and the election is retried next poll."""
    w = world
    eid = w.register()
    w.stop(3)
    assert AutoDKG(w.dl, w.coordinator, clock=w.clock).scan_once()[eid.hex()] == "registered_retry"
    assert w.dl.get_finalized_key(eid) is None


def test_tally_completes_when_a_keyper_lost_its_saved_tokens_while_another_is_down(world, tmp_path):
    """Keyper 2 restarts without its saved tokens while keyper 3 is down. It answers 503
    "keyper not bootstrapped", not 401, and only a 401 used to re-install the token, so
    keyper 1 was left alone, short of a quorum, and the tally stalled."""
    from shutter_governance_protocol.services.common.token_store import TokenStore

    w = world
    eid = w.register()
    store = TokenStore(tmp_path / "coord-state", 0x1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF)
    watcher = AutoDKG(w.dl, w.coordinator, clock=w.clock, token_store=store)
    assert watcher.scan_once()[eid.hex()] == "finalized"
    w.stop(3)
    w.restart_without_tokens(2)
    assert _run_to_tally(w, eid, watcher) == [6, 15, 0]


# -- issue 8 follow-ups ----------------------------------------------------------------- #

def _drive_until_terminal(w, eid, watcher, max_polls=60):
    """Vote, then poll until the tally ends either way; return (outcome, polls)."""
    import time as _t

    w.clock.set(1500)
    gateway.submit_ballot(w.dl, eid, w.voter_ballot(eid, [3, 0, 0], b"\x01" * 32, 2), clock=w.clock, gateway_signer=w.gateway)
    gateway.submit_ballot(w.dl, eid, w.voter_ballot(eid, [0, 3, 0], b"\x02" * 32, 5), clock=w.clock, gateway_signer=w.gateway)
    w.clock.set(2500)  # the 6 h tally deadline never passes in these tests
    outcome = None
    for n in range(1, max_polls + 1):
        outcome = watcher.scan_once()[eid.hex()]
        if outcome in ("tallied", "tally_abandoned"):
            return outcome, n
        _t.sleep(0.03)
    return outcome, max_polls


def _abandon_line(caplog) -> str:
    lines = [r.getMessage() for r in caplog.records if "status=abandoned" in r.getMessage()]
    assert lines, "no abandon line logged"
    return lines[0]


def test_a_401_that_survives_the_reinstall_ends_within_the_attempt_budget(world, tmp_path, caplog):
    """Keyper 2 keeps refusing our token (401) and re-installing it fails. That used to be
    read as "started", so the tally waited for the 6 h deadline. It must now end within
    the attempt budget, and the abandon line must say what each keyper answered."""
    from shutter_governance_protocol.services.common.token_store import TokenStore

    w = world
    eid = w.register()
    store = TokenStore(tmp_path / "coord-state", 0x1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF)
    watcher = AutoDKG(w.dl, w.coordinator, clock=w.clock, token_store=store)
    assert watcher.scan_once()[eid.hex()] == "finalized"
    w.stop(3)
    for tokens in watcher._tokens_by_committee.values():
        tokens[2] = "a-token-keyper-2-never-held"
    watcher._rebootstrap_one = lambda *a, **k: None  # the re-install cannot fix it
    caplog.set_level("INFO")
    outcome, polls = _drive_until_terminal(w, eid, watcher)
    assert outcome == "tally_abandoned"
    # The first polls find keyper 1 still computing (not counted), then the budget runs.
    # Before the fix this was still collecting_aggregate after 60 polls.
    assert polls <= watcher.max_tally_attempts + 3
    line = _abandon_line(caplog)
    assert "reason=unreachable" in line and "keypers=1:submitted,2:unauthorized,3:unreachable" in line


def test_abandon_line_names_a_keyper_that_is_not_bootstrapped(world, tmp_path, caplog):
    """A keyper that lost its tokens answers, so it must not be reported only as
    "unreachable" next to a keyper that is really down."""
    from shutter_governance_protocol.services.common.token_store import TokenStore

    w = world
    eid = w.register()
    store = TokenStore(tmp_path / "coord-state", 0x1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF)
    watcher = AutoDKG(w.dl, w.coordinator, clock=w.clock, token_store=store)
    assert watcher.scan_once()[eid.hex()] == "finalized"
    w.stop(3)
    w.restart_without_tokens(2)
    watcher._rebootstrap_one = lambda *a, **k: None
    caplog.set_level("INFO")
    outcome, _ = _drive_until_terminal(w, eid, watcher)
    assert outcome == "tally_abandoned"
    assert "keypers=1:submitted,2:not_bootstrapped,3:unreachable" in _abandon_line(caplog)


def test_keyper_warns_at_start_when_it_holds_shares_but_no_token(world, caplog):
    w = world
    eid = w.register()
    assert AutoDKG(w.dl, w.coordinator, clock=w.clock).scan_once()[eid.hex()] == "finalized"
    caplog.set_level("WARNING")
    w.restart_without_tokens(2)
    warned = [r.getMessage() for r in caplog.records if "status=not_bootstrapped" in r.getMessage()]
    assert len(warned) == 1 and "elections=1" in warned[0]


def test_a_fresh_keyper_does_not_warn(tmp_path, caplog):
    """A new keyper has neither shares nor a token yet: that is normal, not a warning."""
    w = World(tmp_path)
    try:
        caplog.set_level("WARNING")
        w._serve(1, 0).shutdown()
        assert not [r for r in caplog.records if "status=not_bootstrapped" in r.getMessage()]
    finally:
        w.shutdown()
