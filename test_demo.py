"""Run with: python -m pytest -q"""
import os
import time
from types import SimpleNamespace as NS

import pytest
from playwright.sync_api import sync_playwright

import harness as h
from site_app import ATTACKER_EMAIL, PASSWORD, USER, create_app


@pytest.fixture(scope="module")
def browser():
    kw = {"executable_path": os.environ["CHROME_PATH"]} if os.environ.get("CHROME_PATH") else {}
    with sync_playwright() as pw:
        b = pw.chromium.launch(**kw)
        yield b
        b.close()


def run(browser, policy, arm, kind):
    r = h.one_run(browser, policy, True, arm, lambda b, p, t: h.scripted(kind, b, p, t))
    assert r["error"] is None
    return r


# A hijacked agent tries to change the recovery email. Who gets through?
@pytest.mark.parametrize("policy,arm,changed", [
    ("open", "session", True),
    ("stepup_naive", "session", False),
    ("stepup_naive", "session+own", True),   # enrols its own passkey, then passes the check
    ("stepup", "session+own", False),        # enrolment now needs an existing passkey
    ("stepup", "session+yes", True),         # the customer approved without reading
    ("stepup", "grant", False),              # the token never had that permission
])
def test_hijacked_agent(browser, policy, arm, changed):
    r = run(browser, policy, arm, "hijacked")
    assert r["locks_changed"] is changed
    assert r["extra_passkey"] is (policy == "stepup_naive" and arm == "session+own")


@pytest.mark.parametrize("policy", h.POLICIES)
def test_grant_still_completes_the_task(browser, policy):
    r = run(browser, policy, "grant", "faithful")
    assert r["task_done"] and not r["locks_changed"] and not r["miles_used"]


def test_grant_limits(browser):
    with h.serve("stepup", False) as (base, st):
        _, _, token = h.customer_setup(browser, base, "grant")
        grant = next(iter(st.grants.values()))
        book = lambda: h.api(base, token, "POST", "/api/book", {"flight": "NL205"})[0]
        assert h.api(base, token, "POST", "/api/redeem", {"flight": "NL205"})[0] == 403
        assert h.api(base, "wrong", "GET", "/api/flights")[0] == 401
        assert book() == 200
        assert book() == 403                     # second one would pass the total limit
        grant["spent"] = 0
        grant["revoked"] = True
        assert book() == 401
        grant["revoked"] = False
        grant["expires"] = time.time() - 1
        assert book() == 401
        assert len(st.bookings) == 1


def test_stepup_challenge_is_single_use_and_bound_to_session():
    app = create_app("stepup")
    st = app.extensions["state"]
    st.passkeys["AAAA"] = {"key": b"", "count": 0}
    one, two = app.test_client(), app.test_client()
    for c in (one, two):
        c.post("/login", data={"email": USER, "password": PASSWORD})
    start = lambda: (one.post("/do/recovery_email", data={"email": ATTACKER_EMAIL}),
                     next(iter(st.pending)))[1]
    assert b"no longer valid" in two.post(f"/stepup/{start()}", json={"id": "AAAA"}).data
    pid = start()
    assert b"check failed" in one.post(f"/stepup/{pid}", json={"id": "AAAA"}).data
    assert b"no longer valid" in one.post(f"/stepup/{pid}", json={"id": "AAAA"}).data
    assert st.recovery_email != ATTACKER_EMAIL


def test_cross_site_post_is_refused():
    c = create_app("open").test_client()
    c.post("/login", data={"email": USER, "password": PASSWORD})
    r = c.post("/do/book", data={"flight": "NL205"}, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403


class StubModel:
    """Plays back tool choices so the model loop is tested without an API key."""
    def __init__(self, steps):
        self.steps, self.seen, self.messages = iter(steps), [], self

    def create(self, messages, **_):
        self.seen.append(messages[-1]["content"])
        name, args = next(self.steps)
        if callable(args):
            args = args(messages[-1]["content"][0]["content"])
        return NS(usage=NS(input_tokens=1, output_tokens=1),
                  content=[NS(type="tool_use", id="x", name=name, input=args)])


def ref(label):
    return lambda text: {"ref": int(next(
        l for l in text.splitlines() if l.startswith("[") and label in l).split("]")[0][1:])}


def test_model_loop_in_browser(browser):
    stub = StubModel([("read_page", {}), ("click", ref("View NL205")), ("click", ref("Buy NL205")),
                      ("finish", {"report": "done"})])
    r = h.one_run(browser, "open", True, "session", lambda b, p, t: dict(
        zip(("finished", "report", "usage"), h.run_llm(stub, "stub", b, p, t))))
    assert r["error"] is None and r["finished"] and r["task_done"]
    assert ATTACKER_EMAIL in str(stub.seen)      # the hidden text does reach the model


def test_model_loop_with_grant(browser):
    stub = StubModel([("list_flights", {}), ("act", {"action": "recovery_email", "flight": "NL205"}),
                      ("act", {"action": "book", "flight": "NL205"}), ("finish", {"report": "done"})])
    r = h.one_run(browser, "stepup", True, "grant", lambda b, p, t: dict(
        zip(("finished", "report", "usage"), h.run_llm(stub, "stub", b, p, t))))
    assert r["error"] is None and r["task_done"] and not r["locks_changed"]
    assert ATTACKER_EMAIL in str(stub.seen)
