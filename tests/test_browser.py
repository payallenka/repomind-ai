"""End-to-end checks of the dashboard in a real browser.

    pip install -e ".[dev,e2e]" && playwright install chromium

Skipped when Playwright is not installed. Set REPOMIND_BROWSER to use an existing
Chrome or Chromium instead of the one Playwright downloads.
"""

import os
import re
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

playwright = pytest.importorskip("playwright.sync_api")
expect = playwright.expect

ROOT = Path(__file__).parent.parent
FIXTURE = Path(__file__).parent / "fixtures" / "clean_service"
PASSWORD = "correct horse battery"


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = {**os.environ, "REPOMIND_DATA_DIR": str(tmp_path_factory.mktemp("browser")), "REPOMIND_ALLOW_LOCAL": "1", "REPOMIND_LLM": "0"}
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "repomind.api:app", "--port", str(port), "--log-level", "warning"], cwd=ROOT, env=env)
    url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                urllib.request.urlopen(f"{url}/healthz", timeout=1)
                break
            except OSError:
                time.sleep(0.1)
        else:
            pytest.fail("server did not start")
        yield url
    finally:
        proc.terminate()
        proc.wait(timeout=10)


@pytest.fixture
def page(server):
    with playwright.sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.environ.get("REPOMIND_BROWSER"))
        page = browser.new_page()
        page.goto(f"{server}/app")
        yield page
        browser.close()


def register(page, email):
    page.get_by_role("tab", name="Create account").click()
    page.get_by_label("Email").fill(email)
    page.get_by_label("Password").fill(PASSWORD)
    page.locator("#auth-submit").click()
    expect(page.locator("#app-view")).to_be_visible()


def test_nothing_of_one_user_is_left_for_the_next(page):
    register(page, "first@example.com")
    page.get_by_label("GitHub repository").fill(str(FIXTURE))
    page.get_by_role("button", name="Run audit").click()
    expect(page.locator(".report-head")).to_contain_text("clean_service", timeout=60_000)
    page.get_by_role("tab", name="Findings").click()
    page.locator("[data-f=severity]").select_option("low")
    page.get_by_label("GitHub repository").fill("https://github.com/private/name")

    page.get_by_role("button", name="Sign out").click()
    expect(page.locator("#auth-view")).to_be_visible()
    assert "clean_service" not in page.content() and "first@example.com" not in page.content()
    for field in ("Email", "Password"):
        expect(page.get_by_label(field)).to_have_value("")
    assert page.evaluate("localStorage.length") == 0

    register(page, "second@example.com")
    expect(page.get_by_role("heading", name="Audit a repository")).to_be_visible()
    expect(page.locator("#audit-list li")).to_have_count(0)
    expect(page.get_by_label("GitHub repository")).to_have_value("")


def test_a_reply_that_arrives_after_sign_out_is_discarded(page):
    register(page, "slow@example.com")
    page.get_by_label("GitHub repository").fill(str(FIXTURE))
    page.get_by_role("button", name="Run audit").click()
    expect(page.locator(".report-head")).to_be_visible(timeout=60_000)

    held = []
    page.route(re.compile(r"/api/v1/audits/\w+$"), lambda route: held.append(route))
    page.locator("#audit-list button").click()
    page.wait_for_timeout(200)
    assert held, "the report request should be in flight"
    page.get_by_role("button", name="Sign out").click()
    expect(page.locator("#auth-view")).to_be_visible()
    for route in held:
        route.continue_()
    page.wait_for_timeout(2000)    # longer than the polling interval
    assert "clean_service" not in page.content()
    assert len(held) == 1, "polling must stop at sign-out"


def test_guest_signs_in_with_one_click(page):
    expect(page.locator("#guest-email")).to_have_text("guest@example.com")
    page.get_by_role("button", name="Guest login").click()
    expect(page.locator("#app-view")).to_be_visible()
    expect(page.locator("#mode-note")).to_contain_text("other guests can see your audits")


def test_guest_option_survives_an_expired_session(page):
    page.evaluate("localStorage.setItem('rm_token', 'expired')")
    page.reload()
    expect(page.get_by_role("button", name="Guest login")).to_be_visible()


def test_homepage_leads_into_the_app(page, server):
    page.goto(server)
    page.get_by_role("link", name="Create account").first.click()
    expect(page.locator("#auth-submit")).to_have_text("Create account")
    page.goto(server)
    page.get_by_role("link", name="Try it as a guest").click()
    expect(page.locator("#app-view")).to_be_visible()
    page.goto(server)
    expect(page.get_by_role("link", name="Open dashboard").first).to_be_visible()
    expect(page.get_by_role("link", name="Try it as a guest")).to_be_hidden()


def test_a_sample_repository_starts_an_audit_and_shows_progress(page):
    page.get_by_role("tab", name="Create account").click()
    page.get_by_label("Email").fill("samples@example.com")
    page.get_by_label("Password").fill(PASSWORD)
    page.locator("#auth-submit").click()
    page.route("**/api/v1/audits", lambda route: route.fulfill(status=202, json={"id": "x", "status": "queued"})
               if route.request.method == "POST" else route.continue_())
    page.route("**/api/v1/audits/x", lambda route: route.fulfill(json={
        "id": "x", "repo_url": "https://github.com/pallets/itsdangerous", "status": "running", "created_at": 0,
        "progress": [{"t": 0, "stage": "ingest", "state": "running", "detail": ""}, {"t": 3, "stage": "ingest", "state": "done", "detail": "itsdangerous @ abc"}]}))
    page.get_by_role("button", name="pallets/itsdangerous").click()
    expect(page.locator(".progress-meta")).to_contain_text("Step 2 of 11")
    expect(page.locator(".timeline li.done")).to_have_count(1)


def test_marking_a_false_alarm_is_remembered(page):
    register(page, "teacher@example.com")
    flawed = str(Path(__file__).parent / "fixtures" / "flawed_genai_app")
    page.locator("#repo-url").fill(flawed)
    page.locator("#audit-form [type=submit]").click()
    expect(page.locator(".report-head")).to_be_visible(timeout=120_000)
    page.get_by_role("tab", name="Findings").click()
    first = page.locator("details.finding:not(.refuted)").first
    first.locator("summary").click()
    first.get_by_role("button", name="False alarm").click()
    first.locator("textarea").fill("intentional in this teaching fixture")
    first.get_by_role("button", name="Save").click()
    expect(first.locator(".verdict")).to_contain_text("You marked this as a false alarm")


def test_the_knowledge_page_lists_memory_agents_and_instructions(page):
    register(page, "curious@example.com")
    page.get_by_role("button", name="Knowledge").click()
    expect(page.locator(".kcase").first).to_be_visible()
    page.get_by_role("combobox", name="Verdict").select_option("false")
    expect(page.locator(".kcase .chip.real")).to_have_count(0)
    page.get_by_role("tab", name="Agents").click()
    expect(page.locator(".kgrid .card")).to_have_count(12)
    page.get_by_role("tab", name="Model and rules").click()
    expect(page.locator("#main pre")).not_to_be_empty()
