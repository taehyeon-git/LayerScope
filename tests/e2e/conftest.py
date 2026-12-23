"""Real-browser fixtures against a private loopback Uvicorn process."""

from contextlib import suppress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from urllib.error import URLError
from urllib.request import urlopen

import pytest
from scapy.all import Ether, IP, UDP, Raw


REPOSITORY = Path(__file__).resolve().parents[2]


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    report = outcome.get_result()
    setattr(item, f"rep_{report.when}", report)


@pytest.fixture(scope="session")
def e2e_artifact_dir():
    configured = Path(os.environ.get("LAYERSCOPE_E2E_ARTIFACT_DIR", "reports/e2e"))
    folder = configured if configured.is_absolute() else REPOSITORY / configured
    folder.mkdir(parents=True, exist_ok=True)
    return folder


@pytest.fixture(scope="session")
def app_url(e2e_artifact_dir):
    # Port 0 lets the operating system atomically choose an unused loopback port.
    # Read Uvicorn's actual bound URL rather than reserving and releasing a port.
    log_path = e2e_artifact_dir / "server.log"
    command = [
        sys.executable, "-m", "uvicorn", "main:app",
        "--app-dir", str(REPOSITORY), "--host", "127.0.0.1",
        "--port", "0", "--no-access-log",
    ]
    with log_path.open("w", encoding="utf-8") as server_log:
        process = subprocess.Popen(
            command, cwd=REPOSITORY, stdout=server_log, stderr=subprocess.STDOUT,
        )
        try:
            deadline = time.monotonic() + 20
            while True:
                output = log_path.read_text(encoding="utf-8", errors="replace")
                if process.poll() is not None:
                    pytest.fail(f"Uvicorn exited before becoming ready:\n{output}")
                match = re.search(r"Uvicorn running on (http://127\.0\.0\.1:\d+)", output)
                if match:
                    base_url = match.group(1)
                    try:
                        with urlopen(base_url + "/", timeout=1) as response:
                            if response.status == 200:
                                break
                    except (URLError, TimeoutError):
                        pass
                if time.monotonic() >= deadline:
                    pytest.fail(f"Uvicorn did not become ready within 20 seconds:\n{output}")
                time.sleep(0.05)
            yield base_url
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


@pytest.fixture(scope="session")
def browser(e2e_artifact_dir):
    # Import lazily so API/parser-only runs do not require the E2E dependency.
    from playwright.sync_api import sync_playwright

    channel = os.environ.get("LAYERSCOPE_E2E_BROWSER_CHANNEL")
    if channel not in (None, "chrome"):
        raise pytest.UsageError("LAYERSCOPE_E2E_BROWSER_CHANNEL must be 'chrome' or unset")
    options = {"channel": channel} if channel else {}
    with sync_playwright() as playwright:
        launched = playwright.chromium.launch(
            headless=True, chromium_sandbox=True, **options,
        )
        try:
            (e2e_artifact_dir / "browser-info.json").write_text(
                json.dumps({
                    "channel": channel or "chromium-headless-shell",
                    "version": launched.version,
                    "headless": True,
                    "chromium_sandbox_enabled": True,
                    "user_browser_profile_used": False,
                }, indent=2) + "\n", encoding="utf-8",
            )
            yield launched
        finally:
            launched.close()


@pytest.fixture
def expect():
    from playwright.sync_api import expect as playwright_expect

    return playwright_expect


@pytest.fixture
def page(browser, app_url, e2e_artifact_dir, request):
    from playwright.sync_api import Error as PlaywrightError

    context = browser.new_context(
        base_url=app_url, viewport={"width": 1280, "height": 900},
    )
    # Tests may reach only their own generated loopback application.
    context.route(
        "**/*",
        lambda route: route.continue_()
        if route.request.url.startswith(app_url + "/") else route.abort(),
    )
    context.tracing.start(screenshots=True, snapshots=True, sources=True)
    current_page = context.new_page()
    current_page.set_default_timeout(10_000)
    javascript_errors = []
    current_page.on("pageerror", lambda error: javascript_errors.append(str(error)))
    setup_failed = False
    try:
        current_page.goto("/", wait_until="domcontentloaded")
        yield current_page
    except Exception:
        # pytest has not published rep_setup when navigation itself raises.
        setup_failed = True
        raise
    finally:
        failed = setup_failed or any(
            getattr(getattr(request.node, f"rep_{phase}", None), "failed", False)
            for phase in ("setup", "call")
        )
        stem = re.sub(r"[^A-Za-z0-9_-]+", "_", request.node.name)
        try:
            if failed or javascript_errors:
                with suppress(PlaywrightError):
                    current_page.screenshot(
                        path=str(e2e_artifact_dir / f"{stem}-failure.png"), full_page=True,
                    )
                with suppress(PlaywrightError):
                    context.tracing.stop(path=str(e2e_artifact_dir / f"{stem}-trace.zip"))
                if javascript_errors:
                    (e2e_artifact_dir / f"{stem}-javascript-errors.txt").write_text(
                        "\n".join(javascript_errors) + "\n", encoding="utf-8",
                    )
            else:
                context.tracing.stop()
        finally:
            context.close()
        if javascript_errors and not failed:
            pytest.fail("Unexpected browser JavaScript errors: " + "; ".join(javascript_errors))


@pytest.fixture
def browser_pcap(tcp_packet, make_pcap):
    udp_packet = (
        Ether(src="02:00:00:00:00:03", dst="02:00:00:00:00:04")
        / IP(src="192.0.2.30", dst="198.51.100.40", ttl=37)
        / UDP(sport=12000, dport=12001)
        / Raw(b"offline E2E datagram")
    )
    return make_pcap([tcp_packet, udp_packet])
