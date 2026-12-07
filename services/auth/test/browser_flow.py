"""Real Chromium UI tests with synthetic API responses; no network/credentials.
Run with a Python environment containing playwright and its Chromium browser:
    python services/auth/test/browser_flow.py
OAuth/MCP transport is covered separately by the live Rust integration test.
"""
import json
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[3]
UI = ROOT / 'crates/guestpass/src/sharing/gateway'
ORIGIN = 'https://guestpass.test'
TOOL = {'name': 'gp1_lookup', 'description': 'Read tickets. Owner-pinned tenant: acme',
        'inputSchema': {'type': 'object', 'properties': {}}}
STATE = {'pending': False, 'name': 'Support for Acme', 'expires': 2000000000,
         'holder': 'test-public-key', 'tools': [TOOL], 'url': ORIGIN + '/mcp'}

with sync_playwright() as p:
    browser = p.chromium.launch()
    def scenario(path, pending=False):
        page = browser.new_page()
        controls = {'pending': pending, 'unavailable': False, 'previews': 0}
        def route(r):
            url = r.request.url.split('?')[0].removeprefix(ORIGIN)
            if url in ['/guest.js', '/guest.css']:
                return r.fulfill(path=str(UI / url[1:]))
            if url == '/guest/connections':
                body = {'connections': ['connection-a']}
            elif url == '/guest/state':
                if controls['unavailable']:
                    return r.fulfill(status=400, json={'error_description': 'Access ended. Ask the owner for a new invitation.'})
                body = {**STATE, 'pending': controls['pending']}
            elif url == '/guest/authorize':
                controls['previews'] += 1
                body = {**STATE, 'client': '<script>Untrusted client</script>',
                        'kind': 'consent' if 'consent' in path else 'login',
                        'redirect': ['https://agent.example/callback']}
            else:
                return r.fulfill(content_type='text/html', body=(UI / 'guest.html').read_text())
            r.fulfill(json=body)
        page.route(ORIGIN + '/**', route)
        page.goto(ORIGIN + path)
        return page, controls

    page, controls = scenario('/login?login_challenge=fixture', pending=True)
    page.get_by_text('Waiting for owner approval. This page will continue', exact=False).wait_for()
    assert not page.locator('#approve').is_visible()
    controls['pending'] = False
    page.get_by_role('button', name='Continue', exact=True).wait_for()
    assert page.locator('select').count() == 1
    assert controls['previews'] == 1
    page.close()
    print('PASS: OAuth opened before approval resumes without reloading or losing its challenge')

    page, _ = scenario('/consent?consent_challenge=fixture')
    page.get_by_role('button', name='Allow connection', exact=True).wait_for()
    assert 'gp1_lookup' in page.locator('#consent-tools').inner_text()
    assert 'tenant: acme' in page.locator('#consent-tools').inner_text()
    assert 'Access ends' in page.locator('#consent-expiry').inner_text()
    assert '<script>Untrusted client</script>' in page.locator('#client-claim').inner_text()
    assert page.locator('#client-claim script').count() == 0
    assert 'Untrusted client' not in page.locator('#client').inner_text()
    assert not page.locator('select').is_visible()
    page.screenshot(path='/private/tmp/guestpass-consent-pressure-test.png', full_page=True)
    page.close()
    print('PASS: consent displays exact tools, fixed arguments, expiry and escaped client metadata')

    page, _ = scenario('/passes')
    link = page.get_by_role('link', name='Support for Acme', exact=False)
    link.wait_for()
    link.click()
    page.get_by_role('heading', name='Support for Acme', exact=True).wait_for()
    assert page.locator('#url').input_value() == ORIGIN + '/mcp'
    page.close()
    print('PASS: returning guest resumes an existing connection from the homepage')

    page, controls = scenario('/?connection=connection-a', pending=True)
    page.get_by_role('heading', name='Waiting for the owner').wait_for()
    controls['unavailable'] = True
    page.get_by_text('Access ended. Ask the owner for a new invitation.', exact=True).wait_for()
    assert not page.locator('#waiting').is_visible()
    assert not page.locator('#tools').is_visible()
    page.close()
    print('PASS: ended access removes stale waiting and tool controls')
    browser.close()
