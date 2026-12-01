// Driver for the bench page webauthn_probe.html: caps -> Register -> Assert, the result goes to stdout.
//
// The page is served from http://localhost:PORT, not 127.0.0.1: the rpId is derived from the origin, and
// WebAuthn rejects an IP literal before any CTAP traffic (the project journal). The server is started separately
// and outlives this command:
//   python -m http.server 8765 --directory .
//
// Touching the pad has not gone anywhere — the presence window belongs to the system and the driver does
// not replace it. Hence the pause before create(), and why the driver repeats a failure: the window lives
// on the device and closes before the person at the table can finish reading the message.
//
// Run: node test/browser/webauthn_probe_run.js
// Variables: PROBE_URL, PROBE_SETTLE_MS, PROBE_ATTEMPTS, PLAYWRIGHT_REQUIRE, CHROME_PATH,
//            CHROME_CHANNEL, PROBE_BROWSER (chromium | firefox | webkit), PROBE_CAPS_ONLY
const playwright = require(process.env.PLAYWRIGHT_REQUIRE || 'playwright');

const URL = process.env.PROBE_URL || 'http://localhost:8765/test/browser/webauthn_probe.html';
const SETTLE_MS = Number(process.env.PROBE_SETTLE_MS || 20000);
const ATTEMPTS = Number(process.env.PROBE_ATTEMPTS || 3);
// The point of this switch is not browser coverage for coverage's sake. The whole bench up to now was
// Windows + Chromium, that is one client and one platform under it (Windows WebAuthN). Another browser is
// another answer to "does it see this key at all", and that answer does not depend on what we think of ours.
const BROWSER = process.env.PROBE_BROWSER || 'chromium';
// The installed Chromium build and the build a given playwright expects do not always match; when they
// don't, launch fails before navigation, and a path to chrome.exe settles it without a reinstall.
const LAUNCH = { headless: false };
if (process.env.CHROME_PATH) LAUNCH.executablePath = process.env.CHROME_PATH;
if (process.env.CHROME_CHANNEL) LAUNCH.channel = process.env.CHROME_CHANNEL;
// For Firefox this path is not cosmetic: playwright drives it through its own Juggler, which the installed
// Mozilla Firefox does not have, so the system Mozilla cannot be substituted for it. It helps another way:
// when the ms-playwright cache already holds a build for an adjacent revision, that one can be run without
// reinstalling a browser.
if (process.env.PROBE_EXECUTABLE_PATH) LAUNCH.executablePath = process.env.PROBE_EXECUTABLE_PATH;
// How long to keep waiting on a hanging call after the first timeout. The page's timeout is 60 s, but the
// browser is not obliged to follow it instantly, and the run has to tell "nobody touched anything" apart
// from "the browser never got to the key" — without a timestamp these two look the same in the log.
const PENDING_MS = Number(process.env.PROBE_PENDING_MS || 120000);
function say(line) {
  console.log(new Date().toISOString().slice(11, 19) + '  ' + line);
}

async function waitResult(page, marker, before, timeoutMs) {
  // The page writes both the success and the error name into #out — wait for exactly one new result line.
  await page.waitForFunction(
    ([m, n]) => {
      const tail = document.getElementById('out').textContent.slice(n);
      return new RegExp(m + '\\(\\): (OK|[A-Za-z]+Error|TimeoutError|DataError|AbortError)').test(tail);
    },
    [marker, before],
    { timeout: timeoutMs, polling: 500 },
  );
}

async function attempt(page, button, marker, timeoutMs, pendingMs) {
  const before = (await page.textContent('#out')).length;
  await page.click(button);
  try {
    await waitResult(page, marker, before, timeoutMs);
    const text = (await page.textContent('#out')).slice(before).trim();
    return { ok: /OK/.test(text), text };
  } catch (e) {
    // The call on the page has not gone anywhere: it hangs until its own timeout. A second click() on top
    // of it spawns a parallel pair of create(), and what comes back from that is unclear even on this page
    // (the Firefox run of 2026-11-20 gave AbortError right after UnknownError, and the log could not say
    // whether the browser had reached the key). So here we only wait some more, leaving the button alone:
    // the presence window is unaffected by this, it opens again for every request.
    say(marker + ': no answer in ' + timeoutMs + ' ms, the call is still hanging — waiting, not clicking');
    try {
      await waitResult(page, marker, before, pendingMs);
      const text = (await page.textContent('#out')).slice(before).trim();
      return { ok: /OK/.test(text), text };
    } catch (e2) {
      return { ok: false, text: marker + '(): no result within ' + (timeoutMs + pendingMs) + ' ms' };
    }
  }
}

async function untilSuccess(page, button, marker) {
  for (let i = 1; i <= ATTEMPTS; i++) {
    say('--- ' + marker + '(): attempt ' + i + '/' + ATTEMPTS + ' ---');
    const r = await attempt(page, button, marker, 70000, PENDING_MS);
    say(r.text);
    if (r.ok) return true;
  }
  return false;
}

(async () => {
  const engine = playwright[BROWSER];
  if (!engine) {
    console.log('RUN FAILED: PROBE_BROWSER=' + BROWSER + ', playwright knows '
        + ['chromium', 'firefox', 'webkit'].filter((b) => playwright[b]).join(', '));
    process.exit(1);
  }
  const browser = await engine.launch(LAUNCH);
  const page = await browser.newPage();
  page.on('console', (m) => say('[console] ' + m.text()));
  page.on('pageerror', (e) => say('[pageerror] ' + e.message));

  await page.goto(URL, { waitUntil: 'load' });
  await page.click('#caps');
  await page.waitForTimeout(2000);
  console.log('=== capabilities (' + BROWSER + ') ===');
  console.log((await page.textContent('#out')).trim());
  // The capabilities block asks the key nothing — it is the browser's answer about itself. It earns a
  // separate mode because "did this browser reach the device at all" is cheaper to check first with
  // something that needs no finger: if PublicKeyCredential is missing, touching anything is pointless.
  if (process.env.PROBE_CAPS_ONLY) {
    console.log('=== PROBE_CAPS_ONLY: stopping here ===');
    await browser.close();
    return;
  }
  console.log('=== browser is alive, touch the pad: pause of ' + SETTLE_MS / 1000 + ' s before create() ===');
  await page.waitForTimeout(SETTLE_MS);

  // Without 'direct' the platform strips the attestation and zeroes the AAGUID, and then the run says
  // nothing about x5c (the project journal).
  await page.check('#direct');
  if (await untilSuccess(page, '#create', 'create')) {
    await untilSuccess(page, '#get', 'get');
  } else {
    console.log('get() is not started: there was no registration');
  }

  console.log('=== the whole #out ===');
  console.log((await page.textContent('#out')).trim());
  await browser.close();
})().catch((e) => {
  console.log('RUN FAILED: ' + (e && e.stack ? e.stack : e));
  process.exit(1);
});
