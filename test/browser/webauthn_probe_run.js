// Драйвер стендовой страницы webauthn_probe.html: caps -> Register -> Assert, результат в stdout.
//
// Страница отдаётся с http://localhost:PORT, а не с 127.0.0.1: rpId выводится из origin, а IP-литерал
// WebAuthn отвергает до всякого CTAP-трафика (журнал проекта). Сервер поднимается отдельно, он переживает
// эту команду:
//   python -m http.server 8765 --directory .
//
// Касание площадки никуда не делось — окно присутствия системное, драйвер его не заменяет. Поэтому перед
// create() пауза, а неудачу драйвер повторяет: окно живёт на стороне устройства и заканчивается раньше,
// чем человек у стола успевает прочитать сообщение.
//
// Запуск: node test/browser/webauthn_probe_run.js
// Переменные: PROBE_URL, PROBE_SETTLE_MS, PROBE_ATTEMPTS, PLAYWRIGHT_REQUIRE, CHROME_PATH,
//            CHROME_CHANNEL, PROBE_BROWSER (chromium | firefox | webkit), PROBE_CAPS_ONLY
const playwright = require(process.env.PLAYWRIGHT_REQUIRE || 'playwright');

const URL = process.env.PROBE_URL || 'http://localhost:8765/test/browser/webauthn_probe.html';
const SETTLE_MS = Number(process.env.PROBE_SETTLE_MS || 20000);
const ATTEMPTS = Number(process.env.PROBE_ATTEMPTS || 3);
// Смысл этого переключателя — не охват браузеров ради охвата. Весь стенд до сих пор был Windows +
// Chromium, то есть один клиент и одна платформа под ним (Windows WebAuthN). Другой браузер — это
// другой ответ на вопрос «видит ли он ключ вообще», и он не зависит от того, что мы думаем про свой.
const BROWSER = process.env.PROBE_BROWSER || 'chromium';
// Установленная сборка Chromium и сборка, которую ждёт конкретный playwright, совпадают не всегда;
// когда нет — launch падает ещё до навигации, и путь к chrome.exe решает это без переустановки.
const LAUNCH = { headless: false };
if (process.env.CHROME_PATH) LAUNCH.executablePath = process.env.CHROME_PATH;
if (process.env.CHROME_CHANNEL) LAUNCH.channel = process.env.CHROME_CHANNEL;
// Для Firefox этот путь — не косметика: playwright управляет им через собственный Juggler, которого
// в установочном Firefox Mozilla нет, так что подставлять системную Mozilla нельзя. Помогает он
// иначе: когда в кэше ms-playwright уже есть сборка на соседний номер, гонять её можно и без
// переустановки браузера.
if (process.env.PROBE_EXECUTABLE_PATH) LAUNCH.executablePath = process.env.PROBE_EXECUTABLE_PATH;
// Сколько ждать ответа на висящий вызов после первого таймаута. Страничный timeout = 60 с, но
// браузер обязан ему последовать не мгновенно, а прогону нужно отличить «никто не тронул» от
// «браузер до ключа не дошёл» — без метки времени эти два случая в логе выглядят одинаково.
const PENDING_MS = Number(process.env.PROBE_PENDING_MS || 120000);
function say(line) {
  console.log(new Date().toISOString().slice(11, 19) + '  ' + line);
}

async function waitResult(page, marker, before, timeoutMs) {
  // Страница пишет в #out и успех, и имя ошибки — ждём ровно одну новую строку результата.
  await page.waitForFunction(
    ([m, n]) => {
      const tail = document.getElementById('out').textContent.slice(n);
      return new RegExp(m + '\\(\\): (УСПЕХ|[A-Za-z]+Error|TimeoutError|DataError|AbortError)').test(tail);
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
    return { ok: /УСПЕХ/.test(text), text };
  } catch (e) {
    // Вызов на странице никуда не делся: он висит до своего собственного timeout. Второй click()
    // поверх него порождает параллельную пару create(), и что из неё возвращается — непонятно даже
    // на этой странице (прогон Firefox 2026-11-20 дал AbortError следом за UnknownError, и по логу
    // нельзя было сказать, доходил ли браузер до ключа). Поэтому здесь только ждём ещё, не трогая
    // кнопку: окно присутствия на это не влияет, оно открывается заново на каждый запрос.
    say(marker + ': за ' + timeoutMs + ' мс ответа нет, вызов всё ещё висит — ждём, не нажимая');
    try {
      await waitResult(page, marker, before, pendingMs);
      const text = (await page.textContent('#out')).slice(before).trim();
      return { ok: /УСПЕХ/.test(text), text };
    } catch (e2) {
      return { ok: false, text: marker + '(): нет результата за ' + (timeoutMs + pendingMs) + ' мс' };
    }
  }
}

async function untilSuccess(page, button, marker) {
  for (let i = 1; i <= ATTEMPTS; i++) {
    say('--- ' + marker + '(): попытка ' + i + '/' + ATTEMPTS + ' ---');
    const r = await attempt(page, button, marker, 70000, PENDING_MS);
    say(r.text);
    if (r.ok) return true;
  }
  return false;
}

(async () => {
  const engine = playwright[BROWSER];
  if (!engine) {
    console.log('ПРОГОН УПАЛ: PROBE_BROWSER=' + BROWSER + ', playwright знает '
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
  console.log('=== возможности (' + BROWSER + ') ===');
  console.log((await page.textContent('#out')).trim());
  // Возможности ничего не спрашивают у ключа — это ответ браузера про себя. Отдельный режим они
  // заслуживают потому, что «дошёл ли этот браузер до устройства» cheaper проверить сначала тем,
  // что не требует пальца: если PublicKeyCredential нет, касаться смысла нет.
  if (process.env.PROBE_CAPS_ONLY) {
    console.log('=== PROBE_CAPS_ONLY: на этом останавливаемся ===');
    await browser.close();
    return;
  }
  console.log('=== браузер жив, касайся площадки: пауза ' + SETTLE_MS / 1000 + ' с до create() ===');
  await page.waitForTimeout(SETTLE_MS);

  // Без 'direct' платформа снимает аттестацию и обнуляет AAGUID, и тогда прогон ничего не говорит
  // про x5c (журнал проекта).
  await page.check('#direct');
  if (await untilSuccess(page, '#create', 'create')) {
    await untilSuccess(page, '#get', 'get');
  } else {
    console.log('get() не запускается: регистра не было');
  }

  console.log('=== весь #out ===');
  console.log((await page.textContent('#out')).trim());
  await browser.close();
})().catch((e) => {
  console.log('ПРОГОН УПАЛ: ' + (e && e.stack ? e.stack : e));
  process.exit(1);
});
