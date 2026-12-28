// Automated functional test harness — LOY 999 HTML5 on Samsung Note Lite via CDP
import { writeFileSync, mkdirSync } from "node:fs";

const WS = "ws://127.0.0.1:9222/devtools/page/2664";
const OUT = "E:/Cuts AnyThing/test_shots";
mkdirSync(OUT, { recursive: true });

const ws = new WebSocket(WS);
let _id = 0;
const pending = new Map();
const consoleErrs = [];
const pageErrs = [];

function send(method, params = {}) {
  return new Promise((resolve, reject) => {
    const id = ++_id;
    pending.set(id, { resolve, reject });
    ws.send(JSON.stringify({ id, method, params }));
  });
}
ws.onmessage = (e) => {
  const m = JSON.parse(e.data);
  if (m.id && pending.has(m.id)) {
    const { resolve, reject } = pending.get(m.id);
    pending.delete(m.id);
    m.error ? reject(new Error(m.error.message)) : resolve(m.result);
  } else if (m.method === "Runtime.consoleAPICalled") {
    if (m.params.type === "error" || m.params.type === "warning")
      consoleErrs.push((m.params.args || []).map(a => a.value ?? a.description ?? "").join(" "));
  } else if (m.method === "Runtime.exceptionThrown") {
    pageErrs.push(m.params.exceptionDetails?.exception?.description || "exception");
  } else if (m.method === "Log.entryAdded" && m.params.entry.level === "error") {
    consoleErrs.push(m.params.entry.text);
  }
};
const sleep = (ms) => new Promise(r => setTimeout(r, ms));
await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
await send("Runtime.enable");
await send("Log.enable");
await send("Page.enable");

async function evalJS(expr) {
  const r = await send("Runtime.evaluate", { expression: expr, returnByValue: true, awaitPromise: true });
  if (r.exceptionDetails) throw new Error("EVAL: " + (r.exceptionDetails.exception?.description || r.exceptionDetails.text));
  return r.result?.value;
}
async function state() { return await evalJS("JSON.parse(JSON.stringify(window.LOY_APP.getState()))"); }
async function click(id) {
  return await evalJS(`(() => { const e = document.getElementById(${JSON.stringify(id)}); if (!e) return false; e.click(); return true; })()`);
}
async function exists(sel) {
  return await evalJS(`!!document.querySelector(${JSON.stringify(sel)})`);
}
async function shot(name) {
  const r = await send("Page.captureScreenshot", { format: "png" });
  writeFileSync(`${OUT}/${name}.png`, Buffer.from(r.data, "base64"));
}

const results = [];
function ok(name, detail = "") { results.push({ name, pass: true, detail }); }
function bad(name, detail = "") { results.push({ name, pass: false, detail }); }

// ---------- T0: language switching ----------
for (const lang of ["en", "km", "vi"]) {
  await evalJS(`window.LOY_APP.setLang(${JSON.stringify(lang)})`);
  await sleep(150);
  const got = await evalJS("document.documentElement.lang");
  const s = await state();
  (got === lang && s.lang === lang) ? ok(`i18n: setLang ${lang}`, `html.lang=${got}`)
    : bad(`i18n: setLang ${lang}`, `html.lang=${got} state.lang=${s.lang}`);
}

// ---------- T1: login journey (guest PLAY NOW) ----------
await evalJS(`window.LOY_APP.setScreen('login')`); await sleep(150);
const hadPlay = await exists("#btnPlayGuest");
if (hadPlay) {
  await click("btnPlayGuest"); await sleep(300);
  const s = await state();
  s.screen === "lobby" ? ok("login: PLAY NOW → lobby", `screen=${s.screen} coins=${s.coins}`)
    : bad("login: PLAY NOW → lobby", `screen=${s.screen}`);
  await shot("01_lobby");
} else bad("login: btnPlayGuest exists");

// ---------- T2: lobby modals ----------
const lobbyModals = [
  ["btnOpenProfile", "profile"], ["btnTopCoins", "shop"], ["btnTopBuy", "shop"],
  ["btnTopDeal", "shop"], ["btnTopSetting", "settings"], ["btnTickerChat", "chat"],
  ["btnEventBanner", "events"], ["btnBotInbox", "inbox"], ["btnBotEvent", "events"],
  ["btnBotSupport", "support"], ["btnBotGift", "giftcode"], ["btnBotChat", "chat"],
];
for (const [btn, kind] of lobbyModals) {
  await evalJS(`window.LOY_APP.setScreen('lobby')`); await sleep(120);
  const found = await click(btn);
  await sleep(200);
  const open = await evalJS(`!!document.querySelector('#modalRoot') && !document.querySelector('#modalRoot').classList.contains('hidden')`);
  const hasContent = await evalJS(`document.querySelector('#modalRoot')?.innerHTML.length > 20`);
  const closed = await click("btnModalClose"); await sleep(100);
  (found && open && hasContent) ? ok(`modal: ${kind} (via ${btn})`, `content=${hasContent}`)
    : bad(`modal: ${kind} (via ${btn})`, `found=${found} open=${open} content=${hasContent}`);
}

// ---------- T3: 8 table games ----------
const tables = [
  [1, "Teang Len", "btnTlmnPlay"],
  [5, "Kla Klouk", "btnKkShake"],
  [7, "Ses Ku", "btnSkShake"],
  [4, "Bear Barang", "btnBearDeal"],
  [6, "Baccarat", "btnBaccDeal"],
  [9, "Catte", "btnCattePlay"],
  [30, "High Low", "btnHlDeal"],
  [31, "Black Red", "btnBrDeal"],
];
for (const [gid, name, action] of tables) {
  await evalJS(`window.LOY_APP.setScreen('lobby')`); await sleep(120);
  const picked = await evalJS(`(() => { const b = document.querySelector('[data-pick-game="${gid}"]'); if(!b){ /* scroll */ const s=document.getElementById('gamesScroller'); if(s){s.scrollLeft=0;} const b2=document.querySelector('[data-pick-game="${gid}"]'); if(!b2) return false; b2.click(); return true;} b.click(); return true; })()`);
  await sleep(200);
  let s = await state();
  if (s.screen !== "room") { bad(`table: ${name} → room`, `picked=${picked} screen=${s.screen}`); continue; }
  const tier = await evalJS(`(() => { const r = document.querySelector('[data-join-tier]'); if(!r) return false; r.click(); return true; })()`);
  await sleep(250);
  s = await state();
  if (s.screen !== "table") { bad(`table: ${name} → table`, `tier=${tier} screen=${s.screen}`); continue; }
  // verify table rendered with content
  const content = await evalJS(`document.querySelector('#screenRoot').innerHTML.length`);
  // core action
  const acted = await click(action); await sleep(250);
  const errCount = pageErrs.length;
  (s.screen === "table" && content > 200 && acted) ? ok(`table: ${name} (game ${gid})`, `dom=${content}B action=${action} ok`)
    : bad(`table: ${name} (game ${gid})`, `content=${content} acted=${acted} pageErrs=${errCount}`);
  await shot(`table_${gid}_${name.replace(/ /g,"_")}`);
}

// ---------- T4: 7 overlay mini games ----------
const minis = [
  [11, "Big Small"], [10, "MiniPoker"], [15, "Angkor Temple"], [16, "Forbidden Dragon"],
  [17, "Hot Vegas"], [13, "Fruits 777"], [12, "Easter Eggs"],
];
for (const [gid, name] of minis) {
  await evalJS(`window.LOY_APP.setScreen('lobby')`); await sleep(120);
  const picked = await evalJS(`(() => { const b = document.querySelector('[data-pick-game="${gid}"]'); if(!b) return false; b.click(); return true; })()`);
  await sleep(250);
  const overlayOpen = await evalJS(`!!document.querySelector('#miniOverlayRoot') && !document.querySelector('#miniOverlayRoot').classList.contains('hidden')`);
  const overlayContent = await evalJS(`document.querySelector('#miniOverlayRoot')?.innerHTML.length`);
  (picked && overlayOpen && overlayContent > 100) ? ok(`mini: ${name} (${gid})`, `dom=${overlayContent}B`)
    : bad(`mini: ${name} (${gid})`, `picked=${picked} open=${overlayOpen} dom=${overlayContent}`);
  await shot(`mini_${gid}_${name.replace(/ /g,"_")}`);
  await evalJS(`window.LOY_APP.closeMini()`); await sleep(100);
}

// ---------- T5: rules modal per engine ----------
for (const key of ["teang_len","kla_klouk","baccarat","ses_ku","catte","big_small_card","red_black_card","big_small","minipoker"]) {
  await evalJS(`window.LOY_APP.openModal('rules', { gameKey: ${JSON.stringify(key)} })`); await sleep(150);
  const has = await evalJS(`document.querySelector('#modalRoot')?.innerHTML.length > 50`);
  await evalJS(`window.LOY_APP.closeModal()`); await sleep(80);
  has ? ok(`rules: ${key}`, "") : bad(`rules: ${key}`, "no content");
}

// ---------- summary ----------
const errs = consoleErrs.length + pageErrs.length;
const passed = results.filter(r => r.pass).length;
const total = results.length;
console.log("\n===== RESULT =====");
console.log(`PASS ${passed}/${total}  |  consoleErrs=${consoleErrs.length}  pageErrs=${pageErrs.length}`);
for (const r of results) console.log(`${r.pass ? "✓" : "✗"}  ${r.name}${r.detail ? "  — " + r.detail : ""}`);
if (consoleErrs.length) { console.log("\n-- console errors --"); consoleErrs.slice(0,20).forEach(e => console.log("  " + e.slice(0,160))); }
if (pageErrs.length) { console.log("\n-- page exceptions --"); pageErrs.slice(0,20).forEach(e => console.log("  " + String(e).slice(0,160))); }
writeFileSync("E:/Cuts AnyThing/test_result_naga.json", JSON.stringify({ passed, total, consoleErrs, pageErrs, results }, null, 2));
ws.close();
process.exit(errs === 0 ? 0 : 2);
