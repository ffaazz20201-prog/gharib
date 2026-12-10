import { DurableObject } from "cloudflare:workers";

// ---------- الإعدادات (تقدر تعدلها) ----------
const MAX_LEN = 500; // أقصى طول للرسالة
const LIMITS = {
  msg: { count: 8, windowMs: 10_000 }, // 8 رسائل كل 10 ثواني
  skip: { count: 6, windowMs: 60_000 }, // 6 تخطيات كل دقيقة
  typ: { count: 20, windowMs: 10_000 }, // إشارات "يكتب الآن"
  img: { count: 1, windowMs: 30_000 }, // صورة وحدة كل 30 ثانية
};
const MAX_IMG_B64 = 300_000; // أقصى حجم للصورة (base64) ≈ 220 كيلوبايت
const MIN_TEXTS_BEFORE_IMG = 3; // لازم كل طرف يرسل كذا رسالة نصية قبل الصور
const MAX_CONN_PER_IP = 3; // أقصى اتصالات متزامنة لنفس الجهاز/الشبكة
const REPORTS_TO_BAN = 3; // عدد المبلغين المختلفين اللي يسبب حظر
const BAN_MS = 60 * 60 * 1000; // مدة الحظر: ساعة
const REPORT_WINDOW_MS = 24 * 60 * 60 * 1000;
// -----------------------------------------------

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/ws") {
      if (request.headers.get("Upgrade") !== "websocket") {
        return new Response("Expected WebSocket", { status: 426 });
      }
      // منع المواقع الثانية من استخدام السيرفر حقك
      const origin = request.headers.get("Origin");
      if (origin) {
        let host = "";
        try {
          host = new URL(origin).host;
        } catch {}
        if (host !== url.host) return new Response("Forbidden", { status: 403 });
      }
      const stub = env.LOBBY.get(env.LOBBY.idFromName("main"));
      return stub.fetch(request);
    }

    if (url.pathname === "/api/stats") {
      const key = url.searchParams.get("key") || "";
      if (!env.ADMIN_KEY || key !== env.ADMIN_KEY) {
        return new Response("Not found", { status: 404, headers: SEC });
      }
      const stub = env.LOBBY.get(env.LOBBY.idFromName("main"));
      return stub.fetch(new Request("https://internal/stats"));
    }

    if (url.pathname === "/stats") {
      return new Response(STATS_HTML, {
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
          "X-Frame-Options": "DENY",
          "Referrer-Policy": "no-referrer",
          "Content-Security-Policy":
            "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'",
        },
      });
    }

    return serveStatic(url.pathname);
  },
};

function send(ws, obj) {
  try {
    ws.send(JSON.stringify(obj));
  } catch {}
}

async function sha(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)]
    .slice(0, 8)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function hit(me, key) {
  const lim = LIMITS[key];
  const now = Date.now();
  const b = (me.rl[key] ??= [0, 0]);
  if (now - b[0] > lim.windowMs) {
    b[0] = now;
    b[1] = 0;
  }
  b[1]++;
  return b[1] <= lim.count;
}

function waitSecs(me, key) {
  const b = (me.rl[key] ??= [0, 0]);
  return Math.max(1, Math.ceil((b[0] + LIMITS[key].windowMs - Date.now()) / 1000));
}

function save(ws, att) {
  try {
    ws.serializeAttachment(att);
  } catch {}
}

export class Lobby extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    // رد تلقائي على النبض بدون ما يصحّي السيرفر (يوفر تكلفة)
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
    this.statsReady = null;
    this.statsToday = null;
    this.statsTotal = null;
    this.statsDay = null;
    this.statsDirty = false;
    this.alarmSet = false;
  }

  // ---------- إحصائيات إجمالية (أرقام فقط، بدون أي محتوى) ----------
  todayKey() {
    return new Date().toLocaleDateString("en-CA", { timeZone: "Asia/Riyadh" });
  }

  ensureStats() {
    if (!this.statsReady) {
      this.statsReady = (async () => {
        const total = (await this.ctx.storage.get("stats:total")) || {};
        this.statsTotal = { connections: 0, matches: 0, msgs: 0, imgs: 0, reports: 0, bans: 0, ...total };
        const day = this.todayKey();
        const today = (await this.ctx.storage.get("stats:" + day)) || {};
        this.statsDay = day;
        this.statsToday = {
          connections: 0, matches: 0, msgs: 0, imgs: 0, reports: 0, bans: 0, peak: 0, countries: {},
          ...today,
        };
      })();
    }
    return this.statsReady;
  }

  bump(field, cc) {
    if (!this.statsToday) return;
    const day = this.todayKey();
    if (day !== this.statsDay) {
      const oldDay = this.statsDay;
      const oldToday = this.statsToday;
      this.statsDay = day;
      this.statsToday = { connections: 0, matches: 0, msgs: 0, imgs: 0, reports: 0, bans: 0, peak: 0, countries: {} };
      this.ctx.storage.put("stats:" + oldDay, oldToday).catch(() => {});
    }
    this.statsToday[field] = (this.statsToday[field] || 0) + 1;
    this.statsTotal[field] = (this.statsTotal[field] || 0) + 1;
    if (cc) this.statsToday.countries[cc] = (this.statsToday.countries[cc] || 0) + 1;
    this.statsDirty = true;
    if (!this.alarmSet) {
      this.alarmSet = true;
      this.ctx.storage.setAlarm(Date.now() + 30_000).catch(() => {});
    }
  }

  async flushStats() {
    if (!this.statsDirty || !this.statsToday) return;
    this.statsDirty = false;
    await this.ctx.storage.put("stats:" + this.statsDay, this.statsToday);
    await this.ctx.storage.put("stats:total", this.statsTotal);
  }

  async alarm() {
    this.alarmSet = false;
    await this.ensureStats();
    await this.flushStats();
  }

  async fetch(request) {
    if (new URL(request.url).pathname === "/stats") {
      await this.ensureStats();
      await this.flushStats();
      return Response.json({
        online: this.ctx.getWebSockets().length,
        date: this.statsDay,
        today: this.statsToday,
        total: this.statsTotal,
      });
    }
    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    const ipHash = await sha(ip + (this.env.SALT || "gharib-salt"));
    const cc = (request.cf && request.cf.country) || "XX";
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);

    const banUntil = await this.ctx.storage.get("ban:" + ipHash);
    if (banUntil && banUntil > Date.now()) return this.reject(client, server, "banned");

    const open = this.ctx
      .getWebSockets()
      .filter((w) => w.deserializeAttachment()?.ip === ipHash).length;
    if (open >= MAX_CONN_PER_IP) return this.reject(client, server, "too_many");

    const id = crypto.randomUUID();
    this.ctx.acceptWebSocket(server, [id]);
    save(server, {
      id,
      ip: ipHash,
      cc,
      partner: null,
      last: null,
      state: "idle",
      n: 0, // عدد الرسائل النصية اللي أرسلها في المحادثة الحالية
      rl: { msg: [0, 0], skip: [0, 0], typ: [0, 0], img: [0, 0] },
    });
    await this.ensureStats();
    this.bump("connections", cc);
    const onlineNow = this.ctx.getWebSockets().length;
    if (this.statsToday && onlineNow > this.statsToday.peak) {
      this.statsToday.peak = onlineNow;
      this.statsDirty = true;
    }
    send(server, { t: "hello", online: onlineNow });
    return new Response(null, { status: 101, webSocket: client });
  }

  reject(client, server, code) {
    server.accept();
    send(server, { t: "error", code });
    server.close(1008, code);
    return new Response(null, { status: 101, webSocket: client });
  }

  // ---------- أحداث الاتصال ----------
  async webSocketMessage(ws, message) {
    await this.ensureStats();
    if (typeof message !== "string" || message.length > MAX_IMG_B64 + 200) return;
    if (message.length > 4000 && !message.startsWith('{"t":"img"')) return;
    let data;
    try {
      data = JSON.parse(message);
    } catch {
      return;
    }
    const me = ws.deserializeAttachment();
    if (!me || !data || typeof data.t !== "string") return;

    switch (data.t) {
      case "find":
        this.find(ws, me);
        break;
      case "msg":
        this.relayMessage(ws, me, data);
        break;
      case "img":
        this.relayImage(ws, me, data);
        break;
      case "typing":
        if (me.state === "chatting" && hit(me, "typ")) {
          const p = this.partnerSocket(me);
          if (p) send(p, { t: "typing", on: !!data.on });
        }
        break;
      case "report":
        await this.report(ws, me);
        break;
      case "leave":
        this.endChat(ws, me);
        break;
    }
    save(ws, me);
  }

  webSocketClose(ws) {
    this.cleanup(ws);
    try {
      ws.close(1000, "bye");
    } catch {}
  }

  webSocketError(ws) {
    this.cleanup(ws);
  }

  cleanup(ws) {
    const me = ws.deserializeAttachment();
    if (me) this.endChat(ws, me);
  }

  // ---------- المنطق ----------
  partnerSocket(me) {
    if (!me.partner) return null;
    return this.ctx.getWebSockets(me.partner)[0] || null;
  }

  endChat(ws, me) {
    if (me.partner) {
      const pws = this.partnerSocket(me);
      const p = pws && pws.deserializeAttachment();
      if (p && p.partner === me.id) {
        p.partner = null;
        p.state = "idle";
        p.n = 0;
        p.last = me.id;
        save(pws, p);
        send(pws, { t: "partner_left" });
      }
      me.last = me.partner;
    }
    me.partner = null;
    me.state = "idle";
    me.n = 0;
    save(ws, me);
  }

  find(ws, me) {
    if (!hit(me, "skip")) {
      save(ws, me);
      send(ws, { t: "rate", wait: waitSecs(me, "skip") });
      return;
    }
    this.endChat(ws, me);

    for (const other of this.ctx.getWebSockets()) {
      const o = other.deserializeAttachment();
      if (!o || o.id === me.id || o.state !== "waiting") continue;
      if (o.ip === me.ip) continue; // نفس الجهاز/الشبكة
      if (o.id === me.last || o.last === me.id) continue; // لا نعيد نفس الشخص
      me.partner = o.id;
      me.state = "chatting";
      me.n = 0;
      o.partner = me.id;
      o.state = "chatting";
      o.n = 0;
      save(ws, me);
      save(other, o);
      this.bump("matches");
      send(ws, { t: "matched", cc: o.cc || "XX" });
      send(other, { t: "matched", cc: me.cc || "XX" });
      return;
    }

    me.state = "waiting";
    save(ws, me);
    send(ws, { t: "waiting", online: this.ctx.getWebSockets().length });
  }

  relayMessage(ws, me, data) {
    if (me.state !== "chatting") return;
    if (!hit(me, "msg")) {
      send(ws, { t: "rate_msg", wait: waitSecs(me, "msg") });
      return;
    }
    const text = String(data.text ?? "")
      // نشيل الرموز الخفية ورموز قلب الاتجاه (تُستخدم في التلاعب بالنص)
      .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u200B-\u200F\u202A-\u202E\u2066-\u2069]/g, "")
      .trim()
      .slice(0, MAX_LEN);
    if (!text) return;
    const p = this.partnerSocket(me);
    if (p) {
      send(p, { t: "msg", text });
      me.n = (me.n || 0) + 1;
      this.bump("msgs");
    }
  }

  relayImage(ws, me, data) {
    if (me.state !== "chatting") return;
    const p = this.partnerSocket(me);
    const pa = p && p.deserializeAttachment();
    if (!p || !pa) return;
    const d = data.data;
    // نقبل JPEG فقط (الواجهة تحوّل كل الصور لـ JPEG) ونرفض أي شي ثاني
    if (
      typeof d !== "string" ||
      d.length > MAX_IMG_B64 ||
      !d.startsWith("/9j/") ||
      !/^[A-Za-z0-9+/]+={0,2}$/.test(d)
    ) {
      send(ws, { t: "img_denied", reason: "invalid" });
      return;
    }
    if ((me.n || 0) < MIN_TEXTS_BEFORE_IMG || (pa.n || 0) < MIN_TEXTS_BEFORE_IMG) {
      send(ws, { t: "img_denied", reason: "not_ready" });
      return;
    }
    if (!hit(me, "img")) {
      send(ws, { t: "img_denied", reason: "rate", wait: waitSecs(me, "img") });
      return;
    }
    send(p, { t: "img", data: d });
    this.bump("imgs");
    send(ws, { t: "img_ok" });
  }

  async report(ws, me) {
    if (!me.partner) return;
    const pws = this.partnerSocket(me);
    const p = pws && pws.deserializeAttachment();
    this.endChat(ws, me);
    send(ws, { t: "reported" });
    this.bump("reports");
    if (!p) return;

    const key = "rep:" + p.ip;
    const now = Date.now();
    let rec = await this.ctx.storage.get(key);
    if (!rec || now - rec.first > REPORT_WINDOW_MS) rec = { first: now, by: [] };
    if (!rec.by.includes(me.ip)) rec.by.push(me.ip);
    await this.ctx.storage.put(key, rec);

    if (rec.by.length >= REPORTS_TO_BAN) {
      await this.ctx.storage.put("ban:" + p.ip, now + BAN_MS);
      this.bump("bans");
      await this.ctx.storage.delete(key);
      for (const w of this.ctx.getWebSockets()) {
        if (w.deserializeAttachment()?.ip === p.ip) {
          send(w, { t: "error", code: "banned" });
          this.cleanup(w);
          try {
            w.close(1008, "banned");
          } catch {}
        }
      }
    }
  }
}

// ---------- ملفات الواجهة (مدمجة داخل الملف عشان النشر يكون أسهل) ----------
const HTML = "<!doctype html>\n<html lang=\"ar\" dir=\"rtl\">\n<head>\n  <meta charset=\"utf-8\">\n  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1, viewport-fit=cover\">\n  <meta name=\"theme-color\" content=\"#0e1830\">\n  <title>غريب — دردشة نصية مجهولة مع شخص ما تعرفه</title>\n  <meta name=\"description\" content=\"غريب يربطك بشخص عشوائي لدردشة نصية مجهولة. بدون اسم، بدون تسجيل، والرسائل ما تنحفظ.\">\n  <link rel=\"icon\" href=\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Ccircle cx='24' cy='32' r='16' fill='%23f2b84b'/%3E%3Ccircle cx='40' cy='32' r='16' fill='%2322355c' fill-opacity='.9'/%3E%3C/svg%3E\">\n  <link rel=\"preconnect\" href=\"https://fonts.googleapis.com\">\n  <link rel=\"preconnect\" href=\"https://fonts.gstatic.com\" crossorigin>\n  <link href=\"https://fonts.googleapis.com/css2?family=Aref+Ruqaa:wght@700&family=IBM+Plex+Sans+Arabic:wght@400;600&display=swap\" rel=\"stylesheet\">\n  <link rel=\"stylesheet\" href=\"/style.css\">\n</head>\n<body>\n\n  <!-- الشاشة الرئيسية -->\n  <main id=\"home\" class=\"screen\">\n    <div class=\"lang-toggle\" role=\"group\" aria-label=\"Language / اللغة\">\n      <button id=\"langAr\" type=\"button\">عربي</button>\n      <button id=\"langEn\" type=\"button\">English</button>\n    </div>\n    <div class=\"orbs\" id=\"orbsHome\" aria-hidden=\"true\"><span class=\"orb a\"></span><span class=\"orb b\"></span></div>\n    <h1>غريب</h1>\n    <p class=\"lead\" id=\"lead\">دردشة نصية مع شخص ما تعرفه.<br>بدون اسم وبدون تسجيل، والرسائل ما تنحفظ.</p>\n\n    <ul class=\"rules\" id=\"rules\">\n      <li>ممنوع الإساءة والتحرش والاحتيال.</li>\n      <li>يظهر للطرف الثاني اسم دولتك فقط، بدون أي بيانات ثانية.</li>\n      <li>لا تشارك رقمك أو بياناتك مع أحد.</li>\n      <li>الصور توصل مغبّشة وما تنحفظ، وتنفتح بعد ما تتبادلون كم رسالة.</li>\n      <li>الشخص اللي يبلّغ عنه ٣ أشخاص ينحظر لمدة ساعة.</li>\n    </ul>\n\n    <label class=\"check\">\n      <input type=\"checkbox\" id=\"age\">\n      <span id=\"ageLabel\">عمري ١٨ سنة أو أكثر، وأوافق على القواعد</span>\n    </label>\n\n    <button id=\"start\" class=\"primary\" disabled>ابدأ المحادثة</button>\n    <p id=\"homeNote\" class=\"note\" role=\"status\"></p>\n    <noscript><p class=\"note\">الموقع يحتاج تفعيل جافاسكربت.</p></noscript>\n  </main>\n\n  <!-- شاشة المحادثة -->\n  <section id=\"chat\" class=\"screen\" hidden>\n    <header class=\"bar\">\n      <div class=\"who\">\n        <div class=\"orbs mini\" id=\"orbsChat\" aria-hidden=\"true\"><span class=\"orb a\"></span><span class=\"orb b\"></span></div>\n        <span id=\"status\" role=\"status\">جاري الاتصال…</span>\n      </div>\n      <div class=\"actions\">\n        <button id=\"skip\" class=\"ghost\" disabled>تخطي</button>\n        <button id=\"report\" class=\"ghost danger\" disabled>إبلاغ</button>\n        <button id=\"leave\" class=\"ghost\">خروج</button>\n      </div>\n    </header>\n\n    <div id=\"log\" aria-live=\"polite\"></div>\n    <div id=\"typing\" class=\"typing\" hidden><span id=\"typingLabel\">يكتب</span><span class=\"dots\"><i></i><i></i><i></i></span></div>\n\n    <form id=\"form\" autocomplete=\"off\">\n      <button id=\"attach\" class=\"icon-btn\" type=\"button\" aria-label=\"إرسال صورة\" disabled>\n        <svg viewBox=\"0 0 24 24\" width=\"22\" height=\"22\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><rect x=\"3\" y=\"4\" width=\"18\" height=\"16\" rx=\"3\"/><circle cx=\"9\" cy=\"10\" r=\"1.8\"/><path d=\"M21 16l-5-5-8 8\"/></svg>\n      </button>\n      <input type=\"file\" id=\"file\" accept=\"image/*\" hidden>\n      <textarea id=\"input\" rows=\"1\" maxlength=\"500\" placeholder=\"اكتب رسالتك…\" enterkeyhint=\"send\" disabled></textarea>\n      <button id=\"send\" class=\"primary\" type=\"submit\" disabled>إرسال</button>\n    </form>\n  </section>\n\n  <script src=\"/app.js\"></script>\n</body>\n</html>\n";
const CSS = ":root {\n  --night: #0e1830;\n  --night-2: #16233f;\n  --dusk: #22355c;\n  --saffron: #f2b84b;\n  --sand: #f4ecdc;\n  --mist: #9bb0d1;\n  --rose: #ef7a6e;\n  --line: rgba(244, 236, 220, 0.12);\n  --font-body: \"IBM Plex Sans Arabic\", \"Noto Sans Arabic\", \"Segoe UI\", Tahoma, system-ui, sans-serif;\n  --font-display: \"Aref Ruqaa\", \"Noto Naskh Arabic\", \"Traditional Arabic\", serif;\n}\n\n* { box-sizing: border-box; }\n\nhtml, body { height: 100%; margin: 0; }\n\nbody {\n  background: var(--night);\n  color: var(--sand);\n  font: 400 16px/1.7 var(--font-body);\n  -webkit-text-size-adjust: 100%;\n}\n\n[hidden] { display: none !important; }\n\nbutton, textarea, input { font: inherit; color: inherit; }\n\n:focus-visible { outline: 3px solid var(--saffron); outline-offset: 2px; }\n\n/* ---------- الشاشات ---------- */\n.screen { min-height: 100dvh; }\n\n#home {\n  display: flex;\n  flex-direction: column;\n  align-items: center;\n  justify-content: center;\n  gap: 1rem;\n  max-width: 30rem;\n  margin: 0 auto;\n  padding: 2rem 1.5rem calc(2rem + env(safe-area-inset-bottom));\n  text-align: center;\n}\n\nh1 {\n  margin: 0;\n  font: 700 4.5rem/1.1 var(--font-display);\n  letter-spacing: 0;\n}\n\n.lead { margin: 0; color: var(--mist); font-size: 1.125rem; }\n\n.rules {\n  margin: 0.5rem 0 0;\n  padding: 0;\n  list-style: none;\n  text-align: start;\n  color: var(--mist);\n  font-size: 0.9375rem;\n  border-inline-start: 2px solid var(--saffron);\n  padding-inline-start: 1rem;\n}\n\n.check {\n  display: flex;\n  align-items: center;\n  gap: 0.6rem;\n  cursor: pointer;\n  text-align: start;\n}\n.check input { width: 1.25rem; height: 1.25rem; accent-color: var(--saffron); flex: none; }\n\n.note { min-height: 1.5rem; margin: 0; color: var(--rose); font-size: 0.9375rem; }\n\n/* ---------- الأزرار ---------- */\n.primary {\n  min-height: 3rem;\n  padding: 0 1.75rem;\n  border: 0;\n  border-radius: 999px;\n  background: var(--saffron);\n  color: #2a1e05;\n  font-weight: 600;\n  cursor: pointer;\n}\n.primary:disabled { opacity: 0.4; cursor: not-allowed; }\n.primary:not(:disabled):active { transform: scale(0.97); }\n\n.ghost {\n  min-height: 2.5rem;\n  padding: 0 0.85rem;\n  border: 1px solid var(--line);\n  border-radius: 999px;\n  background: transparent;\n  cursor: pointer;\n  font-size: 0.9375rem;\n}\n.ghost:disabled { opacity: 0.35; cursor: not-allowed; }\n.ghost.danger { color: var(--rose); }\n\n/* ---------- الدائرتان: شخصان غريبان ---------- */\n.orbs {\n  position: relative;\n  width: 15rem;\n  height: 6rem;\n  margin-bottom: 0.5rem;\n}\n.orb {\n  position: absolute;\n  top: 50%;\n  inset-inline-start: 50%;\n  width: 5.5rem;\n  height: 5.5rem;\n  margin: -2.75rem 0 0 -2.75rem;\n  border-radius: 50%;\n}\n.orb.a { background: var(--saffron); transform: translateX(-4.2rem); }\n.orb.b { background: var(--dusk); box-shadow: inset 0 0 0 2px var(--mist); transform: translateX(4.2rem); mix-blend-mode: normal; }\n\n/* أثناء البحث: يقتربون من بعض ويبتعدون */\n.orbs.searching .a { animation: drift-a 2.2s ease-in-out infinite alternate; }\n.orbs.searching .b { animation: drift-b 2.2s ease-in-out infinite alternate; }\n@keyframes drift-a { from { transform: translateX(-4.2rem); } to { transform: translateX(-1.6rem); } }\n@keyframes drift-b { from { transform: translateX(4.2rem); }  to { transform: translateX(1.6rem); } }\n\n/* بعد الربط: يتداخلون */\n.orbs.matched .a { transform: translateX(-1.9rem); transition: transform 0.5s ease; }\n.orbs.matched .b { transform: translateX(1.9rem); transition: transform 0.5s ease; }\n\n.orbs.mini { width: 3rem; height: 1.5rem; margin: 0; flex: none; }\n.orbs.mini .orb { width: 1.5rem; height: 1.5rem; margin: -0.75rem 0 0 -0.75rem; }\n.orbs.mini .a { transform: translateX(-0.75rem); }\n.orbs.mini .b { transform: translateX(0.75rem); box-shadow: inset 0 0 0 1.5px var(--mist); }\n.orbs.mini.searching .a { animation-name: mini-a; }\n.orbs.mini.searching .b { animation-name: mini-b; }\n.orbs.mini.matched .a { transform: translateX(-0.35rem); }\n.orbs.mini.matched .b { transform: translateX(0.35rem); }\n@keyframes mini-a { from { transform: translateX(-0.9rem); } to { transform: translateX(-0.3rem); } }\n@keyframes mini-b { from { transform: translateX(0.9rem); }  to { transform: translateX(0.3rem); } }\n\n/* ---------- المحادثة ---------- */\n#chat {\n  display: flex;\n  flex-direction: column;\n  height: 100dvh;\n  max-width: 40rem;\n  margin: 0 auto;\n}\n\n.bar {\n  display: flex;\n  align-items: center;\n  justify-content: space-between;\n  gap: 0.5rem;\n  padding: max(0.75rem, env(safe-area-inset-top)) 1rem 0.75rem;\n  border-bottom: 1px solid var(--line);\n}\n.who { display: flex; align-items: center; gap: 0.6rem; min-width: 0; }\n#status { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-weight: 600; }\n.actions { display: flex; gap: 0.4rem; flex: none; }\n\n#log {\n  flex: 1;\n  display: flex;\n  flex-direction: column;\n  gap: 0.5rem;\n  padding: 1rem;\n  overflow-y: auto;\n  overscroll-behavior: contain;\n}\n\n.msg {\n  max-width: 82%;\n  padding: 0.55rem 0.9rem;\n  border-radius: 1.15rem;\n  white-space: pre-wrap;\n  overflow-wrap: anywhere;\n}\n.msg.me {\n  align-self: flex-start;\n  background: var(--saffron);\n  color: #2a1e05;\n  border-end-start-radius: 0.3rem;\n}\n.msg.them {\n  align-self: flex-end;\n  background: var(--dusk);\n  border-end-end-radius: 0.3rem;\n}\n.sys {\n  align-self: center;\n  max-width: 90%;\n  color: var(--mist);\n  font-size: 0.875rem;\n  text-align: center;\n}\n\n.typing { padding: 0 1.25rem 0.4rem; color: var(--mist); font-size: 0.875rem; }\n.dots i {\n  display: inline-block;\n  width: 0.3rem; height: 0.3rem;\n  margin-inline-start: 0.2rem;\n  border-radius: 50%;\n  background: var(--mist);\n  animation: blink 1.2s infinite;\n}\n.dots i:nth-child(2) { animation-delay: 0.2s; }\n.dots i:nth-child(3) { animation-delay: 0.4s; }\n@keyframes blink { 0%, 80%, 100% { opacity: 0.2; } 40% { opacity: 1; } }\n\n#form {\n  display: flex;\n  align-items: flex-end;\n  gap: 0.5rem;\n  padding: 0.75rem 1rem max(0.75rem, env(safe-area-inset-bottom));\n  border-top: 1px solid var(--line);\n}\n#input {\n  flex: 1;\n  min-height: 3rem;\n  max-height: 7.5rem;\n  padding: 0.65rem 1rem;\n  border: 1px solid var(--line);\n  border-radius: 1.5rem;\n  background: var(--night-2);\n  resize: none;\n  line-height: 1.5;\n}\n#input:disabled { opacity: 0.5; }\n#input::placeholder { color: var(--mist); }\n\n/* ---------- الصور ---------- */\n.icon-btn {\n  display: grid;\n  place-items: center;\n  flex: none;\n  width: 3rem;\n  height: 3rem;\n  border: 1px solid var(--line);\n  border-radius: 50%;\n  background: transparent;\n  cursor: pointer;\n}\n.icon-btn:disabled { opacity: 0.35; cursor: not-allowed; }\n\n.msg.img { position: relative; padding: 0.25rem; overflow: hidden; }\n.msg.img img {\n  display: block;\n  width: auto;\n  height: auto;\n  max-width: min(18rem, 72vw);\n  max-height: 20rem;\n  border-radius: 0.9rem;\n}\n.msg.img.veiled img { filter: blur(26px); }\n.veil {\n  position: absolute;\n  inset: 0;\n  border: 0;\n  background: rgba(14, 24, 48, 0.5);\n  color: var(--sand);\n  font-weight: 600;\n  cursor: pointer;\n}\n\n@media (prefers-reduced-motion: reduce) {\n  .orbs.searching .orb, .dots i { animation: none; }\n  .orbs.matched .orb { transition: none; }\n}\n\n.msg.img div.veil { display: grid; place-items: center; text-align: center; padding: 0.5rem; }\n\n.lang-toggle { display: flex; gap: .4rem; justify-content: center; margin-bottom: 1.25rem; }\n.lang-toggle button { background: transparent; color: #9bb0d1; border: 1px solid rgba(244,236,220,.18); border-radius: 999px; padding: .35rem 1.1rem; font: inherit; cursor: pointer; }\n.lang-toggle button.active { background: #f2b84b; color: #2a1e05; border-color: transparent; font-weight: 600; }\n\n#log > * { flex: none; }\n";
const JS = "(() => {\n  \"use strict\";\n\n  const $ = (id) => document.getElementById(id);\n  const el = {\n    home: $(\"home\"), chat: $(\"chat\"), age: $(\"age\"), start: $(\"start\"), homeNote: $(\"homeNote\"),\n    orbsChat: $(\"orbsChat\"), status: $(\"status\"), log: $(\"log\"), typing: $(\"typing\"),\n    form: $(\"form\"), input: $(\"input\"), send: $(\"send\"),\n    skip: $(\"skip\"), report: $(\"report\"), leave: $(\"leave\"),\n    attach: $(\"attach\"), file: $(\"file\"),\n    lead: $(\"lead\"), rules: $(\"rules\"), ageLabel: $(\"ageLabel\"), typingLabel: $(\"typingLabel\"),\n    langAr: $(\"langAr\"), langEn: $(\"langEn\"),\n  };\n\n  const AGE_KEY = \"gharib_age_ok\";\n  const MAX_B64 = 290000; // لازم يكون أقل من حد السيرفر\n  // home | connecting | searching | chatting | ended\n  let mode = \"home\";\n  let ws = null;\n  let wantOpen = false;\n  let retries = 0;\n  let pingTimer = null;\n  let typingOn = false;\n  let typingStopTimer = null;\n  let typingHideTimer = null;\n  let pendingImg = null; // الصورة اللي تنتظر تأكيد السيرفر\n\n\n  // ---------- اللغة (عربي / English) ----------\n  const STRINGS = {\n    ar: {\n      title: \"غريب — دردشة نصية مجهولة مع شخص ما تعرفه\",\n      lead: \"دردشة نصية مع شخص ما تعرفه.<br>بدون اسم وبدون تسجيل، والرسائل ما تنحفظ.\",\n      rules: [\n        \"ممنوع الإساءة والتحرش والاحتيال.\",\n        \"يظهر للطرف الثاني اسم دولتك فقط، بدون أي بيانات ثانية.\",\n        \"لا تشارك رقمك أو بياناتك مع أحد.\",\n        \"الصور توصل مغبّشة وما تنحفظ، وتنفتح بعد ما تتبادلون كم رسالة.\",\n        \"الشخص اللي يبلّغ عنه ٣ أشخاص ينحظر لمدة ساعة.\",\n      ],\n      ageLabel: \"عمري ١٨ سنة أو أكثر، وأوافق على القواعد\",\n      start: \"ابدأ المحادثة\", skip: \"تخطي\", newPerson: \"شخص جديد\",\n      report: \"إبلاغ\", leave: \"خروج\", typing: \"يكتب\",\n      attachLabel: \"إرسال صورة\", placeholder: \"اكتب رسالتك…\", send: \"إرسال\",\n      stConnecting: \"جاري الاتصال…\", stSearching: \"نبحث عن شخص…\",\n      stChatting: \"أنت تتكلم مع غريب\", stEnded: \"انتهت المحادثة\",\n      imgAlt: \"صورة\", imgVeil: \"صورة. اضغط للعرض\", imgSending: \"جاري الإرسال…\",\n      imgSent: \"✓ انرسلت\", imgFailedEnded: \"ما وصلت — انتهت المحادثة\",\n      imgDeniedNotReady: \"ما انرسلت — تبادلوا كم رسالة نصية أول\",\n      imgDeniedRate: \"ما انرسلت — انتظر {wait} ثانية\",\n      imgDeniedInvalid: \"ما انرسلت — الصورة غير مدعومة\",\n      reconnecting: \"انقطع الاتصال، نعيد المحاولة…\",\n      connectFailed: \"ما قدرنا نتصل. تأكد من الإنترنت واضغط «شخص جديد».\",\n      matchedPlain: \"انربطت مع شخص غريب. ابدأ بالسلام 👋\",\n      matchedCountry: \"انربطت مع غريب من {name} {flag} ابدأ بالسلام 👋\",\n      onlineSearching: \"{n} شخص متصل الآن. نبحث لك عن واحد…\",\n      searchingSys: \"نبحث لك عن شخص…\",\n      partnerLeft: \"الطرف الثاني غادر المحادثة.\",\n      reported: \"وصلنا بلاغك. اضغط «شخص جديد» للمتابعة.\",\n      skipRate: \"تخطيت كثير. انتظر {wait} ثانية وجرّب مرة ثانية.\",\n      msgRate: \"أرسلت رسائل كثيرة بسرعة. انتظر {wait} ثانية.\",\n      banned: \"تم إيقافك مؤقتًا بسبب بلاغات متعددة. جرّب لاحقًا.\",\n      tooMany: \"عندك اتصالات مفتوحة كثيرة. أغلق التبويبات الثانية وحاول من جديد.\",\n      reportConfirm: \"تبي تبلّغ عن هذا الشخص؟ بننهي المحادثة.\",\n      imgTooBig: \"اختر صورة بحجم أقل من ٢٠ ميغا.\",\n      imgUnsupported: \"هذا النوع من الصور غير مدعوم أو الصورة كبيرة. جرّب صورة ثانية.\",\n    },\n    en: {\n      title: \"Gharib — Anonymous text chat with a stranger\",\n      lead: \"Text chat with someone you don't know.<br>No name, no sign-up, and messages are never saved.\",\n      rules: [\n        \"No abuse, harassment, or scams.\",\n        \"Only your country name is shown to the other person — nothing else.\",\n        \"Never share your number or personal details with anyone.\",\n        \"Images arrive blurred and are never saved; they unlock after you exchange a few messages.\",\n        \"Anyone reported by 3 people is banned for one hour.\",\n      ],\n      ageLabel: \"I am 18 or older and I agree to the rules\",\n      start: \"Start chatting\", skip: \"Skip\", newPerson: \"New person\",\n      report: \"Report\", leave: \"Leave\", typing: \"typing\",\n      attachLabel: \"Send an image\", placeholder: \"Type your message…\", send: \"Send\",\n      stConnecting: \"Connecting…\", stSearching: \"Finding someone…\",\n      stChatting: \"You're chatting with a stranger\", stEnded: \"Chat ended\",\n      imgAlt: \"Image\", imgVeil: \"Image. Tap to view\", imgSending: \"Sending…\",\n      imgSent: \"✓ Sent\", imgFailedEnded: \"Not delivered — chat ended\",\n      imgDeniedNotReady: \"Not sent — exchange a few text messages first\",\n      imgDeniedRate: \"Not sent — wait {wait} seconds\",\n      imgDeniedInvalid: \"Not sent — image not supported\",\n      reconnecting: \"Connection lost, reconnecting…\",\n      connectFailed: \"Couldn't connect. Check your internet and tap “New person”.\",\n      matchedPlain: \"You're matched with a stranger. Say hello 👋\",\n      matchedCountry: \"You're matched with a stranger from {name} {flag} Say hello 👋\",\n      onlineSearching: \"{n} people online now. Finding you one…\",\n      searchingSys: \"Finding you someone…\",\n      partnerLeft: \"The other person left the chat.\",\n      reported: \"Report received. Tap “New person” to continue.\",\n      skipRate: \"Too many skips. Wait {wait} seconds and try again.\",\n      msgRate: \"You're sending too fast. Wait {wait} seconds.\",\n      banned: \"You've been temporarily suspended due to multiple reports. Try again later.\",\n      tooMany: \"Too many open connections. Close other tabs and try again.\",\n      reportConfirm: \"Report this person? The chat will end.\",\n      imgTooBig: \"Please choose an image under 20 MB.\",\n      imgUnsupported: \"That image type isn't supported, or it's too large. Try another image.\",\n    },\n  };\n\n  let lang = \"ar\";\n  try {\n    lang = localStorage.getItem(\"gharib_lang\") ||\n      ((navigator.language || \"ar\").toLowerCase().startsWith(\"ar\") ? \"ar\" : \"en\");\n  } catch {}\n  if (lang !== \"ar\" && lang !== \"en\") lang = \"ar\";\n\n  function t(key, vars) {\n    let s = (STRINGS[lang] && STRINGS[lang][key]) || STRINGS.ar[key] || key;\n    if (vars) for (const k in vars) s = s.split(\"{\" + k + \"}\").join(vars[k]);\n    return s;\n  }\n\n  function applyLang() {\n    document.documentElement.lang = lang;\n    document.documentElement.dir = lang === \"ar\" ? \"rtl\" : \"ltr\";\n    document.title = t(\"title\");\n    el.lead.innerHTML = t(\"lead\");\n    [...el.rules.children].forEach((li, i) => { li.textContent = STRINGS[lang].rules[i]; });\n    el.ageLabel.textContent = t(\"ageLabel\");\n    el.start.textContent = t(\"start\");\n    el.report.textContent = t(\"report\");\n    el.leave.textContent = t(\"leave\");\n    el.typingLabel.textContent = t(\"typing\");\n    el.attach.setAttribute(\"aria-label\", t(\"attachLabel\"));\n    el.input.placeholder = t(\"placeholder\");\n    el.send.textContent = t(\"send\");\n    el.langAr.classList.toggle(\"active\", lang === \"ar\");\n    el.langEn.classList.toggle(\"active\", lang === \"en\");\n    setMode(mode);\n  }\n\n  function setLang(l) {\n    lang = l;\n    try { localStorage.setItem(\"gharib_lang\", l); } catch {}\n    applyLang();\n  }\n  el.langAr.addEventListener(\"click\", () => setLang(\"ar\"));\n  el.langEn.addEventListener(\"click\", () => setLang(\"en\"));\n\n  // ---------- الشاشة الرئيسية ----------\n  applyLang();\n  try { el.age.checked = localStorage.getItem(AGE_KEY) === \"1\"; } catch {}\n  el.start.disabled = !el.age.checked;\n\n  el.age.addEventListener(\"change\", () => {\n    el.start.disabled = !el.age.checked;\n    try { localStorage.setItem(AGE_KEY, el.age.checked ? \"1\" : \"0\"); } catch {}\n  });\n\n  el.start.addEventListener(\"click\", () => {\n    if (!el.age.checked) return;\n    el.homeNote.textContent = \"\";\n    openChat();\n  });\n\n  function openChat() {\n    el.home.hidden = true;\n    el.chat.hidden = false;\n    clearLog();\n    wantOpen = true;\n    retries = 0;\n    connect();\n  }\n\n  function goHome(note) {\n    wantOpen = false;\n    stopPing();\n    if (ws) { try { ws.close(1000); } catch {} ws = null; }\n    setMode(\"home\");\n    el.chat.hidden = true;\n    el.home.hidden = false;\n    el.homeNote.textContent = note || \"\";\n  }\n\n  // ---------- الحالة ----------\n  function setMode(m) {\n    mode = m;\n    const chatting = m === \"chatting\";\n    el.input.disabled = !chatting;\n    el.send.disabled = !chatting;\n    el.attach.disabled = !chatting;\n    el.report.disabled = !chatting;\n    el.skip.disabled = m === \"searching\" || m === \"connecting\";\n    el.skip.textContent = m === \"ended\" ? t(\"newPerson\") : t(\"skip\");\n    el.orbsChat.classList.toggle(\"searching\", m === \"searching\" || m === \"connecting\");\n    el.orbsChat.classList.toggle(\"matched\", chatting);\n    el.status.textContent = {\n      connecting: t(\"stConnecting\"),\n      searching: t(\"stSearching\"),\n      chatting: t(\"stChatting\"),\n      ended: t(\"stEnded\"),\n      home: \"\",\n    }[m];\n    if (chatting) el.input.focus();\n    if (!chatting) hideTyping();\n  }\n\n  // ---------- الرسائل ----------\n  function nearBottom() {\n    return el.log.scrollHeight - el.log.scrollTop - el.log.clientHeight < 80;\n  }\n  function pushNode(node) {\n    const stick = nearBottom();\n    el.log.appendChild(node);\n    if (stick) el.log.scrollTop = el.log.scrollHeight;\n  }\n  function addMsg(kind, text) {\n    const d = document.createElement(\"div\");\n    d.className = \"msg \" + kind;\n    d.textContent = text; // textContent فقط: آمن من الحقن\n    pushNode(d);\n  }\n  function addSys(text) {\n    const d = document.createElement(\"div\");\n    d.className = \"sys\";\n    d.textContent = text;\n    pushNode(d);\n  }\n  function clearLog() { el.log.textContent = \"\"; pendingImg = null; }\n\n  function addImg(kind, b64, sending) {\n    const stick = nearBottom();\n    const wrap = document.createElement(\"div\");\n    wrap.className = \"msg img \" + kind;\n    const img = new Image();\n    img.alt = t(\"imgAlt\");\n    img.src = \"data:image/jpeg;base64,\" + b64;\n    img.onload = () => { if (stick) el.log.scrollTop = el.log.scrollHeight; };\n    wrap.appendChild(img);\n    if (kind === \"them\") {\n      wrap.classList.add(\"veiled\");\n      const veil = document.createElement(\"button\");\n      veil.type = \"button\";\n      veil.className = \"veil\";\n      veil.textContent = t(\"imgVeil\");\n      veil.addEventListener(\"click\", () => { wrap.classList.remove(\"veiled\"); veil.remove(); });\n      wrap.appendChild(veil);\n    }\n    if (sending) {\n      const veil = document.createElement(\"div\");\n      veil.className = \"veil sending\";\n      veil.textContent = t(\"imgSending\");\n      wrap.appendChild(veil);\n    }\n    pushNode(wrap);\n    return wrap;\n  }\n\n  // تصغير الصورة وتحويلها JPEG (يشيل بيانات الموقع والكاميرا من الصورة)\n  async function compress(file) {\n    const bmp = await createImageBitmap(file);\n    let max = 1024;\n    const qualities = [0.72, 0.6, 0.5, 0.45, 0.4];\n    for (const q of qualities) {\n      const scale = Math.min(1, max / Math.max(bmp.width, bmp.height));\n      const w = Math.max(1, Math.round(bmp.width * scale));\n      const h = Math.max(1, Math.round(bmp.height * scale));\n      const canvas = document.createElement(\"canvas\");\n      canvas.width = w; canvas.height = h;\n      const ctx = canvas.getContext(\"2d\");\n      ctx.fillStyle = \"#fff\";\n      ctx.fillRect(0, 0, w, h);\n      ctx.drawImage(bmp, 0, 0, w, h);\n      const url = canvas.toDataURL(\"image/jpeg\", q);\n      const b64 = url.slice(url.indexOf(\",\") + 1);\n      if (b64.length <= MAX_B64) { bmp.close && bmp.close(); return b64; }\n      max = Math.round(max * 0.8);\n    }\n    bmp.close && bmp.close();\n    throw new Error(\"too_big\");\n  }\n\n  function showTyping() {\n    el.typing.hidden = false;\n    clearTimeout(typingHideTimer);\n    typingHideTimer = setTimeout(hideTyping, 5000);\n  }\n  function hideTyping() {\n    el.typing.hidden = true;\n    clearTimeout(typingHideTimer);\n  }\n\n  // ---------- الاتصال ----------\n  function sendJSON(obj) {\n    if (ws && ws.readyState === 1) ws.send(JSON.stringify(obj));\n  }\n  function startPing() {\n    stopPing();\n    pingTimer = setInterval(() => { if (ws && ws.readyState === 1) ws.send(\"ping\"); }, 25000);\n  }\n  function stopPing() { clearInterval(pingTimer); pingTimer = null; }\n\n  function connect() {\n    setMode(\"connecting\");\n    const proto = location.protocol === \"https:\" ? \"wss\" : \"ws\";\n    const sock = new WebSocket(`${proto}://${location.host}/ws`);\n    ws = sock;\n\n    sock.onopen = () => {\n      retries = 0;\n      startPing();\n      sendJSON({ t: \"find\" });\n    };\n\n    sock.onmessage = (ev) => {\n      if (ev.data === \"pong\") return;\n      let m;\n      try { m = JSON.parse(ev.data); } catch { return; }\n      handle(m);\n    };\n\n    sock.onclose = () => {\n      stopPing();\n      if (ws !== sock || !wantOpen) return;\n      if (retries < 4) {\n        retries++;\n        setMode(\"connecting\");\n        addSys(t(\"reconnecting\"));\n        setTimeout(() => { if (wantOpen && ws === sock) connect(); }, 1000 * retries);\n      } else {\n        setMode(\"ended\");\n        addSys(t(\"connectFailed\"));\n      }\n    };\n  }\n\n  function matchedText(cc) {\n    if (!cc || cc === \"XX\" || cc === \"T1\") return t(\"matchedPlain\");\n    let name = cc;\n    try { name = new Intl.DisplayNames([lang], { type: \"region\" }).of(cc) || cc; } catch {}\n    const flag = [...cc].map((c) => String.fromCodePoint(0x1f1e6 + c.charCodeAt(0) - 65)).join(\"\");\n    return t(\"matchedCountry\", { name, flag });\n  }\n\n  function markPendingFailed() {\n    if (!pendingImg) return;\n    const v = pendingImg.querySelector(\".veil\");\n    if (v) v.textContent = t(\"imgFailedEnded\");\n    pendingImg = null;\n  }\n\n  function handle(m) {\n    switch (m.t) {\n      case \"waiting\":\n        clearLog();\n        setMode(\"searching\");\n        addSys(m.online > 1 ? t(\"onlineSearching\", { n: m.online }) : t(\"searchingSys\"));\n        break;\n      case \"matched\":\n        clearLog();\n        setMode(\"chatting\");\n        addSys(matchedText(m.cc));\n        break;\n      case \"msg\":\n        hideTyping();\n        addMsg(\"them\", String(m.text || \"\"));\n        break;\n      case \"img\":\n        hideTyping();\n        addImg(\"them\", String(m.data || \"\"));\n        break;\n      case \"img_ok\":\n        if (pendingImg) {\n          const v = pendingImg.querySelector(\".veil\");\n          if (v) { v.textContent = t(\"imgSent\"); setTimeout(() => v.remove(), 1500); }\n          pendingImg = null;\n        }\n        break;\n      case \"img_denied\": {\n        const reason =\n          m.reason === \"not_ready\" ? t(\"imgDeniedNotReady\") :\n          m.reason === \"rate\" ? t(\"imgDeniedRate\", { wait: m.wait }) :\n          t(\"imgDeniedInvalid\");\n        if (pendingImg) {\n          const v = pendingImg.querySelector(\".veil\");\n          if (v) v.textContent = reason;\n          pendingImg = null;\n        } else addSys(reason);\n        break;\n      }\n      case \"typing\":\n        m.on ? showTyping() : hideTyping();\n        break;\n      case \"partner_left\":\n        markPendingFailed();\n        setMode(\"ended\");\n        addSys(t(\"partnerLeft\"));\n        break;\n      case \"reported\":\n        markPendingFailed();\n        setMode(\"ended\");\n        addSys(t(\"reported\"));\n        break;\n      case \"rate\":\n        addSys(t(\"skipRate\", { wait: m.wait }));\n        break;\n      case \"rate_msg\":\n        addSys(t(\"msgRate\", { wait: m.wait }));\n        break;\n      case \"error\":\n        if (m.code === \"banned\") goHome(t(\"banned\"));\n        else if (m.code === \"too_many\") goHome(t(\"tooMany\"));\n        break;\n    }\n  }\n\n  // ---------- الأزرار ----------\n  el.skip.addEventListener(\"click\", () => {\n    if (!ws || ws.readyState !== 1) { retries = 0; connect(); return; }\n    sendJSON({ t: \"find\" });\n  });\n\n  el.report.addEventListener(\"click\", () => {\n    if (mode !== \"chatting\") return;\n    if (confirm(t(\"reportConfirm\"))) sendJSON({ t: \"report\" });\n  });\n\n  el.leave.addEventListener(\"click\", () => {\n    sendJSON({ t: \"leave\" });\n    goHome(\"\");\n  });\n\n  // ---------- الصور ----------\n  el.attach.addEventListener(\"click\", () => { if (mode === \"chatting\") el.file.click(); });\n\n  el.file.addEventListener(\"change\", async () => {\n    const f = el.file.files && el.file.files[0];\n    el.file.value = \"\";\n    if (!f || mode !== \"chatting\") return;\n    if (!f.type.startsWith(\"image/\") || f.size > 20 * 1024 * 1024) {\n      addSys(t(\"imgTooBig\"));\n      return;\n    }\n    try {\n      const b64 = await compress(f);\n      if (mode !== \"chatting\") return;\n      pendingImg = addImg(\"me\", b64, true);\n      sendJSON({ t: \"img\", data: b64 });\n    } catch {\n      addSys(t(\"imgUnsupported\"));\n    }\n  });\n\n  // ---------- الكتابة والإرسال ----------\n  function stopTyping() {\n    clearTimeout(typingStopTimer);\n    if (typingOn) { typingOn = false; sendJSON({ t: \"typing\", on: false }); }\n  }\n\n  el.input.addEventListener(\"input\", () => {\n    el.input.style.height = \"auto\";\n    el.input.style.height = Math.min(el.input.scrollHeight, 120) + \"px\";\n    if (mode !== \"chatting\") return;\n    if (!typingOn) { typingOn = true; sendJSON({ t: \"typing\", on: true }); }\n    clearTimeout(typingStopTimer);\n    typingStopTimer = setTimeout(stopTyping, 2000);\n  });\n\n  el.input.addEventListener(\"keydown\", (e) => {\n    if (e.key === \"Enter\" && !e.shiftKey && !e.isComposing) {\n      e.preventDefault();\n      el.form.requestSubmit();\n    }\n  });\n\n  el.form.addEventListener(\"submit\", (e) => {\n    e.preventDefault();\n    const text = el.input.value.trim();\n    if (!text || mode !== \"chatting\") return;\n    stopTyping();\n    sendJSON({ t: \"msg\", text });\n    addMsg(\"me\", text);\n    el.input.value = \"\";\n    el.input.style.height = \"auto\";\n    el.input.focus();\n  });\n})();\n";

const STATS_HTML = "<!doctype html>\n<html lang=\"ar\" dir=\"rtl\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>غريب — إحصائيات المالك</title>\n<style>\n  body { margin:0; background:#0e1830; color:#f4ecdc; font:400 16px/1.7 system-ui, sans-serif; padding:1.5rem 1rem 3rem; }\n  main { max-width:44rem; margin:0 auto; }\n  h1 { font-size:1.6rem; margin:0 0 .25rem; }\n  .sub { color:#9bb0d1; margin:0 0 1.25rem; font-size:.9rem; }\n  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(9.5rem,1fr)); gap:.75rem; }\n  .card { background:#16233f; border:1px solid rgba(244,236,220,.12); border-radius:1rem; padding:1rem; }\n  .card .n { font-size:1.9rem; font-weight:700; color:#f2b84b; line-height:1.2; }\n  .card .l { color:#9bb0d1; font-size:.9rem; }\n  .card .t { color:#9bb0d1; font-size:.8rem; }\n  h2 { font-size:1.1rem; margin:1.75rem 0 .5rem; }\n  ul { list-style:none; margin:0; padding:0; }\n  li { display:flex; justify-content:space-between; padding:.45rem .25rem; border-bottom:1px solid rgba(244,236,220,.08); }\n  input, button { font:inherit; border-radius:.75rem; padding:.7rem 1rem; }\n  input { width:100%; box-sizing:border-box; background:#16233f; color:#f4ecdc; border:1px solid rgba(244,236,220,.2); margin-bottom:.75rem; }\n  button { background:#f2b84b; color:#2a1e05; border:0; font-weight:700; cursor:pointer; width:100%; }\n  .err { color:#ef7a6e; min-height:1.5rem; }\n</style>\n</head>\n<body>\n<main>\n  <h1>إحصائيات «غريب»</h1>\n  <p class=\"sub\" id=\"updated\">أرقام إجمالية فقط — بدون أي محتوى محادثات.</p>\n  <div id=\"gate\">\n    <input id=\"key\" type=\"password\" placeholder=\"مفتاح المالك\" autocomplete=\"off\">\n    <button id=\"open\">فتح الإحصائيات</button>\n    <p class=\"err\" id=\"err\"></p>\n  </div>\n  <div id=\"dash\" hidden>\n    <div class=\"grid\" id=\"cards\"></div>\n    <h2>دول الزوار اليوم</h2>\n    <ul id=\"countries\"></ul>\n  </div>\n</main>\n<script>\n  const $ = (id) => document.getElementById(id);\n  const fmt = (n) => (n || 0).toLocaleString(\"ar-SA\");\n  function flag(cc) {\n    if (!cc || cc.length !== 2) return \"🌐\";\n    return [...cc].map((c) => String.fromCodePoint(0x1f1e6 + c.charCodeAt(0) - 65)).join(\"\");\n  }\n  function countryName(cc) {\n    try { return new Intl.DisplayNames([\"ar\"], { type: \"region\" }).of(cc) || cc; } catch { return cc; }\n  }\n  async function load() {\n    const key = localStorage.getItem(\"gharib_admin_key\") || \"\";\n    if (!key) return;\n    const res = await fetch(\"/api/stats?key=\" + encodeURIComponent(key));\n    if (!res.ok) {\n      localStorage.removeItem(\"gharib_admin_key\");\n      $(\"gate\").hidden = false; $(\"dash\").hidden = true;\n      $(\"err\").textContent = \"المفتاح غير صحيح.\";\n      return;\n    }\n    const s = await res.json();\n    $(\"gate\").hidden = true; $(\"dash\").hidden = false;\n    const t = s.today, tot = s.total;\n    const cards = [\n      [fmt(s.online), \"متصل الآن\", \"ذروة اليوم: \" + fmt(t.peak)],\n      [fmt(t.connections), \"دخول اليوم\", \"الإجمالي: \" + fmt(tot.connections)],\n      [fmt(t.matches), \"محادثات اليوم\", \"الإجمالي: \" + fmt(tot.matches)],\n      [fmt(t.msgs), \"رسائل اليوم\", \"الإجمالي: \" + fmt(tot.msgs)],\n      [fmt(t.imgs), \"صور اليوم\", \"الإجمالي: \" + fmt(tot.imgs)],\n      [fmt(t.reports), \"بلاغات اليوم\", \"الإجمالي: \" + fmt(tot.reports)],\n      [fmt(t.bans), \"حظر اليوم\", \"الإجمالي: \" + fmt(tot.bans)],\n    ];\n    $(\"cards\").innerHTML = cards.map(([n, l, sub]) =>\n      '<div class=\"card\"><div class=\"n\">' + n + '</div><div class=\"l\">' + l + '</div><div class=\"t\">' + sub + \"</div></div>\"\n    ).join(\"\");\n    const rows = Object.entries(t.countries || {}).sort((a, b) => b[1] - a[1]);\n    $(\"countries\").innerHTML = rows.length\n      ? rows.map(([cc, n]) => \"<li><span>\" + flag(cc) + \" \" + countryName(cc) + \"</span><b>\" + fmt(n) + \"</b></li>\").join(\"\")\n      : \"<li><span>لا زوار بعد اليوم</span></li>\";\n    $(\"updated\").textContent = \"آخر تحديث: \" + new Date().toLocaleTimeString(\"ar-SA\") + \" — يتجدد تلقائيًا كل ١٠ ثوانٍ\";\n  }\n  $(\"open\").addEventListener(\"click\", () => {\n    const k = $(\"key\").value.trim();\n    if (!k) return;\n    localStorage.setItem(\"gharib_admin_key\", k);\n    load();\n  });\n  load();\n  setInterval(load, 10000);\n</script>\n</body>\n</html>\n";

const SEC = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "Content-Security-Policy":
    "default-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self' wss: ws:; frame-ancestors 'none'",
};

const FILES = {
  "/": ["text/html; charset=utf-8", HTML],
  "/index.html": ["text/html; charset=utf-8", HTML],
  "/style.css": ["text/css; charset=utf-8", CSS],
  "/app.js": ["application/javascript; charset=utf-8", JS],
};

function serveStatic(pathname) {
  const f = FILES[pathname];
  if (!f) return new Response("Not found", { status: 404, headers: SEC });
  return new Response(f[1], {
    headers: { "Content-Type": f[0], "Cache-Control": "public, max-age=300", ...SEC },
  });
}
