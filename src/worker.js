// 살림짝 공유 공간: 두 기기의 기록을 맞춰 주는 작은 서버
// 기록은 기기에서 암호로 바뀐 채 들어온다. 열쇠는 초대 링크에만 있어서 여기서는 내용을 알 수 없다.
import { DurableObject } from "cloudflare:workers";
import { APK } from "./version.js";

const CORS = {
  "access-control-allow-origin": "*",
  "access-control-allow-headers": "authorization, content-type",
  "access-control-allow-methods": "GET, POST, PUT, DELETE, OPTIONS",
  "access-control-max-age": "86400",
};
const HEAD = { ...CORS, "cache-control": "no-store", "x-content-type-options": "nosniff" };
const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { ...HEAD, "content-type": "application/json; charset=utf-8" } });
const no = (status, error) => json({ error }, status);

const ID = /^[\w-]{20,64}$/, DEV = /^[\w-]{0,64}$/, TOKEN = /^[\w-]{40,64}$/;
const MAX_ROW = 200_000, MAX_PUSH = 4_000_000, MAX_PIC = 1_900_000;

export default {
  async fetch(req, env) {
    const path = new URL(req.url).pathname;
    if (!path.startsWith("/api/")) return env.ASSETS.fetch(req);
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
    // 한 집에 하나뿐인 저장 공간
    return env.HOME.get(env.HOME.idFromName("home")).fetch(req);
  },
};

export class Home extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.bad = { n: 0, at: 0 };
    this.sql.exec("CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT NOT NULL)");
    this.sql.exec("CREATE TABLE IF NOT EXISTS doc(id TEXT PRIMARY KEY, t INTEGER NOT NULL, seq INTEGER NOT NULL, dev TEXT NOT NULL, body TEXT NOT NULL)");
    this.sql.exec("CREATE INDEX IF NOT EXISTS doc_seq ON doc(seq)");
    this.sql.exec("CREATE TABLE IF NOT EXISTS pic(id TEXT PRIMARY KEY, body BLOB NOT NULL)");
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("p", "q"));
  }

  get(k) { return this.sql.exec("SELECT v FROM meta WHERE k = ?", k).toArray()[0]?.v ?? null; }
  put(k, v) { this.sql.exec("INSERT INTO meta(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v", k, String(v)); }

  async hash(s) {
    const b = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode("salimjjak:" + s)));
    return [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
  }
  // 열쇠가 맞는지. 글자 하나하나 끝까지 견줘서 걸린 시간으로 짐작하지 못하게 한다
  async ok(token) {
    const want = this.get("auth");
    if (!want || !TOKEN.test(token || "")) return false;
    const got = await this.hash(token);
    let d = want.length ^ got.length;
    for (let i = 0; i < got.length; i++) d |= got.charCodeAt(i) ^ want.charCodeAt(i);
    return d === 0;
  }
  tooMany() {
    const now = Date.now();
    if (now - this.bad.at > 60_000) this.bad = { n: 0, at: now };
    return this.bad.n >= 30;
  }

  async fetch(req) {
    try { return await this.route(req); }
    catch (e) {
      console.error(e);
      return no(/full|quota|limit|SQLITE_FULL/i.test(String(e?.message)) ? 507 : 500, "server");
    }
  }

  async route(req) {
    const url = new URL(req.url), p = url.pathname.slice(5), m = req.method;
    if (p === "state" && m === "GET") return json({ app: "salimjjak", v: 1, claimed: !!this.get("auth"), apk: APK });

    const ws = req.headers.get("upgrade") === "websocket";
    const protocols = (req.headers.get("sec-websocket-protocol") || "").split(",").map((s) => s.trim());
    const token = ws ? protocols[1] : (req.headers.get("authorization") || "").replace(/^Bearer /, "");

    // 맨 처음 연결한 기기가 주인이 되고, 그 뒤로는 같은 열쇠가 있어야만 들어온다
    if (p === "claim" && m === "POST" && !this.get("auth")) {
      if (!TOKEN.test(token)) return no(400, "token");
      const h = await this.hash(token);
      // 열쇠를 계산하는 사이 다른 기기가 먼저 열었을 수 있으니 한 번 더 본다
      if (!this.get("auth")) { this.put("auth", h); this.put("born", crypto.randomUUID()); return json({ ok: true, fresh: true }); }
    }
    // 틀린 열쇠만 세어서 막는다. 맞는 열쇠를 가진 둘은 언제나 들어온다
    if (!(await this.ok(token))) {
      if (this.tooMany()) return no(429, "slow");
      this.bad.n++;
      return no(this.get("auth") ? 403 : 401, "locked");
    }
    if (p === "claim" && m === "POST") {            // 초대받은 기기가 들어옴: 먼저 있던 기기에 알린다
      this.put("joins", +(this.get("joins") || 0) + 1);
      this.poke("-", { join: 1 });
      return json({ ok: true, fresh: false });
    }

    if (p === "ws" && ws) {
      const dev = url.searchParams.get("dev") || "";
      if (!DEV.test(dev)) return no(400, "dev");
      const [client, server] = Object.values(new WebSocketPair());
      this.ctx.acceptWebSocket(server, [dev || "-"]);
      return new Response(null, { status: 101, webSocket: client, headers: { "sec-websocket-protocol": "salimjjak" } });
    }

    if (p === "pull" && m === "GET") {
      const since = Math.max(0, parseInt(url.searchParams.get("since") || "0", 10) || 0), dev = url.searchParams.get("dev") || "";
      const top = +(this.get("seq") || 0), rows = [];
      let size = 0, seq = since, more = false;
      for (const r of this.sql.exec("SELECT id, t, seq, body FROM doc WHERE seq > ? AND dev <> ? ORDER BY seq, id", since, dev || "\n")) {
        // 같은 번호끼리는 나누지 않는다
        if ((size > 1_500_000 || rows.length >= 1000) && r.seq !== seq) { more = true; break; }
        seq = r.seq;
        rows.push([r.id, r.t, r.body]);
        size += r.body.length;
      }
      return json({ born: this.get("born"), n: +(this.get("joins") || 0), seq: more ? seq : Math.max(seq, top), rows, more });
    }

    if (p === "push" && m === "POST") {
      if (+(req.headers.get("content-length") || 0) > MAX_PUSH) return no(413, "big");
      const b = await req.json().catch(() => null);
      if (!b || !Array.isArray(b.rows) || b.rows.length > 1000 || !DEV.test(b.dev || "")) return no(400, "shape");
      const limit = Date.now() + 864e5;         // 시계가 크게 앞선 기기의 기록이 영영 이기지 않게
      for (const r of b.rows)
        if (!Array.isArray(r) || !ID.test(r[0]) || !Number.isSafeInteger(r[1]) || r[1] <= 0 || typeof r[2] !== "string" || r[2].length > MAX_ROW) return no(400, "row");
      if (b.rows.some((r) => r[1] > limit)) return no(409, "clock");
      const seq = +(this.get("seq") || 0);
      let kept = 0;
      // 더 나중에 고친 것만 받는다. 같은 호출 안의 변경은 한꺼번에 저장된다.
      // 한 번에 보낸 것이 많아도 나눠 받을 수 있게 100건마다 번호를 올린다
      this.ctx.storage.transactionSync(() => {
        for (const [id, t, body] of b.rows) {
          const r = this.sql.exec(
            "INSERT INTO doc(id, t, seq, dev, body) VALUES(?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET t = excluded.t, seq = excluded.seq, dev = excluded.dev, body = excluded.body WHERE excluded.t > doc.t",
            id, t, seq + 1 + Math.floor(kept / 100), b.dev || "", body);
          if (r.rowsWritten > 0) kept++;
        }
        if (kept) this.put("seq", seq + 1 + Math.floor((kept - 1) / 100));
      });
      if (kept) this.poke(b.dev || "-");
      return json({ seq: +(this.get("seq") || 0), kept });
    }

    if (p === "pics" && m === "POST") {
      const b = await req.json().catch(() => null);
      if (!Array.isArray(b?.ids) || b.ids.length > 2000 || !b.ids.every((x) => ID.test(x))) return no(400, "shape");
      return json({ missing: b.ids.filter((x) => !this.sql.exec("SELECT 1 FROM pic WHERE id = ?", x).toArray().length) });
    }

    const pic = p.match(/^pic\/([\w-]+)$/)?.[1];
    if (pic && ID.test(pic)) {
      if (m === "GET") {
        const r = this.sql.exec("SELECT body FROM pic WHERE id = ?", pic).toArray()[0];
        return r ? new Response(r.body, { headers: { ...HEAD, "content-type": "application/octet-stream" } }) : no(404, "none");
      }
      if (m === "PUT") {
        if (+(req.headers.get("content-length") || 0) > MAX_PIC) return no(413, "big");
        const b = await req.arrayBuffer();
        if (!b.byteLength || b.byteLength > MAX_PIC) return no(413, "big");
        this.sql.exec("INSERT OR REPLACE INTO pic(id, body) VALUES(?, ?)", pic, b);
        this.poke("-");                        // 사진을 기다리던 기기가 바로 받게
        return json({ ok: true });
      }
      if (m === "DELETE") { this.sql.exec("DELETE FROM pic WHERE id = ?", pic); return json({ ok: true }); }
    }

    if (p === "home" && m === "DELETE") {        // 공유 공간 비우기
      for (const t of ["doc", "pic", "meta"]) this.sql.exec(`DELETE FROM ${t}`);
      for (const s of this.ctx.getWebSockets()) try { s.close(4001, "reset"); } catch {}
      return json({ ok: true });
    }
    return no(404, "none");
  }

  // 새 기록이 생겼다고 다른 기기에 알린다. 내용은 각자 다시 받아 간다
  poke(from, more = {}) {
    const msg = JSON.stringify({ seq: +(this.get("seq") || 0), ...more });
    for (const s of this.ctx.getWebSockets()) if (!this.ctx.getTags(s).includes(from)) try { s.send(msg); } catch {}
  }
  webSocketMessage() {}
  webSocketClose(ws, code) { try { ws.close(code === 1005 ? 1000 : code, "bye"); } catch {} }
  webSocketError() {}
}
