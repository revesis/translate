"""Dump every field of the VM core at btoa time, to find the per-load constants (item 2).

The token head carries per-load constants (6-byte marker, two 4-byte words, a 64-byte
block). Which field holds each, and what wrote it, is item 2's question. Field ids rotate
per build, so this dumps the core's field table wholesale (by content, not by id) and
prints every entry's length and head bytes; the constants are then recognisable by
shape. The btoa hook is installed in every execution context (the mint runs in a
frame-created realm; section 5's recipe).

    python3 research/probe_head.py --material /tmp/bgbuild_now/material.json --out /tmp/bg-head
"""
import argparse
import asyncio
import base64
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from bgr_sidecar import DEFAULT_UA, ChromeSession, PAGE_URL  # noqa: E402
from probe_j import MINT  # noqa: E402

HOOK = r"""(function(){
  if (window.__bth) return 'already';
  window.__bth = 1; window.__bt = [];
  var orig = window.btoa;
  window.btoa = function(s){
    try {
      var prev = Error.prepareStackTrace, frames = null;
      Error.prepareStackTrace = function(e, f){ frames = f; return 'x'; };
      try { new Error().stack; } catch (e) {}
      Error.prepareStackTrace = prev;
      var selfs = [];
      if (frames) for (var i = 0; i < frames.length && i < 8; i++) {
        try { selfs.push(frames[i].getThis()); } catch (e) { selfs.push(null); }
      }
      window.__bt.push({len: String(s).length, s: String(s), selfs: selfs});
      // the keystream seed (field 423 on build rvBDnlUB): read it at encode time,
      // when the emitter has just consumed it and the mint is over
      var seed = null;
      for (var i = 0; i < selfs.length && !seed; i++) {
        try {
          var o = selfs[i];
          if (!o || typeof o !== 'object' || !o.j) continue;
          var t = o.j[423];
          if (t) {
            var row = {id: 423, type: typeof t};
            try {
              if (typeof t === 'object') {
                row.keys = Object.getOwnPropertyNames(t).slice(0, 12);
                if (typeof t.create === 'function') {
                  var px = t.create();
                  row.create_type = typeof px;
                  if (px && typeof px === 'object') {
                    row.create_len = px.length;
                    row.create_head = Array.prototype.slice.call(px, 0, 24);
                  } else row.create_value = String(px);
                }
                try { row.proto_len = t.prototype && t.prototype.length; } catch (e) {}
              } else row.value = String(t);
            } catch (e) { row.err = String(e); }
            seed = row;
          }
        } catch (e) {}
      }
      window.__seed = seed;
    } catch (e) {}
    return orig.apply(this, arguments);
  };
  return 'hooked';
})()"""

DUMP = r"""(function(){
  function deep(o, d, out){
    if (d > 3 || o === null || typeof o !== 'object') return;
    var names = Object.getOwnPropertyNames(o);
    for (var i = 0; i < names.length; i++) {
      var k = names[i], v;
      try { v = o[k]; } catch (e) { continue; }
      if (Array.isArray(v)) {
        out.push({path: k, len: v.length,
                  head: v.slice(0, 24).map(function(x){ return typeof x === 'number' ? x : String(x); })});
        if (d < 2) deep(v, d+1, out);
      } else if (v && typeof v === 'object' && d < 3) {
        deep(v, d+1, out);
      }
    }
  }
  var out = [];
  (window.__bt || []).forEach(function(rec){
    (rec.selfs || []).forEach(function(o){
      try {
        if (!o || typeof o !== 'object') return;
        var names = Object.getOwnPropertyNames(o);
        for (var i = 0; i < names.length; i++) {
          var v = o[names[i]];
          if (Array.isArray(v) && v.length > 3) {
            var isWrappers = true;
            for (var k = 0; k < Math.min(v.length, 6); k++) {
              var e = v[k];
              if (!e || typeof e !== 'object' || Array.isArray(e)) { isWrappers = false; break; }
            }
      if (isWrappers) {
              v.forEach(function(t, fi){
                var sub = [];
                // payloads sit behind closures (section 108: Y.create = function(){return x})
                if (typeof t.create === 'function') {
                  try {
                    var px = t.create();
                    deep(px, 0, sub);
                    sub.push({path: 'create()', len: Array.isArray(px) ? px.length : -1,
                              head: Array.isArray(px) ? px.slice(0, 24) : String(px)});
                  } catch (e) { sub.push({path: 'create() err', err: String(e)}); }
                }
                deep(t, 0, sub);
                out.push({field: fi, props: sub});
              });
            }
          }
        }
      } catch (e) {}
    });
  });
  return JSON.stringify(out);
})()"""


class HeadSession(ChromeSession):
    """ChromeSession that also hears Runtime events (ChromeSession._read drops them)."""

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.on_event = None
        self.hooked_ctx = []

    async def _read(self) -> None:
        try:
            async for raw in self.ws:
                msg = json.loads(raw)
                if "id" in msg:
                    fut = self._pending.pop(msg["id"], None)
                    if fut and not fut.done():
                        if "error" in msg:
                            fut.set_exception(RuntimeError(str(msg["error"])))
                        else:
                            fut.set_result(msg.get("result", {}))
                    continue
                if self.on_event:
                    asyncio.create_task(self.on_event(msg))
        except Exception:  # noqa: BLE001
            pass


async def run(material_path: str, out: str, port: int, chrome: str, ua: str) -> None:
    m = json.load(open(material_path))
    arr = m["arr"]
    interp = arr[5][-1]
    freq = open(os.path.join(HERE, "freq.txt")).read()
    cs = HeadSession(chrome, port, ua, "/tmp/bg-head-%d" % port)
    await cs.start()
    try:
        await cs.send("Runtime.enable")
        # Install the btoa hook in every execution context as it appears (section 5's
        # recipe): the mint runs in a frame realm whose window.btoa is a different
        # object from the page's.
        async def _on_msg(msg):
            if msg.get("method") == "Runtime.executionContextCreated":
                ctx = (msg.get("params") or {}).get("context", {})
                aux = ctx.get("auxData") or {}
                print("ctx %s isDefault=%s origin=%s" % (ctx.get("id"), aux.get("isDefault"),
                                                        (ctx.get("origin") or "")[:30]), flush=True)
                try:
                    r = await cs.send("Runtime.evaluate", expression=HOOK,
                                      contextId=ctx.get("id"), returnByValue=True)
                    val = ((r or {}).get("result") or {}).get("value")
                    print("  hook ->", val, flush=True)
                    if val == "hooked":
                        cs.hooked_ctx.append(ctx.get("id"))
                except Exception as e:  # noqa: BLE001
                    print("  hook err", str(e)[:60], flush=True)
        cs.on_event = _on_msg
        await cs.navigate(PAGE_URL, settle=7)
        expr = MINT % (json.dumps(arr), json.dumps(freq), json.dumps(interp))
        t = json.loads(await asyncio.wait_for(cs.eval(expr), timeout=300))
        tok = t.get("tok") or ""
        raw = []
        dump = {"recs": []}
        for cid in cs.hooked_ctx:
            try:
                r = await asyncio.wait_for(
                    cs.send("Runtime.evaluate", expression="JSON.stringify(window.__bt||[])",
                             contextId=cid, returnByValue=True), timeout=60)
                val = (r.get("result") or {}).get("value")
                if val:
                    raw.extend(json.loads(val))
            except Exception:  # noqa: BLE001
                pass
            try:
                d = await asyncio.wait_for(
                    cs.send("Runtime.evaluate", expression=DUMP, contextId=cid,
                             returnByValue=True), timeout=120)
                val = (d.get("result") or {}).get("value")
                if val:
                    dump = json.loads(val)
            except Exception:  # noqa: BLE001
                pass
            try:
                s = await asyncio.wait_for(
                    cs.send("Runtime.evaluate",
                             expression="JSON.stringify(window.__seed||null)",
                             contextId=cid, returnByValue=True), timeout=30)
                sval = (s.get("result") or {}).get("value")
                if sval and sval != "null":
                    print("SEED:", sval[:400])
            except Exception:  # noqa: BLE001
                pass
        os.makedirs(out, exist_ok=True)
        json.dump({"token": tok, "token_chars": len(tok),
                   "btoa_calls": len(raw), "dump": dump},
                  open(os.path.join(out, "head.json"), "w"), indent=1)
        print("token %d chars, btoa calls %d, field entries dumped %d"
              % (len(tok), len(raw), len(dump)))
        try:
            head_bytes = base64.urlsafe_b64decode(
                tok[1:] + "=" * (-len(tok[1:]) % 4))[:16]
            print("HEAD %s" % head_bytes.hex())
        except Exception:  # noqa: BLE001
            print("HEAD <undecodable>")
        for entry in dump:
            props = entry.get("props") or []
            interesting = [p for p in props
                           if (p.get("len") or 0) > 0 or p.get("path") == "create()"]
            if interesting:
                print("  field %s:" % entry.get("field"))
                for p in interesting[:8]:
                    print("    %s len=%s head=%s" % (p.get("path"), p.get("len"),
                                                    str(p.get("head"))[:70]))
    finally:
        await cs.stop()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--material", default="/tmp/bgbuild_now/material.json")
    ap.add_argument("--out", default="/tmp/bg-head")
    ap.add_argument("--port", type=int, default=10780)
    ap.add_argument("--chrome", default="/usr/bin/google-chrome-stable")
    ap.add_argument("--ua", default=DEFAULT_UA,
                    help="page/user-agent for this mint (same material, different UA)")
    a = ap.parse_args()
    asyncio.run(run(a.material, a.out, a.port, a.chrome, a.ua))


if __name__ == "__main__":
    main()
