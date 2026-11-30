"""Capture the token-keystream seed (field 423) from a mint, at the emitter.

Section 112 read the emitter's eval: the guarded records are XORed with a per-block
keystream whose seed is `O = a(423, F)` - field 423's content, VM-internal state.
The emitter's definition lives in a small eval'd snippet (its own script id); the
frame program carries inlined copies where a pause shows the wrapper's frame (F
unbound). Arming the definition and reading the paused frame's own `F` - the
emitter's parameter, which is the core - captures the seed, measured deterministic
across mints (section 114). The mint degrades while paused (the pause timing);
that does not matter for the seed's value.

    python3 research/probe_seed.py --material /tmp/bgbuild_now/material.json --out /tmp/bg-seed
"""
import argparse
import asyncio
import base64
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from bgr_sidecar import DEFAULT_UA, PAGE_URL  # noqa: E402
from probe_j import F468, MINT, derive  # noqa: E402

# The emitter's entry: sentinel test + field-table read in one breath. Matches the
# rotated shape; the ids it guards come from the material's writer guard.
RE_EMIT = re.compile(r"([A-Za-z_$][\w$]*)\.([A-Za-z_$])\s*==\1\)for\(\s*([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\(\s*F\s*,\s*z\s*\)")


def line_col(src: str, off: int) -> tuple:
    return src.count("\n", 0, off), off - (src.rfind("\n", 0, off) + 1)


def tok_bytes(tok: str) -> bytes:
    raw = tok[1:] if tok.startswith(";") else tok
    try:
        return base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
    except Exception:  # noqa: BLE001
        return b""


SEED_JS = """
(function(){
  var out = {};
  // F is the paused frame's own binding: the emitter's parameter when the pause
  // is in the emitter itself (the definition, not an inlined copy), undefined
  // in a wrapper's frame - which is how the two are told apart.
  if (typeof F === 'undefined') { out.err = 'F undefined (wrapper frame)'; return JSON.stringify(out); }
  if (!F || typeof F !== 'object' || !F.j || !Array.isArray(F.j)) { out.err = 'F is not the core'; return JSON.stringify(out); }
  try {
    var seed = a(%s, F);
    out.seed_type = typeof seed;
    if (seed && typeof seed === 'object') {
      out.seed_len = seed.length;
      out.seed_head = Array.prototype.slice.call(seed, 0, 24);
      out.seed_create = (typeof seed.create === 'function') ? String(seed.create()).slice(0, 200) : '-';
    } else {
      out.seed_value = String(seed);
    }
    var tbl = F.j;
    out.table_len = tbl.length;
    var arrays = [];
    for (var f = 0; f < tbl.length; f++) {
      var t = tbl[f];
      if (!t) continue;
      try {
        var p = t.prototype;
        if (p && typeof p.length === 'number' && p.length > 0) arrays.push([f, p.length]);
      } catch (e) {}
    }
    out.array_fields = arrays.slice(0, 40);
  } catch (e) { out.err = String(e); }
  return JSON.stringify(out);
})()
""" 


class SeedProbe(F468):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.guard_ids = None
        self.seed_id = "423"
        self.captured = None

    async def _arm_text(self, sid, src, text, site, variables, limit=2):
        """Arm the first `limit` *code* occurrences of `text`; log the data-only ones and move on.

        Tighter column pick than F468's (col-40): on a small eval'd snippet the loose
        pick snaps to the script's prologue, which pauses in the eval machinery rather
        than in the function the text belongs to."""
        made = 0
        for off in [m.start() for m in re.finditer(re.escape(text), src)]:
            line, col = line_col(src, off)
            cols = await self._possible(sid, line, col)
            if not cols:
                self.armed.append({"site": site, "scriptId": sid, "line": line, "col": col,
                                   "skipped": "text is data, not code"})
                continue
            pick = next((c for c in cols if c >= col - 5), cols[0])
            try:
                r = await self._raw("Debugger.setBreakpoint", location={
                    "scriptId": sid, "lineNumber": line, "columnNumber": pick})
            except Exception as e:  # noqa: BLE001
                self.armed.append({"site": site, "scriptId": sid, "line": line, "col": pick,
                                   "err": str(e)[:60]})
                continue
            bid = r.get("breakpointId")
            if bid:
                self.sites[bid] = {"site": site, "sid": sid, "vars": variables}
            self.armed.append({"site": site, "scriptId": sid, "line": line, "text_col": col,
                               "col": pick, "id": bid, "actual": r.get("actualLocation")})
            self.log("armed %-18s script %-3s text %s:%s -> code %s" % (site, sid, line, col, pick))
            made += 1
            if made >= limit:
                break
        return made

    async def _arm(self, sid):
        if sid in self.seen:
            return
        self.seen.add(sid)
        meta = self.scripts.setdefault(sid, {})
        if (meta.get("len") or 0) > 200_000:
            meta["skipped"] = "too big"
            return
        try:
            src = (await self._raw("Debugger.getScriptSource", scriptId=sid)).get("scriptSource", "")
        except Exception as e:  # noqa: BLE001
            meta["err"] = "source: " + str(e)[:60]
            return
        # the emitter's definition lives in an eval'd snippet (its own script),
        # while the frame program carries inlined copies - scan every script, the
        # pause itself tells the definition (F = the core) from a copy (no F).
        # the ids the emitter guards on, from the writer guard in the same script
        g = re.search(r"([A-Za-z_$][\w$]*)==(\d+)\|\|\1==(\d+)\|\|\1==(\d+)", src)
        if g:
            self.guard_ids = [g.group(2), g.group(3), g.group(4)]
            meta["guard_ids"] = self.guard_ids
        made = 0
        # the emitter's definition lives in a small eval'd snippet; the frame
        # program carries inlined copies where a pause shows the wrapper's frame
        # (F unbound). Arm the definition, not the copies.
        if len(src) > 2000:
            meta["skipped"] = "big script: inlined copies only"
            return
        for m in RE_EMIT.finditer(src):
            sm = re.search(r"[, (]a\((\d+)\s*,\s*F\)", src[m.start(): m.start() + 900])
            if sm:
                self.seed_id = sm.group(1)
            n = await self._arm_text(sid, src, m.group(0), "seed#%s" % sid, {}, limit=1)
            made += n
            meta.setdefault("emit_sites", []).append(m.start())
            if os.environ.get("BG_DUMP_SRC") and m:
                os.makedirs(os.environ["BG_DUMP_SRC"], exist_ok=True)
                open(os.path.join(os.environ["BG_DUMP_SRC"], "emit-%s-%d.js" % (sid, m.start())), "w").write(src)
        meta["armed"] = made

    async def _pause_body(self, p):
        if p.get("reason") == "instrumentation":
            sid = (p.get("data") or {}).get("scriptId")
            if sid:
                await self._arm(sid)
            try:
                await self._raw("Debugger.resume")
            except Exception:  # noqa: BLE001
                pass
            return
        info = self.sites.get((p.get("hitBreakpoints") or [""])[0]) or {}
        if str(info.get("site", "")).startswith("seed#") and not self.captured:
            cf = (p.get("callFrames") or [{}])[0]
            cfid = cf.get("callFrameId")
            self.bad_hits = getattr(self, "bad_hits", 0) + 1
            r = await self._eval(cfid, SEED_JS % (self.seed_id,))
            if '"err"' in str(r):
                # a call that did not pass the core; keep the breakpoint for the next hit
                if self.bad_hits <= 3:
                    self.log("bad hit %d: %s" % (self.bad_hits, str(r)[:120]))
                if self.bad_hits >= 50:
                    self.log("giving up after %d bad hits" % self.bad_hits)
                    try:
                        await self._raw("Debugger.removeBreakpoint",
                                       breakpointId=(p.get("hitBreakpoints") or [""])[0])
                        self.sites.pop((p.get("hitBreakpoints") or [""])[0], None)
                    except Exception:  # noqa: BLE001
                        pass
                try:
                    await self._raw("Debugger.resume")
                except Exception:  # noqa: BLE001
                    pass
                return
            self.captured = r
            self.log("seed captured: %s" % str(r)[:300])
            # the writer fires hundreds of times per mint; remove the breakpoint
            # after the one capture so the mint can finish
            try:
                await self._raw("Debugger.removeBreakpoint",
                                breakpointId=(p.get("hitBreakpoints") or [""])[0])
                self.sites.pop((p.get("hitBreakpoints") or [""])[0], None)
            except Exception:  # noqa: BLE001
                pass
            try:
                await self._raw("Debugger.resume")
            except Exception:  # noqa: BLE001
                pass
            return
        await super()._pause_body(p)


async def run(material_path: str, out: str, port: int, chrome: str) -> None:
    m = json.load(open(material_path))
    arr = m["arr"]
    interp = arr[5][-1]
    freq = open(os.path.join(HERE, "freq.txt")).read()
    expr = MINT % (json.dumps(arr), json.dumps(freq), json.dumps(interp))
    cs = SeedProbe(chrome, port, DEFAULT_UA, "/tmp/bg-seed-%d" % port)
    await cs.start()
    try:
        await cs.send("Runtime.enable")
        await cs.send("Debugger.enable")
        await cs._raw("Debugger.setInstrumentationBreakpoint",
                      instrumentation="beforeScriptExecution")
        await cs.navigate(PAGE_URL, settle=7)
        cs.log("navigated, minting")
        t = json.loads(await asyncio.wait_for(cs.eval(expr), timeout=300))
        tok = t.get("tok") or ""
        blob = tok_bytes(tok)
        os.makedirs(out, exist_ok=True)
        json.dump({"token": tok, "token_chars": len(tok), "token_bytes": len(blob),
                   "seed": cs.captured, "guard_ids": cs.guard_ids,
                   "scripts": {k: v for k, v in cs.scripts.items()
                             if v.get("emit") or v.get("guard_ids")}},
                  open(os.path.join(out, "seed.json"), "w"), indent=1)
        print("token %d chars / %d B  seed: %s" % (len(tok), len(blob), str(cs.captured)[:400]))
    finally:
        await cs.stop()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--material", default="/tmp/bgbuild_now/material.json")
    ap.add_argument("--out", default="/tmp/bg-seed")
    ap.add_argument("--port", type=int, default=10790)
    ap.add_argument("--chrome", default="/usr/bin/google-chrome-stable")
    a = ap.parse_args()
    asyncio.run(run(a.material, a.out, a.port, a.chrome))


if __name__ == "__main__":
    main()
