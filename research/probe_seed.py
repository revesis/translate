"""Capture the token-keystream seed (field 423) from a trusted mint, at a pause.

Section 112 read the emitter's eval: the guarded records are XORed with a per-block
keystream whose seed is `O = a(423, F)` - field 423's content, VM-internal state.
A pristine mint drains the seed before btoa, so the capture must happen during the
mint. Three windows were tried (section 113): btoa (drained closure wrapper), the
emitter's entry (inlined into a wrapper per load; the core is a closure local,
unreachable by name), and the writer guard (the core is not among the writer's
arguments on this load). The remaining window is the emitter's CALL SITE, where
the core is a calling-frame argument; this probe arms the writer guard today and
is the starting point for that arming.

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
  // the writer's parameters rotate per load; find the core by shape (its field
  // table is an array of wrapper objects) among all of them
  var F = null;
  for (var i = 0; i < arguments.length; i++) {
    try {
      var o = arguments[i];
      if (o && typeof o === 'object' && o.j && Array.isArray(o.j)) { F = o; break; }
    } catch (e) {}
  }
  if (!F && typeof this === 'object' && this.j && Array.isArray(this.j)) F = this;
  if (!F) { out.err = 'no core among ' + arguments.length + ' args'; return JSON.stringify(out); }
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
        if "function(k){return eval(k)}" not in src:
            meta["not_vm"] = "no eval wrapper"
            return
        # the ids the emitter guards on, from the writer guard in the same script
        g = re.search(r"([A-Za-z_$][\w$]*)==(\d+)\|\|\1==(\d+)\|\|\1==(\d+)", src)
        if g:
            self.guard_ids = [g.group(2), g.group(3), g.group(4)]
            meta["guard_ids"] = self.guard_ids
        made = 0
        if self.guard_ids:
            # the writer guard: its second parameter IS the core, so the seed is
            # readable there (the emitter itself is inlined into a wrapper on this
            # build, which leaves the core out of reach of a breakpoint pause)
            var = g.group(1) if g else "y"
            text = "%s==%s||%s==%s||%s==%s" % (var, self.guard_ids[0], var, self.guard_ids[1],
                                             var, self.guard_ids[2])
            made = await self._arm_text(sid, src, text, "seed#%s" % sid, {}, limit=1)
            meta["emit"] = {"via": "writer guard", "ids": self.guard_ids}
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
