"""Catch every write to the VM core's self-slot, including the IC fast-path ones (item 0).

The 2026-11-20 build carried the self-reference in a property called ``J``; builds rotate
names, so nothing is matched by name. What survives rotation:

* the core's constructor ends with a **single-character** self-assignment
  ``X.<slot> = X`` (measured: ``x.J = x`` then, on 2026-11-30 build rvBDnlUB, ``O.W = O``);
* the main interpreter loop tests the sentinel ``D.<slot> == D`` in a dispatch branch
  (``H==42)H=D.W==D?40:35``);
* the loop's save/restore pair is ``S=this.<slot>,this.<slot>=this`` then ``this.<slot>=S``;
* the writer's field table read is ``F.<tbl>[y]`` and the writer's second argument is the
  core.

An ``Object.defineProperty`` accessor installed on the core's slot at the constructor
breakpoint turns every later store - including stores the IC fast path executes without
entering ``Object::SetProperty`` - into a setter call, so the setter's own stack names the
writer. Reads keep working through the getter, so the mint still runs; the run is
perturbed (provenance only), which is what item 0's residual question needs.

    python3 research/probe_jlast.py --material /tmp/bgbuild_now/material.json --out /tmp/bg-jlast

Output: ``<out>/jlast.json`` - the token, the install site, and every slot write as
``[value, stack]``. Writer identity is read off the stack; the stacks are deduplicated by
their top three frames.
"""
import argparse
import asyncio
import base64
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from bgr_sidecar import DEFAULT_UA, PAGE_URL  # noqa: E402
from probe_j import F468, MINT, derive  # noqa: E402

# X.<one-char slot> = X, X not `this` - the constructor's self-assignment.
RE_INIT = re.compile(r"([A-Za-z_$][\w$]*)\.([A-Za-z_$])=\1\b")
# S=this.<slot>,this.<slot>=this - the loop's save/restore pair (a==71 equivalent).
RE_LOOP = re.compile(r"([A-Za-z_$][\w$]*)=this\.([A-Za-z_$])\s*,\s*this\.\2=this\b")
# a script that is the VM's own (has the eval wrapper), to keep page JS out.
RE_VM = re.compile(r"function\(([A-Za-z_$][\w$]*)\)\{return eval\(\1\)\}")


def line_col(src: str, off: int) -> tuple:
    return src.count("\n", 0, off), off - (src.rfind("\n", 0, off) + 1)


def tok_bytes(tok: str) -> bytes:
    raw = tok[1:] if tok.startswith(";") else tok
    try:
        return base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
    except Exception:  # noqa: BLE001
        return b""


INSTALL_JS = """
(function(){
  var o = %(o)s, slot = %(slot)s;
  var names = Object.getOwnPropertyNames(o);
  var arrays = {};
  for (var i = 0; i < names.length; i++) {
    try {
      var v = o[names[i]];
      if (Array.isArray(v)) arrays[names[i]] = v.length;
    } catch (e) {}
  }
  if (!('j' in arrays) && !('JR' in arrays)) {
    return 'SKIP not a VM core: ' + JSON.stringify(arrays);
  }
  globalThis.__jwlog = [];
  globalThis.__jwrlog = [];
  // The frame program runs in a synthetic realm whose globalThis is NOT the page's
  // (measured: 1176 writes sat in the frame realm's __jwlog while the main realm's
  // stayed empty). The DOM is shared across realms, so it is the log sink.
  var sink = (typeof document !== 'undefined' && document.body) ? document.body : globalThis;
  sink.__jwn = (sink.__jwn || 0) + 1;
  var n = sink.__jwn;
  var cur = o[slot];
  var before = Object.getOwnPropertyDescriptor(o, slot);
  Object.defineProperty(o, slot, {
    configurable: true,
    get: function(){ return cur; },
    set: function(v){
      try {
        cur = v;
        if (sink.__jwlog.length < 5000)
          sink.__jwlog.push([n, String(v), (new Error()).stack]);
        else sink.__jwdrops = (sink.__jwdrops || 0) + 1;
      } catch (e) {
        sink.__jwlog.push([n, 'SETTER-ERR ' + String(e), '']);
      }
    }
  });
  return 'installed cur=' + String(cur) +
    ' desc=' + JSON.stringify([before && before.configurable, before && before.writable, before && typeof (before && before.get)]) +
    ' arrays=' + JSON.stringify(arrays) +
    ' callers=' + (new Error()).stack.split('\\n').slice(1, 6).join(' | ');
})()
"""


class JLast(F468):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.installed = False
        self.install_count = 0
        self.install_site = None

    # -- arming -------------------------------------------------------------------------------------
    async def _arm(self, sid):
        if sid in self.seen:
            return
        self.seen.add(sid)
        meta = self.scripts.setdefault(sid, {})
        if (meta.get("len") or 0) > 200_000:
            meta["skipped"] = "too big for the VM's own copies"
            return
        try:
            src = (await self._raw("Debugger.getScriptSource", scriptId=sid)).get("scriptSource", "")
        except Exception as e:  # noqa: BLE001
            meta["err"] = "source: " + str(e)[:60]
            return
        if not RE_VM.search(src):
            meta["not_vm"] = "no eval wrapper"
            return
        await self.arm_init(sid, src, meta)
        await self.arm_loop(sid, src, meta)

    async def arm_init(self, sid, src, meta):
        """Arm every constructor self-assignment - each environment probe builds a fresh
        core (section 86), so the first hit is a probe core the mint discards; the mint's
        own core is one of the later ones."""
        for m in RE_INIT.finditer(src):
            var, slot = m.group(1), m.group(2)
            if var == "this":
                continue
            text = "%s.%s=%s" % (var, slot, var)
            await self._arm_text(sid, src, text, "init#%s" % sid,
                                 {"o": var, "slot": "'%s'" % slot}, limit=50)
            meta["init"] = {"var": var, "slot": slot}

    async def arm_loop(self, sid, src, meta):
        """Arm the loop's save/restore pair - correlation reads, install fallback."""
        for m in RE_LOOP.finditer(src):
            text = "%s=this.%s,this.%s=this" % (m.group(1), m.group(2), m.group(2))
            await self._arm_text(sid, src, text, "loop#%s" % sid,
                                 {"o": "this", "slot": "'%s'" % m.group(2)}, limit=1)
            meta["loop"] = {"save": m.group(1), "slot": m.group(2)}
            break

    # -- pause handling -----------------------------------------------------------------------------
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
        if str(info.get("site", "")).startswith(("init#", "loop#")):
            cf = (p.get("callFrames") or [{}])[0]
            cfid = cf.get("callFrameId")
            v = info.get("vars") or {}
            expr = INSTALL_JS % {"o": v.get("o", "?"), "slot": v.get("slot", "?")}
            r = await self._eval(cfid, expr)
            self.install_site = info.get("site")
            self.install_count += 1
            self.log("installed trap #%d at %s: %s" % (self.install_count, info.get("site"), r))
            if str(info.get("site", "")).startswith("loop#"):
                for bid, s in list(self.sites.items()):
                    if str(s.get("site", "")).startswith("loop#"):
                        try:
                            await self._raw("Debugger.removeBreakpoint", breakpointId=bid)
                        except Exception:  # noqa: BLE001
                            pass
                        self.sites.pop(bid, None)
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
    print("material collector:", derive(interp))
    expr = MINT % (json.dumps(arr), json.dumps(freq), json.dumps(interp))
    cs = JLast(chrome, port, DEFAULT_UA, "/tmp/bg-jlast-%d" % port)
    await cs.start()
    try:
        await cs.send("Runtime.enable")
        await cs.send("Debugger.enable")
        await cs._raw("Debugger.setInstrumentationBreakpoint",
                      instrumentation="beforeScriptExecution")
        await cs.navigate(PAGE_URL, settle=7)
        cs.log("navigated, minting")
        tok = ""
        try:
            t = json.loads(await asyncio.wait_for(cs.eval(expr), timeout=300))
            tok = t.get("tok") or ""
        except Exception as e:  # noqa: BLE001
            print("mint failed:", str(e)[:120])
        try:
            log = json.loads(await asyncio.wait_for(cs.eval(
                "JSON.stringify(document.body.__jwlog||[])"), timeout=60) or "[]")
        except Exception as e:  # noqa: BLE001
            print("log read failed:", str(e)[:120])
            log = []
        try:
            rlog = json.loads(await asyncio.wait_for(
                cs.eval("JSON.stringify(document.body.__jwrlog||[])"), timeout=60) or "[]")
        except Exception as e:  # noqa: BLE001
            print("read log failed:", str(e)[:120])
            rlog = []
        try:
            drops = json.loads(await asyncio.wait_for(
                cs.eval("String(document.body.__jwdrops||0)"), timeout=30) or "0")
        except Exception:  # noqa: BLE001
            drops = "?"
        blob = tok_bytes(tok)
        print("token head:", repr(tok[:40]))
        print("slot reads: %d, writes: %d (dropped %s)" % (len(rlog), len(log), drops))
        writers = {}
        for _n, value, stack in log:
            frames = [l for l in stack.split("\n") if "function" in l][:4]
            key = " <- ".join(re.sub(r"^[A-Za-z_$][\w$]*\(.*$", "", f).strip()[:60] for f in frames)
            writers.setdefault(key, []).append(value)
        recap = {"token": tok, "token_chars": len(tok), "token_bytes": len(blob),
                 "install_site": cs.install_site, "writes": log, "reads": rlog,
                 "writers": writers,
                 "scripts": {k: v for k, v in cs.scripts.items() if v.get("init") or v.get("loop")}}
        os.makedirs(out, exist_ok=True)
        json.dump(recap, open(os.path.join(out, "jlast.json"), "w"), indent=1)
        print("token (%d chars / %d B)  install=%s  slot writes: %d"
              % (len(tok), len(blob), cs.install_site, len(log)))
        for key, values in writers.items():
            kinds = {}
            for v in values:
                k = "self/core" if v in ("[object Object]",) else ("number" if re.fullmatch(r"-?\d+", v) else v[:20])
                kinds[k] = kinds.get(k, 0) + 1
            print("  %3d x %-28s %s" % (len(values), key[:80], kinds))
        per_install = {}
        for _n, _v, _s in log:
            per_install[_n] = per_install.get(_n, 0) + 1
        print("  writes per install:", dict(sorted(per_install.items())))
        rwriters = {}
        for _n, value, stack in rlog:
            frames = [l for l in stack.split("\n") if "function" in l][:3]
            key = " <- ".join(re.sub(r"^[A-Za-z_$][\w$]*\(.*$", "", f).strip()[:50] for f in frames)
            rwriters.setdefault(key, []).append(value)
        for key, values in list(rwriters.items())[:12]:
            print("  R %3d x %s" % (len(values), key[:100]))
    finally:
        await cs.stop()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--material", default="/tmp/bgbuild_now/material.json")
    ap.add_argument("--out", default="/tmp/bg-jlast")
    ap.add_argument("--port", type=int, default=10762)
    ap.add_argument("--chrome", default="/usr/bin/google-chrome-stable")
    a = ap.parse_args()
    asyncio.run(run(a.material, a.out, a.port, a.chrome))


if __name__ == "__main__":
    main()
