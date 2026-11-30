"""Run one mint through the instrumented Chrome with only the [JWRITE] engine hook on.

No debugger, no accessor trap: the mint runs as far as the engine hooks allow (they
degrade it, section 106 - fine for provenance), and every store of a single-char key
on the VM core that goes through Object::SetProperty lands in chrome_instr.log with
the writer's frames. The fast-path stores stay invisible here by design; this is the
slow-path channel. Env: BG_JWRITE=1 on the chrome process.

    BG_JWRITE=1 python3 research/probe_jw.py --material /root/material.json

    python3 research/probe_jw.py --material /root/material.json
"""
import argparse
import asyncio
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from bgr_sidecar import DEFAULT_UA, ChromeSession, PAGE_URL  # noqa: E402
from probe_j import MINT  # noqa: E402


async def run(material_path: str, port: int, chrome: str) -> None:
    m = json.load(open(material_path))
    arr = m["arr"]
    interp = arr[5][-1]
    freq = open(os.path.join(HERE, "freq.txt")).read()
    expr = MINT % (json.dumps(arr), json.dumps(freq), json.dumps(interp))
    cs = ChromeSession(chrome, port, DEFAULT_UA, "/tmp/bg-jw-%d" % port)
    await cs.start()
    try:
        await cs.navigate(PAGE_URL, settle=7)
        t = json.loads(await asyncio.wait_for(cs.eval(expr), timeout=300))
        tok = t.get("tok") or ""
        print("token: %d chars" % len(tok))
    finally:
        await cs.stop()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--material", default="/root/material.json")
    ap.add_argument("--port", type=int, default=10910)
    ap.add_argument("--chrome", default="/root/chrome_instr.sh")
    a = ap.parse_args()
    asyncio.run(run(a.material, a.port, a.chrome))


if __name__ == "__main__":
    main()
