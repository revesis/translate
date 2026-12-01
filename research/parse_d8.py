"""Parse d8_mint's JSON output and print the guard write log."""
import json
import sys

raw = open(sys.argv[1], encoding="utf-8", errors="replace").read()
i = raw.find("{")
d = json.loads(raw[i:])
print("token_len:", d["token_len"])
print("jw_len:", d["jw_len"])
for e in (d["jw"] or [])[:14]:
    print("  %-40s <- %s" % (str(e[0])[:40], str(e[1])[:110].replace("\n", " | ")))
