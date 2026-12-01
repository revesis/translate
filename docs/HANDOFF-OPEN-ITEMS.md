# Handoff: mint a trusted token with no browser (state 2026-11-20)

Written for a fresh session that continues the botguard work. Read this first, then
`docs/token-format.md` (one-page format spec), then the referenced sections of `docs/botguard-notes.md`
(97-121 are this line's evidence). Do not re-derive what is measured. The four original open
items are closed (0: section 110, 1: 118, 2: 111, 3: 117). The live goal since section 119 is the
**Node minter**: run the VM itself in d8/Node so it mints a trusted-length token - the standing gap
is the mining field's pre-population (field 318 empty in d8, section 121).

## The target, and where it stands

**Target (live goal, sections 119-121): a Node minter** - the VM itself mints a
trusted-length token in d8/Node, no browser. The shipped path (real Chrome over
CDP, `bgr_sidecar.py`) works and is *not* the goal. Measured so far: the core is
intact, the keystream seed is byte-identical to Blink's, `document.createEvent`
was a real shim gap (closed - section 121; ERRLOG now clean), and **the
discriminator is the mining field's pre-population**: in d8 the writer guard sees
field 318 empty (`has:false`, one hit per mint) and the throwing path runs; in
Blink the same guard short-circuits because the field already holds the mining
transcript's triplets (~263 appends, section 91). The mining loop that appends
them does not run/record in d8. The writer guard dump (`d8_mint.js --env
writerdump`) now arms correctly (526 hits per mint, receiver is the core).

**Offline assembly is closed (section 117):** a re-randomised trusted token is
echoed - the service binds the nonce - so no token can be assembled outside the
VM. The Node minter is the only open direction.

* Trusted (Chrome): 1411-1437 chars, inside the trusted 1405-1447 band.
* Browserless (node **and** d8, same material): **3019 chars / 2264 B**, identical in both.
* The excess is **1187 B**, and it is one thing: the exception text the collector `V_` appends into the
  tag-132 field (field **231** in the 2026-11-20 build; 274 in the build section 96 measured). A
  trusted mint records no exception; the browserless engines throw six times and `V_` writes each
  `message:stack` there.

**Root cause, sharply scoped (sections 100-105).** The VM core object carries its fields in two tables,
`Y` (sparse array by field id) and `Pf`. They **are** created in a synthetic realm - section 105
falsifies the earlier "undefined on the instance" reading: the live core has `Y=arr512`, `Pf=arr0`.
What differs is `J`: the mining handlers are handed `G.J`, and in d8 `G.J` is an own Smi (159054, then
171716) where Blink has `G.J === G`. All six errors are field helpers reading a Smi's tables:

```
[ERRLOC] len=173 col=27  m  -> m=function(J,f,x){if((x=J.Y[f],...)...)     reading '345'/'194'/'56'
[ERRLOC] len=205 col=29  w  -> w=function(...){... J.Y[f] ...}              reading '27'
[ERRLOC] len=107 col=32  Q8 -> Q8=function(...){T.Pf.length>x?...}          reading 'length'
```

The core object is `uu`'s `x` (the interpreter loop's `this`; it carries `Nw`, the one property only
`uu` writes). `uu` sets `x.Y=[]` / `x.Pf=[]` / `x.bU=[]` / `x.J=x` at frame offset ~35 KB, and that runs
in a synthetic realm too (section 105). The generated frame program is **byte-identical in both realms**
(section 70), so the difference is not the initialiser - it is the later write to `J`. That is the next
read.

## Machines and tools (new since the old handoff)

* **Build host `192.168.92.26`** (root, 1 TB free, 4 cores, Ubuntu). Carries a Chromium 159 checkout
  (`~/chromium/src`, V8 15.9.40) with a patched **d8** and **chrome** in `out/Rel`. This is the machine
  that makes the browserless internals readable; the old handoff's "d8 is gone" is obsolete.
* `research/patch_chromium.py` applies the engine hooks, now five: `[EVALLOG]` (every eval: len+head),
  `[EVALSRC]` (full source of >50 KB evals = the frame copy), `[ERRLOG]` (every engine error),
  `[ERRLOC]` (`Isolate::ComputeLocation` -> source len + line/col), `[ERRFRM]` (per-frame function name
  + script length + `np`/`na` + a field dump of the receiver and of every parameter: `Y`/`Pf`/`bU`/`I`,
  `J` with an own-property flag and a `JisRecv` identity flag, and ~38 more core fields, under `BG_ERRSTK`),
  `[JWRITE]` (every named store of the 1-char key `"J"` on an object with a `"Y"` array, with the
  writer's frames and stack, under `BG_JWRITE`), `[EVALSM]` (full source of every eval < 2000 chars).
* Rebuild after editing the patch: `cd ~/chromium/src/v8 && git checkout -- src/codegen/compiler.cc
  src/execution/messages.cc src/objects/objects.cc` (the `[EVALLOG]`/`[EVALSM]` hooks live in
  `compiler.cc`, the rest in `messages.cc`/`objects.cc`), then
  `python3 ~/patch_chromium.py --src ~/chromium/src` and `ninja -C out/Rel d8 -j4` (~2-4 min).
  For the browser, `ninja -C out/Rel chrome -j4` (~2 min incremental, 51 steps).
* Run: `BG_ERRSTK=1 ./chromium/src/out/Rel/d8 --allow-natives-syntax d8_mint.js -- --material
  material.json --freq freq.txt`. The `--` before script args matters (d8 eats `--material` else).
  `material.json` / `d8_mint.js` / `freq.txt` live in `/root/` on the host; re-scp after local edits.

## Established this session (do not re-run)

* **`fetch_build.py` format change**: `arr[0]` is now plain urlsafe base64 (no 3-byte prefix);
  `decode_blob()` tolerates both. Build `hwFN46BzpU0xcs39`.
* **Field ids rotate again**: tag-132 source = **231**, exception collector appends to **110**, writer
  is `F(J,f,x)` with guard `J==231||J==110||J==297`. Nothing may hard-code 274/444/77.
* **Chrome baseline on this build** (`probe_468.py`, guard taught the rotated shape): token 1437 /
  1077 B; field 231 = **898 B over 6 appends** (the mining transcript); field 110 = 266 writes but is
  not in the token. `probe_468.py` derives the guard's ids from the material.
* **node's inspector sees `node:vm` contexts** (d8's does not) and breakpoints in them hit - but the
  68 KB frame copy the inspector shows (script 124) never executes: collector/writer/tag-132 anchors
  all armed, zero hits; only a 368-byte handler hits. `CallSite.getThis()` is `undefined` on every VM
  frame. So the node side cannot be measured from inside; the host's d8 is the instrument.
* **The six errors' full chains** (`[ERRFRM]`):
  `main(25357) -> frame(62905) -> k1(137) -> Ae(514) -> handler(57) -> g(1120) -> TQ(342) -> m(173)`.
  The handler is `function(G,I,Z){Z=g(G,(I=g(G,26),57)),F(Z,b,""+n(G,I))}`; it hands `G.J` to the
  helpers. In Blink `G.J` is the core's self-reference; in d8 it is a Smi (section 105).
* **`uu`'s initialiser is not skipped** (section 105): evaluating its second statement in node leaves
  `x.Y`/`x.Pf`/`x.bU` set and `x.J === x` true, and the d8 core has `Y=arr512`, `Pf=arr0`, `Nw=arr5`.
* **`ZK` writes a number into `J`**: its assignment RHS is `T.A + Y` (`research/probe_zk_rhs.js`).
* **The interpreter loop is invoked with one argument** (`np=44 na=1`), so its `G` parameter is
  `undefined`; `a==71`'s `this.J=this` is gated behind `m(this,231)`.
* **Instrumented Blink reaches the same first error as d8** (section 106): patched `out/Rel/chrome`,
  first error `ownJ=1 J=smi159054 m=smi2489` - identical. So the Smi `J` is deterministic, not a
  synthetic-realm artefact. Caveat: the instrumented chrome degrades on its own (112 `[ERRFRM]` lines,
  nine distinct messages), so it is not a trusted baseline. The frame program rotated to **67079**
  chars (= `material.arr[5][5]`, byte-identical to Blink's `[EVALSRC]`).
* **Negative controls**: `node_mint --env win|webidl|tags|style|proxy|hidden` all mint exactly 3019
  (host-surface options change nothing); a `trustedTypes` shim in d8 changes nothing; d8's inspector
  bridge does not arm on this build (`insp_pauses 0`).

## Item 0 - the Smi in `J`: `vT` via `x.qw`, and the loop's `this.J=G`

Answered for the value, partly for the branch (section 107). `[JWRITE]` (a `BG_JWRITE=1` hook in
`v8/src/objects/objects.cc`, `Object::SetProperty(LookupIterator*, ...)`, filtered on the 1-char name
`"J"` plus a `"Y"` array on the receiver) gives 8 writes on the core per mint; the two that break it:

* `smi159054` - `bW.vT` (`this.J = f`) `<- length.x.qw <- eval <- Ae`(col 29753) `<- k1`. So **`x.qw`
  is called**, from an `eval`'d snippet - the field handler runs
  `function(B){return eval(B)}(IU(m(G.J,Z)))`, and that snippet calls `x.qw`. `qw` is
  `function(G){return vT.call(this,78,G,7)}`, so its argument becomes `J`. This is why grepping the
  frame program for `qw` finds only the definition and the `Z==G.qw` comparison.
* `smi171716` - the interpreter loop, `this.J = G` at a==42 (col 58278).

`Y`/`Pf` are never skipped (section 105), and both realms reach `J=159054` identically (section 106).
They diverge afterwards: Blink's `J` becomes an object that has the tables but is not the loop's
receiver (`JisRecv=0`), d8's stays the loop's 171716.

**Answered (section 108):** `IU` (the trusted-types probe) is *not* in the `qw` path. The caller is the
209-char handler, `Z.apply(R,u.H)` with `Z == G.qw` and `u = vo(59,G,2,0)`; `vo` decodes its arguments
from the field store (`E = f["integCheckBypass"] || {}`), and `Y[345]` is the bit position, which is the
value `qw` receives. So **`x.J` is the VM's instruction pointer** (a bit offset): `uu` sets it to the
core as the sentinel `ib`/`PX` test with `x.J==x`, and the interpreter then overwrites it with the PC
via `x.qw(<pc>)` -> `vT` -> `this.J = <pc>`. The mining handlers read `G.J` expecting the core and get
the PC - that is the mechanism of all six errors.

**Not a realm difference (section 109):** three more instrumented-Chrome runs show the loop frame at
`J=smi159054` for *every* error, exactly like d8; the earlier "Blink's `J` becomes an object" runs used
a lighter instrument and a far less degraded path (~11 loop frames vs ~29000). The later value of `J`
tracks the degradation level, not the realm.

**Closed (section 110, 2026-11-30 build rvBDnlUB).** The invisible writes are the loop's
save/restore pair (`S=this.W,this.W=this` / `this.W=S` on this build; `a==71`/`a==42` on the
older one) - IC fast-path stores, ~O(1000)/mint, invisible to `Object::SetProperty`. The
slow-path writer is the ZK-equivalent (`Lb` on this build) with an object-valued RHS. Slot
names rotate per build (J / W / S measured); the structure holds. Two new tools:
`research/probe_jlast.py` (accessor trap on the self-slot - catches every write but breaks
the mint: the VM notices its self-slot stopped being a data property) and
`research/probe_jw.py` + the generalized `[JWRITE]` (single-char keys, receiver with >=2
JSArray properties, map-cached - mint completes, slow-path channel). Also measured: the
frame program runs in its own realm (its `globalThis` is not the page's; use the DOM as a
cross-realm sink).

**Trap.** Never observe by patching an eval site or any interp text you then measure (sections 65, 83).
The only non-perturbing window is engine-level (the d8 hooks above).

## Item 1 - the five bytes at the end of the tag-99 record (route done, acceptance met)

Tag-99 is `len16 + field(F)`; the first four bytes are `RNG(4)`, the last five arrive by direct index
assignment and are not `Math.random` / `+new Date` (sections 41-46). Dead ends, do not re-run: any
`Math.random` site pinned, all `+new Date` pinned, pinning `performance.now` (degrades to a 33-char
error token), a field-buffer `Proxy` (inert), wrapping the slot by name (wrong copy). The live route
was executed (section 118): `bgpatch.py:patch_emit` refactored into `detect_emit` / `inject_emit`,
the emit log's sink moved onto the VM instance (`vm.__ixlog`), and the field accessor - found by
the emitter's own `a(423,F)` call shape - carries an entry counter (`vm.__acc`) plus a field-id
log (`vm.__acclog`). Acceptance met: `acc: 269` non-zero on a run with 25 emissions. The five
bytes themselves stay uncaught (direct index assignment, invisible to the accessor); catching them
needs the emitter's data-buffer index writes. **Value: cosmetic - these bytes affect no trust
decision (section 46's own conclusion); the line is closed.**

## Item 2 - where the per-load constants come from (ANSWERED, section 111)

`probe_head.py` (btoa hook installed in every execution context via
`Runtime.executionContextCreated`; four mints, two UAs): the head's constant group
(bytes 5+: `d0 00 00 6f 43 22 ec 5d 43 25 f6 ...`) is **build-baked** - identical
across loads and UAs, zero environment reads behind it. The premise "per-load
constants" is falsified: constants rotate per build family (the older build's
marker `00 06 0b 77 65 eb 2b 77` vs this build's), not per load. Byte 4 varies
per mint (not UA-derived); its entropy source is unnamed and low-value.

## Item 3 - the authentication construction (CLOSED, section 117: the offline minter is dead)

Mechanism (112): the guarded records are XORed with a per-block keystream
`Nj(16, [0,0, seed[1], seed[2]], 8, ...)` whose seed is field 423's content
(VM-internal). Generator replicated byte-exact offline (115/116); the seed is
build-baked and mint-independent in the degraded regime (114). But the final
live request (117, approved): a pristine trusted token re-randomised (fresh
nonce, everything else kept) is served the echo - the service binds the nonce.
With 55, 56 and 117: no token can be assembled outside the VM. The build-baked
material is reusable only inside a mint the VM itself performs. The shipped
sidecar (real Chrome over CDP) stays the only signer.

## Tool inventory (adds to the old list)

| tool | purpose |
| --- | --- |
| `research/probe_node274.py` | start `node --inspect` on `node_mint.mjs --arm-delay`, arm by shape, drain pauses |
| `research/probe_468.py` | Chrome: writer-guard append stream (ids derived), collector, code-only breakpoints |
| `research/probe_j.py` | Chrome: same, plus arms that read the core's `J` (`xj#`/`j42#`/`tj#`/`fld#`) |
| `research/patch_chromium.py` | the d8 engine hooks, incl. `[ERRLOC]`/`[ERRFRM]`; run on the build host |
| `research/probe_uu_condition.js` | node: evaluates `uu`'s 2nd statement; shows `x.Y`/`x.Pf`/`x.J=x` all run |
| `research/probe_zk_rhs.js` | node: evaluates `ZK`'s `T.J=` RHS; shows it stores `T.A+Y` |
| `research/probe_uu_args.js` | node: `uu` argument-order probe (needs `x1`/`qa` stubs) |
| `research/probe_jlast.py` | accessor trap on the core's self-slot: every write incl. fast-path, but the mint breaks (VM notices the property kind) |
| `research/probe_jw.py` | one mint through instrumented Chrome with `BG_JWRITE=1` only: slow-path self-slot writes with writer frames, mint completes |
| `research/probe_head.py` | btoa hook in every execution context: head bytes + deep VM field dump (item 2) + seed-field read (item 3) |
| `research/probe_seed.py` | arms the emitter's definition snippet; captures the seed + pins wL/ps/Nj empirically at the pause |
| `research/keystream_check.py` | Python replication of Nj/wL (matches the VM); seed-based decryption of captured tokens (framing still open) |
| `research/d8_mint.js --env dumpemit` | d8: text-level dump at the emitter's body (inlined copy runs) - the core's self-slot / seed per call; measured the seed identical to Blink (section 119) |
| `research/d8_mint.js --env writerdump` | d8: dump at the writer guard (arms after the anchor fix) - field 318 never pre-populated in d8, receiver is the core (section 121) |
| `research/parse_d8.py` | parses d8_mint's JSON output |
| `d8_mint.js` + `[EVALSM]` | the VM's own evals in full on the build host - the emitter `Wu`, the keystream seed, the RNG filler, all at source (item 3) |
| `node_mint.mjs --arm-delay/--btoa-dump` | arm window / stack read at btoa (section 97: both negative) |

## Working rules

* Builds rotate per load and so do all ids. Derive roles structurally; never hard-code an id or a name.
* One experiment per page load; two dumps are only comparable inside the same page.
* Instrumentation pushes the VM onto the degraded branch - fine for provenance, fatal for a trusted
  token. Use engine-level logging, or hooks installed from outside the realm.
* Commit each verified conclusion to `main` with the measurement in the message, and push; verify with
  `git ls-remote origin refs/heads/main` equal to `git rev-parse HEAD`.
* Code comments and docstrings in English; chat replies in Chinese.
* Do not touch the shipped sidecar (`bgr_sidecar.py`, `gt_server.py`, `gt_image.py`, `Dockerfile*`).
