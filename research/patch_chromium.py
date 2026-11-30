#!/usr/bin/env python3
"""Add engine-level logging to a Chromium/V8 checkout, so the signing instance can be observed.

Why this exists: every JavaScript-level instrument is detected. The interpreter stringifies its own
functions, so a single array push inside its eval wrapper turns the mint into the 43-character error
token (docs/botguard-notes.md section 65). C++ logging changes no JS source text, so it is the only
non-perturbing route left.

Two hooks, both logging-only, both anchored on exact text so a mismatch is loud instead of silent:

  [EVALLOG] len=<n> ctx=<ptr> head=<first 120 chars>
      every dynamic compilation (eval, Function, and the VM's generated frame source) - this is the
      program's instruction stream as the realm sees it.
  [ERRLOG] <message>
      every engine-constructed error, i.e. what the interpreter's collector would record.

    python3 patch_chromium.py --src /root/chromium/src --dry-run
    python3 patch_chromium.py --src /root/chromium/src
    # then: ninja -C out/Rel chrome -j4     (incremental: V8 + relink)

Logs go to stderr; run chrome with --no-sandbox --enable-logging=stderr and capture it.
"""
import argparse
import os
import sys

EVAL_ANCHOR = """MaybeDirectHandle<JSFunction> Compiler::GetFunctionFromString(
    Isolate* isolate, DirectHandle<NativeContext> context,
    Handle<Object> source, int parameters_end_pos, bool is_code_like) {
"""

EVAL_CODE = """  // botguard research: log every dynamic compilation (eval / Function / generated frame source).
  if (IsString(*source)) {
    Tagged<String> src_string = Cast<String>(*source);
    int src_len = src_string->length();
    std::unique_ptr<char[]> src_head =
        src_string->ToCString(0, src_len > 120 ? 120 : src_len);
    fprintf(stderr, "[EVALLOG] len=%d ctx=%p head=%s\\n", src_len,
            reinterpret_cast<void*>(context->ptr()), src_head.get());
  }
"""

# Two Format(isolate, index, args) call sites exist; the DCHECK below it is unique to
# ErrorUtils::MakeGenericError, so the anchor carries it and the log goes in between.
ERR_ANCHOR = """  DirectHandle<String> msg = MessageFormatter::Format(isolate, index, args);
  DirectHandle<Object> options = isolate->factory()->undefined_value();

  DCHECK(mode != SKIP_UNTIL_SEEN);
"""

# The anchor already carries the following two lines, so the inserted code must not repeat them
# (the first attempt did, and clang stopped at "redefinition of 'options'").
ERR_CODE = """  // botguard research: log the engine-constructed error text (what the VM's collector records) and,
  // when BG_ERRSTK is set, where it was thrown. The stack is what turns "n is not a function" into an
  // address; it costs a stack walk, so keep it behind an env var for oracle runs.
  {
    std::unique_ptr<char[]> err_text = msg->ToCString();
    fprintf(stderr, "[ERRLOG] %s\\n", err_text.get());
    // The throw site's script position, so an error can be mapped back to the generated frame source
    // dumped by [EVALSRC]. ComputeLocation reads the current exception/pending message; if it has none
    // (the error object is still being built) it returns false and we print nothing.
    MessageLocation loc;
    if (isolate->ComputeLocation(&loc)) {
      DirectHandle<Script> sc = direct_handle(loc.script());
      if (!sc.is_null()) {
        // The source length joins this hit to the `[EVALLOG] len=..` line of the same eval.
        Tagged<UnionOf<String, Undefined>> src_obj = sc->source();
        int src_len = IsString(src_obj) ? Cast<String>(src_obj)->length() : -1;
        fprintf(stderr, "[ERRLOC] len=%d line=%d col=%d\\n", src_len,
                Script::GetLineNumber(sc, loc.start_pos()),
                Script::GetColumnNumber(sc, loc.start_pos()));
      }
    }
    if (getenv("BG_ERRSTK") != nullptr) {
      std::ostringstream bg_ss;
      isolate->PrintCurrentStackTrace(bg_ss);
      fprintf(stderr, "[ERRSTK] %s\\n", bg_ss.str().c_str());
      // The VM keeps its field tables (`Y`, `Pf`) on an object that moves between frames: the mining
      // handlers receive it as a free variable, not as a receiver. Dump the receiver of every frame
      // and, for the wide interpreter loop, its parameters, so the object graph can be read offline.
      DirectHandle<Name> kY = isolate->factory()->NewStringFromAsciiChecked("Y");
      DirectHandle<Name> kPf = isolate->factory()->NewStringFromAsciiChecked("Pf");
      DirectHandle<Name> kJ = isolate->factory()->NewStringFromAsciiChecked("J");
      DirectHandle<Name> kB = isolate->factory()->NewStringFromAsciiChecked("bU");
      DirectHandle<Name> kI = isolate->factory()->NewStringFromAsciiChecked("I");
      auto dump_field = [isolate](DirectHandle<JSObject> o, DirectHandle<Name> k,
                                  const char* label) {
        MaybeHandle<Object> mv = Object::GetProperty(isolate, o, k);
        DirectHandle<Object> v;
        if (!mv.ToHandle(&v)) { fprintf(stderr, " %s=?", label); return; }
        if (IsUndefined(*v)) { fprintf(stderr, " %s=undef", label); return; }
        if (IsNull(*v)) { fprintf(stderr, " %s=null", label); return; }
        if (IsJSArray(*v)) {
          DirectHandle<JSArray> a = Cast<JSArray>(v);
          Tagged<Number> alen = a->length();
          if (IsSmi(alen)) {
            fprintf(stderr, " %s=arr%lld", label, static_cast<long long>(Cast<Smi>(alen).value()));
          } else {
            fprintf(stderr, " %s=arr?", label);
          }
          return;
        }
        if (IsSmi(*v)) {
          fprintf(stderr, " %s=smi%lld", label, static_cast<long long>(Cast<Smi>(*v).value()));
          return;
        }
        if (IsHeapNumber(*v)) {
          fprintf(stderr, " %s=num%.6f", label, Cast<HeapNumber>(*v)->value());
          return;
        }
        fprintf(stderr, " %s=%p", label, reinterpret_cast<void*>(v.address()));
      };
      auto dump_j = [isolate, &dump_field, kY, kPf, kI, kB](DirectHandle<JSObject> o, DirectHandle<Name> k) {
        Maybe<bool> own = JSReceiver::HasOwnProperty(
            isolate, direct_handle(Cast<JSReceiver>(*o), isolate), k);
        if (own.IsJust()) fprintf(stderr, " ownJ=%d", own.FromJust() ? 1 : 0);
        MaybeHandle<Object> mv = Object::GetProperty(isolate, o, k);
        DirectHandle<Object> v;
        if (!mv.ToHandle(&v)) { fprintf(stderr, " J=?"); return; }
        if (IsUndefined(*v)) { fprintf(stderr, " J=undef"); return; }
        if (IsNull(*v)) { fprintf(stderr, " J=null"); return; }
        if (IsSmi(*v)) {
          fprintf(stderr, " J=smi%lld", static_cast<long long>(Cast<Smi>(*v).value()));
          return;
        }
        if (IsHeapNumber(*v)) {
          fprintf(stderr, " J=num%.6f", Cast<HeapNumber>(*v)->value());
          return;
        }
        if (IsJSObject(*v)) {
          DirectHandle<JSObject> jo = Cast<JSObject>(v);
          fprintf(stderr, " J=%p JisRecv=%d", reinterpret_cast<void*>(jo.address()),
                  jo.address() == o.address() ? 1 : 0);
          dump_field(jo, kY, "JY");
          dump_field(jo, kPf, "JPf");
          dump_field(jo, kI, "JI");
          dump_field(jo, kB, "JbU");
          DirectHandle<Name> bg_knw = isolate->factory()->NewStringFromAsciiChecked("Nw");
          dump_field(jo, bg_knw, "JNw");
          return;
        }
        fprintf(stderr, " J=%s", IsString(*v) ? "str" : "other");
      };
      static const char* kExtra[] = {"A", "j", "tE", "Lo", "TY", "MF", "X", "rB",
                                     "S", "o", "v", "C", "L", "d", "u", "B", "A1",
                                     "EL", "Nw", "oR", "b2", "qw", "IR", "RF", "Mw",
                                     "lU", "AE", "m", "Wx", "Qd", "h1", "bS", "NF",
                                     "uS", "tE2", "aR", "n", "N"};
      auto dump_extra = [isolate, &dump_field](DirectHandle<JSObject> o) {
        for (const char* k : kExtra) {
          DirectHandle<Name> key = isolate->factory()->NewStringFromAsciiChecked(k);
          dump_field(o, key, k);
        }
      };
      for (JavaScriptStackFrameIterator it(isolate); !it.done(); it.Advance()) {
        JavaScriptFrame* jf = it.frame();
        Tagged<Script> sc = jf->script();
        Tagged<Object> src = sc->source();
        int slen = IsString(src) ? Cast<String>(src)->length() : -1;
        Tagged<String> fn = jf->function()->shared()->Name();
        std::unique_ptr<char[]> fnc = fn->ToCString();
        fprintf(stderr, "[ERRFRM] fn=%s len=%d", fnc.get(), slen);
        Tagged<Object> recv = jf->receiver();
        fprintf(stderr, " recv=%p", reinterpret_cast<void*>(recv.ptr()));
        uint32_t np = jf->ComputeParametersCount();
        uint32_t na = jf->GetActualArgumentCount();
        fprintf(stderr, " np=%u na=%u\\n", np, na);
        if (IsJSObject(recv)) {
          DirectHandle<JSObject> ro = direct_handle(Cast<JSObject>(recv), isolate);
          fprintf(stderr, "   recvobj:");
          dump_field(ro, kY, "Y");
          dump_field(ro, kPf, "Pf");
          dump_field(ro, kB, "bU");
          dump_field(ro, kI, "I");
          dump_j(ro, kJ);
          dump_extra(ro);
          fprintf(stderr, "\\n");
          // Each Y[i] is a wrapper whose `create()` closes over the payload the VM stored. Reading
          // the closure needs a call, so do it once, here in the error path (never inside a store).
          static bool bg_payload_done = false;
          if (!bg_payload_done) {
            DirectHandle<Object> bg_yv;
            MaybeHandle<Object> bg_yh = Object::GetProperty(isolate, ro, kY);
            if (bg_yh.ToHandle(&bg_yv) && IsJSArray(*bg_yv)) {
              bg_payload_done = true;
              DirectHandle<JSArray> bg_arr = Cast<JSArray>(bg_yv);
              Tagged<Number> bg_alen = bg_arr->length();
              if (IsSmi(bg_alen)) {
                int bg_n = static_cast<int>(Cast<Smi>(bg_alen).value());
                DirectHandle<Name> bg_kc =
                    isolate->factory()->NewStringFromAsciiChecked("create");
                int bg_shown = 0;
                for (int bg_i = 0; bg_i < bg_n && bg_i < 700 && bg_shown < 80; bg_i++) {
                  MaybeHandle<Object> bg_e = Object::GetElement(isolate, bg_arr, bg_i);
                  DirectHandle<Object> bg_ev;
                  if (!bg_e.ToHandle(&bg_ev) || !IsJSObject(*bg_ev)) continue;
                  DirectHandle<JSObject> bg_eo = Cast<JSObject>(bg_ev);
                  MaybeHandle<Object> bg_cf = Object::GetProperty(isolate, bg_eo, bg_kc);
                  DirectHandle<Object> bg_cfv;
                  if (!bg_cf.ToHandle(&bg_cfv) || !IsCallable(*bg_cfv)) continue;
                  MaybeHandle<Object> bg_r = Execution::Call(
                      isolate, bg_cfv, bg_ev, base::Vector<const DirectHandle<Object>>());
                  DirectHandle<Object> bg_rv;
                  if (!bg_r.ToHandle(&bg_rv)) continue;
                  if (IsSmi(*bg_rv)) {
                    fprintf(stderr, " [Y%d=smi%lld]", bg_i,
                            static_cast<long long>(Cast<Smi>(*bg_rv).value()));
                  } else if (IsHeapNumber(*bg_rv)) {
                    fprintf(stderr, " [Y%d=num%.3f]", bg_i,
                            Cast<HeapNumber>(*bg_rv)->value());
                  } else {
                    continue;
                  }
                  bg_shown++;
                }
                fprintf(stderr, "\\n");
              }
            }
          }
        }
        if (np > 20 || (slen > 0 && slen < 1000 && np > 0)) {
          for (uint32_t i = 0; i < np; i++) {
            Tagged<Object> p = jf->GetParameter(static_cast<int>(i));
            fprintf(stderr, "   arg[%u]=%p", i, reinterpret_cast<void*>(p.ptr()));
            if (IsJSObject(p)) {
              DirectHandle<JSObject> po = direct_handle(Cast<JSObject>(p), isolate);
              dump_field(po, kY, "Y");
              dump_field(po, kPf, "Pf");
              dump_field(po, kB, "bU");
              dump_field(po, kI, "I");
              dump_j(po, kJ);
              dump_extra(po);
            } else {
              if (IsSmi(p)) {
                fprintf(stderr, " smi%lld", static_cast<long long>(Cast<Smi>(p).value()));
              } else if (IsString(p)) {
                fprintf(stderr, " str");
              } else if (IsUndefined(p)) {
                fprintf(stderr, " undef");
              } else {
                fprintf(stderr, " other");
              }
            }
            fprintf(stderr, "\\n");
          }
        }
      }
    }
  }
"""


# Writes to the VM core's `J`. `Object::SetProperty(LookupIterator*, ...)` is the common entry for every
# named store (the store ICs call it straight from ic/ic.cc:2295/2395/4641), so `x.J = ...` and
# `this.J = ...` land here whether the property already exists or is being added. The filter is the
# one-character name "J" plus a "Y" array on the receiver - i.e. exactly the VM core - so the hot path
# stays quiet. Prints the value and the JS stack of the writer.
JWRITE_ANCHOR = """Maybe<bool> Object::SetProperty(LookupIterator* it, DirectHandle<Object> value,
                                StoreOrigin store_origin,
                                Maybe<ShouldThrow> should_throw) {
  if (it->IsFound()) {
"""

JWRITE_CODE = """  // botguard research: log single-char-key stores on an object carrying a JSArray property
  // (the VM core: its field table / program stream are arrays), with the writer's JS stack.
  // The core's self-slot rotates per build (J on the 2026-11-20 build, W on rvBDnlUB), so
  // the key is matched by width, not by name. The store ICs' fast path bypasses this hook -
  // this is the slow-path channel; the accessor trap is the all-writes channel.
  {
    static const bool bg_jwrite = getenv("BG_JWRITE") != nullptr;
    static int bg_writes = 0;
    Isolate* bg_isolate = it->isolate();
    if (bg_jwrite && bg_writes < 20000 && !it->IsElement()) {
      DirectHandle<Name> bg_name = it->name();
      if (IsString(*bg_name) && Cast<String>(*bg_name)->length() == 1) {
        DirectHandle<JSAny> bg_recv = it->GetReceiver();
        if (IsJSObject(*bg_recv)) {
          DirectHandle<JSObject> bg_ro = Cast<JSObject>(bg_recv);
          // Core marker, cached per map (objects move; maps do not): at least two own
          // properties hold JSArrays - the VM core carries the field table, the program
          // stream and more, while CSSOM-style receivers carry one array and stay quiet.
          // Fixed array, not std::map: Chromium style bans static containers with exit-time
          // destructors.
          struct BgCacheEntry { void* key; bool core; const char* dump; };
          static BgCacheEntry bg_cache[64];
          static int bg_cache_n = 0;
          void* bg_mapkey = reinterpret_cast<void*>(bg_ro->map().address());
          const BgCacheEntry* bg_ci = nullptr;
          BgCacheEntry* bg_entry = nullptr;
          for (int bg_i = 0; bg_i < bg_cache_n; bg_i++) {
            if (bg_cache[bg_i].key == bg_mapkey) { bg_ci = &bg_cache[bg_i]; break; }
          }
          bool bg_is_core;
          const char* bg_dump = nullptr;
          if (bg_ci) {
            bg_is_core = bg_ci->core;
            bg_dump = bg_ci->dump;
          } else {
            bg_is_core = false;
            int bg_arrays = 0;
            Tagged<DescriptorArray> bg_desc = bg_ro->map()->instance_descriptors();
            for (int bg_d = 0; bg_d < bg_desc->number_of_entries(); bg_d++) {
              DirectHandle<Name> bg_dk = handle(bg_desc->GetKey(InternalIndex(bg_d)), bg_isolate);
              MaybeHandle<Object> bg_dv = Object::GetProperty(bg_isolate, bg_ro, bg_dk);
              DirectHandle<Object> bg_dvo;
              if (bg_dv.ToHandle(&bg_dvo) && IsJSArray(*bg_dvo) && ++bg_arrays >= 2) {
                bg_is_core = true;
                break;
              }
            }
            if (bg_cache_n < 64) {
              BgCacheEntry& bg_e = bg_cache[bg_cache_n++];
              bg_e.key = bg_mapkey;
              bg_e.core = bg_is_core;
              bg_e.dump = nullptr;
              bg_entry = &bg_e;
            }
          }
          if (bg_is_core) {
            Tagged<Object> bg_v = *value;
            bg_writes++;
            fprintf(stderr, "[JWRITE] recv=%p key=%c val=",
                    reinterpret_cast<void*>(bg_ro.address()),
                    Cast<String>(*bg_name)->Get(0));
            if (IsSmi(bg_v)) {
              fprintf(stderr, "smi%lld", static_cast<long long>(Cast<Smi>(bg_v).value()));
              // The field table's numeric entries name where a Smi value came from,
              // built once per core map (bg_dump is prefilled from the cache above when
              // the map was seen before; built here on first sight).
              if (bg_dump == nullptr && bg_is_core) {
                std::ostringstream bg_os;
                Tagged<DescriptorArray> bg_dd = bg_ro->map()->instance_descriptors();
                for (int bg_d = 0; bg_d < bg_dd->number_of_entries(); bg_d++) {
                  DirectHandle<Name> bg_dk =
                      handle(bg_dd->GetKey(InternalIndex(bg_d)), bg_isolate);
                  MaybeHandle<Object> bg_dv = Object::GetProperty(bg_isolate, bg_ro, bg_dk);
                  DirectHandle<Object> bg_dvo;
                  if (!bg_dv.ToHandle(&bg_dvo) || !IsJSArray(*bg_dvo)) continue;
                  DirectHandle<JSArray> bg_arr = Cast<JSArray>(bg_dvo);
                  Tagged<Number> bg_alen = bg_arr->length();
                  if (!IsSmi(bg_alen)) continue;
                  int bg_n = static_cast<int>(Cast<Smi>(bg_alen).value());
                  int bg_shown = 0;
                  for (int bg_i = 0; bg_i < bg_n && bg_i < 600 && bg_shown < 60; bg_i++) {
                    MaybeHandle<Object> bg_e = Object::GetElement(bg_isolate, bg_arr, bg_i);
                    DirectHandle<Object> bg_ev;
                    if (!bg_e.ToHandle(&bg_ev)) continue;
                    if (IsSmi(*bg_ev)) {
                      bg_os << " [" << bg_i << "=smi"
                            << static_cast<long long>(Cast<Smi>(*bg_ev).value()) << "]";
                      bg_shown++;
                    }
                  }
                }
                bg_dump = strdup(bg_os.str().c_str());  // leaked on purpose: a static
                // container may not carry a non-trivial destructor (Chromium style).
                if (bg_entry) bg_entry->dump = bg_dump;
              }
              fprintf(stderr, "%s", bg_dump ? bg_dump : "");
            } else if (IsHeapNumber(bg_v)) {
              fprintf(stderr, "num%.6f", Cast<HeapNumber>(bg_v)->value());
            } else {
              fprintf(stderr, "obj");
            }
            fprintf(stderr, " <-");
            int bg_fc = 0;
            for (JavaScriptStackFrameIterator bg_it(bg_isolate); !bg_it.done() && bg_fc < 8;
                 bg_it.Advance(), bg_fc++) {
              JavaScriptFrame* bg_f = bg_it.frame();
              Tagged<Script> bg_sc = bg_f->script();
              Tagged<Object> bg_src = bg_sc->source();
              int bg_len = IsString(bg_src) ? Cast<String>(bg_src)->length() : -1;
              Tagged<String> bg_fn = bg_f->function()->shared()->Name();
              std::unique_ptr<char[]> bg_fnc = bg_fn->ToCString();
              fprintf(stderr, " %s(len=%d) <-", bg_fnc.get(), bg_len);
            }
            fprintf(stderr, "\\n");
          }
        }
      }
    }
  }
"""


def ensure_cstdio(text: str) -> str:
    """Add the logging includes once, after the first include line."""
    need = [h for h in ("#include <cstdio>", "#include <cstdlib>", "#include <sstream>",
                        "#include <unordered_map>",
                        '#include "src/objects/script.h"', '#include "src/execution/frames.h"',
                        '#include "src/objects/objects.h"', '#include "src/objects/js-objects.h"',
                        '#include "src/objects/name.h"', '#include "src/objects/js-array.h"',
                        '#include "src/objects/heap-number.h"', '#include "src/objects/string.h"',
                        '#include "src/objects/lookup.h"', '#include "src/execution/execution.h"',
                        '#include "src/base/vector.h"')
            if h not in text]
    if not need:
        return text
    i = text.find("\n#include ")
    if i < 0:
        raise SystemExit("no include block found")
    return text[: i + 1] + "".join(h + "\n" for h in need) + text[i + 1:]


def apply(path: str, anchor: str, code: str, dry: bool) -> bool:
    text = open(path).read()
    n = text.count(anchor)
    if n != 1:
        print(f"  ANCHOR MISS in {path}: {n} occurrences")
        return False
    if code in text:
        print(f"  already patched: {path}")
        return True
    text = text.replace(anchor, anchor + code)
    text = ensure_cstdio(text)
    if not dry:
        open(path, "w").write(text)
    print(f"  {'would patch' if dry else 'patched'}: {path}")
    return True


# The real eval path: GetFunctionFromString only covers the Function() constructor shape. Measured:
# patching it alone produced 0 [EVALLOG] lines on a trusted mint (the ERRLOG hook fired 12 times).
EVAL_EVAL_ANCHOR = """MaybeDirectHandle<JSFunction> Compiler::GetFunctionFromEval(
    Isolate* isolate, DirectHandle<String> source,
    DirectHandle<SharedFunctionInfo> outer_info, DirectHandle<Context> context,
    LanguageMode language_mode, ParseRestriction restriction,
    int parameters_end_pos, int eval_position,
    ParsingWhileDebugging parsing_while_debugging,
    bool private_name_lookup_skips_outer_class) {
"""

EVAL_EVAL_CODE = """  // botguard research: log every eval-compiled source (this is the path the VM's frame uses).
  // Big sources (the VM's generated frame copy, ~62-64 KB) are dumped in full so the two realms'
  // generated programs can be diffed; everything else is logged by length and head only.
  {
    int src_len = source->length();
    std::unique_ptr<char[]> src_head = source->ToCString(0, src_len > 120 ? 120 : src_len);
    fprintf(stderr, "[EVALLOG] len=%d ctx=%p head=%s\\n", src_len,
            reinterpret_cast<void*>(context->ptr()), src_head.get());
    if (src_len > 50000) {
      std::unique_ptr<char[]> full = source->ToCString();
      fprintf(stderr, "[EVALSRC] %s\\n[EVALSRC-END]\\n", full.get());
    } else if (src_len < 2000) {
      // The VM's own handlers and the snippets it evals are all small; dump them in full so the
      // generated code (e.g. whatever `IU` returns) can be read instead of guessed from a 120-char head.
      std::unique_ptr<char[]> full = source->ToCString();
      fprintf(stderr, "[EVALSM] %s\\n[EVALSM-END]\\n", full.get());
    }
  }
"""


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default="/root/chromium/src")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    v8 = os.path.join(a.src, "v8", "src")
    targets = [
        (os.path.join(v8, "codegen", "compiler.cc"), EVAL_ANCHOR, EVAL_CODE),
        (os.path.join(v8, "execution", "messages.cc"), ERR_ANCHOR, ERR_CODE),
        (os.path.join(v8, "codegen", "compiler.cc"), EVAL_EVAL_ANCHOR, EVAL_EVAL_CODE),
        (os.path.join(v8, "objects", "objects.cc"), JWRITE_ANCHOR, JWRITE_CODE),
    ]
    ok = True
    for path, anchor, code in targets:
        if not os.path.exists(path):
            print(f"  MISSING {path}")
            ok = False
            continue
        ok = apply(path, anchor, code, a.dry_run) and ok
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
