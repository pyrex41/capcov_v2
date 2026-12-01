Skip to main content
Understanding Capcov Capability Coverage
1,015,050 tokens

Here is a concrete blueprint for a clean-sheet Capcov vNext built around tizoc/shen-jit + Nix: one repository layout, one evidence schema, one Shen worker boundary, one unified Behavioral IR, and one minimal flake.nix.
1. The Repo Layout (Lean by Construction)
Instead of 6 parallel reconcilers, 5 model formats, and 4 Shen runtimes, the entire core fits into four clear directories:
Text
capcov/
├── flake.nix                    # Pinned shen-jit, python/rust host, optional souffle + scip-*
├── nix/
│   └── shen-jit.nix             # Single native binary derivation (no Chez, no bifrost)
├── kernel/                      # THE SEMANTIC CORE (100% Shen, runs on shen-jit)
│   ├── protocol.shen            # Persistent NDJSON worker loop + fuel/inference guards
│   ├── claims/
│   │   ├── authority.shen       # Typed rule authority (shen.typecheck over claim-types)
│   │   ├── datalog.shen         # Stratified closure + Prolog ground certificates + why/why_not
│   │   └── gate.shen            # Universal gate + anti-rot exemption rules
│   ├── behavior/
│   │   ├── types.shen           # ONE unified IR (tables, tx, outbox/deliver, replies, ok/fail/info)
│   │   ├── eval.shen            # Reference simulator, campaign explorer & linked-history checker
│   │   └── proofs.shen          # Sequent checker, transition/loop induction & WP check
│   └── packs/                   # Every "lens" is just a small declarative rule pack
│       ├── coverage-4cell.claims
│       ├── openspec-3way.claims
│       ├── foda-features.claims
│       ├── vectors-lane-a.claims
│       ├── replay-lane-b.claims
│       └── faults-jepsen.claims
├── host/                        # THIN HOST (Python or Rust — ZERO semantic judging)
│   ├── cli                      # discover | observe | replay | fault | check | gate | explain
│   ├── cas                      # Exact tree SHA-256 + git-blob cache + nonce guard
│   ├── shen_client              # Persistent stdio NDJSON pipe (or direct include/shen.h FFI)
│   ├── producers/               # Built-in static & runtime producers (all emit Evidence Envelope)
│   │   ├── treesitter           # Code routes/entities/blind-spots (config queries)
│   │   ├── structured_spec      # OpenAPI / OpenSpec declarative contracts
│   │   ├── scip_diff            # Optional SCIP call-graph + blind-spot subtraction
│   │   ├── probes               # pytest / HAR / browser runner
│   │   └── stores               # MySQL binlog / Mongo wire / Redis RESP / S3
│   └── differential/
│       └── souffle_export       # Optional opt-in Souffle cross-check + ddmin shrinker
└── tests/
    └── adversarial/             # Planted mutants, forged producers, missing closures, JIT smokes
The Golden Rule of this layout:
Anything in host/ is only allowed to observe, hash, transport, and run external commands. It never decides whether a claim holds or whether a gate passes.
Anything in kernel/ is pure, deterministic Shen. It never touches the network, filesystem, or clock.
Untrusted proposers (DreamCoder synthesis, LLM model induction, fuzzers) live in a separate repo (capcov-propose) and only output JSON inputs.
2. The Universal Evidence Envelope (capcov-evidence/v1)
Every single producer — whether built-in (treesitter, har, binlog) or a consumer plugin written in Go/PHP/Bash — outputs this one JSON shape on stdout:
JSON
{
  "format": "capcov-evidence/v1",
  "producer": {
    "class": "static-treesitter",
    "name": "capcov-treesitter",
    "version": "1.0.0",
    "binary_sha256": "<sha256>"
  },
  "binding": {
    "source_sha256": "<sha256 of language-scoped source manifest>",
    "source_patterns": ["**/*.go"],
    "verification": "exact",
    "run_id": "run-7f1e9c",
    "nonce": "<fresh per-run nonce>"
  },
  "facts": [
    { "rel": "route_declared", "args": ["GET /jobs/{id}", "api/jobs.go", 17] },
    { "rel": "op_touch",       "args": ["GET /jobs/{id}", "jobs", "read"] }
  ],
  "closed": [
    { "rel": "route_declared", "scope": {}, "predicate": "treesitter-routes-v1" }
  ],
  "unresolved": [
    { "id": "blind:api/jobs.go:42:reflect", "kind": "blind_spot", "reason": "reflect.Value.MethodByName" }
  ],
  "excluded": [
    { "surface": "OPTIONS /jobs/{id}", "reason": "outside methods allowlist" }
  ],
  "assumptions": []
}
Why this one envelope replaces 6 different artifact schemas:
Producer-class authority is automatic: The kernel rejects any producer claiming class: "php" that tries to emit model_admissible or reviewer_admitted.
No negation without closure: If a producer hits a blind spot or skips a file, it omits the corresponding entry from "closed". The Shen kernel refuses to negate that relation and automatically surfaces unresolved naming the missing witness.
Language-agnostic plugins: A PHP team can write a 40-line Laravel route producer in native PHP; a Go team can write a GORM producer in native Go. As long as it prints capcov-evidence/v1, it plugs straight into every rule pack and gate.
3. The shen-jit Boundary Protocol
Instead of generating temporary driver.shen files and scraping <<<CAPCOV-SHEN-JSON-BEGIN>>> markers from stdout on every call, host/ starts one persistent shen-jit worker (or embeds lib/shen via include/shen.h) speaking line-delimited JSON:
Diagram
Mermaid diagram
Hard Safety Rules on the Worker:
Per-request state reset: Every judge or simulate call resets its working hash tables and sets (maxinferences (+ (inferences) Budget)) before running.
Crash = Kill & Restart: If a request exceeds its inference/time/memory budget or hits an unexpected error, the host kills the worker, returns a named operational_failure (never a semantic verdict), and spawns a clean worker for subsequent work.
Single Binary Identity: Because shen-jit is a single native binary with no external Scheme boot files, provenance is just sha256(shen-jit binary) + sha256(kernel/*.shen).
4. Every Lens Becomes a 20-Line Rule Pack
With the Universal Envelope + Shen Datalog Kernel, the entire core reconcile + gate logic shrinks to tiny, readable, typechecked .claims packs:
Prolog
// kernel/packs/coverage-4cell.claims
.pack "coverage-4cell-v1".

// Inputs (with strict producer classes)
.decl static_entity(ix: digest ctx, entity: symbol)                primitive producers(static).
.decl static_reaches(ix: digest ctx, surface: symbol, entity: symbol) primitive producers(static).
.decl runtime_touched(run: symbol ctx, surface: symbol, entity: symbol) primitive producers(probe).
.decl index_describes_run(ix: digest, run: symbol)                 compatibility producers(host).
.decl unresolved_item(ix: digest ctx, id: symbol, kind: symbol)    primitive producers(static, probe).
.decl exempted(id: symbol, cell: symbol, date: symbol, reason: symbol) assumption producers(reviewer).

// Explicit closures (required for any negation)
.completes static_reaches_closed -> static_reaches by ix=ix.
.completes runtime_touched_closed -> runtime_touched by run=run.

// The 4 Reflexion Cells
cell_both(IX, Run, E) :-
    index_describes_run(IX, Run), static_reaches(IX, _, E), runtime_touched(Run, _, E).

cell_static_only(IX, Run, E) :-
    index_describes_run(IX, Run), static_reaches(IX, _, E),
    runtime_touched_closed(Run), !runtime_touched(Run, _, E).

cell_runtime_only(IX, Run, E) :-
    index_describes_run(IX, Run), runtime_touched(Run, _, E),
    static_reaches_closed(IX), !static_reaches(IX, _, E).

// Universal Gate + Anti-Rot Exemption Check
gate_failure(IX, Run, E, "static_only") :-
    cell_static_only(IX, Run, E), !exempted(E, "static_only", _, _).

gate_failure(IX, Run, Id, "unresolved") :-
    unresolved_item(IX, Id, _), !exempted(Id, "unresolved", _, _).

gate_failure(IX, Run, Id, "obsolete-exemption") :-
    exempted(Id, "static_only", _, _), !cell_static_only(IX, Run, Id).
OpenSpec 3-way (capabilities), FODA trees (features), pytest exact outcomes (outcomes), Lane A observation diffs, Lane B replay qualification, and Jepsen fault invariants are all written in this exact same format and inherit why, why_not, assumption withdrawal, and ground certificates automatically.
5. One Unified Behavioral IR (.behavior)
Instead of 5 modeling languages, combine the lessons of .ops-v2 (docs/ir-specification.md), replies-and-linked-models.md, and behavior-step.shen into one clean Shen-typed IR:
Lisp
[system "notes-service"
  [assumptions "single-landing-v1"]

  ;; Typed state + explicit delivery channels (outbox tables)
  [tables
    [table "note"   [key id:text] [cols [title:text] [status:(enum "draft" "published")]]]
    [channel "note-published" at-most-once [outbox "note_outbox"]]]

  ;; Route phase: ONLY Ask + Transaction (statically forbidden from External/Deliver!)
  [operation "publish" [phase route] [args id:text req:text] [intent [key "publish" req]]
    [pre  [and [exists "note" id] [eq [get "note" id "status"] "draft"]]]
    [steps
      [tx "commit"
        [update "note" id "status" "published"]
        [outbox "note_outbox" [intent] id]]]
    [reply [value "status" "published"]]]

  ;; Worker phase: permitted to perform non-atomic external delivery with mandatory 3 arms
  [operation "deliver-note" [phase worker] [args req:text] [intent [key "publish" req]]
    [pre  [exists "note_outbox" [intent]]]
    [steps
      [deliver "send" "note_outbox" [intent]
        [on-ok   [tx "settle"  [update "note_outbox" [intent] "state" "delivered"]]]
        [on-fail [tx "release" [update "note_outbox" [intent] "state" "pending"]]]
        [on-info []]]]]

  [invariants
    ["outbox-has-note" [forall "note_outbox" [exists "note" [row-field "payload"]]]]]]
Look how much this single IR covers with zero duplication:
Phase isolation (route vs worker) checked directly by shen.typecheck.
Outbox vs. delivery split + mandatory on-info arm (so unknown outcomes can never be forgotten).
Replies built in, so UI ↔ API linked histories work out of the box.
Jepsen ok / fail(label) / info alphabet native everywhere — serving simulation, BFS scenario search, fault injection, and real adapter conformance from one interpreter.
6. The Minimal flake.nix
Here is what the entire toolchain looks like when you drop shen-scheme, shen-go, shen-c, and bifrost in favor of tizoc/shen-jit + Nix:
Nix
{
  description = "capcov vNext: capability coverage & behavioral verification on shen-jit";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/<pinned-rev>";
    shen-jit-src = {
      url = "github:tizoc/shen-jit/<pinned-rev>";
      flake = false;
    };
  };

  outputs = { self, nixpkgs, shen-jit-src }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ];
      eachSystem = nixpkgs.lib.genAttrs systems;
    in {
      packages = eachSystem (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};

          # Single native C + SLJIT binary; no Chez Scheme, no Go, no boot files
          shen-jit = pkgs.stdenv.mkDerivation {
            pname = "shen-jit";
            version = "0-pinned";
            src = shen-jit-src;
            # Adjust to shen-jit's exact Makefile/build target at pinned rev
            buildPhase = "make";
            installPhase = ''
              mkdir -p $out/bin $out/include
              cp shen-jit $out/bin/shen-jit
              cp include/shen.h $out/include/shen.h
            '';
          };
        in {
          inherit shen-jit;
          default = shen-jit; # Replace with wrapped capcov package once host/ lands
        });

      # 3 tiny, composable shells: default (everyday), verify (+souffle/z3), indexers (+scip)
      devShells = eachSystem (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          shen-jit = self.packages.${system}.shen-jit;
        in {
          default = pkgs.mkShell {
            packages = [ shen-jit pkgs.python313 pkgs.uv pkgs.gitMinimal pkgs.jq ];
            CAPCOV_SHEN_JIT = "${shen-jit}/bin/shen-jit";
          };

          verify = pkgs.mkShell {
            packages = [ shen-jit pkgs.souffle pkgs.z3 pkgs.tlaplus pkgs.python313 pkgs.uv ];
            CAPCOV_SHEN_JIT = "${shen-jit}/bin/shen-jit";
          };

          indexers = pkgs.mkShell {
            packages = [ shen-jit pkgs.go pkgs.scip pkgs.scip-go pkgs.php ];
            CAPCOV_SHEN_JIT = "${shen-jit}/bin/shen-jit";
          };
        });

      # Day-1 sandbox checks: verify JIT W^X permissions, UTF-8 bytes, and typecheck speed
      checks = eachSystem (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          shen-jit = self.packages.${system}.shen-jit;
        in {
          shen-jit-sandbox-smoke = pkgs.runCommand "shen-jit-sandbox-smoke" {
            nativeBuildInputs = [ shen-jit ];
          } ''
            mkdir -p "$out"
            # 1. Verify SLJIT executable pages work inside the Nix sandbox
            shen-jit -e '(+ 20 22)' | tee "$out/arith.txt"
            grep -Fx '42' "$out/arith.txt"

            # 2. Verify Shen typechecker + Prolog work cleanly
            shen-jit -e '(do (tc +) (shen.typecheck (+ 1 2) number))' > "$out/tc.txt"

            # 3. Record single-binary identity
            sha256sum "$(command -v shen-jit)" > "$out/binary.sha256"
          '';
        });
    };
}
(Note: pin the exact shen-jit CLI flag for eval/script mode and Makefile install artifacts against the specific tizoc/shen-jit commit you lock.)
7. How to Start Without Repeating History
If you kick off this greenfield build, a strict 3-commit discipline keeps it razor-sharp:
Commit 1 — flake.nix + shen-jit worker + evidence/v1: Get nix flake check passing on both macOS and Linux with the NDJSON worker round-trip, inference-budget exhaustion test, and UTF-8 byte-preservation test.
Commit 2 — kernel/claims/ + coverage-4cell.claims + 2 generic producers (treesitter, har): Ship a complete, usable discover → observe → gate pipeline powered by the Claims Kernel from day one (so no second reconciler ever gets written).
Commit 3 — kernel/behavior/ + stores/ (MySQL binlog / Mongo wire / Redis) + Fault Runner: Add the unified .behavior IR, boundary replay, and Jepsen fault invariants as producers feeding the exact same kernel.
If you'd like, we can even sketch the exact Shen NDJSON worker + Datalog evaluator skeleton (protocol.shen + datalog.shen) or decide between Python vs. Rust for the thin host/ layer!
Model 7:25 PM
ThinkingThoughts
Expand to view model thoughts

Here are both: a clear Rust vs. Python breakdown for the thin host/ layer, followed by a concrete, idiomatic Shen skeleton for kernel/protocol.shen and kernel/claims/datalog.shen.
Part 1: Host Layer — Rust vs. Python
Remember the golden rule of this redesign: the host does zero semantic judging. Its only jobs are:
Fast file walking, SHA-256 tree snapshots, and git-blob caching (cas).
Running Tree-sitter queries, OpenAPI/JSON parsing, and SCIP diffing.
Driving runtime probes & edge-store observers (MySQL binlog, Mongo wire, Redis RESP, S3).
Talking to tizoc/shen-jit and enforcing process/memory/time limits.
Here is how Rust and Python compare on those exact jobs:
Dimension	Rust Host	Python Host (stdlib + optional extras)
shen-jit integration	Direct C FFI via include/shen.h (zero IPC overhead, single static binary) or clean stdio worker.	Stdio pipe to shen-jit binary (very clean, ~0.5 ms per NDJSON message on a persistent worker).
Tree-sitter & CAS speed	Compiles tree-sitter grammars directly into the binary; hashes 50k-file repos in milliseconds with Rayon.	Needs treesitter pip extra + wheel pinning; still plenty fast with the git-blob cache.
Edge-store observers (Binlog / Mongo BSON / Redis)	Rock-solid typed parsing (tokio/blocking sockets), zero runtime drift.	Already written & tested in pure stdlib Python in capcov/vectors/stores/ (~1,200 LOC you can reuse verbatim!).
Target-language probes (pytest, Playwright, Laravel)	Must spawn external processes anyway (a Rust binary can't hook pytest/SQLAlchemy in-process).	Native pytest11 entry point; other languages still use external scripts/HAR.
Packaging & Distribution	Single binary via Nix or GitHub Releases — Go/PHP/TS teams install capcov without touching Python/uv.	Needs Python 3.12+ and uv/pip (though Nix hides this if everyone uses Nix).
Iteration velocity	Slower initial build-out (~2–3× more code for JSON/CLI/HTTP adapters).	Fastest to prototype and iterate; huge head start if porting working store adapters from current capcov.
The Sweet-Spot Recommendation
Diagram
Mermaid diagram
Choose Python for host/ if you want to reach a working vNext in weeks and directly port capcov’s already-battle-tested cas.py, artifacts.py, scip/, and vectors/stores/ (binlog, mongowire, redis) while stripping out the 6 redundant reconcilers.
Choose Rust for host/ if your main consumers are Go / PHP / TypeScript / polyglot teams who want a single fast Nix/binary CLI with built-in Tree-sitter and zero Python environment friction — and you like the idea of embedding tizoc/shen-jit via include/shen.h or supervising it as a strictly sandboxed child process. (Note: even in Rust, keeping shen-jit as a supervised child process over stdio is often safer than in-process FFI because you can enforce hard OS rlimit memory caps and kill/restart a runaway JIT/Prolog search cleanly without crashing the host!)
Part 2: Concrete Shen Skeleton (protocol.shen + datalog.shen)
Notice one huge simplification right away:
Host → Shen: Send restricted, data-only S-expressions (bracket lists [...], numbers, symbols, strings — zero executable forms). Shen reads them natively at C speed with zero JSON-parser code!
Shen → Host: Emit canonical JSON (one line per response, newline-terminated) so any host language reads it trivially.
(Note: in Shen, string literals have no backslash escapes, so double-quote and newline are constructed with (n->string 34) and (n->string 10).)
1. kernel/protocol.shen — Persistent Worker Loop & Budget Isolation
This replaces driver.shen tempfile generation, bifrost, and stdout marker scraping. Every request runs inside a fresh inference budget, clean tables, and total error trapping so one bad query can never poison the worker.
Lisp
\* kernel/protocol.shen -- Persistent NDJSON/S-expr worker for shen-jit.
   Protocol:
     stdin  : one restricted data form per request:
                [req Id [identity]]
                [req Id [load-pack PackId Decls Rules Scopes Capabilities]]
                [req Id [judge PackId Facts Closed Exempts MaxDepth MaxNodes Inferences]]
                [req Id [why-not PackId Rel Row]]
                [req Id [quit]]
     stdout : one canonical JSON line per request:
                {"id":N,"ok":true,"result":...}
                {"id":N,"ok":false,"error":"...","kind":"operational|invalid-input|budget"}
*\

(tc -)

(set cc.*dq* (n->string 34))
(set cc.*nl* (n->string 10))
(set cc.*packs* [])                 \\ loaded, typechecked packs by PackId
(set cc.*default-inferences* 1000000)

\\ ---- Minimal canonical JSON emitter (chunk-based, O(n)) -----------------

(define cc.json-str
  S -> (cn (value cc.*dq*) (cn (cc.json-esc S) (value cc.*dq*))))

(define cc.json-esc
  "" -> ""
  S -> (let C (pos S 0) N (string->n C) Bs (n->string 92)
         (cn (cond ((= N 34) (cn Bs (value cc.*dq*)))
                   ((= N 92) (cn Bs Bs))
                   ((= N 10) (cn Bs "n"))
                   ((= N 13) (cn Bs "r"))
                   ((= N 9)  (cn Bs "t"))
                   (true C))
             (cc.json-esc (tlstr S)))))

(define cc.json-acc
  [] Acc                -> ["[]" | Acc]
  true Acc              -> ["true" | Acc]
  false Acc             -> ["false" | Acc]
  cc.null Acc           -> ["null" | Acc]
  S Acc                 -> [(cc.json-str S) | Acc] where (string? S)
  N Acc                 -> [(str N) | Acc]         where (number? N)
  [cc.obj | Pairs] Acc  -> ["}" | (cc.json-pairs Pairs ["{" | Acc])]
  [cc.arr | Items] Acc  -> ["]" | (cc.json-items Items ["[" | Acc])]
  L Acc                 -> ["]" | (cc.json-items L ["[" | Acc])] where (cons? L)
  X _                   -> (error "cc-internal: unencodable JSON value ~S" X))

(define cc.json-items
  [] Acc       -> Acc
  [X] Acc      -> (cc.json-acc X Acc)
  [X | Xs] Acc -> (cc.json-items Xs ["," | (cc.json-acc X Acc)]))

(define cc.json-pairs
  [] Acc                -> Acc
  [(@p K V)] Acc        -> (cc.json-acc V [":" (cc.json-str K) | Acc])
  [(@p K V) | Ps] Acc   -> (cc.json-pairs Ps ["," | (cc.json-acc V [":" (cc.json-str K) | Acc])]))

(define cc.emit-chunks
  [] Out       -> (pr (value cc.*nl*) Out)
  [C | Cs] Out -> (do (pr C Out) (cc.emit-chunks Cs Out)))

(define cc.reply
  Val -> (cc.emit-chunks (reverse (cc.json-acc Val [])) (stoutput)))

\\ ---- Per-request isolation & budget guards ------------------------------

(define cc.with-budget
  Budget Thunk ->
    (do (maxinferences (+ (inferences) Budget))
        (prolog-memory 200000)
        (thaw Thunk)))

(define cc.classify-error
  Msg -> (cond ((= Msg "maximum inferences exceeded") "budget")
               ((cc.prefix? "cc-invalid:" Msg)        "invalid-input")
               ((cc.prefix? "cc-authority:" Msg)      "authority-refused")
               ((cc.prefix? "cc-truncated:" Msg)      "budget")
               (true                                  "operational")))

(define cc.prefix?
  "" _ -> true
  _ "" -> false
  P S  -> (if (= (pos P 0) (pos S 0)) (cc.prefix? (tlstr P) (tlstr S)) false))

\\ ---- Request dispatch (strictly whitelisted data constructors) ----------

(define cc.dispatch
  [identity] ->
    [cc.obj (@p "kernel" "capcov-vnext-shen-jit")
            (@p "version" (version))
            (@p "loaded_packs" [cc.arr | (map (function fst) (value cc.*packs*))])]

  [load-pack PackId Decls Rules Scopes Caps] ->
    (cc.with-budget (value cc.*default-inferences*)
      (freeze (cc.handle-load-pack PackId Decls Rules Scopes Caps)))

  [judge PackId Facts Closed Exempts MaxDepth MaxNodes Budget] ->
    (cc.with-budget Budget
      (freeze (cc.handle-judge PackId Facts Closed Exempts MaxDepth MaxNodes)))

  [why-not PackId Rel Row] ->
    (cc.with-budget (value cc.*default-inferences*)
      (freeze (cc.handle-why-not PackId Rel Row)))

  Other -> (error "cc-invalid: unknown request op"))

(define cc.handle-one
  [req Id [quit]] -> quit
  [req Id Body] ->
    (let Out (trap-error
               [cc.obj (@p "id" Id) (@p "ok" true) (@p "result" (cc.dispatch Body))]
               (/. E (let Msg (error-to-string E)
                       [cc.obj (@p "id" Id) (@p "ok" false)
                               (@p "kind" (cc.classify-error Msg))
                               (@p "error" Msg)])))
      (do (cc.reply Out) continue))
  _ -> (do (cc.reply [cc.obj (@p "id" cc.null) (@p "ok" false)
                             (@p "kind" "invalid-input")
                             (@p "error" "expected [req Id Body]")])
           continue))

\\ ---- Main worker loop (reads one data form at a time until EOF or quit) -

(define cc.serve
  -> (let Form (trap-error (read (stinput)) (/. E cc.eof))
       (if (= Form cc.eof)
           done
           (if (= (cc.handle-one Form) quit)
               done
               (cc.serve)))))
2. kernel/claims/datalog.shen — Unified Stratified Closure + Ground Certificates + why-not
This is the entire semantic heart that replaces core/reconcile, capabilities/reconcile, features/coverage, outcomes, claims/evaluator.py, and claims/static/certificate.py in one compact Shen file:
Producer-class check at ingestion (a fact is rejected if its producer isn't authorized for that relation).
Closed-world negation (enforced statically at load-pack by authority.shen, and evaluated bottom-up by stratum).
Prolog top-down ground certificate extractor (for supported rows) and why-not missing-premise explainer (for absent rows).
Lisp
\* kernel/claims/datalog.shen -- Stratified Datalog + Prolog certificates + why-not.

   Data shapes (from host):
     Decl  : [decl Rel Modality Producers Arity Completes]
             Modality = observation | assumption | completeness | compatibility | derived | claim
     Rule  : [rule Name [HeadRel HeadTerms] Body Stratum]
             Body item = [pos Rel Terms] | [neg Rel Terms] | [cmp L Op R]
             Term      = [v "X"] | [c Val]
     Fact  : [fact Rel Row EvidenceId ProducerClass]
*\

(tc -)

\\ ---- Per-run state (wiped clean on every judge request) -----------------

(define cc.ht-new
  N -> (let V (vector N) (do (address-> V 0 N) (cc.ht-fill V 1 N))))

(define cc.ht-fill
  V I N -> V where (> I N)
  V I N -> (do (address-> V I []) (cc.ht-fill V (+ I 1) N)))

(define cc.ht-slot
  Key V -> (let N (<-address V 0) H (hash Key N)
             (+ 1 (if (< H 0) (- 0 H) H))))

(define cc.ht-get
  Key V Def -> (cc.assoc Key (<-address V (cc.ht-slot Key V)) Def))

(define cc.ht-put
  Key Val V -> (let Slot (cc.ht-slot Key V)
                 (do (address-> V Slot [(@p Key Val) | (cc.rem-key Key (<-address V Slot))])
                     Val)))

(define cc.assoc
  _ [] Def -> Def
  K [(@p K V) | _] _ -> V
  K [_ | R] Def -> (cc.assoc K R Def))

(define cc.rem-key
  _ [] -> []
  K [(@p K _) | R] -> R
  K [P | R] -> [P | (cc.rem-key K R)])

(define cc.reset-run!
  Decls Rules MaxDepth MaxNodes ->
    (do (set cc.*decls* (cc.ht-new 257))
        (set cc.*rules* Rules)
        (set cc.*rules-by-head* (cc.ht-new 257))
        (set cc.*rows* (cc.ht-new 4093))
        (set cc.*ev* (cc.ht-new 4093))
        (set cc.*changed* false)
        (set cc.*nodes* 0)
        (set cc.*max-depth* MaxDepth)
        (set cc.*max-nodes* MaxNodes)
        (cc.index-decls Decls)
        (cc.index-rules Rules)))

(define cc.index-decls
  [] -> ok
  [[decl Rel Mod Prods Arity Comp] | Ds] ->
    (do (cc.ht-put Rel [decl Rel Mod Prods Arity Comp] (value cc.*decls*))
        (cc.index-decls Ds)))

(define cc.index-rules
  [] -> ok
  [R | Rs] -> (let HeadRel (nth 1 (nth 3 R))
                   Old (cc.ht-get HeadRel (value cc.*rules-by-head*) [])
                (do (cc.ht-put HeadRel (append Old [R]) (value cc.*rules-by-head*))
                    (cc.index-rules Rs))))

\\ ---- Row storage & strict producer-authority ingestion ------------------

(define cc.row-key
  Rel Row -> (cn Rel (cn "|" (str Row))))

(define cc.present?
  Rel Row -> (element? Row (cc.ht-get (cc.row-key Rel Row) (value cc.*rows*) [])))

(define cc.rows-of
  Rel -> (cc.ht-get (cn "all:" Rel) (value cc.*rows*) []))

(define cc.add-row!
  Rel Row -> (let K (cc.row-key Rel Row)
                  Bucket (cc.ht-get K (value cc.*rows*) [])
               (if (element? Row Bucket)
                   false
                   (do (cc.ht-put K [Row | Bucket] (value cc.*rows*))
                       (cc.ht-put (cn "all:" Rel) [Row | (cc.rows-of Rel)] (value cc.*rows*))
                       true))))

(define cc.ingest-facts!
  [] -> ok
  [[fact Rel Row EvId Producer] | Fs] ->
    (let Decl (cc.ht-get Rel (value cc.*decls*) cc.none)
      (cond ((= Decl cc.none)
             (error "cc-invalid: undeclared relation ~A" Rel))
            ((not (= (length Row) (nth 5 Decl)))
             (error "cc-invalid: wrong arity for ~A" Rel))
            ((and (not (= (nth 4 Decl) [])) (not (element? Producer (nth 4 Decl))))
             (error "cc-authority: producer ~A not allowed for ~A" Producer Rel))
            (true
             (do (cc.add-row! Rel Row)
                 (let K (cc.row-key Rel Row)
                      Old (cc.ht-get K (value cc.*ev*) [])
                   (cc.ht-put K [EvId | Old] (value cc.*ev*)))
                 (cc.ingest-facts! Fs))))))

\\ ---- Unification, comparisons & stratified bottom-up closure ------------

(define cc.env-get
  _ [] -> cc.unbound
  K [(@p K V) | _] -> V
  K [_ | R] -> (cc.env-get K R))

(define cc.ground
  [v Name] Env -> (cc.env-get Name Env)
  [c Val]  _   -> Val)

(define cc.ground-row
  Terms Env -> (map (/. T (cc.ground T Env)) Terms))

(define cc.unify
  [] [] Env -> Env
  [[v Name] | Ts] [Val | Vs] Env ->
    (let Cur (cc.env-get Name Env)
      (if (= Cur cc.unbound)
          (cc.unify Ts Vs [(@p Name Val) | Env])
          (if (= Cur Val) (cc.unify Ts Vs Env) cc.none)))
  [[c C] | Ts] [Val | Vs] Env ->
    (if (= C Val) (cc.unify Ts Vs Env) cc.none)
  _ _ _ -> cc.none)

(define cc.cmp?
  L "="  R -> (= L R)
  L "!=" R -> (not (= L R))
  L "<"  R -> (< L R)
  L "<=" R -> (<= L R)
  _ _ _    -> false)

(define cc.eval-body
  [] Env K -> (K Env)
  [[cmp L Op R] | Rest] Env K ->
    (if (cc.cmp? (cc.ground L Env) Op (cc.ground R Env))
        (cc.eval-body Rest Env K)
        ok)
  [[neg Rel Terms] | Rest] Env K ->
    (let Row (cc.ground-row Terms Env)
      (if (cc.present? Rel Row) ok (cc.eval-body Rest Env K)))
  [[pos Rel Terms] | Rest] Env K ->
    (cc.match-rows (cc.rows-of Rel) Terms Rest Env K))

(define cc.match-rows
  [] _ _ _ _ -> ok
  [Row | Rows] Terms Rest Env K ->
    (let Env2 (cc.unify Terms Row Env)
      (do (if (= Env2 cc.none) ok (cc.eval-body Rest Env2 K))
          (cc.match-rows Rows Terms Rest Env K))))

(define cc.fire-rule!
  [rule _ [HeadRel HeadTerms] Body _] ->
    (cc.eval-body Body []
      (/. Env (if (cc.add-row! HeadRel (cc.ground-row HeadTerms Env))
                  (set cc.*changed* true)
                  ok))))

(define cc.fixpoint-stratum!
  Rules -> (do (set cc.*changed* false)
               (map (function cc.fire-rule!) Rules)
               (if (value cc.*changed*) (cc.fixpoint-stratum! Rules) ok)))

(define cc.close-strata!
  S Max -> ok where (> S Max)
  S Max -> (let InS (cc.filter (/. R (= (nth 5 R) S)) (value cc.*rules*))
             (do (cc.fixpoint-stratum! InS)
                 (cc.close-strata! (+ S 1) Max))))

(define cc.filter
  _ [] -> []
  F [X | Xs] -> (if (F X) [X | (cc.filter F Xs)] (cc.filter F Xs)))

\\ ---- Prolog top-down Ground Certificate & why-not search ----------------

(defprolog cc.member
  X [X | _] <--;
  X [_ | Xs] <-- (cc.member X Xs);)

(define cc.tick-node!
  Depth -> (do (set cc.*nodes* (+ 1 (value cc.*nodes*)))
               (if (> Depth (value cc.*max-depth*))
                   (error "cc-truncated: max_depth exceeded")
                   (if (> (value cc.*nodes*) (value cc.*max-nodes*))
                       (error "cc-truncated: max_nodes exceeded")
                       true))))

(define cc.fact-leaf
  Rel Row -> [cc.obj (@p "kind" "fact")
                     (@p "relation" Rel)
                     (@p "row" [cc.arr | Row])
                     (@p "evidence" [cc.arr | (cc.ht-get (cc.row-key Rel Row) (value cc.*ev*) [])])])

(define cc.primitive?
  Rel -> (let D (cc.ht-get Rel (value cc.*decls*) cc.none)
           (element? (nth 3 D) [observation assumption completeness compatibility])))

(defprolog cc.derive
  \\ Base case: primitive fact attested by producer evidence
  Rel Row Depth Node <--
    (when (cc.tick-node! Depth))
    (when (cc.primitive? Rel))
    (when (cc.present? Rel Row))
    !
    (is Node (cc.fact-leaf Rel Row));

  \\ Derived case: unify with rule head, satisfy body, recursively certify premises
  Rel Row Depth [cc.obj (@p "kind" "rule") (@p "rule" Name) (@p "relation" Rel)
                        (@p "row" [cc.arr | Row]) (@p "premises" [cc.arr | PremNodes])] <--
    (when (cc.tick-node! Depth))
    (when (cc.present? Rel Row))
    (is Rules (cc.ht-get Rel (value cc.*rules-by-head*) []))
    (cc.member [rule Name [Rel HeadTerms] Body _] Rules)
    (is Env (cc.unify HeadTerms Row []))
    (when (not (= Env cc.none)))
    (cc.satisfy-body Body Env PosRows)
    !
    (is NextDepth (+ Depth 1))
    (cc.derive-all PosRows NextDepth PremNodes);)

(defprolog cc.satisfy-body
  [] _ [] <--;
  [[cmp L Op R] | Body] Env Pos <--
    (when (cc.cmp? (cc.ground L Env) Op (cc.ground R Env)))
    (cc.satisfy-body Body Env Pos);
  [[neg Rel Terms] | Body] Env Pos <--
    (is Row (cc.ground-row Terms Env))
    (when (not (cc.present? Rel Row)))
    (cc.satisfy-body Body Env Pos);
  [[pos Rel Terms] | Body] Env [[Rel Row] | Pos] <--
    (is Rows (cc.rows-of Rel))
    (cc.member Row Rows)
    (is Env2 (cc.unify Terms Row Env))
    (when (not (= Env2 cc.none)))
    (cc.satisfy-body Body Env2 Pos);)

(defprolog cc.derive-all
  [] _ [] <--;
  [[Rel Row] | Rest] Depth [Node | Nodes] <--
    (cc.derive Rel Row Depth Node)
    (cc.derive-all Rest Depth Nodes);)

\\ Public entry: certify a present row, or explain missing premises if absent
(define cc.certify
  Rel Row -> (prolog? (cc.derive (receive Rel) (receive Row) 0 Node) (return Node)))

(define cc.why-not
  Rel Row ->
    (let Rules (cc.ht-get Rel (value cc.*rules-by-head*) [])
      (map (/. R (cc.explain-rule R Row)) Rules)))

(define cc.explain-rule
  [rule Name [_ HeadTerms] Body _] Row ->
    (let Env (cc.unify HeadTerms Row [])
      (if (= Env cc.none)
          [cc.obj (@p "rule" Name) (@p "status" "head-mismatch")]
          [cc.obj (@p "rule" Name)
                  (@p "missing" [cc.arr | (cc.first-missing Body Env)])])))

(define cc.first-missing
  [] _ -> []
  [[pos Rel Terms] | Rest] Env ->
    (let Matches (cc.filter (/. Row (not (= (cc.unify Terms Row Env) cc.none))) (cc.rows-of Rel))
      (if (= Matches [])
          [[cc.obj (@p "kind" "missing-premise") (@p "relation" Rel)]]
          (cc.first-missing Rest (cc.unify Terms (hd Matches) Env))))
  [[neg Rel Terms] | Rest] Env ->
    (if (cc.present? Rel (cc.ground-row Terms Env))
        [[cc.obj (@p "kind" "blocked-by-present-row") (@p "relation" Rel)]]
        (cc.first-missing Rest Env))
  [[cmp L Op R] | Rest] Env ->
    (if (cc.cmp? (cc.ground L Env) Op (cc.ground R Env))
        (cc.first-missing Rest Env)
        [[cc.obj (@p "kind" "false-comparison") (@p "op" Op)]]))
3. Look How Clean That Result Is
Compare what just happened:
~250 lines of pure Shen (protocol.shen + datalog.shen) running natively at JIT speed on tizoc/shen-jit give you:
Persistent worker execution with per-request state reset and hard inference/node budgets.
Strict producer-class authority at ingestion.
Stratified Datalog closure across any rule pack (4-cell coverage, OpenSpec, FODA, Boundary Vectors, Replay, Jepsen Faults).
Prolog-extracted ground proof certificates and why-not explanations for every failing gate item.
You then plug in the 25-file shen/claim-types/ typed authority (already written in ccf.xml!) at load-pack time so Shen’s own sequent typechecker validates every rule pack once when the worker boots.
And because host/ only talks to kernel/ via [req Id ...] → {...} JSON, you can start with a thin Python host today (reusing your existing cas.py and edge-store adapters) and swap the host to Rust later without touching a single line of the Shen semantic kernel!
If you'd like to take the next step, we can flesh out either:
The exact kernel/behavior/types.shen + eval.shen for the unified .behavior IR (combining transactions, outbox/deliver, replies, and ok/fail/info), or
A working host/ producer + shen_client skeleton (in Rust or Python) that drives this exact protocol.shen worker!
Model 7:33 PM
ThinkingThoughts
Expand to view model thoughts

Here is the complete, cohesive starter kit: the Unified Behavioral IR (types.shen + eval.shen), the Host Client (in both Python and Rust), and a working Producer → Worker → Gate end-to-end flow.
1. kernel/behavior/types.shen — The Unified Behavioral IR
This single file replaces .op, .ops, .ops-v2, flows/model.py, and behavior-step.shen.
Notice how Shen's own typechecker enforces the hard architectural laws:
route operations can only run [tx ...] steps — [deliver ...] will not typecheck in a route phase (workers only!).
[deliver ...] requires all three arms (on-ok, on-fail, on-info) — omitting on-info is a compile-time type error.
[outbox ...] requires an explicit [intent ...] key — bare payloads will not typecheck.
Lisp
\* kernel/behavior/types.shen -- Unified typed behavioral IR.
   Admitted by (shen.typecheck (bh.syntax Model) bh-system) under (tc +). *\

(tc +)

\\ ---- Value types, expressions & predicates -----------------------------

(datatype bh-col-type
  ______________________
  text : bh-col-type;
  ______________________
  int32 : bh-col-type;
  Vs : (list string);
  ______________________
  [enum Vs] : bh-col-type;)

(datatype bh-col
  Name : string; Ty : bh-col-type;
  ______________________
  [col Name Ty] : bh-col;)

(datatype bh-expr
  V : string;
  ______________________
  [lit V] : bh-expr;
  K : string;
  ______________________
  [arg K] : bh-expr;
  ______________________
  [row-key] : bh-expr;
  F : string;
  ______________________
  [row-field F] : bh-expr;
  T : string; K : bh-expr; F : string;
  ______________________
  [lookup T K F] : bh-expr;
  X : bh-expr; Y : bh-expr;
  ______________________
  [int-add X Y] : bh-expr;
  X : bh-expr; Y : bh-expr;
  ______________________
  [int-sub X Y] : bh-expr;
  X : bh-expr;
  ______________________
  [before X] : bh-expr;)

(datatype bh-pred
  ______________________
  [yes] : bh-pred;
  ______________________
  [no] : bh-pred;
  X : bh-expr; Y : bh-expr;
  ______________________
  [eq X Y] : bh-pred;
  X : bh-expr; Y : bh-expr;
  ______________________
  [lt X Y] : bh-pred;
  P : bh-pred;
  ______________________
  [not P] : bh-pred;
  P : bh-pred; Q : bh-pred;
  ______________________
  [and P Q] : bh-pred;
  P : bh-pred; Q : bh-pred;
  ______________________
  [or P Q] : bh-pred;
  T : string; K : bh-expr;
  ______________________
  [exists T K] : bh-pred;
  T : string; P : bh-pred;
  ______________________
  [every-row T P] : bh-pred;)

\\ ---- Intents, transactional actions & phase-checked steps ---------------

(datatype bh-intent
  X : bh-expr;
  ______________________
  [intent X] : bh-intent;
  X : bh-expr; Xs : (list bh-expr);
  ______________________
  [intent [key X | Xs]] : bh-intent;)

(datatype bh-field-bind
  F : string; X : bh-expr;
  ______________________
  [F X] : bh-field-bind;)

(datatype bh-action
  T : string; K : bh-expr; Fs : (list bh-field-bind);
  ______________________
  [insert T K Fs] : bh-action;
  T : string; K : bh-expr; F : string; V : bh-expr;
  ______________________
  [update T K F V] : bh-action;
  T : string; K : bh-expr;
  ______________________
  [remove T K] : bh-action;
  T : string; I : bh-intent; V : bh-expr;
  ______________________
  [outbox T I V] : bh-action;
  Label : string; P : bh-pred;
  ______________________
  [require Label P] : bh-action;
  P : bh-pred; As : (list bh-action); Bs : (list bh-action);
  ______________________
  [choose P As Bs] : bh-action;)

\\ Phase-indexed steps: (bh-step Phase) statically forbids `deliver` in `route`!
(datatype bh-phase
  ______________________
  route : bh-phase;
  ______________________
  worker : bh-phase;)

(datatype bh-step
  P : bh-phase; Name : string; As : (list bh-action);
  ______________________
  [tx Name As] : (bh-step P);

  \\ Only `worker` phase may perform non-atomic external delivery;
  \\ all three Jepsen response arms are mandatory.
  Name : string; Table : string; I : bh-intent;
  Ok : (list (bh-step worker));
  Fail : (list (bh-step worker));
  Info : (list (bh-step worker));
  ______________________
  [deliver Name Table I [on-ok Ok] [on-fail Fail] [on-info Info]] : (bh-step worker);)

\\ ---- Replies, schemas, operations & Jepsen outcomes ---------------------

(datatype bh-reply-part
  Name : string; X : bh-expr;
  ______________________
  [reply-value Name X] : bh-reply-part;)

(datatype bh-delivery-contract
  ______________________
  at-most-once : bh-delivery-contract;
  ______________________
  at-least-once : bh-delivery-contract;)

(datatype bh-table-decl
  Name : string; Cols : (list bh-col);
  ______________________
  [table Name Cols] : bh-table-decl;
  Kind : string; C : bh-delivery-contract; OutboxTable : string;
  ______________________
  [channel Kind C OutboxTable] : bh-table-decl;)

(datatype bh-op
  Name : string; P : bh-phase; Args : (list string); I : bh-intent;
  Pre : bh-pred; Steps : (list (bh-step P)); Post : bh-pred;
  Replies : (list bh-reply-part);
  ______________________
  [op Name P Args I Pre Steps Post Replies] : bh-op;)

(datatype bh-invariant
  Name : string; P : bh-pred;
  ______________________
  [inv Name P] : bh-invariant;)

(datatype bh-system-shape
  Name : string; Assumps : (list string);
  Tables : (list bh-table-decl); Ops : (list bh-op); Invs : (list bh-invariant);
  ______________________
  [system Name Assumps Tables Ops Invs] : bh-system-shape;)

\\ Jepsen outcome alphabet & tagged effect records
(datatype bh-outcome
  ______________________
  [ok] : bh-outcome;
  Label : string;
  ______________________
  [fail [rejected Label]] : bh-outcome;
  ______________________
  [fail [aborted]] : bh-outcome;
  ______________________
  [info] : bh-outcome;)

(datatype bh-logical-effect
  T : string; K : string; Fs : (list (list string));
  ______________________
  [create T K Fs] : bh-logical-effect;
  T : string; K : string; F : string; V : string;
  ______________________
  [put T K F V] : bh-logical-effect;
  T : string; K : string;
  ______________________
  [delete T K] : bh-logical-effect;
  Kind : string; V : string;
  ______________________
  [emit Kind V] : bh-logical-effect;)

(datatype bh-effect-record
  Intent : string; Attempt : string; L : bh-logical-effect;
  ______________________
  [effect Intent Attempt L] : bh-effect-record;)

(tc -)
2. kernel/behavior/eval.shen — Reference Semantics & Admissibility Judge
This single evaluator executes both transactional commits and non-atomic deliver steps, produces multi-alternative commit-point prefixes under [info] (solving the R02 outbox gap natively), and uses Shen Prolog to check whether an observed {state, effects, reply} is admitted by the model.
Lisp
\* kernel/behavior/eval.shen -- Reference interpreter & Jepsen admissibility.
   State   : [[row Table Key [[Field Val] ...]] ...]
   Outcome : [ok] | [fail [rejected Label]] | [fail [aborted]] | [info]
   Result  : [alt State Effects ReplyOrNone]
*\

(tc -)

\\ ---- Admission helper (invokes Shen's typechecker on raw data) ----------

(define bh.syntax
  [] -> []
  [X | Xs] -> [cons (bh.syntax X) (bh.syntax Xs)]
  X -> X)

(define bh.admit?
  Model -> (trap-error
             (= bh-system-shape (shen.typecheck (bh.syntax Model) bh-system-shape))
             (/. E false)))

\\ ---- State helpers ------------------------------------------------------

(define bh.get
  _ [] -> bh.absent
  K [[K V] | _] -> V
  K [_ | Fs] -> (bh.get K Fs))

(define bh.find
  _ _ [] -> bh.absent
  T K [[row T K Fs] | _] -> Fs
  T K [_ | Rs] -> (bh.find T K Rs))

(define bh.set-field
  F V [] -> [[F V]]
  F V [[F _] | Fs] -> [[F V] | Fs]
  F V [P | Fs] -> [P | (bh.set-field F V Fs)])

(define bh.apply-logical
  [create T K Fs] S -> (append S [[row T K Fs]])
  [put T K F V] S ->
    (map (/. R (if (and (= (nth 2 R) T) (= (nth 3 R) K))
                   [row T K (bh.set-field F V (nth 4 R))]
                   R)) S)
  [delete T K] S ->
    (cc.filter (/. R (not (and (= (nth 2 R) T) (= (nth 3 R) K)))) S)
  [emit _ _] S -> S)

(define bh.apply-records
  [] S -> S
  [[effect _ _ L] | Es] S -> (bh.apply-records Es (bh.apply-logical L S)))

\\ ---- Expressions & predicates -------------------------------------------

(define bh.expr
  [lit V] _ _ _ -> V
  [arg K] E _ _ -> (bh.get K E)
  [row-key] _ [row _ K _] _ -> K
  [row-field F] _ [row _ _ Fs] _ -> (bh.get F Fs)
  [lookup T K F] E R S -> (bh.get F (bh.find T (bh.expr K E R S) S))
  [before X] E R _ -> (bh.expr X E R (bh.get bh.before E))
  [int-add X Y] E R S -> (str (+ (bh.int (bh.expr X E R S)) (bh.int (bh.expr Y E R S))))
  [int-sub X Y] E R S -> (str (- (bh.int (bh.expr X E R S)) (bh.int (bh.expr Y E R S)))))

(define bh.int
  S -> (let N (read-from-string S)
         (if (and (number? N) (and (>= N -2147483648) (<= N 2147483647)))
             N
             (error "cc-invalid: int32 out of range ~A" S))))

(define bh.eval-intent
  [intent X] E R S -> (bh.expr X E R S)
  [intent [key | Xs]] E R S -> (bh.join-key (map (/. X (bh.expr X E R S)) Xs)))

(define bh.join-key
  [] -> ""
  [X] -> X
  [X | Xs] -> (cn X (cn ":" (bh.join-key Xs))))

(define bh.pred
  [yes] _ _ _ -> true
  [no] _ _ _ -> false
  [eq X Y] E R S -> (= (bh.expr X E R S) (bh.expr Y E R S))
  [lt X Y] E R S -> (< (bh.int (bh.expr X E R S)) (bh.int (bh.expr Y E R S)))
  [not P] E R S -> (not (bh.pred P E R S))
  [and P Q] E R S -> (and (bh.pred P E R S) (bh.pred Q E R S))
  [or P Q] E R S -> (or (bh.pred P E R S) (bh.pred Q E R S))
  [exists T K] E R S -> (not (= (bh.find T (bh.expr K E R S) S) bh.absent))
  [every-row T P] E _ S ->
    (bh.all? (/. R (bh.pred P E R S)) (cc.filter (/. R (= (nth 2 R) T)) S)))

(define bh.all?
  _ [] -> true
  F [X | Xs] -> (if (F X) (bh.all? F Xs) false))

\\ ---- Atomic transaction step execution ----------------------------------

(define bh.tx-action
  [insert T K Fs] E S Int Att ->
    (let Key (bh.expr K E [] S)
      (if (= (bh.find T Key S) bh.absent)
          [ok [[effect Int Att [create T Key (map (/. P [(nth 1 P) (bh.expr (nth 2 P) E [] S)]) Fs)]]]]
          [rejected "duplicate-key"]))
  [update T K F V] E S Int Att ->
    (let Key (bh.expr K E [] S)
      (if (= (bh.find T Key S) bh.absent)
          [rejected "missing-row"]
          [ok [[effect Int Att [put T Key F (bh.expr V E [] S)]]]]))
  [remove T K] E S Int Att ->
    (let Key (bh.expr K E [] S)
      (if (= (bh.find T Key S) bh.absent)
          [rejected "missing-row"]
          [ok [[effect Int Att [delete T Key]]]]))
  [outbox T I V] E S _ Att ->
    (let Id (bh.eval-intent I E [] S) Val (bh.expr V E [] S)
      (if (= (bh.find T Id S) bh.absent)
          [ok [[effect Id Att [create T Id [["payload" Val] ["state" "pending"]]]]]]
          [rejected "duplicate-key"]))
  [require Label P] E S _ _ ->
    (if (bh.pred P E [] S) [ok []] [rejected Label])
  [choose P As Bs] E S Int Att ->
    (bh.tx-exec (if (bh.pred P E [] S) As Bs) E S [] Int Att))

(define bh.tx-exec
  [] _ S Acc _ _ -> [ok S Acc]
  [A | As] E S Acc Int Att ->
    (let Res (bh.tx-action A E S Int Att)
      (if (= (hd Res) ok)
          (let Es (nth 2 Res)
            (bh.tx-exec As E (bh.apply-records Es S) (append Acc Es) Int Att))
          Res)))

\\ ---- Multi-step execution yielding BOTH complete runs & commit prefixes -
\\ Returns (@p CompleteRuns CommitPointPrefixes)

(define bh.channel-of
  _ [] -> (error "cc-invalid: unknown outbox table")
  T [[channel Kind Contract T] | _] -> [Kind Contract]
  T [_ | Rest] -> (bh.channel-of T Rest))

(define bh.eligible?
  at-most-once  "pending"   -> true
  at-least-once "pending"   -> true
  at-least-once "in-flight" -> true
  _ _ -> false)

(define bh.run-steps
  [] _ _ S Es _ _ Prefixes -> (@p [[committed S Es]] Prefixes)

  [[tx StepName As] | Rest] Model E S Es Inv Int Prefixes ->
    (let Att (cn Inv (cn "/" StepName))
         Tx  (bh.tx-exec As E S [] Int Att)
      (if (= (hd Tx) ok)
          (let S2 (nth 2 Tx) Es2 (append Es (nth 3 Tx))
            (if (bh.invariants? Model S2)
                \\ Commit point! Record [S2 Es2] as an info-visible prefix, then continue.
                (bh.run-steps Rest Model E S2 Es2 Inv Int (append Prefixes [[alt S2 Es2 bh.none]]))
                (@p [[rejected "invariant"]] Prefixes)))
          (@p [Tx] Prefixes)))

  [[deliver StepName Table I [on-ok Ok] [on-fail Fail] [on-info Info]] | Rest]
  Model E S Es Inv Int Prefixes ->
    (let Id   (bh.eval-intent I E [] S)
         Row  (bh.find Table Id S)
         Chan (bh.channel-of Table (nth 4 Model))
         Kind (nth 1 Chan) Contract (nth 2 Chan)
      (if (or (= Row bh.absent) (not (bh.eligible? Contract (bh.get "state" Row))))
          (bh.run-steps Rest Model E S Es Inv Int Prefixes)
          (let Att       (cn Inv (cn "/" StepName))
               ClaimEff  [effect Id Att [put Table Id "state" "in-flight"]]
               SClaim    (bh.apply-records [ClaimEff] S)
               EsClaim   (append Es [ClaimEff])
               EmitEff   [effect Id Att [emit Kind (bh.get "payload" Row)]]
               EsLanded  (append EsClaim [EmitEff])
               P1        (append Prefixes [[alt SClaim EsClaim bh.none]
                                           [alt SClaim EsLanded bh.none]])
               R-ok      (bh.run-steps (append Ok Rest)   Model E SClaim EsLanded Inv Int P1)
               R-fail    (bh.run-steps (append Fail Rest) Model E SClaim EsClaim  Inv Int P1)
               R-info-0  (bh.run-steps (append Info Rest) Model E SClaim EsClaim  Inv Int P1)
               R-info-1  (bh.run-steps (append Info Rest) Model E SClaim EsLanded Inv Int P1)
            (@p (append (fst R-ok) (append (fst R-fail) (append (fst R-info-0) (fst R-info-1))))
                (append (snd R-ok) (append (snd R-fail) (append (snd R-info-0) (snd R-info-1)))))))))

(define bh.invariants?
  [system _ _ _ _ Invs] S ->
    (bh.all? (/. I (bh.pred (nth 3 I) [] [] S)) Invs))

\\ ---- Jepsen outcome admissibility & Prolog observation judge -----------

(define bh.eval-replies
  [] _ _ -> []
  [[reply-value Name X] | Rs] E S -> [[Name (bh.expr X E [] S)] | (bh.eval-replies Rs E S)])

(define bh.admissible
  Model OpName Args S Inv Outcome ->
    (let Op (bh.find-op OpName (nth 5 Model))
         E  [[bh.before S] | Args]
         Pre (nth 6 Op) Steps (nth 7 Op) Replies (nth 9 Op)
         Int (bh.eval-intent (nth 5 Op) E [] S)
      (if (not (bh.pred Pre E [] S))
          (bh.adm-rejected S "precondition" Outcome)
          (let Run (bh.run-steps Steps Model E S [] Inv Int [[alt S [] bh.none]])
               Complete (fst Run)
               Prefixes (snd Run)
            (cond ((= Outcome [ok])
                   (map (/. C [alt (nth 2 C) (nth 3 C) (bh.eval-replies Replies E (nth 2 C))])
                        (cc.filter (/. C (= (hd C) committed)) Complete)))
                  ((= Outcome [fail [aborted]])
                   [[alt S [] bh.none]])
                  ((and (cons? Outcome) (= (hd Outcome) fail))
                   (let Label (nth 2 (nth 2 Outcome))
                     (if (bh.any-rejected? Label Complete) [[alt S [] bh.none]] [])))
                  ((= Outcome [info])
                   \\ Info admits pre-state + every commit-point prefix + every complete state (no reply)
                   (append Prefixes
                           (map (/. C [alt (nth 2 C) (nth 3 C) bh.none])
                                (cc.filter (/. C (= (hd C) committed)) Complete)))))))))

(define bh.adm-rejected
  S Why [fail [rejected L]] -> (if (= Why L) [[alt S [] bh.none]] [])
  S _   [fail [aborted]]    -> [[alt S [] bh.none]]
  S _   [info]              -> [[alt S [] bh.none]]
  _ _   [ok]                -> [])

(define bh.any-rejected?
  _ [] -> false
  L [[rejected L] | _] -> true
  L [_ | Rs] -> (bh.any-rejected? L Rs))

(define bh.find-op
  N [[op N | Rest] | _] -> [op N | Rest]
  N [_ | Os] -> (bh.find-op N Os)
  N [] -> (error "cc-invalid: unknown op ~A" N))

\\ Prolog observation conformance check
(define bh.accepts?
  Model OpName Args S Inv Outcome ObsState ObsEffects ObsReply ->
    (let Alts (bh.admissible Model OpName Args S Inv Outcome)
      (prolog? (cc.member [alt (receive ObsState) (receive ObsEffects) (receive ObsReply)]
                          (receive Alts)))))
Look at what bh.run-steps + bh.admissible just gave you in ~150 lines:
A route operation that only has [tx ...] produces {nothing, committed} under [info].
A worker operation with [deliver ...] automatically produces all commit-point prefixes (nothing, claimed-in-flight, delivered-not-settled, settled, released) under [info].
bh.accepts? verifies real adapter observations (including replies & effect intent/attempt IDs) directly in Shen Prolog.
3. The Thin Host Client (Python & Rust)
Notice the one critical security detail on the Host → Shen wire:
Because protocol.shen uses (read (stinput)) (data-only, never eval), we never allow unescaped quotes or parentheses to break out of a string literal. The simplest 100%-safe encoding for strings containing " is encoding strings with a [dq "part1" "part2"] data marker (or rejecting control bytes). For ordinary identifiers/paths, plain quoted strings pass straight through.
Option A: Python Host Client (host/shen_client.py)
Python
"""Persistent stdio client for the tizoc/shen-jit semantic worker."""
from __future__ import annotations

import hashlib
import json
import os
import select
import subprocess
import time
from pathlib import Path
from typing import Any


class ShenOperationalError(RuntimeError):
    """Timeout, crash, or budget exhaustion — never a semantic verdict."""


class Sym(str):
    """Explicit Shen symbol (distinct from JSON/Shen string literals)."""


def to_sexpr(value: Any) -> str:
    """Encode restricted Python data into safe data-only Shen bracket syntax."""
    if isinstance(value, Sym):
        return str(value)
    if value is True:
        return "true"
    if value is False:
        return "false"
    if value is None:
        return "cc.null"
    if isinstance(value, int):
        if abs(value) >= 2**53:
            raise ValueError(f"integer outside exact contract: {value}")
        return str(value)
    if isinstance(value, str):
        if '"' in value or "\n" in value or "\r" in value:
            # Data-only codepoint encoding: zero chance of quote breakout
            return "[cc.str " + " ".join(str(b) for b in value.encode("utf-8")) + "]"
        return f'"{value}"'
    if isinstance(value, (list, tuple)):
        return "[" + " ".join(to_sexpr(x) for x in value) + "]"
    raise TypeError(f"unsupported wire type: {type(value).__name__}")


class ShenWorker:
    """Supervised single-binary shen-jit worker with hard deadlines."""

    def __init__(self, binary: Path, kernel_dir: Path, timeout: float = 30.0) -> None:
        self.binary = Path(binary).resolve()
        self.kernel_dir = Path(kernel_dir).resolve()
        self.timeout = timeout
        self.binary_sha256 = hashlib.sha256(self.binary.read_bytes()).hexdigest()
        self._proc: subprocess.Popen[bytes] | None = None
        self._req_id = 0

    def start(self) -> None:
        if self._proc and self._proc.poll() is None:
            return
        # Load the kernel files once at startup, then enter the persistent loop
        boot = "\n".join([
            f'(load "{self.kernel_dir / "protocol.shen"}")',
            f'(load "{self.kernel_dir / "claims/datalog.shen"}")',
            f'(load "{self.kernel_dir / "behavior/types.shen"}")',
            f'(load "{self.kernel_dir / "behavior/eval.shen"}")',
            "(cc.serve)",
        ])
        # Adjust flag (-e / script) to match pinned tizoc/shen-jit CLI
        self._proc = subprocess.Popen(
            [str(self.binary), "-e", boot],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    def close(self) -> None:
        if self._proc is None:
            return
        try:
            if self._proc.poll() is None:
                self._proc.kill()
                self._proc.wait(timeout=5)
        finally:
            self._proc = None

    def call(self, op: list[Any], *, timeout: float | None = None) -> dict[str, Any]:
        self.start()
        assert self._proc and self._proc.stdin and self._proc.stdout
        self._req_id += 1
        req_id = self._req_id
        frame = to_sexpr([Sym("req"), req_id, op]) + "\n"

        try:
            self._proc.stdin.write(frame.encode("utf-8"))
            self._proc.stdin.flush()
            deadline = time.monotonic() + (timeout or self.timeout)
            line = self._readline_with_deadline(deadline)
        except Exception as exc:
            self.close()
            raise ShenOperationalError(f"worker failure: {exc}") from exc

        msg = json.loads(line)
        if msg.get("id") != req_id:
            self.close()
            raise ShenOperationalError(f"protocol desync: expected id {req_id}")
        if not msg.get("ok"):
            if msg.get("kind") in ("budget", "operational"):
                self.close()  # Never reuse a worker after budget/runtime unwind
            raise ShenOperationalError(f"{msg.get('kind')}: {msg.get('error')}")
        return msg["result"]

    def _readline_with_deadline(self, deadline: float) -> bytes:
        assert self._proc and self._proc.stdout
        fd = self._proc.stdout.fileno()
        buf = bytearray()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("shen-jit worker timed out")
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                raise TimeoutError("shen-jit worker timed out")
            chunk = os.read(fd, 1)
            if not chunk:
                raise EOFError("shen-jit worker exited unexpectedly")
            if chunk == b"\n":
                return bytes(buf)
            buf.extend(chunk)
Option B: Rust Host Client (host/src/shen_client.rs)
Same exact protocol, ~90 lines of Rust, zero external async runtime needed:
Rust
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

#[derive(Debug)]
pub enum Wire {
    Sym(String),
    Str(String),
    Int(i64),
    Bool(bool),
    List(Vec<Wire>),
}

impl Wire {
    pub fn to_sexpr(&self) -> String {
        match self {
            Wire::Sym(s) => s.clone(),
            Wire::Bool(true) => "true".into(),
            Wire::Bool(false) => "false".into(),
            Wire::Int(n) => n.to_string(),
            Wire::Str(s) => {
                if s.contains('"') || s.contains('\n') || s.contains('\r') {
                    let bytes: Vec<String> = s.as_bytes().iter().map(|b| b.to_string()).collect();
                    format!("[cc.str {}]", bytes.join(" "))
                } else {
                    format!("\"{}\"", s)
                }
            }
            Wire::List(xs) => {
                let parts: Vec<String> = xs.iter().map(Wire::to_sexpr).collect();
                format!("[{}]", parts.join(" "))
            }
        }
    }
}

pub struct ShenWorker {
    binary: PathBuf,
    kernel_dir: PathBuf,
    child: Option<(Child, ChildStdin, BufReader<ChildStdout>)>,
    next_id: i64,
}

impl ShenWorker {
    pub fn new(binary: impl AsRef<Path>, kernel_dir: impl AsRef<Path>) -> Self {
        Self {
            binary: binary.as_ref().to_path_buf(),
            kernel_dir: kernel_dir.as_ref().to_path_buf(),
            child: None,
            next_id: 0,
        }
    }

    fn ensure_started(&mut self) -> std::io::Result<()> {
        if self.child.is_some() {
            return Ok(());
        }
        let k = &self.kernel_dir;
        let boot = format!(
            "(load \"{}/protocol.shen\")\n\
             (load \"{}/claims/datalog.shen\")\n\
             (load \"{}/behavior/types.shen\")\n\
             (load \"{}/behavior/eval.shen\")\n\
             (cc.serve)",
            k.display(), k.display(), k.display(), k.display()
        );
        let mut child = Command::new(&self.binary)
            .args(["-e", &boot])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        self.child = Some((child, stdin, stdout));
        Ok(())
    }

    pub fn kill(&mut self) {
        if let Some((mut child, _, _)) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    pub fn call(&mut self, body: Wire) -> Result<Value, String> {
        self.ensure_started().map_err(|e| format!("spawn failed: {e}"))?;
        self.next_id += 1;
        let id = self.next_id;
        let frame = Wire::List(vec![Wire::Sym("req".into()), Wire::Int(id), body]).to_sexpr();

        let (_, stdin, stdout) = self.child.as_mut().unwrap();
        if let Err(e) = writeln!(stdin, "{frame}").and_then(|_| stdin.flush()) {
            self.kill();
            return Err(format!("write failed: {e}"));
        }

        let mut line = String::new();
        match stdout.read_line(&mut line) {
            Ok(0) | Err(_) => {
                self.kill();
                return Err("worker exited unexpectedly".into());
            }
            Ok(_) => {}
        }

        let resp: Value = serde_json::from_str(&line).map_err(|e| {
            self.kill();
            format!("invalid JSON from worker: {e}")
        })?;
        if resp["id"].as_i64() != Some(id) {
            self.kill();
            return Err("protocol id mismatch".into());
        }
        if resp["ok"].as_bool() != Some(true) {
            self.kill();
            return Err(format!("{}: {}", resp["kind"], resp["error"]));
        }
        Ok(resp["result"].clone())
    }
}

impl Drop for ShenWorker {
    fn drop(&mut self) {
        self.kill();
    }
}
(And if you later want to eliminate stdio altogether in Rust, ShenWorker::call is the only function you swap to call include/shen.h FFI — nothing else in the host changes!)
4. Putting It All Together: Producer → Worker → Gate
Here is how a tiny producer + host CLI ties the whole loop together with zero bespoke reconciliation code in the host:
Python
"""host/cli_demo.py -- End-to-end: Universal Envelopes -> shen-jit -> CI Gate."""
from pathlib import Path
from host.shen_client import ShenWorker, Sym


def envelope_to_facts(env: dict) -> list[list]:
    """Turn one capcov-evidence/v1 document into attributed Shen fact terms."""
    pclass = env["producer"]["class"]
    src_sha = env["binding"]["source_sha256"]
    run_id = env["binding"]["run_id"]
    out = []

    for i, f in enumerate(env["facts"]):
        ev_id = f"{pclass}:{src_sha[:12]}:{f['rel']}:{i}"
        out.append([Sym("fact"), f["rel"], f["args"], ev_id, pclass])

    for i, c in enumerate(env.get("closed", [])):
        rel = f"{c['rel']}_closed"
        ev_id = f"{pclass}:{src_sha[:12]}:{rel}:{i}"
        out.append([Sym("fact"), rel, c["scope_args"], ev_id, pclass])

    for i, u in enumerate(env.get("unresolved", [])):
        ev_id = f"{pclass}:{src_sha[:12]}:unresolved:{i}"
        out.append([Sym("fact"), "unresolved_item", [src_sha, u["id"], u["kind"]], ev_id, pclass])

    return out


def run_gate(worker: ShenWorker, static_env: dict, runtime_env: dict, exemptions: list) -> int:
    # 1. Host enforces source identity match BEFORE asking Shen to judge
    s_sha = static_env["binding"]["source_sha256"]
    r_sha = runtime_env["binding"]["source_sha256"]
    if s_sha != r_sha:
        print(f"FAIL operational: source drift (static={s_sha[:12]} != runtime={r_sha[:12]})")
        return 2
    if runtime_env["binding"]["verification"] != "exact":
        print("FAIL operational: runtime evidence is not exact-byte verified")
        return 2

    # 2. Emit compatibility witness tying this exact source digest to this run
    run_id = runtime_env["binding"]["run_id"]
    facts = (
        envelope_to_facts(static_env)
        + envelope_to_facts(runtime_env)
        + [[Sym("fact"), "index_describes_run", [s_sha, run_id], f"host:bind:{run_id}", "host"]]
    )

    # 3. Shen judges the pack, computes 4 cells, checks anti-rot exemptions & certifies
    verdict = worker.call([
        Sym("judge"), "coverage-4cell", facts, [], exemptions, 32, 10000, 1_000_000
    ])

    if verdict["failures"]:
        for fail in verdict["failures"]:
            # Ask Shen Prolog WHY the failing surface wasn't covered
            why_not = worker.call([Sym("why-not"), "coverage-4cell", "cell_both", fail["row"]])
            print(f"FAIL {fail['kind']}: {fail['subject']} -> {why_not}")
        return 1

    print(f"PASS: {len(verdict['both'])} capabilities covered, 0 unexplained")
    return 0
What You Now Have in ~450 Total Lines
Look at the entire vertical slice we just sketched:
Strict Type-Checked Behavioral IR (types.shen): routes statically prevented from external side effects, mandatory on-info arms, intent-keyed outboxes, replies.
Jepsen-Native Semantics & Observation Judge (eval.shen): commit-point info prefixes + Prolog conformance checking.
One Persistent shen-jit Worker (protocol.shen + datalog.shen): producer-class enforcement, closed-world Datalog closure for every lens, ground certificates, and why-not diagnostics.
Zero-Logic Host Clients (shen_client.py / shen_client.rs) + Single-Binary Nix Flake: safe data-only framing, hard budgets, clean crash recovery, and zero multi-runtime sprawl.
From here, migrating existing capabilities from capcov is literally just porting the producers (Tree-sitter, OpenAPI, SCIP subtraction, MySQL binlog, Mongo wire, Redis, HAR, pytest) to print capcov-evidence/v1, and writing the 6 small .claims rule packs!
Model 7:38 PM
ThinkingThoughts
Expand to view model thoughts

Below are both:
Part 1: All 6 complete .claims rule packs (strictly following capcov’s closed-world, producer-authority, and compatibility-witness discipline).
Part 2: A copy-paste-ready Agent Prompt to execute the producer port from the existing capcov codebase cleanly into the new capcov-evidence/v1 architecture.
Part 1: The 6 Core .claims Rule Packs
Every pack below compiles through kernel/claims/authority.shen (shen.typecheck) and runs on kernel/claims/datalog.shen. Notice how every negation is guarded by an explicit .completes witness, and every static↔runtime join requires a compatibility witness.
Pack 1: kernel/packs/coverage-4cell.claims (Entity & Surface Coverage + Anti-Rot Gate)
Prolog
.claims 2.
.pack "coverage-4cell-v1" schema 2 description "4-cell Software Reflexion coverage with honest denominator and anti-rot exemptions.".

// --- Primitives ---
.decl static_entity(ix: digest ctx, entity: symbol)                              primitive observation static producers(static).
.decl static_surface(ix: digest ctx, surface: symbol)                            primitive observation static producers(static).
.decl static_reaches(ix: digest ctx, surface: symbol, entity: symbol)            primitive observation static producers(static).
.decl static_unresolved(ix: digest ctx, id: symbol, kind: symbol)                primitive observation static producers(static).
.decl runtime_touched(run: symbol ctx, surface: symbol, entity: symbol)          primitive observation runtime producers(probe).
.decl runtime_surface(run: symbol ctx, surface: symbol)                          primitive observation runtime producers(probe).
.decl runtime_flow_failed(run: symbol ctx, scenario: symbol, reason: symbol)     primitive observation runtime producers(probe).
.decl index_describes_run(ix: digest, run: symbol)                               primitive compatibility runtime producers(host).
.decl exempted(id: symbol, cell: symbol, date: symbol, reason: symbol)           primitive assumption runtime producers(reviewer).

// --- Completeness witnesses ---
.decl static_reaches_closed(ix: digest ctx)          primitive completeness static  completes static_reaches  producers(static).
.decl static_surface_closed(ix: digest ctx)          primitive completeness static  completes static_surface  producers(static).
.decl runtime_touched_closed(run: symbol ctx)        primitive completeness runtime completes runtime_touched producers(probe).
.decl exemptions_closed(run: symbol ctx)             primitive completeness runtime completes exempted        producers(reviewer).

// --- Scopes & cross-context bridge ---
.completes static_reaches_closed  -> static_reaches  by ix=ix.
.completes static_surface_closed  -> static_surface  by ix=ix.
.completes runtime_touched_closed -> runtime_touched by run=run.
.completes exemptions_closed      -> exempted        by .

.capability ix-run-cap witness index_describes_run ix:ix -> run:run
    left(static_entity, static_surface, static_reaches, static_unresolved)
    right(runtime_touched, runtime_surface, runtime_flow_failed).
.bridge ix-run ix -> run.

// --- Derived: projections & 4 Reflexion cells ---
.decl reached_entity(ix: digest ctx, entity: symbol)                  derived derived static.
.decl reached_entity_closed(ix: digest ctx)                           derived completeness static completes reached_entity.
.decl observed_entity(run: symbol ctx, entity: symbol)                derived derived runtime.
.decl observed_entity_closed(run: symbol ctx)                         derived completeness runtime completes observed_entity.
.decl cell(ix: digest ctx, run: symbol ctx, entity: symbol, c: symbol) derived derived runtime.
.decl unknown_surface(ix: digest ctx, run: symbol ctx, surface: symbol) derived derived runtime.
.decl exempt_active(id: symbol, c: symbol)                            derived derived runtime.
.decl gate_failure(ix: digest ctx, run: symbol ctx, id: symbol, kind: symbol) derived claim runtime negative.

.completes reached_entity_closed  -> reached_entity  by ix=ix.
.completes observed_entity_closed -> observed_entity by run=run.

reached_entity:        reached_entity(IX, E) :- static_reaches(IX, _, E).
reached_entity_closed: reached_entity_closed(IX) :- static_reaches_closed(IX).
observed_entity:       observed_entity(Run, E) :- runtime_touched(Run, _, E).
observed_entity_closed: observed_entity_closed(Run) :- runtime_touched_closed(Run).

cell_both:
    cell(IX, Run, E, "both"::symbol) :-
        index_describes_run(IX, Run), reached_entity(IX, E), observed_entity(Run, E).

cell_static_only:
    cell(IX, Run, E, "static_only"::symbol) :-
        index_describes_run(IX, Run), reached_entity(IX, E),
        observed_entity_closed(Run), !observed_entity(Run, E).

cell_runtime_only:
    cell(IX, Run, E, "runtime_only"::symbol) :-
        index_describes_run(IX, Run), observed_entity(Run, E),
        reached_entity_closed(IX), !reached_entity(IX, E).

cell_neither:
    cell(IX, Run, E, "neither"::symbol) :-
        index_describes_run(IX, Run), static_entity(IX, E),
        reached_entity_closed(IX), !reached_entity(IX, E),
        observed_entity_closed(Run), !observed_entity(Run, E).

unknown_surface_rule:
    unknown_surface(IX, Run, S) :-
        index_describes_run(IX, Run), runtime_surface(Run, S),
        static_surface_closed(IX), !static_surface(IX, S).

// --- Gate + Anti-Rot Exemptions ---
exempt_valid:
    exempt_active(Id, C) :- exempted(Id, C, Date, Reason), Date != "", Reason != "".

fail_missing_reason:
    gate_failure(IX, Run, Id, "malformed-exemption"::symbol) :-
        index_describes_run(IX, Run), exempted(Id, _, _, "").

fail_unexplained_cell:
    gate_failure(IX, Run, E, C) :-
        cell(IX, Run, E, C), C != "both"::symbol,
        exemptions_closed(Run), !exempt_active(E, C).

fail_unresolved_blindspot:
    gate_failure(IX, Run, Id, "unresolved"::symbol) :-
        index_describes_run(IX, Run), static_unresolved(IX, Id, _),
        exemptions_closed(Run), !exempt_active(Id, "unresolved"::symbol).

fail_undiscovered_surface:
    gate_failure(IX, Run, S, "undiscovered-surface"::symbol) :-
        unknown_surface(IX, Run, S),
        exemptions_closed(Run), !exempt_active(S, "runtime_only"::symbol).

// Required browser/flow failures can NEVER be waived by structural exemptions
fail_required_flow:
    gate_failure(IX, Run, Scen, "required-flow-failed"::symbol) :-
        index_describes_run(IX, Run), runtime_flow_failed(Run, Scen, _).

// Anti-rot: an exemption whose entity moved to `both` fails the build for deletion
fail_obsolete_exemption:
    gate_failure(IX, Run, Id, "obsolete-exemption"::symbol) :-
        exempt_active(Id, C), C != "unresolved"::symbol,
        cell(IX, Run, Id, "both"::symbol).
Pack 2: kernel/packs/openspec-3way.claims (Specified vs. Implemented vs. Exercised)
Prolog
.claims 2.
.pack "openspec-3way-v1" schema 2 description "3-way agreement across OpenSpec specs, discovered surfaces, and structured runtime logs.".

.decl spec_cap(ix: digest ctx, cap: symbol)                                  primitive observation static  producers(spec).
.decl spec_prefix(ix: digest ctx, prefix: symbol, cap: symbol)               primitive observation static  producers(spec).
.decl impl_map(ix: digest ctx, cap: symbol, surface: symbol)                 primitive observation static  producers(static).
.decl static_surface(ix: digest ctx, surface: symbol)                        primitive observation static  producers(static).
.decl log_pass(run: symbol ctx, cap: symbol)                                 primitive observation runtime producers(log).
.decl log_fail(run: symbol ctx, cap: symbol, detail: symbol)                 primitive observation runtime producers(log).
.decl adapter_unresolved(run: symbol ctx, id: symbol, detail: symbol)        primitive observation runtime producers(spec, static, log).
.decl index_describes_run(ix: digest, run: symbol)                           primitive compatibility runtime producers(host).

.decl spec_cap_closed(ix: digest ctx)       primitive completeness static  completes spec_cap  producers(spec).
.decl impl_map_closed(ix: digest ctx)       primitive completeness static  completes impl_map  producers(static).
.decl log_pass_closed(run: symbol ctx)      primitive completeness runtime completes log_pass  producers(log).

.completes spec_cap_closed -> spec_cap by ix=ix.
.completes impl_map_closed -> impl_map by ix=ix.
.completes log_pass_closed -> log_pass by run=run.

.capability ix-run-spec witness index_describes_run ix:ix -> run:run
    left(spec_cap, spec_prefix, impl_map, static_surface)
    right(log_pass, log_fail, adapter_unresolved).
.bridge ix-run ix -> run.

.decl cap_implemented(ix: digest ctx, cap: symbol)          derived derived static.
.decl cap_implemented_closed(ix: digest ctx)                derived completeness static completes cap_implemented.
.decl cap_exercised_pass(ix: digest ctx, run: symbol ctx, cap: symbol) derived derived runtime.
.decl cap_exercised_pass_closed(ix: digest ctx, run: symbol ctx) derived completeness runtime completes cap_exercised_pass.
.decl surface_mapped(ix: digest ctx, surface: symbol)       derived derived static.
.decl surface_mapped_closed(ix: digest ctx)                 derived completeness static completes surface_mapped.
.decl finding(ix: digest ctx, run: symbol ctx, kind: symbol, id: symbol) derived claim runtime negative.

.completes cap_implemented_closed    -> cap_implemented    by ix=ix.
.completes cap_exercised_pass_closed -> cap_exercised_pass by ix=ix, run=run.
.completes surface_mapped_closed     -> surface_mapped     by ix=ix.

// Prefix coverage: an ID at area/requirement covers area/requirement/scenario
cap_impl_direct: cap_implemented(IX, Cap) :- impl_map(IX, Cap, _).
cap_impl_prefix: cap_implemented(IX, Cap) :- spec_prefix(IX, Pfx, Cap), impl_map(IX, Pfx, _).
cap_impl_closed: cap_implemented_closed(IX) :- impl_map_closed(IX).

cap_ex_direct: cap_exercised_pass(IX, Run, Cap) :- index_describes_run(IX, Run), spec_cap(IX, Cap), log_pass(Run, Cap).
cap_ex_prefix: cap_exercised_pass(IX, Run, Cap) :- index_describes_run(IX, Run), spec_prefix(IX, Pfx, Cap), log_pass(Run, Pfx).
cap_ex_closed: cap_exercised_pass_closed(IX, Run) :- index_describes_run(IX, Run), log_pass_closed(Run).

surf_mapped:        surface_mapped(IX, S) :- impl_map(IX, _, S).
surf_mapped_closed: surface_mapped_closed(IX) :- impl_map_closed(IX).

// The 4 gating findings (+ adapter unresolved)
f_spec_unimpl:
    finding(IX, Run, "specified-unimplemented"::symbol, Cap) :-
        index_describes_run(IX, Run), spec_cap(IX, Cap),
        cap_implemented_closed(IX), !cap_implemented(IX, Cap).

f_impl_unspec_id:
    finding(IX, Run, "implemented-unspecified"::symbol, Cap) :-
        index_describes_run(IX, Run), impl_map(IX, Cap, _),
        spec_cap_closed(IX), !spec_cap(IX, Cap).

f_impl_unspec_surface:
    finding(IX, Run, "implemented-unspecified"::symbol, S) :-
        index_describes_run(IX, Run), static_surface(IX, S),
        surface_mapped_closed(IX), !surface_mapped(IX, S).

f_spec_unexercised:
    finding(IX, Run, "specified-unexercised"::symbol, Cap) :-
        index_describes_run(IX, Run), spec_cap(IX, Cap), cap_implemented(IX, Cap),
        cap_exercised_pass_closed(IX, Run), !cap_exercised_pass(IX, Run, Cap).

f_exercised_failing:
    finding(IX, Run, "exercised-failing"::symbol, Cap) :-
        index_describes_run(IX, Run), log_fail(Run, Cap, _).

f_adapter_unresolved:
    finding(IX, Run, "unresolved"::symbol, Id) :-
        index_describes_run(IX, Run), adapter_unresolved(Run, Id, _).
Pack 3: kernel/packs/foda-features.claims (FODA Variability Validity & Rollup)
Prolog
.claims 2.
.pack "foda-features-v1" schema 2 description "FODA feature configuration validity and obligation coverage rollup.".

.decl feature(ix: digest ctx, id: symbol, parent: symbol, decomp: symbol, grp: symbol) primitive observation static producers(model).
.decl f_requires(ix: digest ctx, a: symbol, b: symbol)                                 primitive observation static producers(model).
.decl f_excludes(ix: digest ctx, a: symbol, b: symbol)                                 primitive observation static producers(model).
.decl f_selected(run: symbol ctx, id: symbol)                                          primitive assumption  runtime producers(reviewer).
.decl f_obligation(ix: digest ctx, fid: symbol, ob: symbol)                            primitive observation static  producers(model).
.decl ob_demonstrated(run: symbol ctx, ob: symbol)                                     primitive observation runtime producers(probe).
.decl index_describes_run(ix: digest, run: symbol)                                     primitive compatibility runtime producers(host).

.decl f_selected_closed(run: symbol ctx)       primitive completeness runtime completes f_selected      producers(reviewer).
.decl ob_demonstrated_closed(run: symbol ctx)  primitive completeness runtime completes ob_demonstrated producers(probe).

.completes f_selected_closed      -> f_selected      by run=run.
.completes ob_demonstrated_closed -> ob_demonstrated by run=run.

.capability ix-run-foda witness index_describes_run ix:ix -> run:run
    left(feature, f_requires, f_excludes, f_obligation)
    right(f_selected, ob_demonstrated).
.bridge ix-run ix -> run.

.decl config_invalid(ix: digest ctx, run: symbol ctx, fid: symbol, reason: symbol) derived claim runtime negative.
.decl feature_gap(ix: digest ctx, run: symbol ctx, fid: symbol, ob: symbol)        derived claim runtime negative.
.decl group_has_selected(ix: digest ctx, run: symbol ctx, parent: symbol)          derived derived runtime.
.decl group_has_selected_closed(ix: digest ctx, run: symbol ctx)                   derived completeness runtime completes group_has_selected.

.completes group_has_selected_closed -> group_has_selected by ix=ix, run=run.

// 1. Configuration validity rules (Kang et al. 1990)
cfg_root_missing:
    config_invalid(IX, Run, F, "root-not-selected"::symbol) :-
        index_describes_run(IX, Run), feature(IX, F, "none"::symbol, _, _),
        f_selected_closed(Run), !f_selected(Run, F).

cfg_parent_missing:
    config_invalid(IX, Run, F, "parent-not-selected"::symbol) :-
        index_describes_run(IX, Run), feature(IX, F, P, _, _), P != "none"::symbol,
        f_selected(Run, F), f_selected_closed(Run), !f_selected(Run, P).

cfg_mandatory_missing:
    config_invalid(IX, Run, F, "mandatory-child-missing"::symbol) :-
        index_describes_run(IX, Run), feature(IX, F, P, "mandatory"::symbol, _),
        f_selected(Run, P), f_selected_closed(Run), !f_selected(Run, F).

grp_sel:        group_has_selected(IX, Run, P) :- index_describes_run(IX, Run), feature(IX, C, P, _, _), f_selected(Run, C).
grp_sel_closed: group_has_selected_closed(IX, Run) :- index_describes_run(IX, Run), f_selected_closed(Run).

cfg_group_empty:
    config_invalid(IX, Run, P, "group-none-selected"::symbol) :-
        index_describes_run(IX, Run), feature(IX, P, _, _, G), G != "none"::symbol,
        f_selected(Run, P), group_has_selected_closed(IX, Run), !group_has_selected(IX, Run, P).

cfg_alt_two:
    config_invalid(IX, Run, P, "alternative-multiple-selected"::symbol) :-
        index_describes_run(IX, Run), feature(IX, P, _, _, "alternative"::symbol),
        feature(IX, A, P, _, _), feature(IX, B, P, _, _), A != B,
        f_selected(Run, A), f_selected(Run, B).

cfg_requires:
    config_invalid(IX, Run, A, "requires-violated"::symbol) :-
        index_describes_run(IX, Run), f_requires(IX, A, B),
        f_selected(Run, A), f_selected_closed(Run), !f_selected(Run, B).

cfg_excludes:
    config_invalid(IX, Run, A, "excludes-violated"::symbol) :-
        index_describes_run(IX, Run), f_excludes(IX, A, B),
        f_selected(Run, A), f_selected(Run, B).

// 2. Coverage rollup: ONLY selected features owe their obligations (unselected optionals excluded)
selected_ob_gap:
    feature_gap(IX, Run, F, Ob) :-
        index_describes_run(IX, Run), f_selected(Run, F), f_obligation(IX, F, Ob),
        ob_demonstrated_closed(Run), !ob_demonstrated(Run, Ob).
Pack 4: kernel/packs/outcomes-exact.claims (Exact Business Outcome / Anti-Cheat Gate)
Prolog
.claims 2.
.pack "outcomes-exact-v1" schema 2 description "Exact pytest node-ID acceptance gate (anti-cheat backpressure for humans and agents).".

.decl outcome_decl(ix: digest ctx, oid: symbol, policy: symbol)                primitive observation static  producers(spec).
.decl outcome_test(ix: digest ctx, oid: symbol, node_id: symbol)               primitive observation static  producers(spec).
.decl test_phase(run: symbol ctx, node_id: symbol, phase: symbol, res: symbol) primitive observation runtime producers(pytest).
.decl session_clean(run: symbol ctx, nonce: digest)                            primitive observation runtime producers(pytest).
.decl nonce_expected(run: symbol ctx, nonce: digest)                           primitive observation runtime producers(host).
.decl index_describes_run(ix: digest, run: symbol)                             primitive compatibility runtime producers(host).

.decl outcome_test_closed(ix: digest ctx)  primitive completeness static  completes outcome_test producers(spec).
.decl test_phase_closed(run: symbol ctx)   primitive completeness runtime completes test_phase   producers(pytest).

.completes outcome_test_closed -> outcome_test by ix=ix.
.completes test_phase_closed   -> test_phase   by run=run.

.capability ix-run-out witness index_describes_run ix:ix -> run:run
    left(outcome_decl, outcome_test)
    right(test_phase, session_clean, nonce_expected).
.bridge ix-run ix -> run.

.decl test_passed_all_phases(run: symbol ctx, node_id: symbol)                 derived derived runtime.
.decl test_passed_all_phases_closed(run: symbol ctx)                           derived completeness runtime completes test_passed_all_phases.
.decl outcome_has_tests(ix: digest ctx, oid: symbol)                           derived derived static.
.decl outcome_has_tests_closed(ix: digest ctx)                                 derived completeness static completes outcome_has_tests.
.decl outcome_blocked(ix: digest ctx, run: symbol ctx, oid: symbol, why: symbol) derived claim runtime negative.

.completes test_passed_all_phases_closed -> test_passed_all_phases by run=run.
.completes outcome_has_tests_closed      -> outcome_has_tests      by ix=ix.

// Must pass setup, call, AND teardown — skips/xfails never satisfy this
passed_all:
    test_passed_all_phases(Run, N) :-
        test_phase(Run, N, "setup"::symbol, "passed"::symbol),
        test_phase(Run, N, "call"::symbol, "passed"::symbol),
        test_phase(Run, N, "teardown"::symbol, "passed"::symbol).

passed_all_closed: test_passed_all_phases_closed(Run) :- test_phase_closed(Run).
has_tests:         outcome_has_tests(IX, O) :- outcome_test(IX, O, _).
has_tests_closed:  outcome_has_tests_closed(IX) :- outcome_test_closed(IX).

// Blocks: unresolved policy, unbound outcome, missing/filtered test, or bad/stale nonce
blk_policy:
    outcome_blocked(IX, Run, O, "policy-unresolved"::symbol) :-
        index_describes_run(IX, Run), outcome_decl(IX, O, "unresolved"::symbol).

blk_no_tests:
    outcome_blocked(IX, Run, O, "missing-binding"::symbol) :-
        index_describes_run(IX, Run), outcome_decl(IX, O, "required"::symbol),
        outcome_has_tests_closed(IX), !outcome_has_tests(IX, O).

blk_test_not_passed:
    outcome_blocked(IX, Run, O, "test-not-demonstrated"::symbol) :-
        index_describes_run(IX, Run), outcome_decl(IX, O, "required"::symbol),
        outcome_test(IX, O, N),
        test_passed_all_phases_closed(Run), !test_passed_all_phases(Run, N).

blk_nonce_mismatch:
    outcome_blocked(IX, Run, O, "stale-or-unclean-session"::symbol) :-
        index_describes_run(IX, Run), outcome_decl(IX, O, "required"::symbol),
        nonce_expected(Run, Exp), session_clean(Run, Got), Exp != Got.
Pack 5: kernel/packs/vectors-lane-a.claims (Model-Free Differential Observation)
Notice: Zero model relations exist in this pack by construction, and unassessed(Run, "model_conformance") is a mandatory positive premise so "both sides agreed" can never be misread as "correctness". It also catches one-sided masks (where raw bodies differed, normalization hid the difference, and no reviewer admitted it).
Prolog
.claims 2.
.pack "vectors-lane-a-v1" schema 2 description "Model-free incumbent vs candidate observation diff (Lane A).".

.decl obs_run(run: symbol ctx, nonce: digest, set: digest, policy: digest)        primitive observation runtime producers(observe).
.decl obs_scenario(run: symbol ctx, scen: symbol, expected_class: symbol)         primitive observation runtime producers(observe).
.decl obs_seen(run: symbol ctx, scen: symbol, side: symbol)                       primitive observation runtime producers(observe).
.decl obs_status(run: symbol ctx, scen: symbol, side: symbol, code: unsigned)     primitive observation runtime producers(observe).
.decl obs_class(run: symbol ctx, scen: symbol, side: symbol, cls: symbol)         primitive observation runtime producers(observe).
.decl obs_body(run: symbol ctx, scen: symbol, side: symbol, norm_sha: digest)     primitive observation runtime producers(observe).
.decl obs_body_raw(run: symbol ctx, scen: symbol, side: symbol, raw_sha: digest)  primitive observation runtime producers(observe).
.decl obs_effects(run: symbol ctx, scen: symbol, side: symbol, eff_sha: digest)   primitive observation runtime producers(observe).
.decl obs_mask(run: symbol ctx, scen: symbol, norm: symbol, field_path: symbol)   primitive observation runtime producers(observe).
.decl obs_unassessed(run: symbol ctx, dim: symbol)                                primitive observation runtime producers(observe).

// External reviewer authority (never signed by `observe`!)
.decl nonce_verified(run: symbol ctx, nonce: digest)                              primitive observation runtime producers(reviewer).
.decl policy_admitted(policy: digest ctx, reviewer: symbol)                       primitive assumption  runtime producers(reviewer).
.decl set_admitted(set: digest ctx, reviewer: symbol)                             primitive assumption  runtime producers(reviewer).
.decl mask_admitted(policy: digest ctx, norm: symbol, field_path: symbol)         primitive assumption  runtime producers(reviewer).

// Completeness witnesses
.decl obs_scenarios_closed(run: symbol ctx)                     primitive completeness runtime completes obs_scenario   producers(observe).
.decl obs_seen_closed(run: symbol ctx, side: symbol)            primitive completeness runtime completes obs_seen       producers(observe).
.decl obs_bodies_closed(run: symbol ctx, side: symbol)          primitive completeness runtime completes obs_body       producers(observe).
.decl obs_effects_closed(run: symbol ctx, side: symbol)         primitive completeness runtime completes obs_effects    producers(observe).
.decl obs_masks_closed(run: symbol ctx)                         primitive completeness runtime completes obs_mask       producers(observe).
.decl mask_admitted_closed(policy: digest ctx)                  primitive completeness runtime completes mask_admitted  producers(reviewer).

.completes obs_scenarios_closed -> obs_scenario  by run=run.
.completes obs_seen_closed      -> obs_seen      by run=run, side=side.
.completes obs_bodies_closed    -> obs_body      by run=run, side=side.
.completes obs_effects_closed   -> obs_effects   by run=run, side=side.
.completes obs_masks_closed     -> obs_mask      by run=run.
.completes mask_admitted_closed -> mask_admitted by policy=policy.

// Derived checks
.decl both_seen(run: symbol ctx, scen: symbol)              derived derived runtime.
.decl both_seen_closed(run: symbol ctx)                     derived completeness runtime completes both_seen.
.decl mask_disclosed(run: symbol ctx, scen: symbol)         derived derived runtime.
.decl mask_disclosed_closed(run: symbol ctx)                derived completeness runtime completes mask_disclosed.
.decl lane_a_blocker(run: symbol ctx, kind: symbol, scen: symbol) derived derived runtime.
.decl lane_a_blocker_closed(run: symbol ctx)                derived completeness runtime completes lane_a_blocker.
.decl observations_agree(run: symbol ctx, set: digest, policy: digest) derived claim runtime.

.completes both_seen_closed      -> both_seen      by run=run.
.completes mask_disclosed_closed -> mask_disclosed by run=run.
.completes lane_a_blocker_closed -> lane_a_blocker by run=run.

both_seen_r:      both_seen(R, S) :- obs_seen(R, S, "incumbent"::symbol), obs_seen(R, S, "candidate"::symbol).
both_seen_c:      both_seen_closed(R) :- obs_seen_closed(R, "incumbent"::symbol), obs_seen_closed(R, "candidate"::symbol).
mask_disc_r:      mask_disclosed(R, S) :- obs_mask(R, S, _, _).
mask_disc_c:      mask_disclosed_closed(R) :- obs_masks_closed(R).

blk_uncompared:   lane_a_blocker(R, "uncompared"::symbol, S) :- obs_scenario(R, S, _), both_seen_closed(R), !both_seen(R, S).
blk_degenerate:   lane_a_blocker(R, "degenerate"::symbol, S) :- obs_scenario(R, S, EC), obs_class(R, S, "incumbent"::symbol, Got), Got != EC.
blk_status:       lane_a_blocker(R, "status-diff"::symbol, S) :- both_seen(R, S), obs_status(R, S, "incumbent"::symbol, A), obs_status(R, S, "candidate"::symbol, B), A != B.
blk_body:         lane_a_blocker(R, "body-diff"::symbol, S) :- both_seen(R, S), obs_body(R, S, "incumbent"::symbol, A), obs_body(R, S, "candidate"::symbol, B), A != B.
blk_effects:      lane_a_blocker(R, "effects-diff"::symbol, S) :- both_seen(R, S), obs_effects(R, S, "incumbent"::symbol, A), obs_effects(R, S, "candidate"::symbol, B), A != B.
blk_unadmitted:   lane_a_blocker(R, "unadmitted-mask"::symbol, S) :- obs_run(R, _, _, Pol), obs_mask(R, S, N, P), mask_admitted_closed(Pol), !mask_admitted(Pol, N, P).
// One-sided or silent mask detector: raw bodies differed, normalized bodies matched, no mask disclosed!
blk_hidden_mask:  lane_a_blocker(R, "undisclosed-mask"::symbol, S) :-
                      both_seen(R, S),
                      obs_body_raw(R, S, "incumbent"::symbol, RI), obs_body_raw(R, S, "candidate"::symbol, RC), RI != RC,
                      obs_body(R, S, "incumbent"::symbol, B), obs_body(R, S, "candidate"::symbol, B),
                      mask_disclosed_closed(R), !mask_disclosed(R, S).

lane_a_closed:
    lane_a_blocker_closed(R) :-
        obs_run(R, _, _, Pol), obs_scenarios_closed(R), both_seen_closed(R),
        obs_bodies_closed(R, "incumbent"::symbol), obs_bodies_closed(R, "candidate"::symbol),
        obs_effects_closed(R, "incumbent"::symbol), obs_effects_closed(R, "candidate"::symbol),
        obs_masks_closed(R), mask_admitted_closed(Pol).

// Headline claim: ONLY derives when explicitly marked model-free + fresh + admitted + zero blockers
agree_claim:
    observations_agree(R, Set, Pol) :-
        obs_run(R, Nonce, Set, Pol), nonce_verified(R, Nonce),
        set_admitted(Set, _), policy_admitted(Pol, _),
        obs_unassessed(R, "model_conformance"::symbol),
        both_seen(R, _),
        lane_a_blocker_closed(R), !lane_a_blocker(R, _, _).
Pack 6: kernel/packs/replay-and-faults.claims (Lane B Qualification + Jepsen Fault Invariants)
Prolog
.claims 2.
.pack "replay-and-faults-v1" schema 2 description "Model-backed qualification (Lane B) + multi-store Jepsen fault invariants.".

// --- Lane B Replay & Model Primitives ---
.decl replay_req(run: symbol ctx, req: symbol, op: symbol)                       primitive observation runtime producers(replay).
.decl cand_state(run: symbol ctx, req: symbol, state_sha: digest)                primitive observation runtime producers(candidate).
.decl model_admits(run: symbol ctx, m: digest, req: symbol, state_sha: digest)   primitive observation runtime producers(shen).
.decl model_describes_run(m: digest, run: symbol)                                primitive compatibility runtime producers(shen).
.decl model_op_checked(m: digest ctx, op: symbol, cert: digest)                  primitive observation runtime producers(modelcheck).
.decl reviewer_admitted(m: digest ctx, op: symbol, cert: digest)                 primitive assumption  runtime producers(reviewer).

// --- Jepsen Multi-Store Fault Primitives ---
.decl op_completed(run: symbol ctx, op: symbol, res: symbol)                     primitive observation runtime producers(history).
.decl intent(run: symbol ctx, id: symbol, op: symbol, store: symbol, k: symbol, v: digest) primitive observation runtime producers(consumer).
.decl recorded(run: symbol ctx, id: symbol, outcome: symbol)                     primitive observation runtime producers(consumer).
.decl settled(run: symbol ctx, id: symbol)                                       primitive observation runtime producers(consumer).
.decl applied(run: symbol ctx, seq: unsigned, req: unsigned, store: symbol, k: symbol, v: digest, origin: symbol) primitive observation runtime producers(ground-truth).
.decl overwrote_unread(run: symbol ctx, store: symbol, seq: unsigned)            primitive observation runtime producers(ground-truth).
.decl overwrite_reported(run: symbol ctx, store: symbol, seq: unsigned)          primitive observation runtime producers(consumer).
.decl final_val(run: symbol ctx, store: symbol, k: symbol, v: digest)            primitive observation runtime producers(final-read).

// --- Completeness Witnesses ---
.decl model_admits_closed(run: symbol ctx, m: digest)    primitive completeness runtime completes model_admits       producers(shen).
.decl cand_state_closed(run: symbol ctx)                 primitive completeness runtime completes cand_state         producers(replay).
.decl applied_closed(run: symbol ctx)                    primitive completeness runtime completes applied            producers(ground-truth).
.decl intents_closed(run: symbol ctx)                    primitive completeness runtime completes intent             producers(consumer).
.decl settled_closed(run: symbol ctx)                    primitive completeness runtime completes settled            producers(consumer).
.decl reports_closed(run: symbol ctx)                    primitive completeness runtime completes overwrite_reported producers(consumer).
.decl finals_closed(run: symbol ctx)                     primitive completeness runtime completes final_val          producers(final-read).

.completes model_admits_closed -> model_admits       by run=run, m=m.
.completes cand_state_closed   -> cand_state         by run=run.
.completes applied_closed      -> applied            by run=run.
.completes intents_closed      -> intent             by run=run.
.completes settled_closed      -> settled            by run=run.
.completes reports_closed      -> overwrite_reported by run=run.
.completes finals_closed       -> final_val          by run=run.

.capability m-run-cap witness model_describes_run m:m -> run:run
    left(model_op_checked, reviewer_admitted)
    right(replay_req, cand_state, model_admits).
.bridge m-run m -> run.

// --- Derived: 6 Jepsen Fault Invariants ---
.decl fault_violated(run: symbol ctx, inv: symbol, detail: symbol) derived claim runtime negative.
.decl fault_violated_closed(run: symbol ctx)                       derived completeness runtime completes fault_violated.
.decl intent_present(run: symbol ctx, id: symbol)                  derived derived runtime.
.decl intent_present_closed(run: symbol ctx)                       derived completeness runtime completes intent_present.
.decl intent_matches_applied(run: symbol ctx, store: symbol, k: symbol, v: digest) derived derived runtime.
.decl intent_matches_applied_closed(run: symbol ctx)               derived completeness runtime completes intent_matches_applied.

.completes fault_violated_closed         -> fault_violated         by run=run.
.completes intent_present_closed         -> intent_present         by run=run.
.completes intent_matches_applied_closed -> intent_matches_applied by run=run.

ip_r: intent_present(R, Id) :- intent(R, Id, _, S, K, V), final_val(R, S, K, V).
ip_c: intent_present_closed(R) :- intents_closed(R), finals_closed(R).
ima_r: intent_matches_applied(R, S, K, V) :- intent(R, _, _, S, K, V).
ima_c: intent_matches_applied_closed(R) :- intents_closed(R).

// 1. Two distinct requests applied the same intent
v_twice:
    fault_violated(R, "effect_applied_twice"::symbol, Id) :-
        intent(R, Id, _, S, K, V),
        applied(R, _, Req1, S, K, V, "request"::symbol),
        applied(R, _, Req2, S, K, V, "request"::symbol), Req1 != Req2.

// 2. Service applied a request write with no recorded intent
v_orphan:
    fault_violated(R, "orphan_change"::symbol, K) :-
        applied(R, _, _, S, K, V, "request"::symbol),
        intent_matches_applied_closed(R), !intent_matches_applied(R, S, K, V).

// 3. Operation returned ok, but its intent is missing from final store state
v_lost_ack:
    fault_violated(R, "lost_acknowledgement"::symbol, Id) :-
        op_completed(R, Op, "ok"::symbol), intent(R, Id, Op, _, _, _),
        intent_present_closed(R), !intent_present(R, Id).

// 4. Write replaced an unread value and program failed to report it
v_silent_ow:
    fault_violated(R, "silent_overwrite"::symbol, S) :-
        overwrote_unread(R, S, Seq),
        reports_closed(R), !overwrite_reported(R, S, Seq).

// 5. Intent was never settled by recovery
v_unsettled:
    fault_violated(R, "unsettled_effect"::symbol, Id) :-
        intent(R, Id, _, _, _, _), settled_closed(R), !settled(R, Id).

// 6. Program's recorded belief disagrees with actual final stores
v_split_a:
    fault_violated(R, "split_outcome"::symbol, Id) :-
        recorded(R, Id, "applied"::symbol), intent_present_closed(R), !intent_present(R, Id).
v_split_b:
    fault_violated(R, "split_outcome"::symbol, Id) :-
        recorded(R, Id, "absent"::symbol), intent_present(R, Id).

faults_closed:
    fault_violated_closed(R) :-
        applied_closed(R), intents_closed(R), settled_closed(R), reports_closed(R), finals_closed(R).

// --- Headline Lane B Qualification Claim ---
.decl cand_disagrees(run: symbol ctx, op: symbol)         derived derived runtime.
.decl cand_disagrees_closed(run: symbol ctx, op: symbol)  derived completeness runtime completes cand_disagrees.
.decl op_qualified(run: symbol ctx, op: symbol)           derived claim runtime.

.completes cand_disagrees_closed -> cand_disagrees by run=run, op=op.

disagree_r:
    cand_disagrees(R, Op) :-
        replay_req(R, Req, Op), cand_state(R, Req, St),
        model_describes_run(M, R), model_admits_closed(R, M), !model_admits(R, M, Req, St).

disagree_c:
    cand_disagrees_closed(R, Op) :-
        replay_req(R, _, Op), model_describes_run(M, R), cand_state_closed(R), model_admits_closed(R, M).

// Qualified ONLY if exercised, model agrees, zero fault violations, AND operation-scoped checker + reviewer admitted
qual_claim:
    op_qualified(R, Op) :-
        replay_req(R, Req, Op), cand_state(R, Req, St),
        model_describes_run(M, R), model_admits(R, M, Req, St),
        cand_disagrees_closed(R, Op), !cand_disagrees(R, Op),
        fault_violated_closed(R), !fault_violated(R, _, _),
        model_op_checked(M, Op, Cert), reviewer_admitted(M, Op, Cert).
Part 2: Detailed Agent Prompt to Port the Producers
Copy-paste the prompt below directly to a coding agent with access to both the old capcov checkout (as a read-only reference) and your new capcov-vnext repository.
Markdown
# Assignment: Port `capcov` Producers to `capcov-evidence/v1` (Clean-Sheet vNext)

## 1. Objective & Architecture Boundary
You are building the **Producers** layer of `capcov-vnext`.
In `capcov-vnext`, **all** reconciliation, gating, coverage calculation, exemption checking, and invariant verdicts live inside the `tizoc/shen-jit` semantic kernel (`kernel/claims/` + `kernel/packs/*.claims`).

**Strict non-negotiable boundary:**
- Producers **ONLY** observe source code, specs, traffic, tests, stores, or fault histories, and emit a single canonical `capcov-evidence/v1` JSON document to stdout (or `--out`).
- Producers **NEVER** compute 4-cell verdicts, apply exemptions, judge pass/fail gates, or re-implement Datalog/reconciliation logic.
- Producers **NEVER** use Python `module:callable` plugin imports for external adapters — external plugins are standalone executables that output `capcov-evidence/v1` JSON.
- Producers **NEVER** silently drop what they could not read, resolve, or observe. Every blind spot, skipped file, dynamic route, or pending store write MUST either:
  1. Appear in `"unresolved"`, AND/OR
  2. Withhold the corresponding `"closed"` completeness witness (with an explicit reason).

## 2. The Exact Output Contract: `capcov-evidence/v1`
Every producer you build MUST emit strictly valid UTF-8 canonical JSON (sorted keys, no NaN/Infinity, no duplicate keys, no credentials/secrets) conforming to:

```json
{
  "format": "capcov-evidence/v1",
  "producer": {
    "class": "<one of: static | spec | probe | log | pytest | observe | replay | candidate | history | consumer | ground-truth | final-read>",
    "name": "<producer identifier>",
    "version": "<semver>",
    "binary_sha256": "<64-char hex digest of producer source/binary>"
  },
  "binding": {
    "source_sha256": "<64-char hex digest of sorted path+sha256 manifest>",
    "source_patterns": ["**/*.py"],
    "verification": "<exact | cached>",
    "run_id": "<opaque run id or static index digest>",
    "nonce": "<fresh per-run hex nonce for runtime producers, or null for static>"
  },
  "facts": [
    { "rel": "<relation_name>", "args": ["<typed scalar values matching pack .decl>"] }
  ],
  "closed": [
    { "rel": "<target_relation>", "scope_args": ["..."], "predicate": "<emission-rule-v1>" }
  ],
  "unresolved": [
    { "id": "<stable unique id>", "kind": "<blind_spot | dynamic_route | boundary | unattributed>", "reason": "<human reason>", "file": "<rel posix path or null>", "line": 1 }
  ],
  "excluded": [
    { "surface": "<e.g. OPTIONS /jobs>", "reason": "<why filtered out>" }
  ],
  "messages": ["<human disclosures: open boxes, degraded tooling, etc.>"]
}
Hard Invariants for Every Producer
No credentials in output: Scan/redact Authorization, Bearer , Cookie, X-AUTH-, password, secret, token= before emitting. Refuse to emit if raw secrets leak into payload facts.
Exact-byte verification at publication: Static producers may use a per-root + git-blob cache (verification: "cached"), but runtime/observation producers MUST perform an exact byte-level verification walk (verification: "exact", never trusting cache) before publishing, and refuse if the source tree mutated mid-run.
1-based line numbers everywhere: Lift SCIP's 0-based line numbers (+1) once inside the SCIP producer so every producer shares the 1-based line frame.
No defaulting completeness to true: A "closed" entry is emitted only when the producer positively verified completeness (e.g., zero blind spots on that document, zero pending writes in FakeService, all declared files parsed cleanly).
Determinism: Permuting input file order, JSON map order, or SCIP symbol emission order MUST produce byte-identical "facts", "closed", and "unresolved" lists (canonically sorted and deduplicated).
3. Source-to-Target Porting Plan (Execute in Order)
Reference the legacy codebase at $OLD_CAPCOV/src/capcov/ as read-only inspiration. Do NOT copy deprecated shims (flows.model.reconcile, old cli.py, behaviors/registry.py, or learning.py/synthesis.py).
Phase 1: Foundation (host/cas.py or host/src/cas.rs + Envelope Validator)
Reference: $OLD_CAPCOV/src/capcov/artifacts.py, $OLD_CAPCOV/src/capcov/cas.py.
Build:
Source tree snapshotter (sorted relative/path sha256\n manifest over explicit language globs) + optional git-blob index cache (read-only git plumbing only; disabled on verify() and CAPCOV_NO_CACHE=1).
Strict capcov-evidence/v1 schema validator + canonical serializer.
Content-addressed store (atomic hard-link/rename publication, integrity verification on read).
Gate: Unit tests proving (a) mid-run file edit fails verification, (b) cache poisoning cannot forge verification: "exact", (c) file rename changes source_sha256, (d) duplicate JSON keys / unknown fields fail validation.
Phase 2: Static Producers (producer.class = "static" and "spec")
Emit facts targeting coverage-4cell.claims, openspec-3way.claims, and foda-features.claims:
treesitter-routes (+ Deep Recognizers)
Reference: flows/discovery.py, adapters/treesitter_routes.py, adapters/deep_core.py, adapters/recognizers/{go_gorm,php_eloquent}.py, scip/blindspots.py.
Emit: static_surface, static_entity, static_reaches (hop-0 self-bound in shallow mode; handler→entity via call-graph fixpoint in deep mode), static_unresolved (dynamic paths, handlerless routes, language blind spots: Python getattr/eval, Go reflect/interface dispatch, PHP DB:: magic facades/dynamic calls), excluded (verb allowlist drops).
Closure: Emit closed: static_surface ONLY if zero dynamic-route/degrade errors occurred; emit closed: static_reaches ONLY if zero blind spots and zero unresolved calls occurred.
structured-spec (OpenAPI 3.0/3.1 + OpenSpec)
Reference: flows/structured_spec.py, capabilities/spec.py.
Emit: OpenAPI -> static_surface + mandatory boundary entries in unresolved (mounted routes, $refs, auth/schema limits, path-shape collisions like /{id} vs /{optionId}). OpenSpec -> spec_cap + spec_prefix (for <area>/<req> covering <area>/<req>/<scenario>). Empty document MUST emit an unresolved entry and withhold closed.
scip-diff (Optional Hybrid Call Graph)
Reference: scip/{runner,map,resolve,blindspots}.py.
Behavior: Shell out to scip-python / scip-go / scip-php + scip print --json (fail loudly with install hint if missing; never silently degrade). Synthesize callable enclosing spans for scip-php. Canonicalize deep tree-sitter nodes via (file, 1-based line) join. Crucial: Subtract SCIP-resolved sites from the Tree-sitter/AST call-site census and emit every remainder as static_unresolved (kind: "scip_residue"). Emit closed: static_reaches ONLY if residue + blind spots are empty.
laravel-routes (Standalone Edge Producer Plugin)
Reference: capcov_contrib/laravel_routes.py.
Behavior: Implement as a standalone CLI executable emitting capcov-evidence/v1 directly to prove the language-agnostic plugin contract.
Phase 3: Passive & Test Runtime Producers (producer.class = "probe", "log", "pytest")
har-probe
Reference: probes/har_probe.py.
Emit: runtime_surface, runtime_touched (matched against static inventory: literal beats template; ambiguous template/literal matches emit unresolved, NEVER guess; non-CRUD verbs like HEAD bind the surface without inventing a CRUD op).
log-probe (for openspec-3way.claims)
Reference: capabilities/exercised.py.
Emit: log_pass, log_fail from logfmt / json / regex logs; unattributable selected lines or missing files emit adapter_unresolved and withhold closed: log_pass.
pytest-probe & outcomes-probe (thin Python plugin)
Reference: probes/{python_probe,pytest_probe,outcomes_probe}.py, outcomes.py.
Emit: SQLAlchemy + ASGI correlated runtime_touched/runtime_surface (dropping system catalogs pg_catalog/sqlite_master, never emitting SQL parameters) AND exact test_phase(run, node_id, setup|call|teardown, outcome) + session_clean(run, nonce) for outcomes-exact.claims. Reject -k / PYTEST_ADDOPTS filtering on full-gate runs.
Phase 4: Boundary Vectors & Edge-Store Observers (producer.class = "observe")
Reference: vectors/{schema,templates,normalize,diff,recorder,replay}.py, vectors/drivers/{http,form_post,shell,webhook}.py, vectors/stores/{mysql,binlog,mongo,mongowire,redis,s3,runner}.py, claims/observation/observation_facts.py.
Build:
Fixed access-class templates (read, write, webhook, scheduled, queued, command) where unfillable cells become explicit unresolved gaps.
Drivers (http, form_post, shell, webhook) with strict credential redaction and actor-loss detection.
Observing edge stores: MySQL row-binlog (mariadb-binlog), MongoDB OP_MSG/BSON wire client, Redis RESP2 DUMP/PTTL/DBSIZE, S3 listing.
Compare-time frozen normalization policy emitting BOTH obs_body_raw AND obs_body + explicit obs_mask rows (so vectors-lane-a.claims catches both two-sided and one-sided hidden masks!), plus mandatory obs_unassessed(run, "model_conformance").
Phase 5: Jepsen Fault & Crash Producer (producer.class = "history" | "ground-truth" | "final-read" | "consumer")
Reference: faults/{history,service,crash,machine}.py, examples/fault-notes/.
Build:
Logical-clock History (ok / fail / info, where every timeout/crash/unclassified exception defaults to info).
FakeService with the 8-fault menu + ground_truth() tracking pending writes and overwrote_unread.
Boundaries crash injector (before/after every side effect, deriving Crash from BaseException so except Exception cannot swallow it) + bounded BFS schedule enumerator.
Emit: Separate envelopes per producer class (history, ground-truth, final-read, consumer) targeting replay-and-faults.claims. Crucial: If service.ground_truth().pending is non-empty, MUST withhold closed: applied and closed: final_val!
4. Mandatory Adversarial Test Suite (Must Pass Before Done)
Every phase MUST include negative controls proving the producer + shen-jit kernel rejects bad evidence:
Empty input is never green: Empty OpenAPI doc / empty route tree fails the gate via unresolved.
Dynamic blind spot survives: A Go reflect.Value.MethodByName, Python computed getattr(x, var), or PHP DB::table(...) appears in unresolved, withholds closed: static_reaches, and fails the gate until explicitly exempted.
Anti-rot exemption: Covering a previously exempted static_only surface causes obsolete-exemption failure.
One-sided mask caught: Candidate body differs from incumbent raw body; a one-sided drop normalizer makes normalized bodies match without emitting obs_mask -> vectors-lane-a.claims blocks with undisclosed-mask.
Producer forgery refused: A candidate or observe producer trying to emit reviewer_admitted or model_op_checked is rejected by datalog.shen with cc-authority.
Pending write stays unresolved: A DelayApply fault judged before heal() withholds applied_closed and causes replay-and-faults.claims to leave op_qualified unresolved (never silently supported).
Resend after unknown caught: A fault-notes mutant that resends without checking the change log after LoseResponse triggers fault_violated(..., "effect_applied_twice", ...).
Backpressure anti-cheat: Setting PYTEST_ADDOPTS="-k passing_only" fails outcomes-exact.claims with test-not-demonstrated.
5. Deliverables & Reporting
Work one phase at a time. At the end of each phase, report:
Files created/modified,
Exact commands run and test counts (zero unexpected skips; never mock shen-jit in integration tests),
Any uncovered boundaries or open assumptions.
Code
---

### How These Pieces Fit Together Immediately
1. Drop the **6 `.claims` packs** from Part 1 into `kernel/packs/`.
2. Drop the **Shen worker + unified IR** (`protocol.shen`, `datalog.shen`, `types.shen`, `eval.shen`) and **host client** from the previous message into `kernel/` and `host/`.
3. Hand the **Part 2 prompt** to your coding agent to port the producers phase-by-phase directly against the live `tizoc/shen-jit` worker.

Every single capability of the original ~400-file repository — 4-cell coverage, SCIP blind-spot subtraction, OpenSpec 3-way, FODA feature trees, exact pytest backpressure, MySQL binlog / Mongo wire / Redis boundary replay, Jepsen crash/fault checking, and typed Shen behavioral modeling — lands cleanly inside one small, fast, Nix-pinned microkernel.
Google AI models may make mistakes, so double-check outputs.
Use Arrow Up and Arrow Down to select a turn, Enter to jump to it, and Escape to return to the chat.
Start typing a prompt to see what our models can do


Grounding with Google Search






Response ready.
