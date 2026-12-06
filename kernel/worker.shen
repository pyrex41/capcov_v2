\\ CapCov v2 (capcov-evidence/v2) Unified Shen/JIT Epistemic Kernel.
\\ LF-delimited UTF-8 JSON. Input is decoded as data and never evaluated.

\\ ============================================================================
\\ 1. Frame Transport, Fuel Metering & Basic Helpers
\\ ============================================================================

(define cc.drain-line
  10 -> done
  -1 -> done
  _ -> (cc.drain-line (read-byte (stinput))))

(define cc.read-frame
  B -> (cc.read-byte B (read-byte (stinput))))

(define cc.read-byte
  B -1 -> eof where (= (buffer.builder-length B) 0)
  B -1 -> (simple-error "truncated worker frame")
  B 10 -> [ok (json.decode (buffer.finish B) (cc.json-limits))]
  B _ -> (do (cc.drain-line (read-byte (stinput)))
             (simple-error "worker frame exceeds limit"))
       where (>= (buffer.builder-length B) (value *cc-frame-limit*))
  B N -> (cc.read-frame (buffer.append-byte! B N)))

(define cc.spend
  Cost -> (let Left (- (value *cc-fuel*) Cost)
            (if (< Left 0)
                (simple-error "worker inference budget exhausted")
                (set *cc-fuel* Left))))

(define cc.step
  -> (cc.spend 1))

(define cc.run-budgeted
  Budget Run -> (do (set *cc-fuel* (json.integer Budget))
                    (cc.step)
                    (thaw Run)))

(define cc.serve
  -> (let Frame (trap-error (cc.read-frame (buffer.builder (value *cc-frame-limit*)))
                            (/. E [frame-error (error-to-string E)]))
       (cc.serve-frame Frame)))

(define cc.serve-frame
  eof -> done
  Frame -> (let Text (trap-error (json.stringify (cc.reply Frame) (cc.json-limits)) (/. E (cc.error-reply E)))
             (do (pr Text (stoutput))
                 (pr (n->string 10) (stoutput))
                 (cc.serve))))

(define cc.reply
  [frame-error Message] -> ["error" Message]
  [ok Request] -> (cc.dispatch Request)
  _ -> (simple-error "invalid worker frame"))

(define cc.error-reply
  E -> (trap-error (json.stringify ["error" (error-to-string E)] [])
                   (/. Ignored "[c#34;errorc#34;,c#34;cannot encode worker replyc#34;]")))

(define cc.main
  -> (do (set *cc-fuel* 0)
         (set *cc-frame-limit* 1048576)
         (cc.serve)))

\\ Frame limit: 1 MiB by default, raised per process by a ["limits" Bytes] request, never above 64 MiB.
(define cc.json-limits
  -> [[byte-limit (value *cc-frame-limit*)]])

(define cc.set-frame-limit
  Bytes -> (let N (trap-error (json.integer Bytes) (/. E -1))
             (if (and (>= N 1048576) (<= N 67108864))
                 (do (set *cc-frame-limit* N) ["ok" N])
                 (simple-error "invalid worker limits"))))

\\ ============================================================================
\\ 2. Dictionaries, JSON Objects, Lists & String Validators
\\ ============================================================================

(define cc.lookup
  Index Key -> (let Entry (shen-jit.dict-find Index Key)
                 (if (empty? Entry) [] (tail Entry))))

(define cc.dict-get
  Dict Key -> (let Entry (shen-jit.dict-find Dict Key)
                (if (empty? Entry) null (tail Entry))))

(define cc.dict-has?
  Dict Key -> (not (empty? (shen-jit.dict-find Dict Key))))

(define cc.push
  Index Key Value -> (shen.dict-> Index Key [Value | (cc.lookup Index Key)]))

(define cc.index
  Rows Key -> (cc.index-into Rows Key (shen.dict 8)))

(define cc.index-into
  [] _ Index -> Index
  [Row | Rest] Key Index -> (do (cc.step)
                                (cc.push Index (Key Row) Row)
                                (cc.index-into Rest Key Index)))

(define cc.list?
  [] -> true
  [number | _] -> false
  [object | _] -> false
  [_ | Rest] -> (cc.list? Rest)
  _ -> false)

(define cc.int?
  X -> (trap-error (let _ (json.integer X) true) (/. E false)))

(define cc.int-val
  X -> (json.integer X))

(define cc.bool?
  true -> true
  false -> true
  _ -> false)

(define cc.member-pair?
  [K _] -> (string? K)
  _ -> false)

(define cc.obj?
  [object | Members] -> (cc.every-list? (function cc.member-pair?) Members)
  _ -> false)

(define cc.obj-get-members
  [] _ Default -> Default
  [[K V] | _] K _ -> V
  [_ | Rest] Key Default -> (cc.obj-get-members Rest Key Default))

(define cc.obj-get
  [object | Members] Key Default -> (cc.obj-get-members Members Key Default)
  _ _ Default -> Default)

(define cc.some
  _ [] -> false
  F [X | Xs] -> (or (F X) (cc.some F Xs)))

(define cc.filter
  _ [] -> []
  F [X | Xs] -> (do (cc.step) (if (F X) [X | (cc.filter F Xs)] (cc.filter F Xs))))

(define cc.every-list?
  _ [] -> true
  Pred [X | Xs] -> (do (cc.step) (and (Pred X) (cc.every-list? Pred Xs)))
  _ _ -> false)

(define cc.require-list
  Pred Xs Msg -> (if (cc.every-list? Pred Xs) true (simple-error Msg)))

(define cc.multiple?
  [_ _ | _] -> true
  _ -> false)

(define cc.unique
  Xs -> (cc.unique-into Xs (shen.dict 8) []))

(define cc.unique-into
  [] _ Rev -> (reverse Rev)
  [X | Xs] Seen Rev ->
    (do (cc.step)
        (if (empty? (cc.lookup Seen X))
            (do (cc.push Seen X true) (cc.unique-into Xs Seen [X | Rev]))
            (cc.unique-into Xs Seen Rev))))

(define cc.duplicate
  Xs -> (let Index (cc.index Xs (/. X X))
          (cc.filter (/. X (cc.multiple? (cc.lookup Index X))) (cc.unique Xs))))

(define cc.take-n
  _ [] -> []
  0 _ -> []
  N [X | Xs] -> [X | (cc.take-n (- N 1) Xs)])

(define cc.bound8
  Xs -> (cc.take-n 8 Xs))

(define cc.join-sep
  [] _ -> ""
  [S] _ -> S
  Parts Sep ->
    (let Out (buffer.builder 64)
         _ (cc.join-sep-buf Out Parts Sep)
      (buffer.string (buffer.finish Out))))

(define cc.join-sep-buf
  Out [S] _ -> (buffer.append! Out (buffer.from-string S))
  Out [S | Rest] Sep -> (do (buffer.append! Out (buffer.from-string S))
                            (buffer.append! Out (buffer.from-string Sep))
                            (cc.join-sep-buf Out Rest Sep)))

(define cc.nonempty-str?
  X -> (and (string? X) (not (= X ""))))

(define cc.alpha-upper?
  B -> (and (>= B 65) (<= B 90)))

(define cc.alpha-lower?
  B -> (and (>= B 97) (<= B 122)))

(define cc.digit?
  B -> (and (>= B 48) (<= B 57)))

(define cc.hex?
  B -> (or (cc.digit? B) (and (>= B 65) (<= B 70)) (and (>= B 97) (<= B 102))))

(define cc.ident-start?
  B -> (or (cc.alpha-upper? B) (cc.alpha-lower? B) (= B 95)))

(define cc.ident-cont?
  B -> (or (cc.ident-start? B) (cc.digit? B)))

(define cc.no-ctl-ws?
  S -> (let B (shen-jit.string->bytes S)
            End (shen-jit.bytes-length B)
         (cc.no-ctl-ws-bytes? B 0 End)))

(define cc.no-ctl-ws-bytes?
  _ I I -> true
  B I End -> (let C (shen-jit.u8 B I)
               (if (or (<= C 32) (= C 127))
                   false
                   (cc.no-ctl-ws-bytes? B (+ I 1) End))))

(define cc.no-ctl-nl?
  S -> (let B (shen-jit.string->bytes S)
            End (shen-jit.bytes-length B)
         (cc.no-ctl-nl-bytes? B 0 End)))

(define cc.no-ctl-nl-bytes?
  _ I I -> true
  B I End -> (let C (shen-jit.u8 B I)
               (if (or (= C 0) (= C 10) (= C 13))
                   false
                   (cc.no-ctl-nl-bytes? B (+ I 1) End))))

(define cc.token-str?
  X -> (and (cc.nonempty-str? X) (cc.no-ctl-ws? X)))

(define cc.line-str?
  X -> (and (cc.nonempty-str? X) (cc.no-ctl-nl? X)))

(define cc.kebab-kind?
  S -> (if (cc.nonempty-str? S)
           (let B (shen-jit.string->bytes S)
                End (shen-jit.bytes-length B)
                First (shen-jit.u8 B 0)
             (and (cc.alpha-lower? First) (cc.kebab-rest? B 1 End)))
           false))

(define cc.kebab-rest?
  _ I I -> true
  B I End -> (let C (shen-jit.u8 B I)
               (if (or (cc.alpha-lower? C) (cc.digit? C) (= C 45))
                   (cc.kebab-rest? B (+ I 1) End)
                   false)))

(define cc.rel-path?
  X -> (if (and (cc.nonempty-str? X) (cc.no-ctl-nl? X))
           (let B (shen-jit.string->bytes X)
                End (shen-jit.bytes-length B)
             (if (= (shen-jit.u8 B 0) 47)
                 false
                 (cc.rel-path-segs? (cc.parts B 0 End []))))
           false))

(define cc.rel-path-segs?
  [] -> true
  ["." | _] -> false
  [".." | _] -> false
  ["" | _] -> false
  [_ | Rest] -> (cc.rel-path-segs? Rest))

\\ ============================================================================
\\ 3. Polymorphic Surfaces, Canonical Shapes & Segment/CLI Tries
\\ ============================================================================

(define cc.parts
  Bytes Start End Rev ->
    (let _ (cc.step)
         Stop (bytes.find Bytes Start End 47)
         Part (shen-jit.bytes->string Bytes Start (- Stop Start))
      (if (= Stop End)
          (reverse [Part | Rev])
          (cc.parts Bytes (+ Stop 1) End [Part | Rev]))))

(define cc.http-method?
  M -> (if (cc.nonempty-str? M)
           (let B (shen-jit.string->bytes M)
                End (shen-jit.bytes-length B)
             (and (cc.alpha-upper? (shen-jit.u8 B 0))
                  (cc.http-method-rest? B 1 End)))
           false))

(define cc.http-method-rest?
  _ I I -> true
  B I End -> (let C (shen-jit.u8 B I)
               (if (or (cc.alpha-upper? C) (cc.digit? C) (= C 45))
                   (cc.http-method-rest? B (+ I 1) End)
                   false)))

(define cc.http-path?
  P -> (if (and (cc.nonempty-str? P) (cc.no-ctl-ws? P))
           (let B (shen-jit.string->bytes P)
                End (shen-jit.bytes-length B)
             (if (not (= (shen-jit.u8 B 0) 47))
                 false
                 (and (cc.http-path-bytes? B 0 End)
                      (cc.http-path-segs? (tail (cc.parts B 0 End []))))))
           false))

(define cc.http-path-bytes?
  _ I I -> true
  B I End ->
    (let C (shen-jit.u8 B I)
      (cases (or (= C 63) (= C 35) (= C 92)) false
             (and (= C 47) (< (+ I 1) End) (= (shen-jit.u8 B (+ I 1)) 47)) false
             (= C 37)
               (if (< (+ I 2) End)
                   (let H1 (shen-jit.u8 B (+ I 1))
                        H2 (shen-jit.u8 B (+ I 2))
                     (if (and (cc.hex? H1) (cc.hex? H2)
                              (not (and (= H1 48) (= H2 48)))
                              (not (and (= H1 50) (or (= H2 70) (= H2 102)))))
                         (cc.http-path-bytes? B (+ I 3) End)
                         false))
                   false)
             true (cc.http-path-bytes? B (+ I 1) End))))

(define cc.http-path-segs?
  [] -> true
  ["." | _] -> false
  [".." | _] -> false
  [_ | Rest] -> (cc.http-path-segs? Rest))

(define cc.parameter?
  (@s "{" Tail) ->
    (let B (shen-jit.string->bytes Tail)
         End (shen-jit.bytes-length B)
      (if (and (> End 1) (= (shen-jit.u8 B (- End 1)) 125))
          (and (cc.ident-start? (shen-jit.u8 B 0))
               (cc.ident-rest? B 1 (- End 1)))
          false))
  _ -> false)

(define cc.ident-rest?
  _ I End -> true where (>= I End)
  B I End -> (if (cc.ident-cont? (shen-jit.u8 B I))
                 (cc.ident-rest? B (+ I 1) End)
                 false))

(define cc.cli-param?
  (@s "<" Tail) ->
    (let B (shen-jit.string->bytes Tail)
         End (shen-jit.bytes-length B)
      (if (and (> End 1) (= (shen-jit.u8 B (- End 1)) 62))
          (and (cc.ident-start? (shen-jit.u8 B 0))
               (cc.cli-ident-rest? B 1 (- End 1)))
          false))
  _ -> false)

(define cc.cli-ident-rest?
  _ I End -> true where (>= I End)
  B I End -> (let C (shen-jit.u8 B I)
               (if (or (cc.ident-cont? C) (= C 45))
                   (cc.cli-ident-rest? B (+ I 1) End)
                   false)))

(define cc.nonbranch-surface?
  ["http" M P] -> (and (cc.http-method? M) (cc.http-path? P))
  ["cli" Subs Args] ->
    (and (cc.list? Subs) (not (empty? Subs))
         (cc.every-list? (function cc.token-str?) Subs)
         (cc.list? Args)
         (cc.every-list? (/. A (and (string? A) (cc.no-ctl-nl? A))) Args))
  ["rpc" Svc Meth] -> (and (cc.token-str? Svc) (cc.token-str? Meth))
  ["fn" Mod Sym] -> (and (cc.token-str? Mod) (cc.token-str? Sym))
  _ -> false)

(define cc.surface?
  ["branch" Parent Bid] -> (and (cc.nonbranch-surface? Parent) (cc.line-str? Bid))
  S -> (cc.nonbranch-surface? S))

(define cc.shape-text
  Out [Part] -> (buffer.string (buffer.finish (buffer.append! Out (buffer.from-string Part))))
  Out [Part | Rest] -> (do (buffer.append! Out (buffer.from-string Part))
                           (buffer.append-byte! Out 47)
                           (cc.shape-text Out Rest)))

(define cc.parse-path
  Path -> (let Bytes (shen-jit.string->bytes Path)
               End (shen-jit.bytes-length Bytes)
            (if (= (bytes.find Bytes 0 End 123) End)
                [Path []]
                (let Parts (cc.parts Bytes 0 End [])
                     Pattern (map (/. Part (if (cc.parameter? Part) param Part)) Parts)
                  (if (element? param Pattern)
                      [(cc.shape-text (buffer.builder (+ End (* 4 (length Pattern))))
                                     (map (/. Part (if (= Part param) "{param}" Part)) Pattern))
                       Pattern]
                      [Path []])))))

(define cc.path-info
  Path Cache -> (cc.cache-path Path Cache (cc.lookup Cache Path)))

(define cc.cache-path
  _ _ [Info] -> Info
  Path Cache [] -> (let Info (cc.parse-path Path)
                     (do (cc.push Cache Path Info) Info)))

(define cc.cli-pattern
  Args -> (let Pattern (map (/. A (if (cc.cli-param? A) param A)) Args)
            (if (element? param Pattern)
                [(map (/. A (if (= A param) "<param>" A)) Pattern) Pattern]
                [Args []])))

(define cc.shape
  ["http" M P] Cache -> ["http" M (head (cc.path-info P Cache))]
    where (and (cc.http-method? M) (cc.http-path? P))
  ["cli" Subs Args] _ -> ["cli" Subs (head (cc.cli-pattern Args))]
    where (cc.nonbranch-surface? ["cli" Subs Args])
  ["rpc" Svc Meth] _ -> ["rpc" Svc Meth]
    where (and (cc.token-str? Svc) (cc.token-str? Meth))
  ["fn" Mod Sym] _ -> ["fn" Mod Sym]
    where (and (cc.token-str? Mod) (cc.token-str? Sym))
  ["branch" Parent Bid] Cache -> ["branch" (cc.shape Parent Cache) Bid]
    where (and (cc.nonbranch-surface? Parent) (cc.line-str? Bid))
  _ _ -> (simple-error "invalid surface"))

(define cc.format-surface
  ["http" M P] -> (cn M (cn " " P))
  ["cli" Subs Args] -> (cn "cli:" (cc.join-sep (append Subs Args) " "))
  ["rpc" Svc Meth] -> (cn "rpc:" (cn Svc (cn "/" Meth)))
  ["fn" Mod Sym] -> (cn "fn:" (cn Mod (cn "::" Sym)))
  ["branch" Parent Bid] -> (cn "branch:" (cn (cc.format-surface Parent) (cn "#" Bid)))
  _ -> (simple-error "invalid surface"))

(define cc.trie-child
  Node Key -> (let Entry (shen-jit.dict-find Node Key)
                (if (empty? Entry)
                    (let Child (shen.dict 4)
                      (do (shen.dict-> Node Key Child) Child))
                    (tail Entry))))

(define cc.trie-insert
  Node [] Surface -> (cc.push Node leaf Surface)
  Node [Seg | Rest] Surface -> (do (cc.step) (cc.trie-insert (cc.trie-child Node Seg) Rest Surface)))

(define cc.template-index
  [] _ Index -> Index
  [["http" M P] | Rest] Cache Index ->
    (let _ (cc.step)
         Parts (head (tail (cc.path-info P Cache)))
         _ (if (empty? Parts)
               Index
               (cc.trie-insert (cc.trie-child Index ["http" M (length Parts)]) Parts ["http" M P]))
      (cc.template-index Rest Cache Index))
  [["cli" Subs Args] | Rest] Cache Index ->
    (let _ (cc.step)
         Pattern (head (tail (cc.cli-pattern Args)))
         _ (if (empty? Pattern)
               Index
               (cc.trie-insert (cc.trie-child Index ["cli" Subs (length Pattern)]) Pattern ["cli" Subs Args]))
      (cc.template-index Rest Cache Index))
  [_ | Rest] Cache Index -> (do (cc.step) (cc.template-index Rest Cache Index)))

(define cc.collect-leaf
  [] Found -> Found
  _ [A B] -> [A B]
  [Surface | Rest] Found -> (cc.collect-leaf Rest [Surface | Found]))

(define cc.trie-match
  _ _ [A B] -> [A B]
  Node [] Found -> (cc.collect-leaf (reverse (cc.lookup Node leaf)) Found)
  Node [Y | Ys] Found ->
    (let _ (cc.step)
         Literal (cc.dict-get Node Y)
         Found1 (if (= Literal null) Found (cc.trie-match Literal Ys Found))
      (if (or (cc.multiple? Found1) (= Y ""))
          Found1
          (let Wild (cc.dict-get Node param)
            (if (= Wild null) Found1 (cc.trie-match Wild Ys Found1))))))

(define cc.match-templates
  ["http" M P] Templates ->
    (let Bytes (shen-jit.string->bytes P)
         Parts (cc.parts Bytes 0 (shen-jit.bytes-length Bytes) [])
         Root (cc.dict-get Templates ["http" M (length Parts)])
      (if (= Root null) [] (cc.trie-match Root Parts [])))
  ["cli" Subs Args] Templates ->
    (let Root (cc.dict-get Templates ["cli" Subs (length Args)])
      (if (= Root null) [] (cc.trie-match Root Args [])))
  _ _ -> [])

(define cc.attribute
  Raw Exact Templates Cache ->
    (let _ (cc.step)
         Shape (cc.shape Raw Cache)
         Matches (cc.lookup Exact Shape)
      (cc.attribution Shape (if (and (empty? Matches) (> (shen.dict-count Templates) 0))
                                (cc.match-templates Raw Templates)
                                Matches))))

(define cc.attribution
  Shape [] -> Shape
  _ [Surface] -> Surface
  _ _ -> null)

(define cc.ambiguous-kind
  ["http" | _] -> "ambiguous-route-match"
  ["cli" | _] -> "ambiguous-cli-match"
  _ -> "ambiguous-surface-match")

\\ ============================================================================
\\ 4. 6-Role Admission (cc.admit) & Completeness Scope Checks
\\ ============================================================================

(define cc.scope-string?
  X -> (and (cc.nonempty-str? X) (cc.no-ctl-nl? X)))

(define cc.scope-port?
  Port -> (let N (trap-error (json.integer Port) (/. E 0))
            (and (>= N 1) (<= N 65535))))

(define cc.valid-sha-pair?
  [A B] -> (and (cc.scope-string? A) (cc.scope-string? B))
  _ -> false)

(define cc.valid-contract-scope?
  [Pred [Src Pol]] ->
    (and (element? Pred ["openapi-inventory/v2" "openspec-inventory/v2"])
         (cc.scope-string? Src) (cc.scope-string? Pol))
  _ -> false)

(define cc.valid-observe-scope?
  ["har-capture/v2" [Run Scheme Host Port]] ->
    (and (cc.scope-string? Run)
         (or (= Scheme "http") (= Scheme "https"))
         (cc.scope-string? Host)
         (cc.scope-port? Port))
  ["cli-transcript/v2" [Run BinSha]] ->
    (and (cc.scope-string? Run) (cc.scope-string? BinSha))
  ["rpc-capture/v2" [Run Auth]] ->
    (and (cc.scope-string? Run) (cc.scope-string? Auth))
  ["branch-trace/v2" [Run Pol]] ->
    (and (cc.scope-string? Run) (cc.scope-string? Pol))
  ["otlp-trace/v2" [Run Service]] ->
    (and (cc.scope-string? Run) (cc.scope-string? Service))
  _ -> false)

(define cc.blind-entry?
  [Kind Subject Detail] ->
    (and (cc.kebab-kind? Kind)
         (or (= Subject null) (cc.line-str? Subject) (cc.surface? Subject))
         (or (= Detail null) (cc.line-str? Detail)
             (and (cc.int? Detail) (> (cc.int-val Detail) 0))))
  _ -> false)

(define cc.valid-edge-kind?
  K -> (element? K ["scip" "ast" "config-recovered" "router-mount" "plugin"]))

(define cc.valid-op-kind?
  K -> (element? K ["read" "write" "delete" "ddl" "tx"]))

(define cc.valid-branch-kind?
  K -> (element? K ["branch" "guard" "exception" "error" "conditional"]))

(define cc.valid-pos-status?
  ["http" | _] S -> (and (cc.int? S) (let N (cc.int-val S) (and (>= N 200) (< N 400))))
  ["cli" | _] S -> (and (cc.int? S) (= (cc.int-val S) 0))
  ["rpc" | _] "OK" -> true
  ["rpc" | _] S -> (and (cc.int? S) (= (cc.int-val S) 0))
  ["fn" | _] "OK" -> true
  ["fn" | _] true -> true
  ["fn" | _] S -> (and (cc.int? S) (or (= (cc.int-val S) 0) (let N (cc.int-val S) (and (>= N 200) (< N 400)))))
  _ _ -> false)

(define cc.valid-neg-status?
  ["http" | _] S -> (and (cc.int? S) (let N (cc.int-val S) (and (>= N 400) (< N 500))))
  ["cli" | _] S -> (and (cc.int? S) (let N (cc.int-val S) (and (>= N 1) (<= N 255))))
  ["rpc" | _] S -> (element? S ["INVALID_ARGUMENT" "NOT_FOUND" "ALREADY_EXISTS"
                                "PERMISSION_DENIED" "UNAUTHENTICATED" "FAILED_PRECONDITION"])
  ["fn" | _] S -> (or (and (cc.int? S) (let N (cc.int-val S) (and (>= N 1) (<= N 255))))
                      (element? S ["ERROR" "INVALID_ARGUMENT" "NOT_FOUND" "PERMISSION_DENIED"]))
  _ _ -> false)

(define cc.valid-fault-event?
  Ev -> (and (cc.obj? Ev)
             (cc.int? (cc.obj-get Ev "seq" null))
             (cc.line-str? (cc.obj-get Ev "op" ""))
             (element? (cc.obj-get Ev "kind" "") ["invoke" "ok" "fail" "info"])
             (string? (cc.obj-get Ev "idempotency_key" null))
             (string? (cc.obj-get Ev "effect_id" null))
             (string? (cc.obj-get Ev "store" null))))

(define cc.valid-store-effects?
  [] -> true
  [[K V] | Rest] -> (and (string? K) (cc.int? V) (>= (cc.int-val V) 0) (cc.valid-store-effects? Rest))
  _ -> false)

(define cc.valid-store-entry?
  [StoreName StoreObj] ->
    (and (cc.nonempty-str? StoreName)
         (cc.obj? StoreObj)
         (let Effects (cc.obj-get StoreObj "effects" null)
              Records (cc.obj-get StoreObj "records" null)
           (and (cc.obj? Effects)
                (cc.valid-store-effects? (tail Effects))
                (cc.obj? Records))))
  _ -> false)

(define cc.valid-store-snapshot?
  Snap -> (and (cc.obj? Snap)
               (let Stores (cc.obj-get Snap "stores" null)
                 (and (cc.obj? Stores)
                      (cc.every-list? (function cc.valid-store-entry?) (tail Stores))))))

(define cc.authorized-row
  "static" ["static_surface" [Surf H F L]] ->
    (and (cc.nonbranch-surface? Surf) (cc.line-str? H) (cc.rel-path? F)
         (cc.int? L) (> (cc.int-val L) 0))
  "static" ["static_branch" [Parent Bid Kind F L]] ->
    (and (cc.nonbranch-surface? Parent) (cc.line-str? Bid) (cc.valid-branch-kind? Kind)
         (cc.rel-path? F) (cc.int? L) (> (cc.int-val L) 0))
  "static" ["handler_symbol" [Surf Sym F L]] ->
    (and (cc.nonbranch-surface? Surf) (cc.line-str? Sym) (cc.rel-path? F)
         (cc.int? L) (> (cc.int-val L) 0))
  "static" ["call_edge" [Caller Callee Kind F L]] ->
    (and (cc.line-str? Caller) (cc.line-str? Callee) (cc.valid-edge-kind? Kind)
         (cc.rel-path? F) (cc.int? L) (> (cc.int-val L) 0))
  "static" ["store_op" [Owner Entity Op F L]] ->
    (and (cc.line-str? Owner) (cc.line-str? Entity) (cc.valid-op-kind? Op)
         (cc.rel-path? F) (cc.int? L) (> (cc.int-val L) 0))
  "static" ["unresolved_call" [Caller Kind F L]] ->
    (and (cc.line-str? Caller) (cc.line-str? Kind) (cc.rel-path? F)
         (cc.int? L) (> (cc.int-val L) 0))

  "contract" ["declared_surface" [Surf Doc Ptr]] ->
    (and (cc.nonbranch-surface? Surf) (cc.rel-path? Doc) (cc.line-str? Ptr))
  "contract" ["declared_scenario" [CapId SurfOrNull Doc L]] ->
    (and (cc.line-str? CapId)
         (or (= SurfOrNull null) (cc.nonbranch-surface? SurfOrNull))
         (cc.rel-path? Doc) (cc.int? L) (> (cc.int-val L) 0))

  "observe" ["runtime_surface" [Surf Status]] ->
    (and (cc.nonbranch-surface? Surf) (cc.valid-pos-status? Surf Status))
  "observe" ["runtime_negative_surface" [Surf Status]] ->
    (and (cc.nonbranch-surface? Surf) (cc.valid-neg-status? Surf Status))
  "observe" ["runtime_branch" [Parent Bid Tid]] ->
    (and (cc.nonbranch-surface? Parent) (cc.line-str? Bid) (cc.line-str? Tid))

  "outcomes" ["command_exit" [Code]] ->
    (cc.int? Code)
  "outcomes" ["test_observation" [CaseId StatusList]] ->
    (and (cc.line-str? CaseId) (cc.list? StatusList)
         (cc.every-list? (function cc.line-str?) StatusList))

  "replay" ["replay_step" [Journey Idx Surf Tag Checks]] ->
    (and (cc.line-str? Journey) (cc.int? Idx) (>= (cc.int-val Idx) 0)
         (cc.nonbranch-surface? Surf)
         (element? Tag ["pass" "fail" "unresolved"])
         (cc.obj? Checks))
  "replay" ["vector_case" [Vid Surf Tag Checks]] ->
    (and (cc.line-str? Vid) (cc.nonbranch-surface? Surf)
         (element? Tag ["pass" "fail" "unresolved"])
         (cc.obj? Checks))

  "faults" ["fault_history" [Sid Evs]] ->
    (and (cc.line-str? Sid) (cc.list? Evs)
         (cc.every-list? (function cc.valid-fault-event?) Evs))
  "faults" ["fault_final_state" [Sid Snap]] ->
    (and (cc.line-str? Sid) (cc.valid-store-snapshot? Snap))

  _ _ -> false)

(define cc.expected-witnesses
  "static" [StaticScope null] -> [["static_surface" StaticScope "static-inventory/v2"]]
  "static" [StaticScope ScipScope] ->
    [["static_surface" StaticScope "static-inventory/v2"]
     ["call_edge" ScipScope "scip-graph/v2"]]
  "contract" ExpectedList ->
    (map (/. Entry ["declared_surface" (head (tail Entry)) (head Entry)]) ExpectedList)
  "observe" ObserveScopes ->
    (map (/. Entry [(if (= (head Entry) "branch-trace/v2") "runtime_branch" "runtime_surface")
                    (head (tail Entry))
                    (head Entry)])
         ObserveScopes)
  "outcomes" Scope -> [["test_observation" Scope "junit-outcomes/v2"]]
  "replay" Scope -> [["replay_step" Scope "behavioral-replay/v2"]]
  "faults" Scope -> [["fault_history" Scope "fault-schedules/v2"]]
  _ _ -> [])

(define cc.verify-witnesses
  [] _ -> true
  [W | Rest] Allowed ->
    (if (element? W Allowed)
        (cc.verify-witnesses Rest Allowed)
        (simple-error "unauthorized completeness witness or scope"))
  _ _ -> (simple-error "unauthorized completeness witness or scope"))

(define cc.all-present?
  [] _ -> true
  [W | Rest] Present -> (and (element? W Present) (cc.all-present? Rest Present)))

(define cc.check-witnesses
  Allowed Witnesses ->
    (do (if (cc.list? Witnesses) true (simple-error "unauthorized completeness witness or scope"))
        (if (= (length Witnesses) (length (cc.unique Witnesses)))
            true
            (simple-error "unauthorized completeness witness or scope"))
        (cc.verify-witnesses Witnesses Allowed)))

(define cc.count-command-exit
  [] N -> N
  [["command_exit" _] | Rest] N -> (cc.count-command-exit Rest (+ N 1))
  [_ | Rest] N -> (cc.count-command-exit Rest N))

(define cc.admit-role
  Role Scope null Allowed -> [[] [] [] false]
  Role Scope [Role Rows Witnesses Blind] Allowed ->
    (do (cc.step)
        (if (cc.list? Rows) true (simple-error "unauthorized evidence rows"))
        (cc.require-list (/. Row (cc.authorized-row Role Row)) Rows "unauthorized evidence rows")
        (if (cc.list? Blind) true (simple-error "invalid unresolved evidence"))
        (cc.require-list (function cc.blind-entry?) Blind "invalid unresolved evidence")
        (cc.check-witnesses Allowed Witnesses)
        (let _ (if (= Role "outcomes")
                   (let Cnt (cc.count-command-exit Rows 0)
                     (if (or (> Cnt 1) (and (not (empty? Witnesses)) (not (= Cnt 1))))
                         (simple-error "unauthorized evidence rows")
                         true))
                   true)
          [Rows Witnesses Blind (and (not (empty? Allowed))
                                     (empty? Blind)
                                     (cc.all-present? Allowed Witnesses))]))
  _ _ _ _ -> (simple-error "unauthorized producer role"))

\\ ============================================================================
\\ 5. FODA Feature Scoping
\\ ============================================================================

(define cc.valid-feat-assign?
  [Name Val] -> (and (cc.line-str? Name) (cc.bool? Val))
  _ -> false)

(define cc.valid-surf-feat?
  [Surf Feats] -> (and (cc.surface? Surf) (cc.list? Feats)
                        (cc.every-list? (function cc.line-str?) Feats))
  _ -> false)

(define cc.build-foda
  null _ -> [null (shen.dict 4) (shen.dict 4)]
  [Profile Assigns SurfFeats] Cache ->
    (do (if (cc.line-str? Profile) true (simple-error "invalid foda profile"))
        (if (and (cc.list? Assigns) (cc.every-list? (function cc.valid-feat-assign?) Assigns))
            true (simple-error "invalid foda feature assignments"))
        (if (and (cc.list? SurfFeats) (cc.every-list? (function cc.valid-surf-feat?) SurfFeats))
            true (simple-error "invalid foda surface features"))
        (let FMap (shen.dict 8)
             _ (map (/. Pair (shen.dict-> FMap (head Pair) (head (tail Pair)))) Assigns)
             SMap (shen.dict 8)
             _ (map (/. Pair (let Sh (cc.shape (head Pair) Cache)
                               (shen.dict-> SMap Sh (append (cc.lookup SMap Sh) (head (tail Pair))))))
                    SurfFeats)
          [Profile FMap SMap]))
  _ _ -> (simple-error "invalid features specification"))

(define cc.surface-active?
  Shape [_ FMap SMap] ->
    (let Feats (cc.lookup SMap Shape)
      (if (empty? Feats)
          true
          (cc.some (/. F (= (cc.dict-get FMap F) true)) Feats))))

(define cc.foda-scoped-out
  ShapeList Foda ->
    (cc.unique (cc.filter (/. S (not (cc.surface-active? S Foda))) ShapeList)))

\\ ============================================================================
\\ 6. Truth, Authority Checks, Exemptions & 3-Valued Obsolescence
\\ ============================================================================

(defprolog cc.coverage
  true true "both" <--;
  true false "static_only" <--;
  false true "runtime_only" <--;
  false false "neither" <--;
  unknown _ "unresolved" <--;
  _ unknown "unresolved" <--;)

(define cc.cell
  S R -> (let Start (inferences)
              Cell (prolog? (cc.coverage (receive S) (receive R) C) (return C))
              _ (cc.spend (- (inferences) Start))
           Cell))

(define cc.truth
  [_ | _] _ -> true
  [] true -> false
  [] false -> unknown)

(define cc.status
  true -> "present"
  false -> "absent"
  unknown -> "unknown")

(define cc.compatible-statuses?
  [] [] -> true
  [Expected | Rest] [Actual | Others] ->
    (and (or (= Actual "unknown") (= Expected Actual))
         (cc.compatible-statuses? Rest Others))
  _ _ -> false)

(define cc.cell-statuses
  "both" -> ["present" "present"]
  "static_only" -> ["present" "absent"]
  "runtime_only" -> ["absent" "present"]
  "neither" -> ["absent" "absent"]
  _ -> [])

(define cc.status-obsolete?
  Expected [] Closed ->
    (let Inferred (map (/. Complete (cc.status (cc.truth [] Complete))) Closed)
      (or (= Expected (map (/. Ignored "present") Closed))
          (= Expected (map (/. Ignored "absent") Closed))
          (not (element? "unknown" Inferred))
          (not (cc.compatible-statuses? Expected Inferred))))
  Expected Matches Closed ->
    (or (= Expected (map (/. Ignored "present") Closed))
        (not (cc.some (/. Actual (cc.compatible-statuses? Expected Actual)) Matches))))

(define cc.two-way-exemption?
  [Surf Cell Reason] ->
    (and (cc.surface? Surf)
         (element? Cell ["static_only" "runtime_only" "neither"])
         (cc.line-str? Reason))
  _ -> false)

(define cc.parity-exemption?
  [Surf [D S R] Reason] ->
    (and (cc.surface? Surf)
         (element? D ["present" "absent"])
         (element? S ["present" "absent"])
         (element? R ["present" "absent"])
         (cc.line-str? Reason))
  _ -> false)

(define cc.exemptions-index
  Rows Cache -> (cc.index (reverse Rows) (/. E [(cc.shape (head E) Cache) (head (tail E))])))

(define cc.exemption-reason
  [[_ _ Reason] | _] -> Reason
  [] -> null)

(define cc.exemption
  Shape Key Index -> (cc.exemption-reason (cc.lookup Index [Shape Key])))

\\ ============================================================================
\\ 7. Stratified Fuel-Metered Graph BFS & [graph] Invariants
\\ ============================================================================

(define cc.parse-graph-target
  (@s "store:" Rest) -> ["store" Rest]
  (@s "sym:" Rest) -> ["sym" Rest]
  Name -> ["any" Name])

(define cc.valid-graph-rule?
  [Surf Target] -> (and (cc.surface? Surf) (cc.line-str? Target))
  _ -> false)

(define cc.graph-index
  StaticRows Foda Cache ->
    (let Handlers (shen.dict 16)
         CallOut (shen.dict 16)
         StoreOps (shen.dict 16)
         UnresCalls (shen.dict 16)
         SymFiles (shen.dict 16)
         FileSyms (shen.dict 16)
         _ (cc.populate-graph StaticRows Handlers CallOut StoreOps UnresCalls SymFiles FileSyms Foda Cache)
      [Handlers CallOut StoreOps UnresCalls SymFiles FileSyms]))

(define cc.populate-graph
  [] _ _ _ _ _ _ _ _ -> true
  [["handler_symbol" [Surf Sym File Line]] | Rest] Handlers CallOut StoreOps UnresCalls SymFiles FileSyms Foda Cache ->
    (let _ (cc.step)
         Sh (cc.shape Surf Cache)
         _ (cc.push SymFiles Sym File)
         _ (if (cc.surface-active? Sh Foda)
               (do (cc.push FileSyms File Sh)
                   (cc.push Handlers Sh [Sym File (cc.int-val Line)]))
               true)
      (cc.populate-graph Rest Handlers CallOut StoreOps UnresCalls SymFiles FileSyms Foda Cache))
  [["call_edge" [Caller Callee Kind File Line]] | Rest] Handlers CallOut StoreOps UnresCalls SymFiles FileSyms Foda Cache ->
    (let _ (cc.step)
         _ (cc.push CallOut Caller [Callee Kind File (cc.int-val Line)])
         _ (cc.push SymFiles Caller File)
         _ (cc.push SymFiles Callee File)
      (cc.populate-graph Rest Handlers CallOut StoreOps UnresCalls SymFiles FileSyms Foda Cache))
  [["store_op" [Owner Entity Op File Line]] | Rest] Handlers CallOut StoreOps UnresCalls SymFiles FileSyms Foda Cache ->
    (let _ (cc.step)
         _ (cc.push StoreOps Owner [Entity Op File (cc.int-val Line)])
         _ (cc.push SymFiles Owner File)
      (cc.populate-graph Rest Handlers CallOut StoreOps UnresCalls SymFiles FileSyms Foda Cache))
  [["unresolved_call" [Caller Kind File Line]] | Rest] Handlers CallOut StoreOps UnresCalls SymFiles FileSyms Foda Cache ->
    (let _ (cc.step)
         _ (cc.push UnresCalls Caller [Kind File (cc.int-val Line)])
         _ (cc.push SymFiles Caller File)
      (cc.populate-graph Rest Handlers CallOut StoreOps UnresCalls SymFiles FileSyms Foda Cache))
  [["static_surface" [Surf H File Line]] | Rest] Handlers CallOut StoreOps UnresCalls SymFiles FileSyms Foda Cache ->
    (let _ (cc.step)
         Sh (cc.shape Surf Cache)
         _ (if (cc.surface-active? Sh Foda) (cc.push FileSyms File Sh) true)
      (cc.populate-graph Rest Handlers CallOut StoreOps UnresCalls SymFiles FileSyms Foda Cache))
  [["static_branch" [Parent Bid Kind File Line]] | Rest] Handlers CallOut StoreOps UnresCalls SymFiles FileSyms Foda Cache ->
    (let _ (cc.step)
         Sh (cc.shape Parent Cache)
         _ (if (cc.surface-active? Sh Foda) (cc.push FileSyms File Sh) true)
      (cc.populate-graph Rest Handlers CallOut StoreOps UnresCalls SymFiles FileSyms Foda Cache))
  [_ | Rest] Handlers CallOut StoreOps UnresCalls SymFiles FileSyms Foda Cache ->
    (cc.populate-graph Rest Handlers CallOut StoreOps UnresCalls SymFiles FileSyms Foda Cache))

(define cc.bfs-surface
  Shape GraphIdx ->
    (let Handlers (nth 1 GraphIdx)
         CallOut (nth 2 GraphIdx)
         StoreOps (nth 3 GraphIdx)
         UnresCalls (nth 4 GraphIdx)
         StartRows (reverse (cc.lookup Handlers Shape))
         Visited (shen.dict 8)
         Q (cc.init-bfs-queue Shape StartRows Visited [])
         Reachable (cc.run-bfs Q CallOut Visited [])
         Stores (cc.collect-stores Reachable StoreOps (shen.dict 8) [])
         Unres (cc.collect-unres Reachable UnresCalls [])
      [StartRows Reachable Stores Unres]))

(define cc.init-bfs-queue
  _ [] _ Acc -> (reverse Acc)
  Shape [[Sym File Line] | Rest] Visited Acc ->
    (do (cc.step)
        (if (cc.dict-has? Visited Sym)
            (cc.init-bfs-queue Shape Rest Visited Acc)
            (do (shen.dict-> Visited Sym true)
                (cc.init-bfs-queue Shape Rest Visited
                                   [[Sym [(cc.edge-step "handler_symbol" (cc.format-surface Shape) Sym File Line)]] | Acc])))))

(define cc.edge-step
  Rel A B File Line -> [object ["rel" Rel] ["from" A] ["to" B] ["file" File] ["line" Line]])

(define cc.run-bfs
  [] _ _ Reachable -> (reverse Reachable)
  [[Sym Chain] | Rest] CallOut Visited Reachable ->
    (let _ (cc.step)
         Edges (reverse (cc.lookup CallOut Sym))
         NextQ (cc.expand-edges Sym Chain Edges Rest Visited)
      (cc.run-bfs NextQ CallOut Visited [[Sym Chain] | Reachable])))

(define cc.expand-edges
  _ _ [] Q _ -> Q
  Caller Chain [[Callee Kind File Line] | Rest] Q Visited ->
    (do (cc.step)
        (if (cc.dict-has? Visited Callee)
            (cc.expand-edges Caller Chain Rest Q Visited)
            (do (shen.dict-> Visited Callee true)
                (cc.expand-edges Caller Chain Rest
                                 (append Q [[Callee (append Chain [(cc.edge-step (cn "call_edge:" Kind) Caller Callee File Line)])]])
                                 Visited)))))

(define cc.collect-stores
  [] _ _ Acc -> (reverse Acc)
  [[Sym Chain] | Rest] StoreOps Seen Acc ->
    (let Ops (reverse (cc.lookup StoreOps Sym))
         NewAcc (cc.add-store-ops Sym Chain Ops Seen Acc)
      (cc.collect-stores Rest StoreOps Seen NewAcc)))

(define cc.add-store-ops
  _ _ [] _ Acc -> Acc
  Sym Chain [[Entity Op File Line] | Rest] Seen Acc ->
    (do (cc.step)
        (if (cc.dict-has? Seen [Entity Op])
            (cc.add-store-ops Sym Chain Rest Seen Acc)
            (do (shen.dict-> Seen [Entity Op] true)
                (cc.add-store-ops Sym Chain Rest Seen
                                  [[Entity Op File Line (append Chain [(cc.edge-step (cn "store_op:" Op) Sym Entity File Line)])] | Acc])))))

(define cc.collect-unres
  [] _ Acc -> (reverse Acc)
  [[Sym _] | Rest] UnresCalls Acc ->
    (let Calls (reverse (cc.lookup UnresCalls Sym))
         Items (map (/. C [Sym | C]) Calls)
      (cc.collect-unres Rest UnresCalls (append Acc Items))))

(define cc.compute-all-bfs
  Shapes GraphIdx ScipComplete ->
    (let BfsDict (shen.dict 16)
         SymAffects (shen.dict 16)
         FileAffects (nth 6 GraphIdx)
         SymFiles (nth 5 GraphIdx)
         _ (cc.fill-bfs Shapes GraphIdx ScipComplete BfsDict SymAffects FileAffects SymFiles)
      [BfsDict SymAffects FileAffects]))

(define cc.fill-bfs
  [] _ _ _ _ _ _ -> true
  [Shape | Rest] GraphIdx ScipComplete BfsDict SymAffects FileAffects SymFiles ->
    (let Res (cc.bfs-surface Shape GraphIdx)
         StartRows (nth 1 Res)
         Reachable (nth 2 Res)
         Stores (nth 3 Res)
         Unres (nth 4 Res)
         Closed (and ScipComplete (not (empty? StartRows)) (empty? Unres))
         _ (shen.dict-> BfsDict Shape [StartRows Reachable Stores Unres Closed])
         _ (cc.record-affects Shape Reachable Stores SymAffects FileAffects SymFiles)
      (cc.fill-bfs Rest GraphIdx ScipComplete BfsDict SymAffects FileAffects SymFiles)))

(define cc.record-affects
  Shape [] Stores SymAffects _ _ ->
    (map (/. S (cc.push SymAffects (cn "store:" (head S)) Shape)) Stores)
  Shape [[Sym _] | Rest] Stores SymAffects FileAffects SymFiles ->
    (do (cc.step)
        (cc.push SymAffects Sym Shape)
        (map (/. F (cc.push FileAffects F Shape)) (cc.lookup SymFiles Sym))
        (cc.record-affects Shape Rest Stores SymAffects FileAffects SymFiles)))

(define cc.find-reach-target
  ["store" Entity] _ Stores -> (cc.find-store-match Entity Stores)
  ["sym" Sym] Reachable _ -> (cc.find-sym-match Sym Reachable)
  ["any" Name] Reachable Stores ->
    (let SymHit (cc.find-sym-match Name Reachable)
      (if (empty? SymHit) (cc.find-store-match Name Stores) SymHit)))

(define cc.find-sym-match
  _ [] -> []
  Sym [[Sym Chain] | _] -> Chain
  Target [_ | Rest] -> (cc.find-sym-match Target Rest))

(define cc.find-store-match
  _ [] -> []
  Entity [[Entity _ _ _ Chain] | _] -> Chain
  Entity [_ | Rest] -> (cc.find-store-match Entity Rest))

(define cc.eval-graph-rules
  MustRules ForbidRules BfsDict ScipComplete Foda Cache ->
    (let MustFindings (cc.eval-must-list MustRules BfsDict Foda Cache [])
         ForbidFindings (cc.eval-forbid-list ForbidRules BfsDict ScipComplete Foda Cache [])
      (append MustFindings ForbidFindings)))

(define cc.eval-must-list
  [] _ _ _ Acc -> (reverse Acc)
  [[RawSurf Target] | Rest] BfsDict Foda Cache Acc ->
    (let _ (cc.step)
         Shape (cc.shape RawSurf Cache)
      (if (not (cc.surface-active? Shape Foda))
          (cc.eval-must-list Rest BfsDict Foda Cache Acc)
          (let Bfs (cc.dict-get BfsDict Shape)
               Reachable (if (= Bfs null) [] (nth 2 Bfs))
               Stores (if (= Bfs null) [] (nth 3 Bfs))
               Hit (cc.find-reach-target (cc.parse-graph-target Target) Reachable Stores)
               Pass (not (empty? Hit))
               FKind (if Pass null "must-reach-failed")
               Why (if Pass (cc.bound8 Hit) [])
               WhyNot (if Pass [] [(cn "must_reach target unreachable: " Target)])
               Obj [object ["rule" "must_reach"]
                           ["surface" (cc.format-surface Shape)]
                           ["surface_tuple" Shape]
                           ["target" Target]
                           ["verdict" (if Pass "pass" "fail")]
                           ["failure_kind" FKind]
                           ["why" Why]
                           ["why_not" WhyNot]]
            (cc.eval-must-list Rest BfsDict Foda Cache [[Obj Pass []] | Acc])))))

(define cc.eval-forbid-list
  [] _ _ _ _ Acc -> (reverse Acc)
  [[RawSurf Target] | Rest] BfsDict ScipComplete Foda Cache Acc ->
    (let _ (cc.step)
         Shape (cc.shape RawSurf Cache)
      (if (not (cc.surface-active? Shape Foda))
          (cc.eval-forbid-list Rest BfsDict ScipComplete Foda Cache Acc)
          (let Bfs (cc.dict-get BfsDict Shape)
               StartRows (if (= Bfs null) [] (nth 1 Bfs))
               Reachable (if (= Bfs null) [] (nth 2 Bfs))
               Stores (if (= Bfs null) [] (nth 3 Bfs))
               Unres (if (= Bfs null) [] (nth 4 Bfs))
               Closed (if (= Bfs null) false (nth 5 Bfs))
               Hit (cc.find-reach-target (cc.parse-graph-target Target) Reachable Stores)
            (cases (not (empty? Hit))
                     (let Obj [object ["rule" "forbid_reach"]
                                      ["surface" (cc.format-surface Shape)]
                                      ["surface_tuple" Shape]
                                      ["target" Target]
                                      ["verdict" "fail"]
                                      ["failure_kind" "forbid-reach-violated"]
                                      ["why" (cc.bound8 Hit)]
                                      ["why_not" [(cn "forbidden target reached: " Target)]]]
                       (cc.eval-forbid-list Rest BfsDict ScipComplete Foda Cache [[Obj false []] | Acc]))
                   (not ScipComplete)
                     (let BlindRow ["scip-missing-for-forbid-reach" Shape Target]
                          Obj [object ["rule" "forbid_reach"]
                                      ["surface" (cc.format-surface Shape)]
                                      ["surface_tuple" Shape]
                                      ["target" Target]
                                      ["verdict" "fail"]
                                      ["failure_kind" "scip-missing-for-forbid-reach"]
                                      ["why" []]
                                      ["why_not" ["missing complete scip-graph/v2 witness for forbid_reach"]]]
                       (cc.eval-forbid-list Rest BfsDict ScipComplete Foda Cache [[Obj false [BlindRow]] | Acc]))
                   (or (empty? StartRows) (not Closed))
                     (let BlindRow ["unresolved-forbid-reach-call" Shape Target]
                          WhyNot (if (empty? StartRows)
                                     ["missing handler_symbol for surface"]
                                     (cc.bound8 (map (/. U (cn "unresolved call in " (cn (head U) (cn " at " (cn (nth 3 U) (cn ":" (str (nth 4 U)))))))) Unres)))
                          Obj [object ["rule" "forbid_reach"]
                                      ["surface" (cc.format-surface Shape)]
                                      ["surface_tuple" Shape]
                                      ["target" Target]
                                      ["verdict" "fail"]
                                      ["failure_kind" "unresolved-forbid-reach-call"]
                                      ["why" []]
                                      ["why_not" WhyNot]]
                       (cc.eval-forbid-list Rest BfsDict ScipComplete Foda Cache [[Obj false [BlindRow]] | Acc]))
                   true
                     (let Obj [object ["rule" "forbid_reach"]
                                      ["surface" (cc.format-surface Shape)]
                                      ["surface_tuple" Shape]
                                      ["target" Target]
                                      ["verdict" "pass"]
                                      ["failure_kind" null]
                                      ["why" ["reachability_closed=true" "forbidden target absent from reachable subgraph"]]
                                      ["why_not" []]]
                       (cc.eval-forbid-list Rest BfsDict ScipComplete Foda Cache [[Obj true []] | Acc])))))))

\\ ============================================================================
\\ 8. Outcomes, Replay & Faults Evaluation
\\ ============================================================================

(define cc.valid-outcomes-req?
  null -> true
  Reqs -> (and (cc.list? Reqs)
               (cc.every-list? (/. G (and (cc.list? G) (= (length G) 2)
                                          (cc.line-str? (head G))
                                          (cc.list? (head (tail G)))
                                          (cc.every-list? (function cc.line-str?) (head (tail G)))))
                               Reqs)))

(define cc.eval-outcomes
  Rows Complete ReqOrNull ->
    (let ExitCodes (cc.filter (/. R (= (head R) "command_exit")) Rows)
         ExitCode (if (empty? ExitCodes) null (cc.int-val (head (head (tail (head ExitCodes))))))
         Obs (cc.filter (/. R (= (head R) "test_observation")) Rows)
         ObsIdx (cc.index Obs (/. R (head (head (tail R)))))
         ExitOk (= ExitCode 0)
         ReqRes (cc.eval-outcome-groups (if (= ReqOrNull null) [] ReqOrNull) ObsIdx Complete ExitOk [])
         GroupMap (shen.dict 8)
         _ (map (/. G (shen.dict-> GroupMap (head G) (head (tail G)))) ReqRes)
         AllReqPass (cc.every-list? (/. G (= (head (tail G)) "pass")) ReqRes)
         Pass (and Complete ExitOk AllReqPass)
         Why (if Pass
                 ["command_exit=0" "junit-outcomes/v2 witness present"]
                 [])
         WhyNot (cc.outcomes-why-not Complete ExitCode ReqRes)
         CasesOut (map (/. G (nth 3 G)) ReqRes)
         Report [object ["verdict" (if Pass "pass" "fail")]
                        ["complete" Complete]
                        ["command_exit" ExitCode]
                        ["groups" CasesOut]
                        ["why" (cc.bound8 Why)]
                        ["why_not" (cc.bound8 WhyNot)]]
      [Pass Complete GroupMap Report]))

(define cc.outcomes-why-not
  Complete ExitCode ReqRes ->
    (let L1 (if Complete [] ["missing or incomplete junit-outcomes/v2 witness"])
         L2 (cases (= ExitCode null) ["missing command_exit fact"]
                   (not (= ExitCode 0)) [(cn "command_exit=" (str ExitCode))]
                   true [])
         L3 (cc.filter (function string?)
                       (map (/. G (if (= (head (tail G)) "pass") null (nth 4 G))) ReqRes))
      (append L1 (append L2 L3))))

(define cc.eval-outcome-groups
  [] _ _ _ Acc -> (reverse Acc)
  [[Name CaseIds] | Rest] ObsIdx Complete ExitOk Acc ->
    (let _ (cc.step)
         Bad (cc.check-outcome-cases CaseIds ObsIdx [])
         Status (cases (not Complete) "unknown"
                       (and ExitOk (empty? Bad)) "pass"
                       true "fail")
         Reason (if (empty? Bad)
                    (if (not Complete) "incomplete junit-outcomes/v2 witness"
                        (if ExitOk null "command_exit non-zero"))
                    (head Bad))
         Obj [object ["name" Name]
                     ["verdict" Status]
                     ["failure_kind" (if (= Status "pass") null
                                         (if (not Complete) "incomplete-outcomes-witness"
                                             (if (empty? Bad) "outcome-command-failed" "failed-outcome-case")))]
                     ["missing_or_failed" (cc.bound8 Bad)]]
      (cc.eval-outcome-groups Rest ObsIdx Complete ExitOk [[Name Status Obj Reason] | Acc])))

(define cc.check-outcome-cases
  [] _ Acc -> (reverse Acc)
  [Cid | Rest] ObsIdx Acc ->
    (let _ (cc.step)
         Matches (cc.lookup ObsIdx Cid)
      (cases (empty? Matches) (cc.check-outcome-cases Rest ObsIdx [(cn "missing case: " Cid) | Acc])
             (cc.multiple? Matches) (cc.check-outcome-cases Rest ObsIdx [(cn "duplicate case: " Cid) | Acc])
             (not (= (head (tail (head (tail (head Matches))))) ["passed"]))
               (cc.check-outcome-cases Rest ObsIdx [(cn "case not passed: " Cid) | Acc])
             true (cc.check-outcome-cases Rest ObsIdx Acc))))

(define cc.valid-configured-replay?
  null -> true
  [Journeys Vectors] ->
    (and (cc.list? Journeys)
         (cc.every-list? (/. J (and (cc.list? J) (= (length J) 2)
                                    (cc.line-str? (head J))
                                    (cc.int? (head (tail J)))
                                    (> (cc.int-val (head (tail J))) 0)))
                         Journeys)
         (cc.list? Vectors)
         (cc.every-list? (function cc.line-str?) Vectors))
  _ -> false)

(define cc.eval-replay
  Rows WitnessOk ConfiguredOrNull Foda Cache ->
    (let Steps (cc.filter (/. R (= (head R) "replay_step")) Rows)
         Vectors (cc.filter (/. R (= (head R) "vector_case")) Rows)
         StepIdx (cc.index Steps (/. R (head (head (tail R)))))
         VecIdx (cc.index Vectors (/. R (head (head (tail R)))))
         JNames (cc.unique (append (if (= ConfiguredOrNull null) [] (map (function head) (head ConfiguredOrNull)))
                                   (map (/. R (head (head (tail R)))) Steps)))
         VIds (cc.unique (append (if (= ConfiguredOrNull null) [] (head (tail ConfiguredOrNull)))
                                 (map (/. R (head (head (tail R)))) Vectors)))
         ExpStepsMap (shen.dict 8)
         _ (if (= ConfiguredOrNull null) true
               (map (/. P (shen.dict-> ExpStepsMap (head P) (cc.int-val (head (tail P))))) (head ConfiguredOrNull)))
         JRes (cc.eval-journeys JNames StepIdx ExpStepsMap WitnessOk Foda Cache [])
         VRes (cc.eval-vectors VIds VecIdx WitnessOk Foda Cache [])
         JMap (shen.dict 8)
         _ (map (/. J (shen.dict-> JMap (head J) (head (tail J)))) JRes)
         VMap (shen.dict 8)
         _ (map (/. V (shen.dict-> VMap (head V) (head (tail V)))) VRes)
         UnresJ (cc.collect-replay-unres-j Steps [])
         UnresV (cc.collect-replay-unres-v Vectors [])
         BlindOut (append UnresJ UnresV)
         Complete (and WitnessOk (empty? BlindOut))
         AllPass (and Complete
                      (cc.every-list? (/. J (= (head (tail J)) "pass")) JRes)
                      (cc.every-list? (/. V (= (head (tail V)) "pass")) VRes))
         Verdict (if AllPass "pass" "fail")
         Report [object ["verdict" Verdict]
                        ["complete" Complete]
                        ["journeys" (map (/. J (nth 3 J)) JRes)]
                        ["vectors" (map (/. V (nth 3 V)) VRes)]
                        ["why" (if AllPass ["behavioral-replay/v2 witness present" "all replay journeys and vectors passed"] [])]
                        ["why_not" (cc.replay-why-not Complete WitnessOk JRes VRes)]]
      [AllPass Complete JMap VMap StepIdx VecIdx BlindOut Report]))

(define cc.collect-replay-unres-j
  [] Acc -> (reverse Acc)
  [["replay_step" [J Idx _ "unresolved" _]] | Rest] Acc ->
    (cc.collect-replay-unres-j Rest [["unresolved-replay-step" J (cc.int-val Idx)] | Acc])
  [_ | Rest] Acc -> (cc.collect-replay-unres-j Rest Acc))

(define cc.collect-replay-unres-v
  [] Acc -> (reverse Acc)
  [["vector_case" [Vid _ "unresolved" _]] | Rest] Acc ->
    (cc.collect-replay-unres-v Rest [["unresolved-vector-case" Vid null] | Acc])
  [_ | Rest] Acc -> (cc.collect-replay-unres-v Rest Acc))

(define cc.replay-why-not
  Complete WitnessOk JRes VRes ->
    (let L1 (if WitnessOk [] ["missing or incomplete behavioral-replay/v2 witness"])
         L2 (cc.filter (function string?)
                       (map (/. J (if (= (head (tail J)) "pass") null (cn "journey " (cn (head J) (cn ": " (head (tail J))))))) JRes))
         L3 (cc.filter (function string?)
                       (map (/. V (if (= (head (tail V)) "pass") null (cn "vector " (cn (head V) (cn ": " (head (tail V))))))) VRes))
      (append L1 (append L2 L3))))

(define cc.eval-journeys
  [] _ _ _ _ _ Acc -> (reverse Acc)
  [Name | Rest] StepIdx ExpStepsMap WitnessOk Foda Cache Acc ->
    (let _ (cc.step)
         Rows (reverse (cc.lookup StepIdx Name))
         ExpCnt (cc.dict-get ExpStepsMap Name)
         AllSurfInactive (and (not (empty? Rows))
                              (cc.every-list? (/. R (not (cc.surface-active? (cc.shape (nth 3 (head (tail R))) Cache) Foda))) Rows))
      (if AllSurfInactive
          (cc.eval-journeys Rest StepIdx ExpStepsMap WitnessOk Foda Cache Acc)
          (let HasUnres (cc.some (/. R (= (nth 4 (head (tail R))) "unresolved")) Rows)
               HasFail (cc.some (/. R (= (nth 4 (head (tail R))) "fail")) Rows)
               StepsOk (cc.journey-steps-complete? Rows ExpCnt)
               Status (cases HasUnres "unresolved"
                             (not WitnessOk) "unknown"
                             (or HasFail (not StepsOk)) "fail"
                             true "pass")
               FKind (cases (= Status "pass") null
                            (= Status "unresolved") "unresolved-replay-step"
                            (not WitnessOk) "incomplete-replay-witness"
                            (not StepsOk) "missing-replay-step"
                            true "replay-step-failed")
               StepObjs (map (/. R (let Args (head (tail R))
                                         Sh (cc.shape (nth 3 Args) Cache)
                                      [object ["step" (cc.int-val (nth 2 Args))]
                                              ["surface" (cc.format-surface Sh)]
                                              ["surface_tuple" Sh]
                                              ["outcome_tag" (nth 4 Args)]
                                              ["checks" (nth 5 Args)]]))
                             Rows)
               Obj [object ["journey" Name]
                           ["verdict" Status]
                           ["failure_kind" FKind]
                           ["steps" StepObjs]
                           ["why" (if (= Status "pass") ["all steps passed"] [])]
                           ["why_not" (if (= Status "pass") [] [(if (= FKind null) "failed" FKind)])]]
            (cc.eval-journeys Rest StepIdx ExpStepsMap WitnessOk Foda Cache [[Name Status Obj] | Acc])))))

(define cc.journey-steps-complete?
  Rows null -> (not (empty? Rows))
  Rows ExpCnt ->
    (let Indices (map (/. R (cc.int-val (nth 2 (head (tail R))))) Rows)
      (and (= (length Indices) ExpCnt)
           (= (length (cc.unique Indices)) ExpCnt)
           (cc.all-indices-present? 0 ExpCnt Indices))))

(define cc.all-indices-present?
  I End _ -> true where (>= I End)
  I End Indices -> (and (element? I Indices) (cc.all-indices-present? (+ I 1) End Indices)))

(define cc.eval-vectors
  [] _ _ _ _ Acc -> (reverse Acc)
  [Vid | Rest] VecIdx WitnessOk Foda Cache Acc ->
    (let _ (cc.step)
         Rows (reverse (cc.lookup VecIdx Vid))
      (if (and (not (empty? Rows))
               (cc.every-list? (/. R (not (cc.surface-active? (cc.shape (nth 2 (head (tail R))) Cache) Foda))) Rows))
          (cc.eval-vectors Rest VecIdx WitnessOk Foda Cache Acc)
          (let HasUnres (cc.some (/. R (= (nth 3 (head (tail R))) "unresolved")) Rows)
               HasFail (cc.some (/. R (= (nth 3 (head (tail R))) "fail")) Rows)
               Missing (empty? Rows)
               Dup (cc.multiple? Rows)
               Status (cases HasUnres "unresolved"
                             (not WitnessOk) "unknown"
                             (or Missing Dup HasFail) "fail"
                             true "pass")
               FKind (cases (= Status "pass") null
                            (= Status "unresolved") "unresolved-vector-case"
                            (not WitnessOk) "incomplete-replay-witness"
                            Missing "missing-vector-case"
                            Dup "duplicate-vector-case"
                            true "vector-case-failed")
               Row (if (empty? Rows) null (head Rows))
               Sh (if (= Row null) null (cc.shape (nth 2 (head (tail Row))) Cache))
               Obj [object ["vector" Vid]
                           ["surface" (if (= Sh null) null (cc.format-surface Sh))]
                           ["surface_tuple" Sh]
                           ["verdict" Status]
                           ["failure_kind" FKind]
                           ["checks" (if (= Row null) null (nth 4 (head (tail Row))))]
                           ["why" (if (= Status "pass") ["vector check passed"] [])]
                           ["why_not" (if (= Status "pass") [] [(if (= FKind null) "failed" FKind)])]]
            (cc.eval-vectors Rest VecIdx WitnessOk Foda Cache [[Vid Status Obj] | Acc])))))

\\ --- Faults Consistency Invariants ---

(define cc.valid-fault-policy?
  null -> true
  [Sids] -> (and (cc.list? Sids) (cc.every-list? (function cc.line-str?) Sids))
  _ -> false)

(define cc.events-match?
  Ev1 Ev2 ->
    (let Eid1 (cc.obj-get Ev1 "effect_id" "")
         Eid2 (cc.obj-get Ev2 "effect_id" "")
         Ikey1 (cc.obj-get Ev1 "idempotency_key" "")
         Ikey2 (cc.obj-get Ev2 "idempotency_key" "")
         Op1 (cc.obj-get Ev1 "op" "")
         Op2 (cc.obj-get Ev2 "op" "")
      (cond ((and (not (= Eid1 "")) (not (= Eid2 ""))) (= Eid1 Eid2))
            ((and (not (= Ikey1 "")) (not (= Ikey2 ""))) (= Ikey1 Ikey2))
            (true (and (not (= Op1 "")) (= Op1 Op2))))))

(define cc.has-later-settlement?
  _ [] -> false
  TargetEv [Ev | Rest] ->
    (let K (cc.obj-get Ev "kind" "")
      (if (and (cc.events-match? TargetEv Ev) (or (= K "ok") (= K "fail")))
          true
          (cc.has-later-settlement? TargetEv Rest))))

(define cc.find-unsettled-op
  [] -> null
  [Ev | Rest] ->
    (let _ (cc.step)
         K (cc.obj-get Ev "kind" "")
      (if (or (= K "info") (= K "invoke"))
          (if (cc.has-later-settlement? Ev Rest)
              (cc.find-unsettled-op Rest)
              (cc.obj-get Ev "op" "unknown-op"))
          (cc.find-unsettled-op Rest))))

(define cc.check-effect-twice
  [] -> null
  [[StoreName StoreObj] | Rest] ->
    (let Effects (tail (cc.obj-get StoreObj "effects" [object]))
         Hit (cc.find-effect-gt1 Effects)
      (if (= Hit null)
          (cc.check-effect-twice Rest)
          [StoreName Hit]))
  [_ | Rest] -> (cc.check-effect-twice Rest))

(define cc.find-effect-gt1
  [] -> null
  [[Eid Cnt] | Rest] -> (if (> (cc.int-val Cnt) 1) Eid (cc.find-effect-gt1 Rest))
  [_ | Rest] -> (cc.find-effect-gt1 Rest))

(define cc.store-effect-count
  Stores "" Eid -> (cc.sum-effect-across-stores Stores Eid 0)
  Stores StoreName Eid ->
    (let SObj (cc.obj-get-members Stores StoreName null)
      (if (= SObj null)
          0
          (let Effects (cc.obj-get SObj "effects" [object])
            (cc.int-val (cc.obj-get Effects Eid 0))))))

(define cc.sum-effect-across-stores
  [] _ Acc -> Acc
  [[_ SObj] | Rest] Eid Acc ->
    (let Effects (cc.obj-get SObj "effects" [object])
         Cnt (cc.int-val (cc.obj-get Effects Eid 0))
      (cc.sum-effect-across-stores Rest Eid (+ Acc Cnt))))

(define cc.check-ack-lost
  [] _ -> null
  [Ev | Rest] Stores ->
    (let _ (cc.step)
         K (cc.obj-get Ev "kind" "")
         Eid (cc.obj-get Ev "effect_id" "")
         Store (cc.obj-get Ev "store" "")
      (if (and (= K "ok") (not (= Eid "")))
          (if (= (cc.store-effect-count Stores Store Eid) 0)
              [Store Eid]
              (cc.check-ack-lost Rest Stores))
          (cc.check-ack-lost Rest Stores))))

(define cc.effect-diverges?
  [] _ _ _ -> false
  [[_ StoreObj] | Rest] Eid Present Missing ->
    (let _ (cc.step)
         Effects (cc.obj-get StoreObj "effects" [object])
         Applied (> (cc.int-val (cc.obj-get Effects Eid 0)) 0)
         AnyPresent (or Present Applied)
         AnyMissing (or Missing (not Applied))
      (or (and AnyPresent AnyMissing)
          (cc.effect-diverges? Rest Eid AnyPresent AnyMissing))))

(define cc.failed-effect-diverges?
  [] _ _ -> false
  [Ev | Rest] Stores Settled ->
    (let _ (cc.step)
         Kind (cc.obj-get Ev "kind" "")
         Eid (cc.obj-get Ev "effect_id" "")
         Key [(cc.obj-get Ev "op" "") (cc.obj-get Ev "idempotency_key" "") Eid]
      (if (and (not (= Eid "")) (or (= Kind "ok") (= Kind "fail"))
               (not (cc.dict-has? Settled Key)))
          (do (shen.dict-> Settled Key true)
              (or (and (= Kind "fail") (cc.effect-diverges? Stores Eid false false))
                  (cc.failed-effect-diverges? Rest Stores Settled)))
          (cc.failed-effect-diverges? Rest Stores Settled))))

(define cc.check-partial-commit
  Evs Stores ->
    (and (>= (length Stores) 2)
         (cc.failed-effect-diverges? (reverse Evs) Stores (shen.dict 8))))

(define cc.eval-faults
  Rows WitnessOk PolicyOrNull ->
    (let HistRows (cc.filter (/. R (= (head R) "fault_history")) Rows)
         SnapRows (cc.filter (/. R (= (head R) "fault_final_state")) Rows)
         HistIdx (cc.index HistRows (/. R (head (head (tail R)))))
         SnapIdx (cc.index SnapRows (/. R (head (head (tail R)))))
         Sids (cc.unique (append (if (= PolicyOrNull null) [] (head PolicyOrNull))
                                 (append (map (/. R (head (head (tail R)))) HistRows)
                                         (map (/. R (head (head (tail R)))) SnapRows))))
         SchedRes (cc.eval-fault-schedules Sids HistIdx SnapIdx WitnessOk [])
         FMap (shen.dict 8)
         _ (map (/. S (shen.dict-> FMap (head S) (head (tail S)))) SchedRes)
         UnresList (cc.collect-fault-unres SchedRes [])
         Complete (and WitnessOk (empty? UnresList))
         AllPass (and Complete (cc.every-list? (/. S (= (head (tail S)) "pass")) SchedRes))
         Report [object ["verdict" (if AllPass "pass" "fail")]
                        ["complete" Complete]
                        ["schedules" (map (/. S (nth 4 S)) SchedRes)]
                        ["why" (if AllPass ["fault-schedules/v2 witness present" "all fault schedules satisfied consistency invariants"] [])]
                        ["why_not" (cc.faults-why-not WitnessOk SchedRes)]]
      [AllPass Complete FMap UnresList Report]))

(define cc.collect-fault-unres
  [] Acc -> (reverse Acc)
  [[Sid "unresolved" Op _] | Rest] Acc ->
    (cc.collect-fault-unres Rest [["pending-operation-unresolved" Sid Op] | Acc])
  [_ | Rest] Acc -> (cc.collect-fault-unres Rest Acc))

(define cc.faults-why-not
  WitnessOk SchedRes ->
    (append (if WitnessOk [] ["missing or incomplete fault-schedules/v2 witness"])
            (cc.filter (function string?)
                       (map (/. S (if (= (head (tail S)) "pass") null
                                      (cn "schedule " (cn (head S) (cn ": " (head (tail S)))))))
                            SchedRes))))

(define cc.eval-fault-schedules
  [] _ _ _ Acc -> (reverse Acc)
  [Sid | Rest] HistIdx SnapIdx WitnessOk Acc ->
    (let _ (cc.step)
         Hs (cc.lookup HistIdx Sid)
         Ss (cc.lookup SnapIdx Sid)
      (cases (or (empty? Hs) (empty? Ss) (cc.multiple? Hs) (cc.multiple? Ss))
               (let Obj [object ["schedule_id" Sid]
                                ["verdict" (if WitnessOk "fail" "unknown")]
                                ["failure_kind" "incomplete-fault-schedule"]
                                ["why" []]
                                ["why_not" ["missing or duplicate fault_history/fault_final_state"]]]
                 (cc.eval-fault-schedules Rest HistIdx SnapIdx WitnessOk [[Sid "fail" null Obj] | Acc]))
             true
               (let Evs (head (tail (head (tail (head Hs)))))
                    Snap (head (tail (head (tail (head Ss)))))
                    Stores (tail (cc.obj-get Snap "stores" [object]))
                    Twice (cc.check-effect-twice Stores)
                    Lost (cc.check-ack-lost Evs Stores)
                    Partial (cc.check-partial-commit Evs Stores)
                    Pending (cc.find-unsettled-op Evs)
                    Kind (cases (not (= Twice null)) "effect_applied_twice"
                                (not (= Lost null)) "acknowledged_effect_lost"
                                Partial "silent_partial_commit"
                                (not (= Pending null)) "pending_operation_unresolved"
                                (not WitnessOk) "incomplete-faults-witness"
                                true null)
                    Verdict (cases (= Kind null) "pass"
                                   (= Kind "pending_operation_unresolved") "unresolved"
                                   (= Kind "incomplete-faults-witness") "unknown"
                                   true "fail")
                    Obj [object ["schedule_id" Sid]
                                ["verdict" Verdict]
                                ["failure_kind" Kind]
                                ["event_seq" Evs]
                                ["final_state" Snap]
                                ["why" (if (= Verdict "pass") ["no duplicate, lost, partial, or unsettled effects"] [])]
                                ["why_not" (if (= Verdict "pass") [] [Kind])]]
                 (cc.eval-fault-schedules Rest HistIdx SnapIdx WitnessOk [[Sid Verdict Pending Obj] | Acc])))))

\\ ============================================================================
\\ 9. Differential Porting & 3-Valued Overrides
\\ ============================================================================

(define cc.norm-exp-surface
  [object | Members] Cache ->
    (let Obj [object | Members]
         Surf (cc.obj-get Obj "surface" null)
         D (cc.obj-get Obj "declared" "absent")
         S (cc.obj-get Obj "discovered" "absent")
         E (cc.obj-get Obj "exercised" "absent")
      [(cc.shape Surf Cache) D S E])
  [Surf D S E] Cache -> [(cc.shape Surf Cache) D S E]
  _ _ -> (simple-error "invalid expectation surface entry"))

(define cc.norm-exp-step
  [object | Members] Cache ->
    (let Obj [object | Members]
         Idx (cc.int-val (cc.obj-get Obj "step" -1))
         Surf (cc.shape (cc.obj-get Obj "surface" null) Cache)
         Tag (cc.obj-get Obj "outcome_tag" "")
         Checks (cc.obj-get Obj "checks" [object])
      [Idx Surf Tag Checks])
  [Idx Surf Tag Checks] Cache -> [(cc.int-val Idx) (cc.shape Surf Cache) Tag Checks]
  _ _ -> (simple-error "invalid expectation journey step"))

(define cc.norm-exp-journeys
  [object | Members] Cache ->
    (map (/. Pair [(head Pair) (map (/. S (cc.norm-exp-step S Cache)) (head (tail Pair)))]) Members)
  Pairs Cache ->
    (map (/. Pair [(head Pair) (map (/. S (cc.norm-exp-step S Cache)) (head (tail Pair)))]) Pairs)
    where (cc.list? Pairs)
  _ _ -> (simple-error "invalid expectations journeys"))

(define cc.norm-exp-vectors
  [object | Members] Cache ->
    (map (/. Pair (let Obj (head (tail Pair))
                    [(head Pair)
                     (cc.shape (cc.obj-get Obj "surface" null) Cache)
                     (cc.obj-get Obj "outcome_tag" "")
                     (cc.obj-get Obj "checks" [object])]))
         Members)
  Items Cache ->
    (map (/. Item [(head Item) (cc.shape (nth 2 Item) Cache) (nth 3 Item) (nth 4 Item)]) Items)
    where (cc.list? Items)
  _ _ -> (simple-error "invalid expectations vectors"))

(define cc.norm-exp-branch
  ["branch" Parent Bid] Cache -> [(cc.shape Parent Cache) Bid]
  [Parent Bid] Cache -> [(cc.shape Parent Cache) Bid]
  _ _ -> (simple-error "invalid expectation branch"))

(define cc.norm-exp-store-op
  [Surf Entity Op] Cache -> [(cc.shape Surf Cache) Entity Op]
  _ _ -> (simple-error "invalid expectation store_op"))

(define cc.norm-override-key
  "surface" K Cache -> (cc.shape K Cache)
  "journey" K _ -> K
  "vector" K _ -> K
  "branch" ["branch" Parent Bid] Cache -> [(cc.shape Parent Cache) Bid]
  "branch" [Parent Bid] Cache -> [(cc.shape Parent Cache) Bid]
  "store_op" [Surf Entity Op] Cache -> [(cc.shape Surf Cache) Entity Op]
  _ _ _ -> (simple-error "invalid override kind or key"))

(define cc.valid-override?
  [Kind Key Inc Exp Reason] ->
    (and (element? Kind ["surface" "journey" "vector" "branch" "store_op"])
         (cc.line-str? Reason))
  _ -> false)

(define cc.norm-overrides
  Overrides Cache ->
    (do (cc.require-list (function cc.valid-override?) Overrides "invalid expectations override")
        (map (/. O [(head O) (cc.norm-override-key (head O) (nth 2 O) Cache)
                    (nth 3 O) (nth 4 O) (nth 5 O) O])
             Overrides)))

(define cc.diff-check-obsolete
  O IncVal CandVal IsUnknown ->
    (let IncSpec (nth 3 O)
         ExpSpec (nth 4 O)
         Raw (nth 6 O)
      (cases (not (= IncSpec IncVal)) [true Raw "incumbent_mismatch"]
             (= IncSpec ExpSpec) [true Raw "redundant_no_change"]
             (= CandVal IncVal) [true Raw "override_redundant"]
             (and IsUnknown (cc.list? ExpSpec) (cc.list? CandVal))
               (if (cc.compatible-statuses? ExpSpec CandVal)
                   [false Raw null]
                   [true Raw "override_mismatch"])
             IsUnknown [false Raw null]
             (not (= CandVal ExpSpec)) [true Raw "override_mismatch"]
             true [false Raw null])))

(define cc.checks-compatible?
  ExpChecks CandChecks ->
    (let ExpStatus (cc.obj-get ExpChecks "status" null)
         CandStatus (cc.obj-get CandChecks "status" null)
         ExpExit (cc.obj-get ExpChecks "exit_status" null)
         CandExit (cc.obj-get CandChecks "exit_status" null)
         ExpItems (cc.obj-get ExpChecks "items" [])
         CandItems (cc.obj-get CandChecks "items" [])
      (and (or (= ExpStatus null)
               (and (cc.int? ExpStatus) (cc.int? CandStatus) (= (cc.int-val ExpStatus) (cc.int-val CandStatus))))
           (or (= ExpExit null)
               (and (cc.int? ExpExit) (cc.int? CandExit) (= (cc.int-val ExpExit) (cc.int-val CandExit))))
           (cc.items-match? ExpItems CandItems))))

(define cc.items-match?
  [] _ -> true
  [EItem | Rest] CandItems ->
    (and (cc.some (/. CItem (and (= (cc.obj-get EItem "field" null) (cc.obj-get CItem "field" null))
                                 (= (cc.obj-get EItem "pointer" null) (cc.obj-get CItem "pointer" null))
                                 (= (cc.obj-get EItem "lookup" null) (cc.obj-get CItem "lookup" null))
                                 (= (cc.obj-get EItem "phase" null) (cc.obj-get CItem "phase" null))
                                 (= (cc.obj-get EItem "expected" null) (cc.obj-get CItem "expected" null))
                                 (= (cc.obj-get CItem "match" false) true)))
                  CandItems)
         (cc.items-match? Rest CandItems)))

(define cc.eval-differential
  null _ _ _ _ _ _ _ _ _ _ -> [true [] [] null]
  [ESurf EJourney EVec EBranch EStore] Overrides CandStatusMap ThreeWay
    ClosedFlags StepIdx VecIdx BranchStatusMap BfsDict Foda Cache ->
    (let _ (if (and (cc.list? ESurf) (cc.list? EBranch) (cc.list? EStore))
               true (simple-error "invalid expectations specification"))
         ExpSurfs (map (/. X (cc.norm-exp-surface X Cache)) ESurf)
         ExpJourneys (cc.norm-exp-journeys EJourney Cache)
         ExpVectors (cc.norm-exp-vectors EVec Cache)
         ExpBranches (map (/. X (cc.norm-exp-branch X Cache)) EBranch)
         ExpStores (map (/. X (cc.norm-exp-store-op X Cache)) EStore)
         NormOvs (cc.norm-overrides Overrides Cache)
         OvIdx (cc.index NormOvs (/. O [(head O) (head (tail O))]))
         SurfRes (cc.diff-surfaces ExpSurfs CandStatusMap ThreeWay ClosedFlags OvIdx Foda [])
         JourRes (cc.diff-journeys ExpJourneys StepIdx OvIdx Foda Cache [])
         VecRes (cc.diff-vectors ExpVectors VecIdx OvIdx Foda Cache [])
         BrRes (cc.diff-branches ExpBranches BranchStatusMap OvIdx Foda [])
         StRes (cc.diff-stores ExpStores BfsDict OvIdx Foda [])
         ExtraObsolete (cc.orphan-overrides NormOvs ExpSurfs ExpJourneys ExpVectors ExpBranches ExpStores Foda)
         AllObs (cc.unique (append (nth 2 SurfRes)
                                    (append (nth 2 JourRes)
                                            (append (nth 2 VecRes)
                                                    (append (nth 2 BrRes)
                                                            (append (nth 2 StRes) ExtraObsolete))))))
         AllPass (and (empty? AllObs)
                      (cc.every-list? (/. X (nth 2 X)) (nth 1 SurfRes))
                      (cc.every-list? (/. X (nth 2 X)) (nth 1 JourRes))
                      (cc.every-list? (/. X (nth 2 X)) (nth 1 VecRes))
                      (cc.every-list? (/. X (nth 2 X)) (nth 1 BrRes))
                      (cc.every-list? (/. X (nth 2 X)) (nth 1 StRes)))
         Report [object ["verdict" (if AllPass "pass" "fail")]
                        ["surfaces" (map (function head) (nth 1 SurfRes))]
                        ["journeys" (map (function head) (nth 1 JourRes))]
                        ["vectors" (map (function head) (nth 1 VecRes))]
                        ["branches" (map (function head) (nth 1 BrRes))]
                        ["store_ops" (map (function head) (nth 1 StRes))]]
      [AllPass AllObs [] Report])
  _ _ _ _ _ _ _ _ _ _ _ -> (simple-error "invalid expectations specification"))

(define cc.diff-surfaces
  [] _ _ _ _ _ Acc ->
    (let Rev (reverse Acc)
      [Rev (cc.filter (function cc.list?) (map (function cc.nth3) Rev))])
  [[Shape D S E] | Rest] CandStatusMap ThreeWay ClosedFlags OvIdx Foda Acc ->
    (let _ (cc.step)
      (if (not (cc.surface-active? Shape Foda))
          (cc.diff-surfaces Rest CandStatusMap ThreeWay ClosedFlags OvIdx Foda Acc)
          (let IncVal (if ThreeWay [D S E] [S E])
               CandRaw (cc.dict-get CandStatusMap Shape)
               DefaultCand (if ThreeWay
                               [(cc.status (cc.truth [] (nth 1 ClosedFlags)))
                                (cc.status (cc.truth [] (nth 2 ClosedFlags)))
                                (cc.status (cc.truth [] (nth 3 ClosedFlags)))]
                               [(cc.status (cc.truth [] (nth 2 ClosedFlags)))
                                (cc.status (cc.truth [] (nth 3 ClosedFlags)))])
               CandVal (if (= CandRaw null) DefaultCand CandRaw)
               IsUnknown (element? "unknown" CandVal)
               Ovs (cc.lookup OvIdx ["surface" Shape])
               Res (cc.apply-diff-override Ovs IncVal CandVal IsUnknown "differential-surface-regression")
               Pass (head Res)
               Obs (head (tail Res))
               FKind (nth 3 Res)
               Obj [object ["surface" (cc.format-surface Shape)]
                           ["surface_tuple" Shape]
                           ["incumbent" IncVal]
                           ["candidate" CandVal]
                           ["verdict" (if Pass "pass" "fail")]
                           ["failure_kind" FKind]]
            (cc.diff-surfaces Rest CandStatusMap ThreeWay ClosedFlags OvIdx Foda [[Obj Pass Obs] | Acc])))))

(define cc.nth3
  X -> (nth 3 X))

(define cc.apply-diff-override
  [] IncVal CandVal IsUnknown DefaultFKind ->
    (if (= CandVal IncVal)
        [true null null]
        [false null (if IsUnknown "incomplete-differential-evidence" DefaultFKind)])
  [O1 O2 | _] _ _ _ _ ->
    [false (nth 6 O2) "duplicate_override"]
  [O] IncVal CandVal IsUnknown _ ->
    (let ObsCheck (cc.diff-check-obsolete O IncVal CandVal IsUnknown)
      (if (head ObsCheck)
          [false (head (tail ObsCheck)) (nth 3 ObsCheck)]
          (if IsUnknown
              [false null "incomplete-differential-evidence"]
              [true null null]))))

(define cc.diff-journeys
  [] _ _ _ _ Acc ->
    (let Rev (reverse Acc)
      [Rev (cc.filter (function cc.list?) (map (function cc.nth3) Rev))])
  [[JName ExpSteps] | Rest] StepIdx OvIdx Foda Cache Acc ->
    (let _ (cc.step)
         CandRows (reverse (cc.lookup StepIdx JName))
         AnyActive (cc.some (/. S (cc.surface-active? (nth 2 S) Foda)) ExpSteps)
      (if (not AnyActive)
          (cc.diff-journeys Rest StepIdx OvIdx Foda Cache Acc)
          (let CandByStep (cc.index CandRows (/. R (cc.int-val (nth 2 (head (tail R))))))
               Matched (cc.match-exp-journey ExpSteps CandByStep Cache)
               CandVal (if Matched "pass" (if (cc.some (/. R (= (nth 4 (head (tail R))) "unresolved")) CandRows) "unknown" "fail"))
               Ovs (cc.lookup OvIdx ["journey" JName])
               Res (cc.apply-diff-override Ovs "pass" CandVal (= CandVal "unknown") "differential-journey-regression")
               Pass (head Res)
               Obs (head (tail Res))
               FKind (nth 3 Res)
               Obj [object ["journey" JName]
                           ["incumbent" "pass"]
                           ["candidate" CandVal]
                           ["verdict" (if Pass "pass" "fail")]
                           ["failure_kind" FKind]]
            (cc.diff-journeys Rest StepIdx OvIdx Foda Cache [[Obj Pass Obs] | Acc])))))

(define cc.match-exp-journey
  [] _ _ -> true
  [[Idx Surf Tag Checks] | Rest] CandByStep Cache ->
    (let Rows (cc.lookup CandByStep Idx)
      (if (empty? Rows)
          false
          (let Args (head (tail (head Rows)))
               CandSurf (cc.shape (nth 3 Args) Cache)
               CandTag (nth 4 Args)
               CandChecks (nth 5 Args)
            (and (= CandSurf Surf)
                 (= CandTag Tag)
                 (cc.checks-compatible? Checks CandChecks)
                 (cc.match-exp-journey Rest CandByStep Cache))))))

(define cc.diff-vectors
  [] _ _ _ _ Acc ->
    (let Rev (reverse Acc)
      [Rev (cc.filter (function cc.list?) (map (function cc.nth3) Rev))])
  [[Vid Surf Tag Checks] | Rest] VecIdx OvIdx Foda Cache Acc ->
    (let _ (cc.step)
      (if (not (cc.surface-active? Surf Foda))
          (cc.diff-vectors Rest VecIdx OvIdx Foda Cache Acc)
          (let Rows (cc.lookup VecIdx Vid)
               CandVal (if (empty? Rows)
                           "absent"
                           (let Args (head (tail (head Rows)))
                             (cases (= (nth 3 Args) "unresolved") "unknown"
                                    (and (= (cc.shape (nth 2 Args) Cache) Surf)
                                         (= (nth 3 Args) Tag)
                                         (cc.checks-compatible? Checks (nth 4 Args))) "pass"
                                    true "fail")))
               Ovs (cc.lookup OvIdx ["vector" Vid])
               Res (cc.apply-diff-override Ovs "pass" CandVal (= CandVal "unknown") "differential-vector-regression")
               Pass (head Res)
               Obs (head (tail Res))
               FKind (nth 3 Res)
               Obj [object ["vector" Vid]
                           ["surface" (cc.format-surface Surf)]
                           ["surface_tuple" Surf]
                           ["incumbent" "pass"]
                           ["candidate" CandVal]
                           ["verdict" (if Pass "pass" "fail")]
                           ["failure_kind" FKind]]
            (cc.diff-vectors Rest VecIdx OvIdx Foda Cache [[Obj Pass Obs] | Acc])))))

(define cc.diff-branches
  [] _ _ _ Acc ->
    (let Rev (reverse Acc)
      [Rev (cc.filter (function cc.list?) (map (function cc.nth3) Rev))])
  [[Parent Bid] | Rest] BranchStatusMap OvIdx Foda Acc ->
    (let _ (cc.step)
      (if (not (cc.surface-active? Parent Foda))
          (cc.diff-branches Rest BranchStatusMap OvIdx Foda Acc)
          (let St (cc.dict-get BranchStatusMap [Parent Bid])
               CandVal (if (= St null) "absent" St)
               Ovs (cc.lookup OvIdx ["branch" [Parent Bid]])
               Res (cc.apply-diff-override Ovs "present" CandVal (= CandVal "unknown") "differential-branch-regression")
               Pass (head Res)
               Obs (head (tail Res))
               FKind (nth 3 Res)
               Obj [object ["branch" (cc.format-surface ["branch" Parent Bid])]
                           ["surface_tuple" ["branch" Parent Bid]]
                           ["incumbent" "present"]
                           ["candidate" CandVal]
                           ["verdict" (if Pass "pass" "fail")]
                           ["failure_kind" FKind]]
            (cc.diff-branches Rest BranchStatusMap OvIdx Foda [[Obj Pass Obs] | Acc])))))

(define cc.diff-stores
  [] _ _ _ Acc ->
    (let Rev (reverse Acc)
      [Rev (cc.filter (function cc.list?) (map (function cc.nth3) Rev))])
  [[Surf Entity Op] | Rest] BfsDict OvIdx Foda Acc ->
    (let _ (cc.step)
      (if (not (cc.surface-active? Surf Foda))
          (cc.diff-stores Rest BfsDict OvIdx Foda Acc)
          (let Bfs (cc.dict-get BfsDict Surf)
               Stores (if (= Bfs null) [] (nth 3 Bfs))
               Unres (if (= Bfs null) [] (nth 4 Bfs))
               Closed (if (= Bfs null) false (nth 5 Bfs))
               Hit (cc.some (/. S (and (= (head S) Entity) (= (head (tail S)) Op))) Stores)
               CandVal (cases Hit "present"
                              (or (= Bfs null) (not (empty? Unres)) (not Closed)) "unknown"
                              true "absent")
               Ovs (cc.lookup OvIdx ["store_op" [Surf Entity Op]])
               Res (cc.apply-diff-override Ovs "present" CandVal (= CandVal "unknown") "differential-store-regression")
               Pass (head Res)
               Obs (head (tail Res))
               FKind (nth 3 Res)
               Obj [object ["surface" (cc.format-surface Surf)]
                           ["surface_tuple" Surf]
                           ["store" Entity]
                           ["op" Op]
                           ["incumbent" "present"]
                           ["candidate" CandVal]
                           ["verdict" (if Pass "pass" "fail")]
                           ["failure_kind" FKind]]
            (cc.diff-stores Rest BfsDict OvIdx Foda [[Obj Pass Obs] | Acc])))))

(define cc.orphan-overrides
  [] _ _ _ _ _ _ -> []
  [O | Rest] ESurf EJourney EVec EBranch EStore Foda ->
    (let Kind (head O)
         Key (head (tail O))
         Raw (nth 6 O)
         Active (cases (= Kind "surface") (and (cc.surface-active? Key Foda) (cc.some (/. X (= (head X) Key)) ESurf))
                       (= Kind "journey") (cc.some (/. X (= (head X) Key)) EJourney)
                       (= Kind "vector") (cc.some (/. X (= (head X) Key)) EVec)
                       (= Kind "branch") (and (cc.surface-active? (head Key) Foda) (element? Key EBranch))
                       (= Kind "store_op") (and (cc.surface-active? (head Key) Foda) (element? Key EStore))
                       true false)
      (if Active
          (cc.orphan-overrides Rest ESurf EJourney EVec EBranch EStore Foda)
          [Raw | (cc.orphan-overrides Rest ESurf EJourney EVec EBranch EStore Foda)])))

\\ ============================================================================
\\ 10. 3-Tier Claims & Gap Ledger
\\ ============================================================================

(define cc.valid-claim-ref?
  [Kind Id] -> (and (element? Kind ["journey" "vector" "outcome" "fault"]) (cc.line-str? Id))
  _ -> false)

(define cc.valid-claim?
  [Cid Tier SurfOrNull Refs Waived Reason] ->
    (and (cc.line-str? Cid)
         (element? Tier ["confirmed" "inferred" "gap"])
         (or (= SurfOrNull null) (cc.surface? SurfOrNull))
         (cc.list? Refs)
         (cc.every-list? (function cc.valid-claim-ref?) Refs)
         (cc.bool? Waived)
         (or (= Reason null) (string? Reason)))
  _ -> false)

(define cc.lookup-bound-ref
  ["journey" Name] JMap _ _ _ -> (cc.dict-get JMap Name)
  ["vector" Id] _ VMap _ _ -> (cc.dict-get VMap Id)
  ["outcome" Name] _ _ OMap _ -> (cc.dict-get OMap Name)
  ["fault" Sid] _ _ _ FMap -> (cc.dict-get FMap Sid))

(define cc.eval-claims
  Claims JMap VMap OMap FMap Foda Cache ->
    (do (cc.require-list (function cc.valid-claim?) Claims "invalid claim entry")
        (let Ids (map (function head) Claims)
          (if (= (length Ids) (length (cc.unique Ids)))
              true
              (simple-error "duplicate claim id")))
        (cc.eval-claims-list Claims JMap VMap OMap FMap Foda Cache [] [])))

(define cc.eval-claims-list
  [] _ _ _ _ _ _ Findings Obsolete ->
    [Findings (reverse Obsolete)]
  [[Cid Tier SurfOrNull Refs Waived Reason] | Rest] JMap VMap OMap FMap Foda Cache Findings Obsolete ->
    (let _ (cc.step)
         Sh (if (= SurfOrNull null) null (cc.shape SurfOrNull Cache))
      (if (and (not (= Sh null)) (not (cc.surface-active? Sh Foda)))
          (cc.eval-claims-list Rest JMap VMap OMap FMap Foda Cache Findings Obsolete)
          (let RefStatuses (map (/. Ref [Ref (cc.lookup-bound-ref Ref JMap VMap OMap FMap)]) Refs)
               AllPass (and (not (empty? Refs))
                            (cc.every-list? (/. P (= (head (tail P)) "pass")) RefStatuses))
               HasReason (and (string? Reason) (not (= Reason "")))
               WaivedOk (and (= Waived true) HasReason)
               Res (cc.adjudicate-claim Tier Refs RefStatuses AllPass WaivedOk)
               Verdict (head Res)
               FKind (head (tail Res))
               IsObsolete (nth 3 Res)
               Obj [object ["claim_id" Cid]
                           ["tier" Tier]
                           ["surface" (if (= Sh null) null (cc.format-surface Sh))]
                           ["surface_tuple" Sh]
                           ["checks" Refs]
                           ["waived" Waived]
                           ["reason" Reason]
                           ["verdict" Verdict]
                           ["failure_kind" FKind]
                           ["why" (if (= Verdict "pass")
                                      (if (= Tier "confirmed")
                                          (cc.bound8 (map (/. R (cn (head (head R)) (cn ":" (head (tail (head R)))))) RefStatuses))
                                          ["explicitly waived with reason"])
                                      [])]
                           ["why_not" (if (= Verdict "pass") [] [FKind])]]
               NewObs (if IsObsolete [[Cid Tier Reason] | Obsolete] Obsolete)
            (cc.eval-claims-list Rest JMap VMap OMap FMap Foda Cache (append Findings [Obj]) NewObs)))))

(define cc.adjudicate-claim
  "confirmed" [] _ _ _ -> ["fail" "uncorroborated-confirmed-claim" false]
  "confirmed" _ RefStatuses true _ -> ["pass" null false]
  "confirmed" _ _ false _ -> ["fail" "failed-claim-check" false]
  "inferred" _ _ _ true -> ["pass" null false]
  "inferred" _ _ _ false -> ["fail" "uncorroborated-inferred-claim" false]
  "gap" Refs _ true true -> ["fail" "obsolete-gap-waiver" true]
  "gap" _ _ _ true -> ["pass" null false]
  "gap" _ _ _ false -> ["fail" "open-behavioral-gap" false])

\\ ============================================================================
\\ 11. Surface & Branch Reconciliation + Judge-v2 / Judge-role Pipeline
\\ ============================================================================

(define cc.static-collisions
  SS Cache ->
    (let ByShape (cc.index SS (/. T (cc.shape T Cache)))
         Shapes (cc.duplicate (map (/. T (cc.shape T Cache)) SS))
      (map (/. Shape
               (let Spellings (cc.unique (reverse (cc.lookup ByShape Shape)))
                 ["colliding-static-surfaces"
                  (if (cc.multiple? Spellings) Shape (head Spellings))
                  null]))
           Shapes)))

(define cc.declared-collisions
  DD -> (map (/. Sh ["colliding-declared-surfaces" Sh null]) (cc.duplicate DD)))

(define cc.attribute-observe
  Candidates Rows RC Cache ->
    (cc.attribute-obs-rows Rows RC (cc.index Candidates (/. T T))
                           (cc.template-index Candidates Cache (shen.dict 8))
                           Cache (shen.dict 8) [] []))

(define cc.attribute-obs-rows
  [] RC _ _ _ Index Ambiguous Surfaces ->
    [Index (reverse Ambiguous) (and RC (empty? Ambiguous)) (reverse Surfaces)]
  [Row | Rest] RC Exact Templates Cache Index Ambiguous Surfaces ->
    (let _ (cc.step)
         RawSurf (head Row)
         Surf (cc.attribute RawSurf Exact Templates Cache)
      (if (= Surf null)
          (cc.attribute-obs-rows Rest RC Exact Templates Cache Index
                                 [[(cc.ambiguous-kind RawSurf) RawSurf null] | Ambiguous] Surfaces)
          (do (cc.push Index Surf Row)
              (cc.attribute-obs-rows Rest RC Exact Templates Cache Index Ambiguous [Surf | Surfaces])))))

(define cc.blocked-finding?
  Finding -> (not (= (cc.obj-get Finding "failure_kind" null) null)))

(define cc.build-surface-finding
  Shape ThreeWay DSupp SSupp RSupp NegSupp DC SC RC Exemptions BfsDict Foda ->
    (do (cc.step)
        (let DS (if ThreeWay (reverse (cc.lookup DSupp Shape)) [])
             SS (reverse (cc.lookup SSupp Shape))
             RS (reverse (cc.lookup RSupp Shape))
             NS (reverse (cc.lookup NegSupp Shape))
             DT (if ThreeWay (cc.truth DS DC) true)
             ST (cc.truth SS SC)
             RT (cc.truth RS RC)
             Statuses (if ThreeWay
                          [(cc.status DT) (cc.status ST) (cc.status RT)]
                          [(cc.status ST) (cc.status RT)])
             Cell (if ThreeWay
                      (cases (= Statuses ["present" "present" "present"]) "both"
                             (element? "unknown" Statuses) "unresolved"
                             true "mismatch")
                      (cc.cell ST RT))
             ExKey (if ThreeWay Statuses Cell)
             ExReason (cc.exemption Shape ExKey Exemptions)
             Ok (if ThreeWay
                    (or (= Statuses ["present" "present" "present"])
                        (and (not (element? "unknown" Statuses)) (not (= ExReason null))))
                    (or (= Cell "both")
                        (and (not (= Cell "unresolved")) (not (= ExReason null)))))
             FKind (if Ok null
                       (if ThreeWay
                           (if (element? "unknown" Statuses) "unresolved" "parity-mismatch")
                           Cell))
             Bfs (cc.dict-get BfsDict Shape)
             ReachClosed (if (= Bfs null) false (nth 5 Bfs))
             Stores (if (= Bfs null) [] (map (/. S [(head S) (head (tail S))]) (nth 3 Bfs)))
             Why (cc.surface-why Shape DS SS RS Stores ExReason)
             WhyNot (if Ok [] (cc.surface-why-not ThreeWay Statuses Cell DC SC RC))
             Obj [object ["surface" (cc.format-surface Shape)]
                         ["surface_tuple" Shape]
                         ["cell" Cell]
                         ["statuses" Statuses]
                         ["declared" (if ThreeWay
                                         [object ["status" (nth 1 Statuses)] ["complete" DC] ["support" (cc.bound8 DS)]]
                                         null)]
                         ["discovered" [object ["status" (cc.status ST)] ["complete" SC] ["support" (cc.bound8 SS)]]]
                         ["exercised" [object ["status" (cc.status RT)] ["complete" RC] ["support" (cc.bound8 RS)]]]
                         ["negative_support" (cc.bound8 NS)]
                         ["exemption" ExReason]
                         ["static_complete" SC]
                         ["runtime_complete" RC]
                         ["declared_complete" (if ThreeWay DC null)]
                         ["reachability_closed" ReachClosed]
                         ["reachable_stores" (cc.bound8 Stores)]
                         ["failure_kind" FKind]
                         ["why" (cc.bound8 Why)]
                         ["why_not" (cc.bound8 WhyNot)]]
          [Obj [Shape Statuses]])))

(define cc.surface-why
  Shape DS SS RS Stores ExReason ->
    (let L1 (if (empty? DS) [] [(cn "declared_surface: " (cc.format-surface Shape))])
         L2 (if (empty? SS) [] [(cn "static_surface: " (cc.format-surface Shape))])
         L3 (if (empty? RS) [] [(cn "runtime_surface: " (cc.format-surface Shape))])
         L4 (map (/. S (cn "store_op: " (cn (head S) (cn ":" (head (tail S)))))) (cc.take-n 3 Stores))
         L5 (if (= ExReason null) [] [(cn "exempted: " ExReason)])
      (append L1 (append L2 (append L3 (append L4 L5))))))

(define cc.surface-why-not
  ThreeWay Statuses Cell DC SC RC ->
    (let L1 (if (and ThreeWay (not DC)) ["missing or incomplete contract witness"] [])
         L2 (if (not SC) ["missing or incomplete static-inventory/v2 witness"] [])
         L3 (if (not RC) ["missing or incomplete observe witness"] [])
         L4 (if (and (empty? L1) (empty? L2) (empty? L3))
                [(if ThreeWay (cn "parity mismatch: " (cc.join-sep Statuses "/")) (cn "coverage gap: " Cell))]
                [])
      (append L1 (append L2 (append L3 L4)))))

(define cc.reconcile-branches
  StaticBranchRows RuntimeBranchRows BranchTraceComplete Exemptions Cache ->
    (if (empty? StaticBranchRows)
        [true [] [] (shen.dict 4)]
        (let RTIdx (cc.index RuntimeBranchRows (/. B [(cc.shape (head B) Cache) (head (tail B))]))
             BMap (shen.dict 8)
             Findings (cc.build-branch-findings StaticBranchRows RTIdx BranchTraceComplete Exemptions BMap Cache [])
             AllPass (cc.every-list? (/. F (= (cc.obj-get F "failure_kind" null) null)) Findings)
          [AllPass Findings [] BMap])))

(define cc.build-branch-findings
  [] _ _ _ _ _ Acc -> (reverse Acc)
  [[Parent Bid Kind File Line] | Rest] RTIdx TraceComplete Exemptions BMap Cache Acc ->
    (let _ (cc.step)
         PSh (cc.shape Parent Cache)
         BSh ["branch" PSh Bid]
         RS (reverse (cc.lookup RTIdx [PSh Bid]))
         RT (cc.truth RS TraceComplete)
         RStatus (cc.status RT)
         _ (shen.dict-> BMap [PSh Bid] RStatus)
         ExReason (cc.exemption BSh "static_only" Exemptions)
         Ok (or (= RStatus "present") (and (= RStatus "absent") (not (= ExReason null))))
         FKind (cases Ok null
                      (= RStatus "unknown") "unresolved-branch-trace"
                      true "unexercised-static-branch")
         Obj [object ["surface" (cc.format-surface BSh)]
                     ["surface_tuple" BSh]
                     ["parent_tuple" PSh]
                     ["branch_id" Bid]
                     ["kind" Kind]
                     ["file" File]
                     ["line" (cc.int-val Line)]
                     ["status" RStatus]
                     ["exemption" ExReason]
                     ["failure_kind" FKind]
                     ["why" (if (= RStatus "present") [(cn "runtime_branch observed: " Bid)]
                                (if (= ExReason null) [] [(cn "exempted: " ExReason)]))]
                     ["why_not" (if Ok [] [(if (= RStatus "unknown") "missing branch-trace/v2 witness" "static_branch not observed at runtime")])]]
      (cc.build-branch-findings Rest RTIdx TraceComplete Exemptions BMap Cache [Obj | Acc])))

(define cc.eval-deselected-runtime
  [] _ -> []
  [Shape | Rest] Foda ->
    (if (cc.surface-active? Shape Foda)
        (cc.eval-deselected-runtime Rest Foda)
        [["deselected-feature-active" Shape null] | (cc.eval-deselected-runtime Rest Foda)]))

(define cc.make-deselected-findings
  [] -> []
  [[Kind Sh _] | Rest] ->
    [[object ["surface" (cc.format-surface Sh)]
             ["surface_tuple" Sh]
             ["cell" "runtime_only"]
             ["statuses" ["absent" "present"]]
             ["declared" null]
             ["discovered" [object ["status" "absent"] ["complete" true] ["support" []]]]
             ["exercised" [object ["status" "present"] ["complete" true] ["support" []]]]
             ["negative_support" []]
             ["exemption" null]
             ["static_complete" true]
             ["runtime_complete" true]
             ["declared_complete" null]
             ["reachability_closed" false]
             ["reachable_stores" []]
             ["failure_kind" Kind]
             ["why" []]
             ["why_not" ["runtime traffic exercised FODA-deselected surface"]]]
     | (cc.make-deselected-findings Rest)])

(define cc.valid-scopes?
  [StaticScope ScipScope ContractList ObserveScopes OutcomesScope ReplayScope FaultsScope] ->
    (and (cc.valid-sha-pair? StaticScope)
         (or (= ScipScope null)
             (and (cc.valid-sha-pair? ScipScope)
                  (= (head ScipScope) (head StaticScope))))
         (cc.list? ContractList)
         (cc.every-list? (function cc.valid-contract-scope?) ContractList)
         (= (length ContractList) (length (cc.unique (map (function head) ContractList))))
         (cc.list? ObserveScopes)
         (cc.every-list? (function cc.valid-observe-scope?) ObserveScopes)
         (or (= OutcomesScope null) (cc.valid-sha-pair? OutcomesScope))
         (or (= ReplayScope null) (cc.valid-sha-pair? ReplayScope))
         (or (= FaultsScope null) (cc.valid-sha-pair? FaultsScope)))
  _ -> false)

(define cc.check-unused-env
  null _ -> true
  [Role _ Witnesses _] Role ->
    (if (empty? Witnesses) true (simple-error "unauthorized completeness witness or scope"))
  _ _ -> (simple-error "unauthorized producer role"))

(define cc.judge-v2
  Scopes Envelopes Policy Query ->
    (do (if (cc.valid-scopes? Scopes) true (simple-error "invalid judgment scope"))
        (if (and (cc.list? Envelopes) (= (length Envelopes) 6)) true (simple-error "invalid judgment envelopes"))
        (if (and (cc.list? Policy) (= (length Policy) 10)) true (simple-error "invalid judgment policy"))
        (let StaticScope (nth 1 Scopes)
             ScipScope (nth 2 Scopes)
             ContractList (nth 3 Scopes)
             ObserveScopes (nth 4 Scopes)
             OutcomesScope (nth 5 Scopes)
             ReplayScope (nth 6 Scopes)
             FaultsScope (nth 7 Scopes)

             StaticEnv (nth 1 Envelopes)
             ContractEnv (nth 2 Envelopes)
             ObserveEnv (nth 3 Envelopes)
             OutcomesEnv (nth 4 Envelopes)
             ReplayEnv (nth 5 Envelopes)
             FaultsEnv (nth 6 Envelopes)

             Targets (nth 1 Policy)
             Exemptions (nth 2 Policy)
             GraphSpec (nth 3 Policy)
             Expectations (nth 4 Policy)
             Overrides (nth 5 Policy)
             FeaturesSpec (nth 6 Policy)
             ClaimsSpec (nth 7 Policy)
             OutcomesReq (nth 8 Policy)
             ConfigReplay (nth 9 Policy)
             FaultPolicy (nth 10 Policy)

             ThreeWay (not (empty? ContractList))
             _ (if (not ThreeWay) (cc.check-unused-env ContractEnv "contract") true)
             _ (if (= OutcomesScope null) (cc.check-unused-env OutcomesEnv "outcomes") true)
             _ (if (= ReplayScope null) (cc.check-unused-env ReplayEnv "replay") true)
             _ (if (= FaultsScope null) (cc.check-unused-env FaultsEnv "faults") true)

             _ (cc.require-list (function cc.surface?) Targets "invalid target surface")
             _ (if ThreeWay
                   (cc.require-list (function cc.parity-exemption?) Exemptions "invalid exemption")
                   (cc.require-list (function cc.two-way-exemption?) Exemptions "invalid exemption"))
             _ (if (and (cc.list? GraphSpec) (= (length GraphSpec) 2)
                        (cc.list? (head GraphSpec)) (cc.list? (head (tail GraphSpec)))
                        (cc.every-list? (function cc.valid-graph-rule?) (head GraphSpec))
                        (cc.every-list? (function cc.valid-graph-rule?) (head (tail GraphSpec))))
                   true (simple-error "invalid graph spec"))
             _ (if (cc.valid-outcomes-req? OutcomesReq) true (simple-error "invalid outcomes policy"))
             _ (if (cc.valid-configured-replay? ConfigReplay) true (simple-error "invalid replay policy"))
             _ (if (cc.valid-fault-policy? FaultPolicy) true (simple-error "invalid fault policy"))

             StaticAdm (cc.admit-role "static" [StaticScope ScipScope] StaticEnv
                                      (if (= StaticEnv null) [] (cc.expected-witnesses "static" [StaticScope ScipScope])))
             StaticRows (nth 1 StaticAdm)
             StaticWitnesses (nth 2 StaticAdm)
             StaticBlind (nth 3 StaticAdm)
             StaticWitnessOk (and (empty? StaticBlind)
                                  (element? ["static_surface" StaticScope "static-inventory/v2"] StaticWitnesses))
             ScipComplete (and (not (= ScipScope null))
                               (empty? StaticBlind)
                               (element? ["call_edge" ScipScope "scip-graph/v2"] StaticWitnesses))

             ContractAdm (cc.admit-role "contract" ContractList ContractEnv
                                        (cc.expected-witnesses "contract" ContractList))
             ContractRows (nth 1 ContractAdm)
             ContractBlind (nth 3 ContractAdm)
             ContractComplete (if ThreeWay (nth 4 ContractAdm) true)

             NonBranchObsScopes (cc.filter (/. S (not (= (head S) "branch-trace/v2"))) ObserveScopes)
             BranchObsScopes (cc.filter (/. S (= (head S) "branch-trace/v2")) ObserveScopes)
             ObsAdm (cc.admit-role "observe" ObserveScopes ObserveEnv
                                   (cc.expected-witnesses "observe" ObserveScopes))
             ObsRows (nth 1 ObsAdm)
             ObsWitnesses (nth 2 ObsAdm)
             ObsBlind (nth 3 ObsAdm)
             RuntimeComplete (and (not (empty? NonBranchObsScopes))
                                  (empty? ObsBlind)
                                  (cc.all-present? (cc.expected-witnesses "observe" NonBranchObsScopes) ObsWitnesses))
             BranchTraceComplete (and (not (empty? BranchObsScopes))
                                      (empty? ObsBlind)
                                      (cc.all-present? (cc.expected-witnesses "observe" BranchObsScopes) ObsWitnesses))

             OutcomesActive (or (not (= OutcomesScope null)) (not (= OutcomesReq null)) (not (= OutcomesEnv null)))
             OutcomesAdm (cc.admit-role "outcomes" OutcomesScope OutcomesEnv
                                        (if (= OutcomesScope null) [] (cc.expected-witnesses "outcomes" OutcomesScope)))
             OutcomesRes (if OutcomesActive
                             (cc.eval-outcomes (nth 1 OutcomesAdm) (nth 4 OutcomesAdm) OutcomesReq)
                             [true true (shen.dict 4) null])

             ReplayActive (or (not (= ReplayScope null)) (not (= ConfigReplay null)) (not (= ReplayEnv null)))
             ReplayAdm (cc.admit-role "replay" ReplayScope ReplayEnv
                                      (if (= ReplayScope null) [] (cc.expected-witnesses "replay" ReplayScope)))
             Cache (shen.dict 16)
             Foda (cc.build-foda FeaturesSpec Cache)
             ReplayRes (if ReplayActive
                           (cc.eval-replay (nth 1 ReplayAdm) (nth 4 ReplayAdm) ConfigReplay Foda Cache)
                           [true true (shen.dict 4) (shen.dict 4) (shen.dict 4) (shen.dict 4) [] null])

             FaultsActive (or (not (= FaultsScope null)) (not (= FaultPolicy null)) (not (= FaultsEnv null)))
             FaultsAdm (cc.admit-role "faults" FaultsScope FaultsEnv
                                      (if (= FaultsScope null) [] (cc.expected-witnesses "faults" FaultsScope)))
             FaultsRes (if FaultsActive
                           (cc.eval-faults (nth 1 FaultsAdm) (nth 4 FaultsAdm) FaultPolicy)
                           [true true (shen.dict 4) [] null])

             StaticSurfRows (cc.filter (/. R (= (head R) "static_surface")) StaticRows)
             StaticBranchRows (cc.filter (/. R (= (head R) "static_branch")) StaticRows)
             DeclSurfRows (cc.filter (/. R (= (head R) "declared_surface")) ContractRows)
             RtSurfRows (cc.filter (/. R (= (head R) "runtime_surface")) ObsRows)
             RtNegRows (cc.filter (/. R (= (head R) "runtime_negative_surface")) ObsRows)
             RtBranchRows (cc.filter (/. R (= (head R) "runtime_branch")) ObsRows)

             AllCandidateShapes (cc.unique (append (map (/. R (cc.shape (head (head (tail R))) Cache)) StaticSurfRows)
                                                   (append (map (/. R (cc.shape (head (head (tail R))) Cache)) DeclSurfRows)
                                                           (map (/. T (cc.shape T Cache)) Targets))))
             ScopedOut (cc.foda-scoped-out AllCandidateShapes Foda)

             ActiveStaticSurf (cc.filter (/. R (cc.surface-active? (cc.shape (head (head (tail R))) Cache) Foda)) StaticSurfRows)
             ActiveStaticBranch (cc.filter (/. R (cc.surface-active? (cc.shape (head (head (tail R))) Cache) Foda)) StaticBranchRows)
             ActiveDeclSurf (cc.filter (/. R (cc.surface-active? (cc.shape (head (head (tail R))) Cache) Foda)) DeclSurfRows)
             ActiveTargetShapes (cc.unique (cc.filter (/. S (cc.surface-active? S Foda)) (map (/. T (cc.shape T Cache)) Targets)))

             StaticCollisions (cc.static-collisions (map (/. R (head (head (tail R)))) ActiveStaticSurf) Cache)
             DeclShapes (map (/. R (cc.shape (head (head (tail R))) Cache)) ActiveDeclSurf)
             DeclCollisions (cc.declared-collisions DeclShapes)
             StaticClosed (and StaticWitnessOk (empty? StaticCollisions))
             DeclaredClosed (if ThreeWay (and ContractComplete (empty? DeclCollisions)) true)

             SSupp (cc.index ActiveStaticSurf (/. R (cc.shape (head (head (tail R))) Cache)))
             DSupp (cc.index ActiveDeclSurf (/. R (cc.shape (head (head (tail R))) Cache)))
             ExIndex (cc.exemptions-index (cc.filter (/. E (let Sh (cc.shape (head E) Cache)
                                                               (cc.surface-active? (if (= (head Sh) "branch") (nth 2 Sh) Sh) Foda)))
                                                     Exemptions)
                                          Cache)

             AttrPos (cc.attribute-observe AllCandidateShapes (map (function head) (map (function tail) RtSurfRows)) RuntimeComplete Cache)
             RSuppPos (nth 1 AttrPos)
             AmbigPos (nth 2 AttrPos)
             RuntimeClosedPos (nth 3 AttrPos)
             MatchedPosShapes (nth 4 AttrPos)

             AttrNeg (cc.attribute-observe AllCandidateShapes (map (function head) (map (function tail) RtNegRows)) RuntimeComplete Cache)
             RSuppNeg (nth 1 AttrNeg)
             AmbigNeg (nth 2 AttrNeg)
             RuntimeClosed (and RuntimeClosedPos (empty? AmbigNeg))

             DeselectedRuntime (cc.eval-deselected-runtime MatchedPosShapes Foda)
             DeselectedFindings (cc.make-deselected-findings DeselectedRuntime)

             ActivePosShapes (cc.filter (/. S (cc.surface-active? S Foda)) MatchedPosShapes)
             ActiveSShapes (cc.unique (map (/. R (cc.shape (head (head (tail R))) Cache)) ActiveStaticSurf))
             Universe (cc.unique (append ActiveTargetShapes (append DeclShapes (append ActiveSShapes ActivePosShapes))))

             GraphIdx (cc.graph-index StaticRows Foda Cache)
             BfsAll (cc.compute-all-bfs (cc.unique (append Universe (cc.graph-rule-shapes GraphSpec Cache)))
                                        GraphIdx ScipComplete)
             BfsDict (nth 1 BfsAll)
             SymAffects (nth 2 BfsAll)
             FileAffects (nth 3 BfsAll)
             _ (cc.add-decl-file-affects ActiveDeclSurf FileAffects Cache)

             Built (map (/. Sh (cc.build-surface-finding Sh ThreeWay DSupp SSupp RSuppPos RSuppNeg
                                                         DeclaredClosed StaticClosed RuntimeClosed ExIndex BfsDict Foda))
                        Universe)
             Findings (append (map (function head) Built) DeselectedFindings)
             StatusPairs (map (function cc.nth2) Built)
             CandStatusMap (shen.dict 16)
             _ (map (/. P (shen.dict-> CandStatusMap (head P) (head (tail P)))) StatusPairs)

             ActiveEx (cc.filter (/. E (let Sh (cc.shape (head E) Cache)
                                         (and (not (= (head Sh) "branch"))
                                              (cc.surface-active? Sh Foda))))
                                 Exemptions)
             ActiveBrEx (cc.filter (/. E (let Sh (cc.shape (head E) Cache)
                                           (and (= (head Sh) "branch")
                                                (cc.surface-active? (nth 2 Sh) Foda))))
                                   Exemptions)
             StatusIdx (cc.index StatusPairs (function head))
             BranchRes (cc.reconcile-branches (map (function head) (map (function tail) ActiveStaticBranch))
                                              (map (function head) (map (function tail) RtBranchRows))
                                              BranchTraceComplete ExIndex Cache)
             BranchFindings (nth 2 BranchRes)
             BranchStatusMap (nth 4 BranchRes)
             ObsoleteSurfEx (cc.compute-obsolete-exemptions ActiveEx StatusIdx ThreeWay
                                                            [DeclaredClosed StaticClosed RuntimeClosed] Cache)
             ObsoleteBrEx (cc.compute-obsolete-branch-exemptions ActiveBrEx BranchStatusMap BranchTraceComplete Cache)
             ObsoleteEx (append ObsoleteSurfEx ObsoleteBrEx)

             GraphRes (cc.eval-graph-rules (head GraphSpec) (head (tail GraphSpec)) BfsDict ScipComplete Foda Cache)
             GraphFindings (map (function head) GraphRes)
             GraphPass (cc.every-list? (/. X (head (tail X))) GraphRes)
             GraphBlind (cc.fold-append (map (function cc.nth3) GraphRes))

             DiffRes (cc.eval-differential Expectations Overrides CandStatusMap ThreeWay
                                           [DeclaredClosed StaticClosed RuntimeClosed]
                                           (nth 5 ReplayRes) (nth 6 ReplayRes) BranchStatusMap BfsDict Foda Cache)
             DiffPass (head DiffRes)
             ObsoleteOvs (nth 2 DiffRes)
             DiffReport (nth 4 DiffRes)

             ClaimsRes (cc.eval-claims ClaimsSpec
                                       (nth 3 ReplayRes) (nth 4 ReplayRes)
                                       (nth 3 OutcomesRes) (nth 3 FaultsRes)
                                       Foda Cache)
             ClaimFindings (head ClaimsRes)
             ObsoleteWaivers (head (tail ClaimsRes))

             AllBlind (cc.unique (append StaticBlind
                                         (append ContractBlind
                                                 (append ObsBlind
                                                         (append (nth 3 OutcomesAdm)
                                                                 (append (nth 3 ReplayAdm)
                                                                         (append (nth 3 FaultsAdm)
                                                                                 (append StaticCollisions
                                                                                         (append DeclCollisions
                                                                                                 (append AmbigPos
                                                                                                         (append AmbigNeg
                                                                                                                 (append (nth 7 ReplayRes)
                                                                                                                         (append (nth 4 FaultsRes)
                                                                                                                                 (append DeselectedRuntime GraphBlind))))))))))))))

             AllComplete (and StaticClosed
                              (if ThreeWay DeclaredClosed true)
                              RuntimeClosed
                              (if (empty? ActiveStaticBranch) true BranchTraceComplete)
                              (nth 2 OutcomesRes)
                              (nth 2 ReplayRes)
                              (nth 2 FaultsRes))
             Verdict (if (and AllComplete
                              (empty? AllBlind)
                              (empty? ObsoleteEx)
                              (empty? ObsoleteOvs)
                              (empty? ObsoleteWaivers)
                              (not (cc.some (function cc.blocked-finding?) Findings))
                              (head BranchRes)
                              GraphPass
                              (head OutcomesRes)
                              (head ReplayRes)
                              (head FaultsRes)
                              DiffPass
                              (cc.every-list? (/. C (= (cc.obj-get C "verdict" "fail") "pass")) ClaimFindings))
                         "pass"
                         "fail")

             FullReport [Verdict Query Findings BranchFindings GraphFindings
                         (nth 4 OutcomesRes) (nth 8 ReplayRes) (nth 5 FaultsRes)
                         DiffReport ClaimFindings ObsoleteEx ObsoleteOvs ObsoleteWaivers
                         AllBlind
                         [DeclaredClosed StaticClosed ScipComplete RuntimeClosed BranchTraceComplete
                          (nth 2 OutcomesRes) (nth 2 ReplayRes) (nth 2 FaultsRes)]
                         ScopedOut BfsDict SymAffects FileAffects ThreeWay]
          ["ok" (cc.project-report FullReport Query Cache)])))

(define cc.nth2
  X -> (nth 2 X))

(define cc.fold-append
  [] -> []
  [X | Rest] -> (append X (cc.fold-append Rest)))

(define cc.graph-rule-shapes
  [Must Forbid] Cache ->
    (map (/. R (cc.shape (head R) Cache)) (append Must Forbid)))

(define cc.add-decl-file-affects
  [] _ _ -> true
  [["declared_surface" [Surf Doc _]] | Rest] FileAffects Cache ->
    (do (cc.push FileAffects Doc (cc.shape Surf Cache))
        (cc.add-decl-file-affects Rest FileAffects Cache))
  [_ | Rest] FileAffects Cache -> (cc.add-decl-file-affects Rest FileAffects Cache))

(define cc.compute-obsolete-branch-exemptions
  [] _ _ _ -> []
  Exemptions BranchStatusMap BranchTraceComplete Cache ->
    (cc.filter (/. E (let Sh (cc.shape (head E) Cache)
                          Key [(nth 2 Sh) (nth 3 Sh)]
                          St (cc.dict-get BranchStatusMap Key)
                          Matches (if (= St null) [] [["present" St]])
                          Exp (cc.cell-statuses (head (tail E)))
                       (cc.status-obsolete? Exp Matches [true BranchTraceComplete])))
               Exemptions))

(define cc.compute-obsolete-exemptions
  [] _ _ _ _ -> []
  Exemptions StatusIdx ThreeWay ClosedFlags Cache ->
    (let ClosedForMode (if ThreeWay ClosedFlags [(nth 2 ClosedFlags) (nth 3 ClosedFlags)])
      (cc.filter (/. E (let Sh (cc.shape (head E) Cache)
                            Rows (cc.lookup StatusIdx Sh)
                            Statuses (map (/. P (head (tail P))) Rows)
                            Exp (if ThreeWay (head (tail E)) (cc.cell-statuses (head (tail E))))
                         (cc.status-obsolete? Exp Statuses ClosedForMode)))
                 Exemptions)))

(define cc.project-report
  [Verdict Query Findings BranchFindings GraphFindings OutcomesRep ReplayRep FaultsRep
   DiffRep ClaimFindings ObsoleteEx ObsoleteOvs ObsoleteWaivers AllBlind CompFlags
   ScopedOut BfsDict SymAffects FileAffects ThreeWay] QueryArg Cache ->
    (let FilterResult (cc.apply-query QueryArg Findings BranchFindings GraphFindings
                                      OutcomesRep ReplayRep FaultsRep DiffRep ClaimFindings
                                      BfsDict SymAffects FileAffects Cache)
         FFindings (nth 1 FilterResult)
         FBranches (nth 2 FilterResult)
         FGraph (nth 3 FilterResult)
         FOutcomes (nth 4 FilterResult)
         FReplay (nth 5 FilterResult)
         FFaults (nth 6 FilterResult)
         FDiff (nth 7 FilterResult)
         FClaims (nth 8 FilterResult)
         Impacted (nth 9 FilterResult)
         ReachInfo (nth 10 FilterResult)
         TopWhy (if (= Verdict "pass")
                    ["all configured roles complete and passing"]
                    [])
         TopWhyNot (if (= Verdict "pass")
                       []
                       (cc.collect-top-why-not FFindings FBranches FGraph FOutcomes FReplay FFaults
                                               FDiff FClaims ObsoleteEx ObsoleteOvs ObsoleteWaivers AllBlind CompFlags))
      [object ["verdict" Verdict]
              ["query" QueryArg]
              ["findings" FFindings]
              ["branches" FBranches]
              ["graph" FGraph]
              ["outcomes" FOutcomes]
              ["replay" FReplay]
              ["faults" FFaults]
              ["differential" FDiff]
              ["claims" FClaims]
              ["obsolete_exemptions" ObsoleteEx]
              ["obsolete_overrides" ObsoleteOvs]
              ["obsolete_waivers" ObsoleteWaivers]
              ["unresolved" (cc.take-n 64 AllBlind)]
              ["completeness" [object ["declared" (if ThreeWay (nth 1 CompFlags) null)]
                                      ["static" (nth 2 CompFlags)]
                                      ["scip" (nth 3 CompFlags)]
                                      ["observe" (nth 4 CompFlags)]
                                      ["branch_trace" (nth 5 CompFlags)]
                                      ["outcomes" (nth 6 CompFlags)]
                                      ["replay" (nth 7 CompFlags)]
                                      ["faults" (nth 8 CompFlags)]]]
              ["scoped_out_surfaces" ScopedOut]
              ["impacted_surfaces" Impacted]
              ["reachability" ReachInfo]
              ["why" (cc.bound8 TopWhy)]
              ["why_not" (cc.bound8 TopWhyNot)]]))

(define cc.collect-top-why-not
  Findings Branches Graph Outcomes Replay Faults Diff Claims ObsEx ObsOvs ObsWaivers Blind Comp ->
    (let L1 (cc.filter (function string?)
                       (map (/. F (let K (cc.obj-get F "failure_kind" null)
                                    (if (= K null) null (cn (cc.obj-get F "surface" "") (cn ": " K)))))
                            (cc.take-n 4 Findings)))
         L2 (cc.filter (function string?)
                       (map (/. B (let K (cc.obj-get B "failure_kind" null)
                                    (if (= K null) null (cn (cc.obj-get B "surface" "") (cn ": " K)))))
                            (cc.take-n 4 Branches)))
         L3 (cc.filter (function string?)
                       (map (/. G (let K (cc.obj-get G "failure_kind" null)
                                    (if (= K null) null (cn (cc.obj-get G "surface" "") (cn ": " K)))))
                            (cc.take-n 4 Graph)))
         L4 (cc.filter (function string?)
                       (map (/. C (let K (cc.obj-get C "failure_kind" null)
                                    (if (= K null) null (cn (cc.obj-get C "claim_id" "") (cn ": " K)))))
                            (cc.take-n 4 Claims)))
         L5 (if (empty? ObsEx) [] ["obsolete exemptions present"])
         L6 (if (empty? ObsOvs) [] ["obsolete or mismatched overrides present"])
         L7 (if (empty? ObsWaivers) [] ["obsolete claim waivers present"])
         L8 (if (empty? Blind) [] [(cn "unresolved blind spots: " (head (head Blind)))])
         L9 (if (and (not (= Outcomes null)) (= (cc.obj-get Outcomes "verdict" "pass") "fail")) ["outcomes failed"] [])
         L10 (if (and (not (= Replay null)) (= (cc.obj-get Replay "verdict" "pass") "fail")) ["replay failed"] [])
         L11 (if (and (not (= Faults null)) (= (cc.obj-get Faults "verdict" "pass") "fail")) ["faults failed"] [])
         L12 (if (and (not (= Diff null)) (= (cc.obj-get Diff "verdict" "pass") "fail")) ["differential check failed"] [])
      (append L1 (append L2 (append L3 (append L4 (append L5 (append L6 (append L7 (append L8 (append L9 (append L10 (append L11 L12)))))))))))))

(define cc.apply-query
  null Findings Branches Graph Outcomes Replay Faults Diff Claims _ _ _ _ ->
    [Findings Branches Graph Outcomes Replay Faults Diff Claims [] null]
  ["surface" Surf] Findings Branches Graph _ _ _ Diff Claims BfsDict _ _ Cache ->
    (let Sh (cc.shape Surf Cache)
         FF (cc.filter (/. F (= (cc.obj-get F "surface_tuple" null) Sh)) Findings)
         FB (cc.filter (/. B (= (cc.obj-get B "parent_tuple" null) Sh)) Branches)
         FG (cc.filter (/. G (= (cc.obj-get G "surface_tuple" null) Sh)) Graph)
         FC (cc.filter (/. C (= (cc.obj-get C "surface_tuple" null) Sh)) Claims)
         Bfs (cc.dict-get BfsDict Sh)
         RInfo (if (= Bfs null)
                   null
                   [object ["surface_tuple" Sh]
                           ["reachability_closed" (nth 5 Bfs)]
                           ["handlers" (map (function head) (nth 1 Bfs))]
                           ["reachable_symbols" (cc.bound8 (map (function head) (nth 2 Bfs)))]
                           ["reachable_stores" (cc.bound8 (map (/. S [(head S) (head (tail S))]) (nth 3 Bfs)))]
                           ["unresolved_calls" (cc.bound8 (nth 4 Bfs))]])
      [FF FB FG null null null null FC [Sh] RInfo])
  ["affected-by" SymOrFile] Findings Branches Graph _ _ _ _ Claims _ SymAffects FileAffects _ ->
    (let _ (if (cc.line-str? SymOrFile) true (simple-error "invalid worker query"))
         Impacted (cc.unique (append (cc.lookup SymAffects SymOrFile) (cc.lookup FileAffects SymOrFile)))
      (cc.filter-by-shapes Impacted Findings Branches Graph Claims))
  ["changed" FileList] Findings Branches Graph _ _ _ _ Claims _ _ FileAffects _ ->
    (let _ (cc.require-list (function cc.line-str?) FileList "invalid changed file list")
         Impacted (cc.unique (cc.fold-append (map (/. F (cc.lookup FileAffects F)) FileList)))
      (cc.filter-by-shapes Impacted Findings Branches Graph Claims))
  ["journey" Name] _ _ _ _ Replay _ Diff Claims _ _ _ _ ->
    (let _ (if (cc.line-str? Name) true (simple-error "invalid query argument"))
         FJ (if (= Replay null) null
                [object ["verdict" (cc.obj-get Replay "verdict" "fail")]
                        ["complete" (cc.obj-get Replay "complete" false)]
                        ["journeys" (cc.filter (/. J (= (cc.obj-get J "journey" "") Name)) (cc.obj-get Replay "journeys" []))]
                        ["vectors" []]])
         FC (cc.filter (/. C (element? ["journey" Name] (cc.obj-get C "checks" []))) Claims)
      [[] [] [] null FJ null null FC [] null])
  ["vector" Vid] _ _ _ _ Replay _ Diff Claims _ _ _ _ ->
    (let _ (if (cc.line-str? Vid) true (simple-error "invalid query argument"))
         FV (if (= Replay null) null
                [object ["verdict" (cc.obj-get Replay "verdict" "fail")]
                        ["complete" (cc.obj-get Replay "complete" false)]
                        ["journeys" []]
                        ["vectors" (cc.filter (/. V (= (cc.obj-get V "vector" "") Vid)) (cc.obj-get Replay "vectors" []))]])
         FC (cc.filter (/. C (element? ["vector" Vid] (cc.obj-get C "checks" []))) Claims)
      [[] [] [] null FV null null FC [] null])
  ["outcome" Name] _ _ _ Outcomes _ _ _ Claims _ _ _ _ ->
    (let _ (if (cc.line-str? Name) true (simple-error "invalid query argument"))
         FO (if (= Outcomes null) null
                [object ["verdict" (cc.obj-get Outcomes "verdict" "fail")]
                        ["complete" (cc.obj-get Outcomes "complete" false)]
                        ["command_exit" (cc.obj-get Outcomes "command_exit" null)]
                        ["groups" (cc.filter (/. G (= (cc.obj-get G "name" "") Name)) (cc.obj-get Outcomes "groups" []))]])
         FC (cc.filter (/. C (element? ["outcome" Name] (cc.obj-get C "checks" []))) Claims)
      [[] [] [] FO null null null FC [] null])
  ["claim" Cid] _ _ _ _ _ _ _ Claims _ _ _ _ ->
    (let _ (if (cc.line-str? Cid) true (simple-error "invalid query argument"))
      [[] [] [] null null null null (cc.filter (/. C (= (cc.obj-get C "claim_id" "") Cid)) Claims) [] null])
  ["fault" Sid] _ _ _ _ _ Faults _ Claims _ _ _ _ ->
    (let _ (if (cc.line-str? Sid) true (simple-error "invalid query argument"))
         FF (if (= Faults null) null
                [object ["verdict" (cc.obj-get Faults "verdict" "fail")]
                        ["complete" (cc.obj-get Faults "complete" false)]
                        ["schedules" (cc.filter (/. S (= (cc.obj-get S "schedule_id" "") Sid)) (cc.obj-get Faults "schedules" []))]])
         FC (cc.filter (/. C (element? ["fault" Sid] (cc.obj-get C "checks" []))) Claims)
      [[] [] [] null null FF null FC [] null])
  _ _ _ _ _ _ _ _ _ _ _ _ _ -> (simple-error "invalid worker query"))

(define cc.filter-by-shapes
  Impacted Findings Branches Graph Claims ->
    [ (cc.filter (/. F (element? (cc.obj-get F "surface_tuple" null) Impacted)) Findings)
      (cc.filter (/. B (element? (cc.obj-get B "parent_tuple" null) Impacted)) Branches)
      (cc.filter (/. G (element? (cc.obj-get G "surface_tuple" null) Impacted)) Graph)
      null null null null
      (cc.filter (/. C (element? (cc.obj-get C "surface_tuple" null) Impacted)) Claims)
      Impacted
      null ])

(define cc.judge-role
  Role Scope Envelope RolePolicy ->
    (do (if (element? Role ["outcomes" "replay" "faults"]) true (simple-error "unauthorized producer role"))
        (if (cc.valid-sha-pair? Scope) true (simple-error "invalid judgment scope"))
        (let Adm (cc.admit-role Role Scope Envelope (cc.expected-witnesses Role Scope))
             Rows (nth 1 Adm)
             Blind (nth 3 Adm)
             WitnessOk (nth 4 Adm)
             Cache (shen.dict 8)
             Foda [null (shen.dict 4) (shen.dict 4)]
          (cases (= Role "outcomes")
                   (let _ (if (cc.valid-outcomes-req? RolePolicy) true (simple-error "invalid outcomes policy"))
                        Res (cc.eval-outcomes Rows WitnessOk RolePolicy)
                        Rep (nth 4 Res)
                     ["ok" (cc.attach-role-meta Rep Role Blind)])
                 (= Role "replay")
                   (let _ (if (cc.valid-configured-replay? RolePolicy) true (simple-error "invalid replay policy"))
                        Res (cc.eval-replay Rows WitnessOk RolePolicy Foda Cache)
                        Rep (nth 8 Res)
                        AllBlind (cc.unique (append Blind (nth 7 Res)))
                     ["ok" (cc.attach-role-meta Rep Role AllBlind)])
                 (= Role "faults")
                   (let _ (if (cc.valid-fault-policy? RolePolicy) true (simple-error "invalid fault policy"))
                        Res (cc.eval-faults Rows WitnessOk RolePolicy)
                        Rep (nth 5 Res)
                        AllBlind (cc.unique (append Blind (nth 4 Res)))
                     ["ok" (cc.attach-role-meta Rep Role AllBlind)])))))

(define cc.attach-role-meta
  [object | Members] Role Blind ->
    [object ["role" Role] ["unresolved" (cc.take-n 64 Blind)] | Members])

\\ ============================================================================
\\ 12. Dispatcher
\\ ============================================================================

(define cc.dispatch
  ["echo" Payload] -> ["ok" Payload]
  ["limits" Bytes] -> (cc.set-frame-limit Bytes)
  ["judge-v2" Budget Scopes Envelopes Policy Query] ->
    (cc.run-budgeted Budget (freeze (cc.judge-v2 Scopes Envelopes Policy Query)))
  ["judge-role" Budget Role Scope Envelope RolePolicy] ->
    (cc.run-budgeted Budget (freeze (cc.judge-role Role Scope Envelope RolePolicy)))
  _ -> (simple-error "unknown worker request"))
