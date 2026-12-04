\\ LF-delimited UTF-8 JSON. Input is decoded as data and never evaluated.

(define cc.drain-line
  10 -> done
  -1 -> done
  _ -> (cc.drain-line (read-byte (stinput))))

(define cc.read-frame
  B -> (cc.read-byte B (read-byte (stinput))))

(define cc.read-byte
  B -1 -> eof where (= (buffer.builder-length B) 0)
  B -1 -> (simple-error "truncated worker frame")
  B 10 -> [ok (json.decode (buffer.finish B) [])]
  B _ -> (do (cc.drain-line (read-byte (stinput)))
             (simple-error "worker frame exceeds limit"))
       where (>= (buffer.builder-length B) 1048576)
  B N -> (cc.read-frame (buffer.append-byte! B N)))

\\ Charge visits during explicit reconciliation and the inference delta for
\\ each fixed four-rule Prolog query. Fuel is reset at the next judgment.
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

(define cc.dispatch
  ["echo" Payload] -> ["ok" Payload]
  ["judge" Budget Scope Static Runtime Targets Exemptions] ->
    (cc.run-budgeted Budget (freeze (cc.judge Scope Static Runtime Targets Exemptions)))
  ["judge-parity" Budget Scope Static Runtime Contract Targets Exemptions] ->
    (cc.run-budgeted Budget (freeze (cc.judge-parity Scope Static Runtime Contract Targets Exemptions)))
  _ -> (simple-error "unknown worker request"))

(define cc.serve
  -> (let Frame (trap-error (cc.read-frame (buffer.builder 1048576))
                            (/. E [frame-error (error-to-string E)]))
       (cc.serve-frame Frame)))

(define cc.serve-frame
  eof -> done
  Frame -> (let Text (trap-error (json.stringify (cc.reply Frame) []) (/. E (cc.error-reply E)))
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
         (cc.serve)))

\\ The four coverage rules apply only to known truth values.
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

(define cc.lookup
  Index Key -> (let Entry (shen-jit.dict-find Index Key)
                 (if (empty? Entry) [] (tail Entry))))

(define cc.dict-get
  Dict Key -> (let Entry (shen-jit.dict-find Dict Key)
                (if (empty? Entry) null (tail Entry))))

(define cc.push
  Index Key Value -> (shen.dict-> Index Key [Value | (cc.lookup Index Key)]))

(define cc.index
  Rows Key -> (cc.index-into Rows Key (shen.dict 8)))

(define cc.index-into
  [] _ Index -> Index
  [Row | Rest] Key Index -> (do (cc.step)
                               (cc.push Index (Key Row) Row)
                               (cc.index-into Rest Key Index)))

(define cc.parts
  Bytes Start End Rev ->
    (let _ (cc.step)
         Stop (bytes.find Bytes Start End 47)
         Part (shen-jit.bytes->string Bytes Start (- Stop Start))
      (if (= Stop End)
          (reverse [Part | Rev])
          (cc.parts Bytes (+ Stop 1) End [Part | Rev]))))

(define cc.parameter?
  (@s "{" Tail) -> (let Bytes (shen-jit.string->bytes Tail)
                       End (shen-jit.bytes-length Bytes)
                    (and (> End 1) (= (shen-jit.u8 Bytes (- End 1)) 125)))
  _ -> false)

(define cc.shape-text
  Out [Part] -> (buffer.string (buffer.finish (buffer.append! Out (buffer.from-string Part))))
  Out [Part | Rest] -> (do (buffer.append! Out (buffer.from-string Part))
                           (buffer.append-byte! Out 47)
                           (cc.shape-text Out Rest)))

\\ Store a template's canonical spelling and parsed segments once per path.
(define cc.parse-path
  Path -> (let Bytes (shen-jit.string->bytes Path)
               End (shen-jit.bytes-length Bytes)
            (if (= (bytes.find Bytes 0 End 123) End)
                [Path []]
                (let Parts (cc.parts Bytes 0 End [])
                     Pattern (map (/. Part (if (cc.parameter? Part) param Part)) Parts)
                  (if (element? param Pattern)
                      [(cc.shape-text (buffer.builder (+ End (* 4 (length Pattern))))
                                     (map (/. Part (if (= Part param) "{param}" Part)) Pattern)) Pattern]
                      [Path []])))))

(define cc.path-info
  Path Cache -> (cc.cache-path Path Cache (cc.lookup Cache Path)))

(define cc.cache-path
  _ _ [Info] -> Info
  Path Cache [] -> (let Info (cc.parse-path Path)
                     (do (cc.push Cache Path Info) Info)))

(define cc.shape
  [M P] Cache -> [M (head (cc.path-info P Cache))] where (and (string? M) (string? P))
  _ _ -> (simple-error "invalid surface"))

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
  [[M P] | Rest] Cache Index ->
    (let _ (cc.step)
         Parts (head (tail (cc.path-info P Cache)))
         _ (if (empty? Parts)
               Index
               (cc.trie-insert (cc.trie-child Index [M (length Parts)]) Parts [M P]))
      (cc.template-index Rest Cache Index)))

\\ Matching only needs to distinguish zero, one, or multiple candidates.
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
  [M P] Templates ->
    (let Bytes (shen-jit.string->bytes P)
         Parts (cc.parts Bytes 0 (shen-jit.bytes-length Bytes) [])
         Root (cc.dict-get Templates [M (length Parts)])
      (if (= Root null) [] (cc.trie-match Root Parts []))))

(define cc.attribute
  [Raw | _] Exact Templates ->
    (let _ (cc.step)
         Matches (cc.lookup Exact Raw)
      (cc.attribution Raw (if (and (empty? Matches) (> (shen.dict-count Templates) 0))
                              (cc.match-templates Raw Templates)
                              Matches))))

(define cc.attribution
  Raw [] -> Raw
  _ [Surface] -> Surface
  _ _ -> null)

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

(define cc.surface?
  [M P] -> (and (string? M) (string? P))
  _ -> false)

(define cc.two-way-exemption?
  [[M P] Cell Reason] ->
    (and (string? M) (string? P)
         (element? Cell ["static_only" "runtime_only" "neither" "both"])
         (string? Reason))
  _ -> false)

(define cc.parity-exemption?
  [[M P] [D S R] Reason] ->
    (and (string? M) (string? P)
         (element? D ["present" "absent"])
         (element? S ["present" "absent"])
         (element? R ["present" "absent"])
         (string? Reason))
  _ -> false)

(define cc.blind-entry?
  [Kind _ _] -> (string? Kind)
  _ -> false)

\\ The host authenticates issuers. The kernel grants each role only its own
\\ relation and its completeness predicate, at the request's exact scope.
(define cc.authorized-row
  "static" ["static_surface" [[M P] H F L]] ->
    (and (string? M) (string? P) (string? H) (string? F) (> (json.integer L) 0))
  "contract" ["declared_surface" [[M P] F Pointer]] ->
    (and (string? M) (string? P) (string? F) (string? Pointer))
  "observe" ["runtime_surface" [[M P] Status]] ->
    (and (string? M) (string? P) (>= (json.integer Status) 200) (< (json.integer Status) 400))
  _ _ -> false)

(define cc.scope-string?
  X -> (and (string? X) (not (= X ""))))

(define cc.scope-port?
  Port -> (let N (trap-error (json.integer Port) (/. E 0))
            (and (>= N 1) (<= N 65535))))

(define cc.scope-witness
  "static" [Source Policy] -> ["static_surface" [Source Policy] "route-profile-inventory/v1"]
    where (and (cc.scope-string? Source) (cc.scope-string? Policy))
  "static" [Source] -> ["static_surface" [Source] "go-query-inventory/v1"]
    where (cc.scope-string? Source)
  "contract" [Source Policy] -> ["declared_surface" [Source Policy] "openapi-path-inventory/v1"]
    where (and (cc.scope-string? Source) (cc.scope-string? Policy))
  "observe" [Run Scheme Host Port] -> ["runtime_surface" [Run Scheme Host Port] "har-capture-inventory/v1"]
    where (and (cc.scope-string? Run) (or (= Scheme "http") (= Scheme "https"))
               (cc.scope-string? Host) (cc.scope-port? Port))
  _ _ -> (simple-error "unauthorized completeness witness or scope"))

(define cc.closure
  _ _ [] _ -> false
  Role Scope [W] [] -> true where (= W (cc.scope-witness Role Scope))
  _ _ _ _ -> (simple-error "unauthorized completeness witness or scope"))

(define cc.admit
  Role Scope [Role Rows Witnesses Blind] ->
    (do (cc.step)
        (cc.require-list (/. Row (cc.authorized-row Role Row)) Rows "unauthorized evidence rows")
        (cc.require-list (function cc.blind-entry?) Blind "invalid unresolved evidence")
        [(map (/. Row (head (tail Row))) Rows) (cc.closure Role Scope Witnesses Blind) Blind])
  _ _ _ -> (simple-error "unauthorized producer role"))

(define cc.exemptions
  Rows Cache -> (cc.index (reverse Rows) (/. E [(cc.shape (head E) Cache) (head (tail E))])))

(define cc.exemption
  Surface Key Index -> (cc.exemption-reason (cc.lookup Index [Surface Key])))

(define cc.exemption-reason
  [[_ _ Reason] | _] -> Reason
  [] -> null)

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

\\ Shared obsolescence check across 2-way cells and 3-way status triples.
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

(define cc.blocked
  [_ "both" | _] -> false
  [_ ["present" "present" "present"] | _] -> false
  [_ _ _ _ _ _ null] -> true
  [_ _ _ _ null] -> true
  _ -> false)

(define cc.verdict
  Findings Obsolete Blind ClosedFlags ->
    (if (and (not (cc.some (function cc.blocked) Findings))
             (empty? Obsolete)
             (empty? Blind)
             (cc.every-list? (/. Flag Flag) ClosedFlags))
        "pass"
        "fail"))

(define cc.attribute-runtime
  Candidates R RC Cache ->
    (cc.attribute-rows R RC (cc.index Candidates (/. T T))
                       (cc.template-index Candidates Cache (shen.dict 8))
                       (shen.dict 8) [] []))

(define cc.attribute-rows
  [] RC _ _ Index Ambiguous Surfaces ->
    [Index (reverse Ambiguous) (and RC (empty? Ambiguous)) (reverse Surfaces)]
  [Row | Rest] RC Exact Templates Index Ambiguous Surfaces ->
    (let Surface (cc.attribute Row Exact Templates)
      (if (= Surface null)
          (cc.attribute-rows Rest RC Exact Templates Index
                             [["ambiguous-route-match" (head Row)] | Ambiguous] Surfaces)
          (do (cc.push Index Surface Row)
              (cc.attribute-rows Rest RC Exact Templates Index Ambiguous [Surface | Surfaces])))))

(define cc.static-collisions
  SS Cache ->
    (let ByShape (cc.index SS (/. T (cc.shape T Cache)))
         Shapes (cc.duplicate (map (/. T (cc.shape T Cache)) SS))
      (map (/. Shape
               (let Spellings (cc.unique (reverse (cc.lookup ByShape Shape)))
                 ["colliding-static-surfaces"
                  (if (cc.multiple? Spellings) Shape (head Spellings))]))
           Shapes)))

\\ Keep an exact discovered target spelling; otherwise use the first spelling
\\ in the inventory for that shape. Target-only shapes keep their first alias.
(define cc.resolve-targets
  Targets Static Support Cache ->
    (cc.resolve-targets-into Targets (cc.index (reverse Static) (/. T (cc.shape T Cache)))
                              Support Cache (shen.dict 8) []))

(define cc.resolve-targets-into
  [] _ _ _ _ Rev -> (reverse Rev)
  [T | Rest] ByShape Static Cache Seen Rev ->
    (let _ (cc.step)
         Shape (cc.shape T Cache)
         Resolved (cc.target-spelling T (cc.lookup Static T) (cc.lookup ByShape Shape)
                                      (cc.lookup Seen Shape))
         _ (cc.push Seen Shape true)
      (cc.resolve-targets-into Rest ByShape Static Cache Seen (append Resolved Rev))))

(define cc.target-spelling
  T [_ | _] _ _ -> [T]
  _ _ [Discovered | _] _ -> [Discovered]
  T _ [] [] -> [T]
  _ _ _ _ -> [])

(define cc.finding
  Surface Static Runtime SC RC Exemptions Cache ->
    (do (cc.step)
        (let S (reverse (cc.lookup Static Surface))
             R (reverse (cc.lookup Runtime Surface))
             ST (cc.truth S SC)
             RT (cc.truth R RC)
             Cell (cc.cell ST RT)
          [[Surface Cell S R SC RC (cc.exemption (cc.shape Surface Cache) Cell Exemptions)]
           [(cc.shape Surface Cache) [(cc.status ST) (cc.status RT)]]])))

(define cc.reconcile
  [S SC SB] [R RC RB] Targets Exemptions ->
    (let Cache (shen.dict 8)
         SS (map (function head) S)
         Collisions (cc.static-collisions SS Cache)
         StaticClosed (and SC (empty? Collisions))
         Support (cc.index S (function head))
         ExemptionIndex (cc.exemptions Exemptions Cache)
         ResolvedTargets (cc.resolve-targets Targets SS Support Cache)
         Attr (cc.attribute-runtime SS R RC Cache)
         Attributed (nth 1 Attr)
         Ambiguous (nth 2 Attr)
         RuntimeClosed (nth 3 Attr)
         RR (nth 4 Attr)
         Universe (cc.unique (append ResolvedTargets (append SS RR)))
         Built (map (/. T (cc.finding T Support Attributed StaticClosed RuntimeClosed
                                      ExemptionIndex Cache))
                    Universe)
         Findings (map (function head) Built)
         Obsolete (if (empty? Exemptions)
                      []
                      (let StatusIndex (cc.index Built (/. Pair (head (head (tail Pair)))))
                        (cc.filter (/. E (let Shape (cc.shape (head E) Cache)
                                              Rows (cc.lookup StatusIndex Shape)
                                              Statuses (map (/. Pair (head (tail (head (tail Pair))))) Rows)
                                           (cc.status-obsolete? (cc.cell-statuses (head (tail E)))
                                                                Statuses [StaticClosed RuntimeClosed])))
                                   Exemptions)))
         Blind (append SB (append RB (append Collisions Ambiguous)))
         Verdict (cc.verdict Findings Obsolete Blind [StaticClosed RuntimeClosed])
      ["ok" [Verdict Findings Obsolete Blind]]))

(define cc.canonical-row
  [Surface | Rest] Cache -> [(cc.shape Surface Cache) [Surface | Rest]])

(define cc.rows-for
  T Index -> (map (/. Entry (head (tail Entry))) (reverse (cc.lookup Index T))))

(define cc.parity-finding
  T D S R DC SC RC Exemptions ->
    (do (cc.step)
        (let DS (cc.rows-for T D)
             SS (cc.rows-for T S)
             RS (reverse (cc.lookup R T))
             Status (map (function cc.status) [(cc.truth DS DC) (cc.truth SS SC) (cc.truth RS RC)])
          [T Status [DS SS RS] [DC SC RC] (cc.exemption T Status Exemptions)])))

(define cc.surface-collisions
  Tag Surfaces -> (map (/. T [Tag T]) (cc.duplicate Surfaces)))

(define cc.parity
  [D DC DB] [S SC SB] [R RC RB] Targets Exemptions ->
    (let Cache (shen.dict 8)
         Declared (map (/. Row (cc.canonical-row Row Cache)) D)
         Static (map (/. Row (cc.canonical-row Row Cache)) S)
         DD (map (function head) Declared)
         SS (map (function head) Static)
         Candidates (cc.unique (append DD SS))
         DeclaredCollisions (cc.surface-collisions "colliding-declared-surfaces" DD)
         StaticCollisions (cc.surface-collisions "colliding-static-surfaces" SS)
         DeclaredClosed (and DC (empty? DeclaredCollisions))
         StaticClosed (and SC (empty? StaticCollisions))
         DeclaredSupport (cc.index Declared (function head))
         StaticSupport (cc.index Static (function head))
         ExemptionIndex (cc.exemptions Exemptions Cache)
         TargetShapes (map (/. T (do (cc.step) (cc.shape T Cache))) Targets)
         Attr (cc.attribute-runtime Candidates R RC Cache)
         Attributed (nth 1 Attr)
         Ambiguous (nth 2 Attr)
         RuntimeClosed (nth 3 Attr)
         RR (nth 4 Attr)
         Universe (cc.unique (append TargetShapes (append Candidates RR)))
         Findings (map (/. T (cc.parity-finding T DeclaredSupport StaticSupport Attributed
                                                 DeclaredClosed StaticClosed RuntimeClosed
                                                 ExemptionIndex))
                       Universe)
         Obsolete (if (empty? Exemptions)
                      []
                      (let StatusIndex (cc.index Findings (function head))
                        (cc.filter (/. E (let Rows (cc.lookup StatusIndex (cc.shape (head E) Cache))
                                              Statuses (map (/. F (head (tail F))) Rows)
                                           (cc.status-obsolete? (head (tail E)) Statuses
                                                                [DeclaredClosed StaticClosed RuntimeClosed])))
                                   Exemptions)))
         Blind (append DB (append SB (append RB (append DeclaredCollisions
                                                        (append StaticCollisions Ambiguous)))))
         Verdict (cc.verdict Findings Obsolete Blind [DeclaredClosed StaticClosed RuntimeClosed])
      ["ok" [Verdict Findings Obsolete Blind]]))

(define cc.judge
  [StaticScope RuntimeScope] Static Runtime Targets Exemptions ->
    (do (cc.require-list (function cc.surface?) Targets "invalid target surface")
        (cc.require-list (function cc.two-way-exemption?) Exemptions "invalid exemption")
        (cc.reconcile (cc.admit "static" StaticScope Static)
                      (cc.admit "observe" RuntimeScope Runtime) Targets Exemptions))
  _ _ _ _ _ -> (simple-error "invalid judgment scope"))

(define cc.judge-parity
  [StaticScope RuntimeScope ContractScope] Static Runtime Contract Targets Exemptions ->
    (do (cc.require-list (function cc.surface?) Targets "invalid target surface")
        (cc.require-list (function cc.parity-exemption?) Exemptions "invalid exemption")
        (cc.parity (cc.admit "contract" ContractScope Contract)
                   (cc.admit "static" StaticScope Static)
                   (cc.admit "observe" RuntimeScope Runtime) Targets Exemptions))
  _ _ _ _ _ _ -> (simple-error "invalid judgment scope"))
