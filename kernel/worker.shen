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
    (cc.dispatch ["judge" Budget Scope Static Runtime Targets Exemptions []])
  ["judge" Budget Scope Static Runtime Targets Exemptions Checks] ->
    (cc.run-budgeted Budget (freeze (cc.judge Scope Static Runtime Targets Exemptions Checks)))
  ["judge-parity" Budget Scope Static Runtime Contract Targets Exemptions] ->
    (cc.dispatch ["judge-parity" Budget Scope Static Runtime Contract Targets Exemptions []])
  ["judge-parity" Budget Scope Static Runtime Contract Targets Exemptions Checks] ->
    (cc.run-budgeted Budget (freeze (cc.judge-parity Scope Static Runtime Contract Targets Exemptions Checks)))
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
  [ok Request] -> (cc.dispatch Request))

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

(define cc.lookup
  Index Key -> (let Entry (shen-jit.dict-find Index Key)
                 (if (empty? Entry) [] (tail Entry))))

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
  [M P] Cache -> [M (head (cc.path-info P Cache))])

(define cc.match-parts
  [] [] -> true
  [X | Xs] [Y | Ys] -> (do (cc.step)
                          (and (or (= X Y) (and (= X param) (not (= Y ""))))
                               (cc.match-parts Xs Ys)))
  _ _ -> false)

(define cc.template-index
  [] _ Index -> Index
  [[M P] | Rest] Cache Index ->
    (let _ (cc.step)
         Parts (head (tail (cc.path-info P Cache)))
         _ (if (empty? Parts) Index (cc.push Index [M (length Parts)] [[M P] Parts]))
      (cc.template-index Rest Cache Index)))

\\ Matching only needs to distinguish zero, one, or multiple candidates.
(define cc.template-matches
  _ _ [A B] -> [A B]
  _ [] Found -> Found
  Parts [[Surface Pattern] | Rest] Found ->
    (do (cc.step)
        (cc.template-matches Parts Rest (if (cc.match-parts Pattern Parts) [Surface | Found] Found))))

(define cc.match-templates
  [M P] Templates ->
    (let Bytes (shen-jit.string->bytes P)
         Parts (cc.parts Bytes 0 (shen-jit.bytes-length Bytes) [])
      (cc.template-matches Parts (cc.lookup Templates [M (length Parts)]) [])))

(define cc.attribute
  [Raw | _] Exact Templates -> (let _ (cc.step)
                                    Matches (cc.lookup Exact Raw)
                                 (cc.attribution Raw (if (and (empty? Matches) (> (shen.dict-count Templates) 0))
                                                         (cc.match-templates Raw Templates)
                                                         Matches))))

(define cc.attribution
  Raw [] -> Raw
  _ [Surface] -> Surface
  _ _ -> null)

(define cc.duplicate
  Xs -> (let Index (cc.index Xs (/. X X))
          (cc.filter (/. X (cc.multiple? (cc.lookup Index X))) (cc.unique Xs))))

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

(define cc.exemptions
  Rows Cache -> (cc.index (reverse Rows) (/. E [(cc.shape (head E) Cache) (head (tail E))])))

(define cc.exemption
  Surface Cell Index -> (cc.exemption-reason (cc.lookup Index [Surface Cell])))

(define cc.exemption-reason
  [[_ _ Reason] | _] -> Reason
  [] -> null)

(define cc.finding
  Surface Static Runtime SC RC Exemptions Cache ->
    (do (cc.step)
        (let S (reverse (cc.lookup Static Surface))
             R (reverse (cc.lookup Runtime Surface))
             Cell (cc.cell (cc.truth S SC) (cc.truth R RC))
          [Surface Cell S R SC RC (cc.exemption (cc.shape Surface Cache) Cell Exemptions)])))

(define cc.blocked
  [_ "both" | _] -> false
  [_ ["present" "present" "present"] | _] -> false
  [_ _ _ _ _ _ null] -> true
  [_ _ _ _ null] -> true
  _ -> false)

(define cc.exemption-obsolete?
  [Surface Cell _] ByShape ByCell Cache StaticClosed RuntimeClosed ->
    (let Shape (cc.shape Surface Cache)
      (if (empty? (cc.lookup ByShape Shape))
          (or (and (= Cell "static_only") StaticClosed)
              (and (= Cell "runtime_only") RuntimeClosed)
              (and StaticClosed RuntimeClosed))
          (and (empty? (cc.lookup ByCell [Shape Cell]))
               (empty? (cc.lookup ByCell [Shape "unresolved"]))))))

(define cc.obsolete
  Findings StaticClosed RuntimeClosed Exemptions Cache ->
    (let ByShape (cc.index Findings (/. F (cc.shape (head F) Cache)))
         ByCell (cc.index Findings (/. F [(cc.shape (head F) Cache) (head (tail F))]))
      (cc.filter (/. E (cc.exemption-obsolete? E ByShape ByCell Cache StaticClosed RuntimeClosed))
                 Exemptions)))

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
        (if (cc.every (/. Row (cc.authorized-row Role Row)) Rows)
            [(map (/. Row (head (tail Row))) Rows) (cc.closure Role Scope Witnesses Blind) Blind]
            (simple-error "unauthorized evidence rows")))
  _ _ _ -> (simple-error "unauthorized producer role"))

(define cc.judge
  [StaticScope RuntimeScope] Static Runtime Targets Exemptions Checks ->
    (cc.reconcile (cc.admit "static" StaticScope Static)
                  (cc.admit "observe" RuntimeScope Runtime) Targets Exemptions Checks))

(define cc.concat-map
  _ [] -> []
  F [X | Xs] -> (append (F X) (cc.concat-map F Xs)))

(define cc.static-collisions
  SS Cache -> (let Exact (cc.index (cc.duplicate SS) (/. T (cc.shape T Cache)))
                   Shapes (cc.duplicate (map (/. T (cc.shape T Cache)) SS))
          (cc.concat-map
            (/. Shape
                (let Matches (reverse (cc.lookup Exact Shape))
                     Targets (if (empty? Matches) [Shape] Matches)
                  (map (/. Surface ["colliding-static-surfaces" Surface]) Targets)))
            Shapes)))

(define cc.valid-check?
  [Name Status] -> (and (string? Name) (element? Status ["pass" "fail" "unresolved"]))
  _ -> false)

(define cc.validate-checks
  [] -> []
  [Check | Rest] -> (do (cc.step)
                        (if (cc.valid-check? Check)
                            [Check | (cc.validate-checks Rest)]
                            (simple-error "unauthorized check status")))
  _ -> (simple-error "unauthorized check status"))

(define cc.verdict
  Blocked? Obsolete Blind ClosedFlags Checks ->
    (let Validated (cc.validate-checks Checks)
      (if (and (not Blocked?)
               (empty? Obsolete)
               (empty? Blind)
               (cc.every (/. Flag Flag) ClosedFlags)
               (cc.every (/. Check (= (head (tail Check)) "pass")) Validated))
          "pass"
          "fail")))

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

(define cc.reconcile-with
  Candidates Targets [R RC RB] PreBlind Collisions PreClosed BuildFindings BuildObsolete Checks Cache ->
    (cc.finish-reconcile
      Candidates Targets RB PreBlind Collisions PreClosed BuildFindings BuildObsolete Checks
      (cc.attribute-runtime Candidates R RC Cache)))

(define cc.finish-reconcile
  Candidates Targets RB PreBlind Collisions PreClosed BuildFindings BuildObsolete Checks
  [Attributed Ambiguous RuntimeClosed RR] ->
    (let Universe (cc.unique (append Targets (append Candidates RR)))
         Findings (BuildFindings [Universe Attributed RuntimeClosed])
         Obsolete (BuildObsolete [Findings RuntimeClosed])
         Blind (append PreBlind (append RB (append Collisions Ambiguous)))
         Verdict (cc.verdict (cc.some (/. F (cc.blocked F)) Findings)
                             Obsolete Blind (append PreClosed [RuntimeClosed]) Checks)
      ["ok" [Verdict Findings Obsolete Blind]]))

(define cc.reconcile-findings
  Static StaticClosed Exemptions Cache [Universe Attributed RuntimeClosed] ->
    (map (/. T (cc.finding T Static Attributed StaticClosed RuntimeClosed Exemptions Cache))
         Universe))

(define cc.reconcile-obsolete
  StaticClosed Exemptions Cache [Findings RuntimeClosed] ->
    (if (empty? Exemptions) []
        (cc.obsolete Findings StaticClosed RuntimeClosed Exemptions Cache)))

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

(define cc.reconcile
  [S SC SB] Runtime Targets Exemptions Checks ->
    (let Cache (shen.dict 8)
         SS (map (/. Row (head Row)) S)
         Collisions (cc.static-collisions SS Cache)
         StaticClosed (and SC (empty? Collisions))
         Support (cc.index S (/. Row (head Row)))
         ExemptionIndex (cc.exemptions Exemptions Cache)
      (cc.reconcile-with
        SS (cc.resolve-targets Targets SS Support Cache) Runtime SB Collisions [StaticClosed]
        (/. State (cc.reconcile-findings Support StaticClosed ExemptionIndex Cache State))
        (/. State (cc.reconcile-obsolete StaticClosed Exemptions Cache State))
        Checks Cache)))

(define cc.some
  _ [] -> false
  F [X | Xs] -> (or (F X) (cc.some F Xs)))

(define cc.every
  _ [] -> true
  F [X | Xs] -> (do (cc.step) (and (F X) (cc.every F Xs))))

(define cc.filter
  _ [] -> []
  F [X | Xs] -> (do (cc.step) (if (F X) [X | (cc.filter F Xs)] (cc.filter F Xs))))

(define cc.canonical-row
  [Surface | Rest] Cache -> [(cc.shape Surface Cache) [Surface | Rest]])

(define cc.rows-for
  T Index -> (map (/. Entry (head (tail Entry))) (reverse (cc.lookup Index T))))

(define cc.status
  true -> "present"
  false -> "absent"
  unknown -> "unknown")

(define cc.parity-finding
  T [D S R] [DC SC RC] Exemptions ->
    (do (cc.step)
        (let DS (cc.rows-for T D)
             SS (cc.rows-for T S)
             RS (reverse (cc.lookup R T))
             Status (map (/. Truth (cc.status Truth)) [(cc.truth DS DC) (cc.truth SS SC) (cc.truth RS RC)])
          [T Status [DS SS RS] [DC SC RC] (cc.exemption T Status Exemptions)])))

(define cc.compatible-statuses?
  [] [] -> true
  [Expected | Rest] [Actual | Others] ->
    (and (or (= Actual "unknown") (= Expected Actual))
         (cc.compatible-statuses? Rest Others))
  _ _ -> false)

(define cc.parity-exemption-obsolete?
  [E Status _] Findings Closed Cache ->
    (let Matches (cc.lookup Findings (cc.shape E Cache))
         Actual (if (empty? Matches)
                    (map (/. Complete (cc.status (cc.truth [] Complete))) Closed)
                    (head (tail (head Matches))))
      \\ A missing surface in a fully closed universe is an obsolete exemption.
      (or (= Status ["present" "present" "present"])
          (and (empty? Matches) (not (element? "unknown" Actual)))
          (not (cc.compatible-statuses? Status Actual)))))

(define cc.surface-collisions
  Tag Surfaces -> (map (/. T [Tag T]) (cc.duplicate Surfaces)))

(define cc.parity-findings
  Declared Static DeclaredClosed StaticClosed Exemptions [Universe Attributed RuntimeClosed] ->
    (map (/. T (cc.parity-finding T [Declared Static Attributed]
                                  [DeclaredClosed StaticClosed RuntimeClosed] Exemptions))
         Universe))

(define cc.parity-obsolete
  Exemptions DC SC Cache [Findings RC] ->
    (if (empty? Exemptions) []
        (let Index (cc.index Findings (/. F (head F)))
          (cc.filter (/. E (cc.parity-exemption-obsolete? E Index [DC SC RC] Cache)) Exemptions))))

(define cc.parity
  [D DC DB] [S SC SB] Runtime Targets Exemptions Checks ->
    (let Cache (shen.dict 8)
         Declared (map (/. Row (cc.canonical-row Row Cache)) D)
         Static (map (/. Row (cc.canonical-row Row Cache)) S)
         DD (map (/. Row (head Row)) Declared)
         SS (map (/. Row (head Row)) Static)
         Candidates (cc.unique (append DD SS))
         DeclaredCollisions (cc.surface-collisions "colliding-declared-surfaces" DD)
         StaticCollisions (cc.surface-collisions "colliding-static-surfaces" SS)
         DeclaredClosed (and DC (empty? DeclaredCollisions))
         StaticClosed (and SC (empty? StaticCollisions))
         DeclaredSupport (cc.index Declared (/. Row (head Row)))
         StaticSupport (cc.index Static (/. Row (head Row)))
         ExemptionIndex (cc.exemptions Exemptions Cache)
      (cc.reconcile-with
        Candidates (map (/. T (do (cc.step) (cc.shape T Cache))) Targets) Runtime
        (append DB SB) (append DeclaredCollisions StaticCollisions)
        [DeclaredClosed StaticClosed]
        (/. State (cc.parity-findings DeclaredSupport StaticSupport
                                      DeclaredClosed StaticClosed ExemptionIndex State))
        (/. State (cc.parity-obsolete Exemptions DeclaredClosed StaticClosed Cache State))
        Checks Cache)))

(define cc.judge-parity
  [StaticScope RuntimeScope ContractScope] Static Runtime Contract Targets Exemptions Checks ->
    (cc.parity (cc.admit "contract" ContractScope Contract)
               (cc.admit "static" StaticScope Static)
               (cc.admit "observe" RuntimeScope Runtime)
               Targets Exemptions Checks))
