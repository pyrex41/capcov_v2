\\ LF-delimited UTF-8 JSON. Input is decoded as data and never evaluated.

(define cc.read-frame
  B -> (cc.read-byte B (read-byte (stinput))))

(define cc.read-byte
  B -1 -> eof where (= (buffer.builder-length B) 0)
  B -1 -> (simple-error "truncated worker frame")
  B 10 -> (json.decode (buffer.finish B) [])
  B N -> (cc.read-frame (buffer.append-byte! B N)))

(define cc.dispatch
  ["echo" Payload] -> ["ok" Payload]
  ["judge" Budget Scope Static Runtime Targets Exemptions] ->
    (let Start (inferences)
         Limit (+ Start (json.integer Budget))
         _ (maxinferences Limit)
         Result (cc.judge Scope Static Runtime Targets Exemptions Limit)
      Result)
  ["judge-parity" Budget Scope Static Runtime Contract Targets Exemptions] ->
    (cc.judge-parity Budget Scope Static Runtime Contract Targets Exemptions)
  _ -> (simple-error "unknown worker request"))

(define cc.serve
  eof -> done
  Request -> (do (pr (json.stringify (trap-error (cc.dispatch Request) (/. E ["error" (error-to-string E)])) []) (stoutput))
                 (pr (n->string 10) (stoutput))
                 (cc.serve (cc.read-frame (buffer.builder 1048576)))))

(define cc.main
  -> (cc.serve (cc.read-frame (buffer.builder 1048576))))

\\ The four coverage rules apply only to known truth values.
(defprolog cc.coverage
  true true "both" <--;
  true false "static_only" <--;
  false true "runtime_only" <--;
  false false "neither" <--;
  unknown _ "unresolved" <--;
  _ unknown "unresolved" <--;)

(define cc.cell
  S R Limit -> (let Cell (prolog? (cc.coverage (receive S) (receive R) C) (return C))
                  (if (> (inferences) Limit)
                      (simple-error "worker inference budget exhausted")
                      Cell)))

(define cc.truth
  [_ | _] _ -> true
  [] true -> false
  [] false -> unknown)

(define cc.parts
  "" Part Parts -> (reverse [Part | Parts])
  (@s "/" Tail) Part Parts -> (cc.parts Tail "" [Part | Parts])
  (@s C Tail) Part Parts -> (cc.parts Tail (@s Part C) Parts))

(define cc.parameter?
  (@s "{" Tail) -> (cc.ends-parameter (reverse (explode Tail)))
  _ -> false)

(define cc.ends-parameter
  ["}" _ | _] -> true
  _ -> false)

(define cc.match-parts
  [] [] -> true
  [X | Xs] [Y | Ys] -> (and (or (= X Y) (and (cc.parameter? X) (not (= Y ""))))
                              (cc.match-parts Xs Ys))
  _ _ -> false)

(define cc.matches
  [Method Pattern] [Method Path] -> (cc.match-parts (cc.parts Pattern "" [])
                                                     (cc.parts Path "" []))
  _ _ -> false)

(define cc.candidates
  Raw Static -> (let Exact (cc.filter (/. S (= Raw S)) Static)
                  (if (empty? Exact)
                      (cc.filter (/. S (cc.matches S Raw)) Static)
                      Exact)))

(define cc.attribute
  Row Static -> (let Raw (head Row) (cc.attribution Raw Row (cc.candidates Raw Static))))

(define cc.attribution
  Raw Row [] -> [Raw Row]
  _ Row [Surface] -> [Surface Row]
  _ Row _ -> [null Row])

(define cc.support
  Surface Static Attributed ->
    [(cc.filter (/. Row (= Surface (head Row))) Static)
     (map (/. Entry (head (tail Entry)))
          (cc.filter (/. Entry (= Surface (head Entry))) Attributed))])

(define cc.ambiguity
  [null [Raw | _]] -> ["ambiguous-route-match" Raw])

(define cc.duplicate
  Xs -> (cc.unique (cc.duplicates Xs)))

(define cc.duplicates
  [] -> []
  [X | Xs] -> [X | (cc.duplicates Xs)] where (element? X Xs)
  [_ | Xs] -> (cc.duplicates Xs))

(define cc.unique
  [] -> []
  [X | Xs] -> [X | (cc.unique (cc.filter (/. Y (not (= X Y))) Xs))])

(define cc.exemption
  _ _ [] -> null
  Surface Cell [[Surface Cell Reason] | _] -> Reason
  Surface Cell [_ | Rest] -> (cc.exemption Surface Cell Rest))

(define cc.finding
  Surface S R SC RC Exemptions Limit ->
    (let Cell (cc.cell (cc.truth S SC) (cc.truth R RC) Limit)
      [Surface Cell S R SC RC (cc.exemption Surface Cell Exemptions)]))

(define cc.blocked
  [_ "both" | _] -> false
  [_ _ _ _ _ _ null] -> true
  _ -> false)

(define cc.obsolete
  Findings Exemptions ->
    (cc.filter (/. E (cc.some (/. F (and (= (head F) (head E))
                                  (= (head (tail F)) "both"))) Findings)) Exemptions))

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

(define cc.scope-witness
  "static" [Source Policy] -> ["static_surface" [Source Policy] "route-profile-inventory/v1"]
  "static" Scope -> ["static_surface" Scope "go-query-inventory/v1"]
  "contract" [Source Policy] -> ["declared_surface" [Source Policy] "openapi-path-inventory/v1"]
  "observe" Scope -> ["runtime_surface" Scope "har-capture-inventory/v1"])

(define cc.closure
  _ _ [] _ -> false
  Role Scope [W] [] -> true where (= W (cc.scope-witness Role Scope))
  _ _ _ _ -> (simple-error "unauthorized completeness witness or scope"))

(define cc.admit
  Role Scope [Role Rows Witnesses Blind] ->
    (if (cc.every (/. Row (cc.authorized-row Role Row)) Rows)
        [(map (/. Row (head (tail Row))) Rows) (cc.closure Role Scope Witnesses Blind) Blind]
        (simple-error "unauthorized evidence rows"))
  _ _ _ -> (simple-error "unauthorized producer role"))

(define cc.judge
  [StaticScope RuntimeScope] Static Runtime Targets Exemptions Limit ->
    (cc.reconcile (cc.admit "static" StaticScope Static)
                  (cc.admit "observe" RuntimeScope Runtime) Targets Exemptions Limit))

(define cc.reconcile
  [S SC SB] [R RC RB] Targets Exemptions Limit ->
    (let SS (map (/. Row (head Row)) S)
         Attributed (map (/. Row (cc.attribute Row SS)) R)
         Ambiguous (map (/. Entry (cc.ambiguity Entry))
                        (cc.filter (/. Entry (= (head Entry) null)) Attributed))
         Collisions (map (/. Surface ["colliding-static-surfaces" Surface]) (cc.duplicate SS))
         StaticClosed (and SC (empty? Collisions))
         RuntimeClosed (and RC (empty? Ambiguous))
         RR (map (/. Entry (head Entry))
                 (cc.filter (/. Entry (not (= (head Entry) null))) Attributed))
         Universe (cc.unique (append Targets (append SS RR)))
         Findings (map (/. T (cc.make-finding T (cc.support T S Attributed)
                                              StaticClosed RuntimeClosed Exemptions Limit)) Universe)
         Obsolete (cc.obsolete Findings Exemptions)
         Blind (append SB (append RB (append Collisions Ambiguous)))
         Verdict (if (or (cc.some (/. F (cc.blocked F)) Findings) (not (empty? Obsolete))
                         (not (empty? Blind)) (not StaticClosed) (not RuntimeClosed)) "fail" "pass")
      ["ok" [Verdict Findings Obsolete Blind]]))

(define cc.make-finding
  T [S R] SC RC Exemptions Limit -> (cc.finding T S R SC RC Exemptions Limit))

(define cc.some
  _ [] -> false
  F [X | Xs] -> (or (F X) (cc.some F Xs)))

(define cc.every
  _ [] -> true
  F [X | Xs] -> (and (F X) (cc.every F Xs)))

(define cc.filter
  _ [] -> []
  F [X | Xs] -> [X | (cc.filter F Xs)] where (F X)
  F [_ | Xs] -> (cc.filter F Xs))

(define cc.shape-parts
  [] -> ""
  [Part] -> (if (cc.parameter? Part) "{param}" Part)
  [Part | Rest] -> (@s (if (cc.parameter? Part) "{param}" Part) "/" (cc.shape-parts Rest)))

(define cc.shape
  [M P] -> [M (cc.shape-parts (cc.parts P "" []))])

(define cc.canonical-row
  [Surface | Rest] -> [(cc.shape Surface) [Surface | Rest]])

(define cc.rows-for
  T Rows -> (map (/. Entry (head (tail Entry))) (cc.filter (/. Entry (= T (head Entry))) Rows)))

(define cc.status
  true -> "present"
  false -> "absent"
  unknown -> "unknown")

(define cc.parity-exemption
  _ _ [] -> null
  Surface Status [[E Status Reason] | _] -> Reason where (= Surface (cc.shape E))
  Surface Status [_ | Rest] -> (cc.parity-exemption Surface Status Rest))

(define cc.parity-finding
  T [D S R] [DC SC RC] Exemptions ->
    (let DS (cc.rows-for T D)
         SS (cc.rows-for T S)
         RS (cc.rows-for T R)
         Status (map (/. Truth (cc.status Truth)) [(cc.truth DS DC) (cc.truth SS SC) (cc.truth RS RC)])
      [T Status [DS SS RS] [DC SC RC] (cc.parity-exemption T Status Exemptions)]))

(define cc.parity-blocked
  [_ ["present" "present" "present"] | _] -> false
  [_ _ _ _ null] -> true
  _ -> false)

(define cc.parity-used
  [E Status _] Findings ->
    (and (not (= Status ["present" "present" "present"]))
         (cc.some (/. F (and (= (cc.shape E) (head F)) (= Status (head (tail F))))) Findings)))

(define cc.parity
  [D DC DB] [S SC SB] [R RC RB] Targets Exemptions ->
    (let Declared (map (/. Row (cc.canonical-row Row)) D)
         Static (map (/. Row (cc.canonical-row Row)) S)
         DD (map (/. Row (head Row)) Declared)
         SS (map (/. Row (head Row)) Static)
         Candidates (cc.unique (append DD SS))
         Attributed (map (/. Row (cc.attribute Row Candidates)) R)
         Ambiguous (map (/. Entry (cc.ambiguity Entry))
                        (cc.filter (/. Entry (= (head Entry) null)) Attributed))
         Collisions (map (/. T ["colliding-static-surfaces" T]) (cc.duplicate SS))
         DeclaredClosed (and DC (empty? (cc.duplicate DD)))
         StaticClosed (and SC (empty? Collisions))
         RuntimeClosed (and RC (empty? Ambiguous))
         RR (map (/. Entry (head Entry))
                 (cc.filter (/. Entry (not (= (head Entry) null))) Attributed))
         Universe (cc.unique (append (map (/. T (cc.shape T)) Targets) (append Candidates RR)))
         Findings (map (/. T (cc.parity-finding T [Declared Static Attributed]
                             [DeclaredClosed StaticClosed RuntimeClosed] Exemptions)) Universe)
         Obsolete (cc.filter (/. E (not (cc.parity-used E Findings))) Exemptions)
         Blind (append DB (append SB (append RB (append Collisions Ambiguous))))
         Verdict (if (or (cc.some (/. F (cc.parity-blocked F)) Findings)
                         (not (empty? Obsolete)) (not (empty? Blind))
                         (not DeclaredClosed) (not StaticClosed) (not RuntimeClosed)) "fail" "pass")
      ["ok" [Verdict Findings Obsolete Blind]]))

(define cc.judge-parity
  Budget [StaticScope RuntimeScope ContractScope] Static Runtime Contract Targets Exemptions ->
    (let Limit (+ (inferences) (json.integer Budget))
         _ (maxinferences Limit)
         Result (cc.parity (cc.admit "contract" ContractScope Contract)
                           (cc.admit "static" StaticScope Static)
                           (cc.admit "observe" RuntimeScope Runtime)
                           Targets Exemptions)
      (if (> (inferences) Limit) (simple-error "worker inference budget exhausted") Result)))
