---- MODULE Archive ----
EXTENDS Naturals
VARIABLES owner, files, manifest
vars == <<owner, files, manifest>>
Writers == {1, 2}
Init == owner = 0 /\ files = 0 /\ manifest = 0
Reserve(w) == /\ owner = 0 /\ owner' = w /\ UNCHANGED <<files, manifest>>
Copy(w) == /\ owner = w /\ files < 4 /\ files' = files + 1 /\ UNCHANGED <<owner, manifest>>
Publish(w) == /\ owner = w /\ files = 4 /\ manifest = 0 /\ manifest' = w /\ UNCHANGED <<owner, files>>
Next == \E w \in Writers : Reserve(w) \/ Copy(w) \/ Publish(w)
Spec == Init /\ [][Next]_vars
Complete == manifest # 0 => (files = 4 /\ manifest = owner)
Exclusive == [] [owner # 0 => owner' = owner]_vars
Frozen == [] [manifest # 0 => UNCHANGED vars]_vars
====
