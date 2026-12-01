-- Fail closed on 0021 drafts that entered external TXT verification and were
-- pruned before 0022 without an explicit reservation release or operator hold.
-- Historical domain.* audit rows store only the project UUID, so non-releasing
-- proposals (such as renaming a draft on the same candidate host) are ignored;
-- an instance administrator can still explicitly call /domain/release to switch
-- an un-released historical candidate to direct operator binding.
UPDATE projects p
SET domain_external = true
WHERE p.state = 'draft'
  AND p.candidate_host IS NOT NULL
  AND NOT p.domain_external
  AND NOT p.domain_operator_bound
  AND (
    SELECT e.action
    FROM audit_events e
    WHERE e.project_id = p.id
      AND e.action LIKE 'domain.%'
      AND e.action <> 'domain.proposed'
      AND COALESCE(e.result, 'succeeded') = 'succeeded'
    ORDER BY e.created_at DESC, e.id DESC
    LIMIT 1
  ) IN ('domain.accepted_for_txt_verification', 'domain.txt_verified');
