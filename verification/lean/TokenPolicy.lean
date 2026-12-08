namespace TokenPolicy.Stage3

def shouldRecheck (stage2Modified stage2Blocked : Bool) : Bool :=
  stage2Modified && !stage2Blocked

def recheckCount (stage2Modified stage2Blocked : Bool) : Nat :=
  if shouldRecheck stage2Modified stage2Blocked then 1 else 0

def finalTokenCount
    (stage2TokenCount stage3TokenCount : Nat)
    (stage2Modified stage2Blocked : Bool) : Nat :=
  if shouldRecheck stage2Modified stage2Blocked then
    stage3TokenCount
  else
    stage2TokenCount

theorem recheck_runs_at_most_once
    (stage2Modified stage2Blocked : Bool) :
    recheckCount stage2Modified stage2Blocked ≤ 1 := by
  cases stage2Modified <;> cases stage2Blocked <;> decide

theorem modified_unblocked_input_is_rechecked
    (stage2Modified stage2Blocked : Bool)
    (hModified : stage2Modified = true)
    (hUnblocked : stage2Blocked = false) :
    recheckCount stage2Modified stage2Blocked = 1 := by
  simp [recheckCount, shouldRecheck, hModified, hUnblocked]

theorem rechecked_token_count_is_final
    (stage2TokenCount stage3TokenCount : Nat)
    (stage2Modified stage2Blocked : Bool)
    (hModified : stage2Modified = true)
    (hUnblocked : stage2Blocked = false) :
    finalTokenCount stage2TokenCount stage3TokenCount
      stage2Modified stage2Blocked = stage3TokenCount := by
  simp [finalTokenCount, shouldRecheck, hModified, hUnblocked]

theorem skipped_recheck_preserves_stage2_count
    (stage2TokenCount stage3TokenCount : Nat)
    (stage2Modified stage2Blocked : Bool)
    (hNoRecheck : shouldRecheck stage2Modified stage2Blocked = false) :
    finalTokenCount stage2TokenCount stage3TokenCount
      stage2Modified stage2Blocked = stage2TokenCount := by
  simp [finalTokenCount, hNoRecheck]

end TokenPolicy.Stage3
