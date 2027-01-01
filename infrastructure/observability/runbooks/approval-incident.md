# Runbook: Approval backlog and response-action verification failures

**Alerts:** `PhishGuardApprovalBacklogHigh`,
`PhishGuardApprovalOldestPendingTooOld`,
`PhishGuardActionVerificationFailures`

**Severity:** critical (verification failure) / warning (backlog)

## Principles

- Response actions (mailbox remediation, blocking, quarantine, etc.) are
  **proposal → human approval → execution → read-back verification**.
- An action is never reported as completed until an independent read-back
  confirms the intended state. A verification failure must remain
  `verification_failed`, trigger this runbook, and be surfaced to the approver.
- Automatic destructive actions are out of scope unless a tenant explicitly
  opts in to a narrowly defined, reversible playbook with its own approval
  policy and audit trail.
- Every transition is written to the append-only audit trail with actor,
  timestamp, target and result (never secrets or raw message contents).

## Verification failure (critical)

1. Immediately identify the affected action(s):
   - `phishguard_action_verification_failures_total` (increased in the last 15
     minutes) and the related audit-log entries for the action IDs.
   - Do **not** retry blindly: partial or ambiguous state can be made worse.
2. Determine the failure mode:
   - Target mailbox/message already moved/removed → likely benign drift;
     confirm with the provider console/API, record evidence.
   - Provider API error/timeout during read-back → provider incident; pause the
     `actions` queue consumer for this tenant (`kubectl scale`/routing) if
     failures are widespread, or disable the action type via configuration.
   - Read-back shows the action was never applied → execution bug or revoked
     credentials; rotate/repair credentials and leave the action in
     `verification_failed` for manual handling.
   - Read-back shows an unexpected change (different message/scope) → treat as
     a security incident: preserve logs, notify the security owner and the
     affected tenant admin, follow `secret-exposure.md` if credentials are
     implicated.
3. Communicate to the approver/tenant: the action is **not** confirmed; state
   what was observed and the manual step to take.
4. Only after the root cause is fixed and the target state is verified should a
   new action be proposed. Never flip an old action to `completed` manually
   without evidence.

## Backlog / stale pending approvals (warning)

1. `phishguard_approvals_pending` > 25 for 15 minutes, or oldest pending approval
   > 1 hour:
   - Are approval notifications being delivered? Check SMTP relay health and
     the worker queue `actions`/notification tasks.
   - Are approvers able to sign in (SSO/MFA provider healthy)? Check auth
     failure rate and provider status.
   - Is the UI/API for approvals returning errors? Check API 5xx by route.
2. Pending approvals expire per policy (TTL). Verify the maintenance job is
   expiring stale approvals and notifying requesters; if the `maintenance`
   queue is stalled, see `investigation-stuck.md`.
3. If a single tenant is generating excessive proposals, review whether the
   playbook is too noisy or the tenant is under a phishing wave; adjust the
   tenant's playbook settings rather than auto-approving.

## Auditing

- Check that each approval has: requester, approver (distinct user), decision,
  timestamp, and that self-approval is rejected by policy.
- Review audit-log integrity expectations with the security owner if entries
  are missing or out of order.

## Close-out

- Verification failures: zero for 24 hours after the fix, and every affected
  action resolved with a documented outcome.
- Backlog: pending approvals below 10 and oldest age under 30 minutes.
