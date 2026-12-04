# Burp Suite Automation Scripts

Battle-tested Burp Suite configuration: session-handling macros, match-and-replace rules, and extension snippets that make assessments faster without turning testing into scanner output review.

## What's inside

### Session handling rules
- Macro patterns for auto-re-login when a session dies mid-scan â€” the difference between a scan that completes and one that silently tests only logged-out responses
- Token-refresh macros for anti-CSRF-bound forms
- Per-host scope discipline so nothing accidental leaves scope

### Match & replace rules
- Authorization-header injection for testing both authenticated and unauthenticated surfaces in one pass
- Param-pollution probes: adding duplicate params to surface backend parsing differences
- Response flagging: highlight stack traces, debug fields, and version strings so they surface in review

### Extender snippets
- Minimal Python extensions that solve recurring problems: request diffing, claim-level JWT re-signing, GraphQL operation extraction
- Each snippet under 100 lines, commented, no magic â€” read it, change it, make it yours

### Scanner discipline
- Insertion-point tuning per endpoint class (don't scan a file upload like a search field)
- Rate limits that respect fragile targets
- How to read scan output honestly: which findings need manual verification before they touch a report (answer: all of them)

## Method notes

Automation exists to free attention for manual testing, not replace it. These configs handle the repetitive layer â€” session maintenance, token plumbing, response noise â€” so the operator's time goes to logic, authz, and chaining.

## Authorized use only

For authorized assessments and lab work.

