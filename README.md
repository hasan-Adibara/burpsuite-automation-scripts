# Burp Suite Automation Scripts

Burp Suite configuration that survives contact with real engagements: session-handling macros that do not break mid-scan, match-and-replace rules chosen deliberately rather than accumulated, and the reasoning behind each.

## Session handling: where automated testing silently fails

The classic failure: you launch an authenticated scan, the session expires twenty minutes in, and the scanner keeps working - testing everything as an anonymous user. Every finding it reports is about the login page. Every vulnerability in the authenticated surface went untested, and you only discover this when re-running manually.

The fix is a session-handling rule with a macro, but the details decide whether it works:

**Rule ordering matters.** Burp evaluates session-handling rules in list order. The token-refresh macro must run before the request leaves the tool, and the "check if session is valid" probe must be a separate macro with its own rule that triggers the login macro only on failure. A single mega-macro that logs in on every request will hammer the login endpoint, trigger account lockout, and get your test IP blocked by the WAF - I have watched all three happen.

**Scope the rule to the host, not the tool.** A rule that fires on every request suite-wide rewrites requests you did not intend to touch, including repeater requests where you are deliberately testing an expired-token path. Scope by host and directory, and exclude the endpoints where you want raw control.

**Token extraction must be position-based, not regex-lucky.** Extract the anti-CSRF token from the login response with a strict marker pair around it (the hidden input's name attribute), not a generic regex for `value="..."`, because the login page usually contains multiple quoted values and the macro will happily steal the wrong one.

## Match and replace: chosen, not collected

Every M+R rule should exist because a specific engagement needed it, and should carry a comment saying which. The set that has earned permanent residence:

- **Authorization header swap** for the two-context technique: send each request twice, once with the attacker's credentials and once with the victim's, and diff the responses. This is the fastest reliable horizontal-authz workflow, and it depends on a single M+R rule plus Burp's response comparison.
- **Duplicate-parameter injection** for backend parser-differential testing: `role=user&role=admin` surfaces which parser takes first, which takes last, and which concatenates. The three answers correspond to three different exploitation strategies.
- **Response highlighting** of stack traces, `at com.` fragments, debug fields, and version strings. Marking them in-flight means they surface during review instead of being discovered in week two when a finding makes you re-read old traffic.

## Extender snippets that solve real problems

Each snippet here is under a hundred lines, commented, and exists because manual effort was the bottleneck:

- **Request differ** - fires on every request, stores a normalized fingerprint, flags when two visually identical requests produced structurally different responses. This is how parser differentials and cache-key confusion get found without a burp-wide diff ritual.
- **JWT re-signer** - takes the token, swaps the algorithm header, and re-signs with a chosen secret, so alg-confusion testing is a right-click instead of a Python session in a second window.
- **GraphQL operation extractor** - pulls every operation from captured traffic into a list you can feed to authorization testing, because GraphQL authz testing fails when you only test the operations you happened to click.

## Scanner discipline

Insertion points are scoped per endpoint class: a file-upload endpoint gets tested for content-type and parsing behavior manually, not by an active scanner that will just corrupt the file and report nothing. Rate limits are set below what the target's WAF tolerates - a scanner that trips the WAF converts your assessment from testing into incident response. And the standing rule: nothing the scanner reports enters a report without manual verification, because scanner confidence is a statistic, not evidence.
