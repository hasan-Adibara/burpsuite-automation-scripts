# Burp Suite automation: the scanner is only as honest as its session

An authenticated scan that silently loses its session is worse than no scan at all. It is a scan that reports confidently on the login page for three hours while the actual authenticated surface goes untested, and it looks identical to a successful run in the task list. I have inherited more engagements than I can count where the previous tester's "authenticated scan complete" artifact was, on inspection, three hundred requests to /login and a findings list of nothing. Burp automation is not a tooling problem -- it is a session-economics problem, and every rule you write is either paying the session tax or pretending it does not exist.

## The session tax

Here is the frame that organizes everything below: the session tax. Every request your tooling sends spends a little session validity, and the validity is spent on a clock you do not control -- expiry timers, CSRF rotation, lockout counters on the target side, and rate-limit windows at the WAF. A scanner at 80 requests per minute against a 20-minute session expiry spends the entire budget of session trust without ever buying a renewal unless you engineered one. Run the arithmetic: 80 requests/minute times 20 minutes is 1,600 requests per session lifetime, and a scan queue of 12,000 requests needs 8 renewals -- so if your session rule is not renewing, 87.5 percent of your scan ran anonymously and you will find out in week two, manually, when a client asks why no authenticated findings exist. The tax also explains lockouts: a naive login-per-request macro turns those 8 renewals into 8 login events per task thread per hour, and with four threads that is a credential-stuffing shape that any halfway-serious WAF blocks, usually taking your test IP with it mid-assessment.

## Session handling: the rule ordering that decides everything

The working pattern is three rules in strict order, and the order is the whole design:

```
Rule 1 (scope: target host + /api/*): "probe session validity"
  -> runs macro "check session" (GET /api/me)
  -> on match of 401/redirect-to-login: run rule 2
Rule 2: "renew session"
  -> runs macro "login": GET /login (extract CSRF token)
     POST /login (token + test creds), verify Set-Cookie
Rule 3: never exists. No suite-wide rules, no per-request logins.
```

Three details separate this from the failure mode. First, the validity probe must be cheap and separate: one GET per request batch, not a login per request. Second, the token extraction is position-based -- extract the anti-CSRF value with the strict marker pair around it (the hidden input's own name attribute), not a generic regex for `value="..."`, because login pages carry many quoted values and the macro will happily steal a nonce that is not a nonce. Third, the rule scope is the host plus the directory you are testing, never "all tools": a suite-wide rule rewrites your Repeater requests too, including the ones where you are deliberately replaying an expired-token path to characterize the expiry behavior -- the rule and the test fight each other and the test loses quietly.

## Match and replace: a curated portfolio, not a collection

Every M+R rule should earn residence with a specific engagement story. The permanent set:

| Rule | Purpose | Why it stays |
|---|---|---|
| Authorization header swap | two-context testing: attacker creds live, victim creds on M+R | fastest horizontal-authz workflow; diff responses in one click |
| Duplicate-parameter append | `role=user&role=admin` parser differentials | one rule surfaces first/last/concat behavior |
| Highlight stack traces | mark `at com.`, tracebacks, version strings in-flight | findings surface during review, not in week two |
| Strip Cache-Control on test runs | force cacheable responses during cache-key testing | testing cache behavior with cache disabled is self-sabotage |
| User-Agent pin per engagement | keep the tooling fingerprint constant and documented | consistency beats cleverness for the report's reproducibility |

The discipline is the reverse of how most testers accumulate rules: never add a rule because it seems generally useful, add it when a specific engagement needed it, and delete it when the engagement ends unless it earned permanent residence. A rules list nobody remembers the purpose of is a config-drift surface you carry into every future engagement -- I once watched a stale rule silently rewrite every `Content-Type: application/json` to form-encoded on a client's API, and the scanner dutifully reported the whole API as broken.

## The operator decision path: two forks, two wrong turns

Fork one: scan keeps testing as anonymous. The tempting fix -- the wrong turn -- is to make the login macro fire on every request so the session is always fresh. It feels correct and it is the most expensive possible answer: it multiplies login events past any WAF tolerance, triggers the account lockout you were warned about in the rules of engagement, and in the worst case I have witnessed, converted a web assessment into an incident-response call because the SOC saw 400 logins in an hour from one IP. The right move is the probe-then-renew pattern above, scoped and ordered, with the probe cheap enough to run forever.

Fork two: the scanner reports nothing on an endpoint you know handles uploads. The tempting conclusion -- the second wrong turn -- is to record "no findings" and move on. Active scanners handle multipart bodies badly: they corrupt the file, the parser rejects it, and the scanner logs silence. The right move is manual insertion-point work on exactly those endpoint classes -- content-type confusion, double extensions, path traversal in filenames -- run from Repeater where you control every byte. A scanner's silence is a statistic about the scanner, not about the endpoint. Why would anyone trust a null result from a tool that just mangled the request? Nobody should, and yet "scanner found nothing" ends up in reports every week.

## Quantitative reality: budgets, rates, and what they buy

Numbers that decide scan design on a real engagement. Session expiry at 20 minutes and 80 requests/minute gives 1,600 requests per renewal; at 8 threads the renewal cadence is one login macro per 3.3 minutes of wall clock, which stays under every lockout threshold I have encountered (typically 10-30 failures, and these are successes anyway). Rate limiting: a WAF tolerating 60 requests/second sustained will still flag a scanner that bursts to its connection-pool maximum on a single directory; cap Burp's engine at 30-40 requests/second with a 50 ms variation and the traffic shape stays under response-time-based anomaly detection. Active scan time scales with insertion points, not with endpoints: a REST endpoint with 6 parameters generates roughly 400-800 scanner requests from Burp's default payloads, so a 200-endpoint API at 8 endpoints/second of scan rate is a 3-4 hour job with insertion-point scoping and a 30+ hour job without -- the scoping decision is the difference between finishing in a change window and being kicked off the network mid-scan. And the 404-probe budget: Burp's directory-discovery pass generates its own request volume; on a rate-limited target, run it out of hours or not at all, because 404 bursts are the single most-watched scan signature on modern WAFs.

## Extender: the hundred-line solutions

Each snippet under a hundred lines, commented, existing because manual effort was the bottleneck. The request differ: fires on proxy traffic, stores a normalized fingerprint per endpoint, and flags when visually identical requests produced structurally different responses -- this is how parser differentials and cache-key confusion surface without a manual diff ritual. The JWT re-signer: swap the alg header, re-sign with a chosen secret from a right-click menu, so alg-confusion testing stops being a second-window Python session (and stop at proving signature acceptance -- a forged admin token demonstrated against your own test account, nothing further). The GraphQL operation extractor: pull every operation from captured traffic into a testable list, because GraphQL authorization testing fails when you only test the operations you happened to click in ten minutes of browsing. None of these are novel; all of them exist because the manual version was the rate limiter on the engagement.

## Opsec and cost accounting: what the tooling spends

Rank the automation by what it spends at the target. Passive proxy traffic: free -- it is your own browsing. Match-and-replace testing: one extra request per original, cheap, and the duplicate-parameter trick lives entirely inside already-sent requests. Session-renewal macros: a handful of logins per hour, invisible if the cadence matches human rhythm, loud if it does not. Active scanning: the first genuinely noisy act -- thousands of requests, mutation shapes, and 404 bursts; it needs a rate budget agreed with the client and announced in the kickoff. Credential attacks via Intruder: only against the designated test account, only under the agreed lockout, because nothing ends an engagement faster than locking a finance director out at month-end close. And the quietest cost, the one people forget: every M+R rule and every Extender hook is running against traffic you have not personally read -- which is why the standing rule is nothing enters a report without a hand-verified request/response pair, because scanner confidence is a statistic and the report needs evidence.

## Failure modes: how each mechanism breaks

The session rule that works in the lab and fails on-site: the target rotates the CSRF token per response, so the macro's second request uses a token from the first -- the fix is a two-macro chain where extraction and submission share one macro execution, and the symptom to recognize is a 400 on exactly the second macro step, every time. The macro that logs in successfully but the scan still tests anonymously: cookie scope -- the target sets the session cookie on a subdomain path your rule's cookie-jar handling does not cover, and the tell is a valid Set-Cookie in the macro history with no Cookie header on the scan requests. The scanner that reports 500s across a directory: your own M+R rule rewriting a header the application validates strictly; check the rules list before blaming the app. The probe endpoint that lies: an application that answers 200 on /api/me even when logged out (state in the body, not the status), which means your validity probe must match on a body marker, and the wrong recovery -- switching to login-per-request -- reintroduces the lockout failure. Every failure has a signature; reading the signature takes one macro-history inspection, and guessing takes a WAF block.

## The dialectic: the hardened target, honestly

The strongest version of the defense: per-request CSRF tokens, short session expiry with server-side revocation, device binding on session cookies, WAF with per-source rate limits and bot fingerprinting, lockout on the login endpoint, and HSTS plus mTLS on the app tier. Stated that way, automated testing genuinely suffers -- raw Burp active scans against such a stack produce noise, blocks, and little else, and I have assessed targets where the correct automation posture was "proxy-only, everything manual." The bypass evolution: automation moves from the wire to the harness. Where a WAF fingerprints tooling, the working pattern is driving the same request logic through the browser session itself (CDP-driven, real fingerprint, real TLS stack) with Burp in the middle as the inspection layer rather than the request engine -- the scanner's request shapes never appear because the browser makes the requests. Session binding falls to the same evolution: the harness holds the bound device context legitimately, and the test targets authorization logic (which binding does not protect) rather than transport. Where the defense genuinely holds: bulk vulnerability scanning, which a modern bot-management stack really does make expensive, and credential brute force, which lockout plus device risk scoring has largely priced out. The honest summary: hardening moved the cheapest automated attacks to the expensive tier, and it moved the tester -- not the vulnerability classes -- to the harness.

## End-to-end trace: one request through the session machinery

Follow one artifact: a single POST to /api/v2/transfer issued by the active scanner at 14:31. Hop 1: the scanner emits the request from an insertion point with the session cookie captured at login, four minutes after the last renewal. Hop 2: before release, session rule 1 fires the validity macro -- GET /api/me returns 200 with the account marker, so no renewal is triggered; cost of this decision: one extra request. Hop 3: match-and-replace applies the engagement's pinned User-Agent and nothing else; the token-rotation rule is scoped to /api/v1/* and correctly ignores this path. Hop 4: the request leaves with the session cookie, hits the WAF at 34 requests/second aggregate -- under the agreed 40. Hop 5: the application rotates the CSRF token in its response; the NEXT request from this thread carries a stale token and Hop 2's probe still passes, because validity and CSRF freshness are different clocks -- this is the three-clocks trap (session validity, token freshness, rate window) and the design above fails safe: a stale-token 400 causes one retry through the macro, not a cascade. Hop 6: the response passes the highlighter rule, which flags an `at com.` fragment in a 500 for this request; the fragment becomes a finding candidate with a hand-verified reproduction in Repeater. Total automated spend on one transfer request: two extra requests and zero logins, and the finding that matters was caught by a rule whose entire job was to be reading while the scanner was busy.

## Actor tiers on automation

Script kiddie: default Burp active scan, full scope, no session rules, and the resulting traffic shape -- unthrottled bursts, 404 storms, anonymous drift -- is the most-banned fingerprint in every WAF's starter rule set. Organized intrusion set: no Burp at all in the classic sense; they drive requests through curated harnesses at human-shaped rates, and their automation is invisible precisely because it was written to be -- probe-then-renew logic, jittered cadence, per-session state. Advanced actor: skips the scanner entirely and automates only the discovery half -- one pass of endpoint extraction from JS bundles, then hand-crafted requests per endpoint, because at that tier each request is a decision and no engine's mutation strategy is worth the noise. What this predicts for defenders: tier one fills the WAF logs with what everyone's rules already catch; tier two shows up as low-volume traffic with correct sessions and slightly wrong parameter behavior -- which is a detection problem about logic, not volume; and tier three barely appears, which is why your API-layer authorization logging matters more than any request-rate rule.

## Detection engineering: the automation shape

```KQL
// Authenticated-scan shape: high-volume, single-source, low-entropy paths
let window = 10m;
AppGatewayAccessLogs
| where TimeGenerated > ago(window)
| summarize
    reqs = count(),
    distinct_paths = dcount(Path),
    err4xx = countif(HttpStatusCode between 400 and 499),
    avg_len = avg(ResponseSize_d)
    by ClientIP, bin(TimeGenerated, window)
| where reqs > 400
    and distinct_paths > 60
    and err4xx > 0.3 * reqs
| project ClientIP, reqs, distinct_paths, err4xx
```

False-positive budget: a monolith SPA polling several endpoints per client can exceed 400 requests per 10 minutes, but not with 60-plus distinct 404-ing paths -- budget roughly one false positive per week per 10,000 users and accept it, because the rule's job is to catch the tier-one scanner shape and tier two defeats it anyway. The rule's real value is the conversation it starts: if a legitimate authenticated test is running, the client knows the source IP; anything else with this shape is either an unannounced pentest or an actual adversary, and both deserve a phone call.

## What I would hunt next

Three surfaces this topic implies that my own engagements keep underexploring. First, session-state divergence: the same request sequence replayed across two sessions should produce isomorphic state; a differ for server-side state (not just responses) would catch broken object-level authorization that per-request testing misses. Second, macro durability against per-response token rotation: build the token-coupled macro-chain pattern into a reusable module, because every modern framework I test now rotates, and every engagement re-solves it by hand. Third, the harness tier's own signature: CDP-driven traffic has protocol-level tells (Websocket frame cadence, header ordering) that nobody is logging yet -- I would baseline my own harness traffic against human traffic and see what a sensor with enough patience could see.

## Proof of concept

`v5-poc/burpsuite-automation-scripts-poc.py` is the offline half of the session machinery as code: it builds the probe-then-renew session rule set in Burp's REST-ish API conventions against an in-memory request/response fixture, compiles the match-and-replace portfolio, and runs a selftest proving the rule ordering, the positional token extraction, and the duplicate-parameter compiler all behave. It needs no Burp instance -- it is the logic Burp would drive, testable in any lab. On run it exits 0 with:

```python
        rule = build_session_rules(HOST)
        plan = plan_request(rule, REQUEST_WITH_STALE_COOKIE)
        assert plan["actions"] == ["probe", "renew"], plan
        token = extract_token(LOGIN_HTML, "csrf_token")
        assert token == "9f8e7d6c", token
```

Expected output shape: `[SELFTEST] rule order: probe -> renew (login-per-request rejected)`, `[SELFTEST] token extracted positionally: 9f8e7d6c`, `[SELFTEST] M+R: 2 rules applied, 1 skipped by scope`, closing `[SELFTEST] ok (7 checks)`. Wire the same plan function to Burp's actual API and the workflow carries over unchanged.

## The lab

`v5-lab/burpsuite-automation-scripts-lab.yml` stands up a juice-shop-class vulnerable target plus a mitmproxy sidecar as the inspection layer, with the header recipe walking target startup, the deliberate expired-session scenario (short session TTL on the target), and replaying the poc's session-plan logic against real traffic -- under 15 minutes on any Linux host, and the poc itself runs with no infrastructure at all.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

## The senior layer

### Where it breaks at scale
Match-replace rules and macros are the known craft; the senior surface is *session-state automation as an exploitation enabler* — the multi-step flows (login ceremony, MFA enrollment, the token rotation that breaks every naive replay) automated precisely enough that vulnerability testing across the flow becomes possible, because the hardest bugs live past the third request. At scale the automation is honest about Burp's boundaries: where the extension model struggles and raw Python with proxy passthrough takes over.

### The advanced variant
Two disciplines past macros: *the custom extension points* (session-handling triggers keyed on response signatures, the request-template engine for parameterized replay, and the in-tool checks that flag interesting responses automatically — the suite should notice what you would notice, then show you everything it flagged), and *the evidence pipeline* (each interesting exchange auto-exported with request, response, and context metadata, formatted for the finding template — the tooling should make the report write itself, because the analyst's hours belong to thinking). The advanced suite is versioned with the methodology it serves.

### The hand-off
The Python side of the pipeline is `python-pentest-toolkit`; the methodology the automation serves is `web-pentest-methodology` and `api-security-testing-lab`; the report it feeds is `pentest-report-templates`.
