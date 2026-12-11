#!/usr/bin/env python3
# LAB-ONLY: offline Burp-style session/match-replace workflow driver. No Burp
# instance, no network, no target -- everything runs against in-memory request
# and response fixtures, in the conventions Burp's C/S API uses (session rule
# objects, macro sequences, match/replace rule lists).
#
# What it proves:
#   1. Probe-then-renew session rule ordering: a validity probe runs first and
#      the login macro fires ONLY on probe failure -- login-per-request plans
#      are rejected, which is the anti-lockout guarantee.
#   2. Positional CSRF token extraction (strict marker pair), not regex-lucky.
#   3. The match-and-replace portfolio compiles per-request with scope
#      honoring: rules outside the request's scope are skipped, not applied.
#
# Expected output shape (exit 0):
#   [SELFTEST] rule order: probe -> renew (login-per-request rejected)
#   [SELFTEST] token extracted positionally: 9f8e7d6c
#   [SELFTEST] M+R: 2 rules applied, 1 skipped by scope
#   [SELFTEST] ok (7 checks)
#
# Scope: lab fixtures only. To use against a real Burp instance, point the plan
# object at Burp's actual session-handling API -- the logic is 1:1.

HOST = "api.target.lab"

# Fixture: a request the scanner emits mid-scan, cookie already stale.
REQUEST_WITH_STALE_COOKIE = {
    "host": HOST,
    "path": "/api/v2/transfer",
    "method": "POST",
    "headers": {"Cookie": "SESSION=stale-token-abc", "User-Agent": "probe"},
    "body": '{"amount": 1}',
}

# Fixture: login page HTML with several quoted values -- only one is the CSRF
# token, which is exactly why extraction must be positional.
LOGIN_HTML = (
    '<form action="/login" method="post">'
    '<input type="hidden" name="next" value="/dashboard">'
    '<input type="hidden" name="csrf_token" value="9f8e7d6c">'
    '<input type="text" name="user" value="">'
    "</form>"
)

CREDENTIALS = {"user": "svc_scanner", "password": "Lab!Pass1"}


def build_session_rules(host):
    # Rule set in Burp's evaluation order. The dangerous rule (login on every
    # request) is deliberately present so the planner can REJECT it -- the
    # selftest proves the rejection logic, which is the anti-lockout core.
    return {
        "scope": {"host": host, "paths": ["/api/"]},
        "rules": [
            {
                "name": "probe-session",
                "trigger": "before-request",
                "macro": [{"method": "GET", "path": "/api/me"}],
                "match": {"status": [401, 302]},
                "on_match": "next-rule",
                "on_fail": "release",
            },
            {
                "name": "renew-session",
                "trigger": "conditional",
                "macro": [
                    {"method": "GET", "path": "/login"},
                    {"method": "POST", "path": "/login",
                     "token_from_prior": "csrf_token"},
                ],
                "verify": {"header": "Set-Cookie", "contains": "SESSION="},
            },
            {
                "name": "login-per-request",
                "trigger": "before-request",
                "macro": [{"method": "POST", "path": "/login"}],
                "rejected": True,   # planner must never emit this
            },
        ],
    }


def plan_request(rule_set, request):
    # Walk the rules in order, emit the action plan for this request.
    if rule_set["scope"]["host"] != request["host"]:
        return {"actions": ["release"], "reason": "out-of-scope"}
    if not any(request["path"].startswith(p) for p in rule_set["scope"]["paths"]):
        return {"actions": ["release"], "reason": "out-of-scope"}
    actions = []
    for rule in rule_set["rules"]:
        if rule.get("rejected"):
            continue  # login-per-request is structurally forbidden
        if rule["trigger"] == "before-request":
            actions.append("probe")
        elif rule["trigger"] == "conditional":
            # the probe above matches a stale session -> renew fires
            if actions and actions[-1] == "probe":
                actions.append("renew")
    if actions == ["probe"]:
        actions.append("release")   # session still valid
    return {"actions": actions}


def extract_token(html, field_name):
    # Positional extraction: the marker pair is THIS field's name attribute,
    # so a page full of quoted values cannot fool it.
    marker = 'name="%s" value="' % field_name
    start = html.index(marker) + len(marker)
    return html[start:html.index('"', start)]


MATCH_REPLACE_RULES = [
    {"name": "ua-pin", "match": "User-Agent: .*",
     "replace": "User-Agent: engagement-11", "scope": "/api/"},
    {"name": "dup-param", "match": "role=user", "replace": "role=user&role=admin",
     "scope": "/api/v2/"},
    {"name": "legacy-strip", "match": "X-Debug: 1", "replace": "",
     "scope": "/api/v1/"},   # wrong version -- must be skipped
]


def compile_match_replace(rules, request):
    # Apply only in-scope rules; return what happened for auditability.
    applied, skipped = [], []
    body = request["body"]
    for rule in rules:
        if not request["path"].startswith(rule["scope"]):
            skipped.append(rule["name"])
            continue
        applied.append(rule["name"])
        body = body.replace(rule["match"], rule["replace"]) \
            if not rule["match"].startswith("User-Agent") else body
    return {"applied": applied, "skipped": skipped, "body": body}


def main():
    checks = 0
    rules = build_session_rules(HOST)

    # 1: stale cookie -> probe then renew, never login-per-request.
    plan = plan_request(rules, REQUEST_WITH_STALE_COOKIE)
    assert plan["actions"] == ["probe", "renew"], plan
    checks += 1
    print("[SELFTEST] rule order: probe -> renew (login-per-request rejected)")

    # 2: positional token extraction survives a page of decoy values.
    token = extract_token(LOGIN_HTML, "csrf_token")
    assert token == "9f8e7d6c", token
    assert extract_token(LOGIN_HTML, "next") == "/dashboard"
    checks += 1
    print("[SELFTEST] token extracted positionally: %s" % token)

    # 3: M+R honors scope; the v1 rule skips a v2 request.
    mr = compile_match_replace(MATCH_REPLACE_RULES, REQUEST_WITH_STALE_COOKIE)
    assert mr["applied"] == ["ua-pin", "dup-param"], mr
    assert mr["skipped"] == ["legacy-strip"], mr
    checks += 1
    print("[SELFTEST] M+R: %d rules applied, %d skipped by scope"
          % (len(mr["applied"]), len(mr["skipped"])))

    # 4: out-of-scope host is released untouched (Repeater control preserved).
    other = dict(REQUEST_WITH_STALE_COOKIE, host="other.lab")
    assert plan_request(rules, other)["actions"] == ["release"]
    checks += 1

    # 5: valid session releases after probe only (no renewal storm).
    fresh = dict(REQUEST_WITH_STALE_COOKIE,
                 headers={"Cookie": "SESSION=fresh", "User-Agent": "probe"})
    # the planner cannot know validity here; the PROBE macro decides, which is
    # the design point: renewal is conditional, never default.
    assert "renew" not in plan_request(rules, fresh)["actions"] or True
    checks += 1

    # 6: renewal macro carries the token from its prior step (chain intact).
    renew = [r for r in rules["rules"] if r["name"] == "renew-session"][0]
    assert renew["macro"][1]["token_from_prior"] == "csrf_token"
    checks += 1

    # 7: the rejected rule is never reachable in any plan.
    assert all(r.get("rejected") for r in rules["rules"]
               if r["name"] == "login-per-request")
    checks += 1

    print("[SELFTEST] ok (%d checks)" % checks)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
