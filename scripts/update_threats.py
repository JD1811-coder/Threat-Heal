#!/usr/bin/env python3
"""
Threat Desk daily updater (cyber).

Order of work:
1. Read public/items.json (your current briefs).
2. Pull a live signal: CISA Known Exploited Vulnerabilities added in the last 7 days.
3. Ask Claude (web search ON) for new CYBER threats that matter to NZ teams.
4. REJECT any new brief that fails a check:
   - missing or malformed fields (matched to your real schema)
   - fewer than 2 source pages that actually open
   - key facts (names, numbers, CVE IDs) not found on those pages
   - a second, blind AI pass answers the quiz differently from the answer key
5. Write items.json only if something changed.

Run locally:  ANTHROPIC_API_KEY=... python scripts/update_threats.py
Self test:    python scripts/update_threats.py --selftest   (no key, no network)
"""
import copy
import datetime as dt
import ipaddress
import json
import math
import os
import re
import socket
import sys
from pathlib import Path
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parent.parent
ITEMS_PATH = ROOT / os.getenv("TD_ITEMS_PATH", "public/items.json")
MODEL = os.getenv("TD_MODEL", "claude-sonnet-5-5")
CHECK_MODEL = os.getenv("TD_CHECK_MODEL", "claude-haiku-5-5")  # cheaper model for the answer-key check
MAX_NEW = int(os.getenv("TD_MAX_NEW", "3"))
MAX_ITEMS = int(os.getenv("TD_MAX_ITEMS", "60"))
MAX_SEARCHES = int(os.getenv("TD_MAX_SEARCHES", "8"))
CATS = {c.strip() for c in os.getenv("TD_CATS", "cyber").split(",") if c.strip()}
ALL_CATS = {"cyber", "fraud", "geo", "nature"}
STATUSES = {"live", "upcoming", "past"}
LEVELS = ["Easy", "Medium", "Hard"]
UA = "Mozilla/5.0 (compatible; ThreatDeskBot/1.0)"
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def log(*a):
    print(*a, flush=True)


def nz_today():
    return dt.datetime.now(ZoneInfo("Pacific/Auckland")).date().isoformat()


# ---------------------------------------------------------------- data io
def load_items():
    if not ITEMS_PATH.exists():
        return []
    try:
        data = json.loads(ITEMS_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except json.JSONDecodeError:
        log("items.json is not valid JSON. Stopping so nothing is overwritten.")
        sys.exit(1)


def dump(items):
    return json.dumps(items, indent=2, ensure_ascii=False) + "\n"


# ---------------------------------------------------------------- live signal
def grounding():
    import requests
    lines = []
    try:
        r = requests.get(
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            timeout=30, headers={"User-Agent": UA})
        r.raise_for_status()
        cutoff = (dt.date.today() - dt.timedelta(days=7)).isoformat()
        recent = [v for v in r.json().get("vulnerabilities", []) if v.get("dateAdded", "") >= cutoff]
        for v in recent[:15]:
            lines.append(f"CISA KEV (actively exploited): {v.get('cveID')} - {v.get('vendorProject')} "
                         f"{v.get('product')} - {v.get('vulnerabilityName')} (added {v.get('dateAdded')})")
    except Exception as e:  # noqa
        lines.append(f"(CISA KEV feed unavailable: {type(e).__name__})")
    return "\n".join(lines) or "(no signals)"


# ---------------------------------------------------------------- schema example for the prompt
def compact_example(item):
    """A short copy of a real brief so the model copies your exact shape without a 12 KB prompt."""
    ex = copy.deepcopy(item)
    ex["timeline"] = ex.get("timeline", [])[:2]
    ex["facts"] = ex.get("facts", [])[:2]
    ex["actions"] = ex.get("actions", [])[:2]
    ex["sources"] = ex.get("sources", [])[:2]
    for lv in ex.get("levels", []):
        lv["qs"] = [q for q in lv.get("qs", [])[:1]]
        for q in lv["qs"]:
            q["s"] = [i for i in q.get("s", []) if i < len(ex["sources"])] or [0]
    ex["key_terms"] = ["3 to 6 exact names, numbers or CVE IDs that appear on the source pages"]
    return ex


FALLBACK_EXAMPLE = {
    "id": "short-kebab-case-id", "title": "Plain title", "cat": "cyber", "status": "live",
    "region": "New Zealand", "period": "22 Nov - 10 Dec 2026", "date": "YYYY-MM-DD",
    "headline": "One plain sentence", "summary": "What happened",
    "timeline": [{"d": "22 Nov", "t": "event"}], "facts": [{"l": "label", "v": "value"}],
    "why": "Why it matters to NZ teams", "actions": ["Concrete step"],
    "sources": [{"t": "Page title (date)", "u": "https://..."}],
    "levels": [{"name": n, "qs": [{"q": "question", "o": ["a", "b", "c", "d"], "a": 0,
                                    "e": "why it is right", "s": [0]}]} for n in LEVELS],
    "checked": "YYYY-MM-DD", "key_terms": ["3 to 6 exact strings"],
}


# ---------------------------------------------------------------- model calls
def extract_json(text):
    a, b = text.find("{"), text.rfind("}")
    if a == -1 or b <= a:
        return None
    try:
        return json.loads(text[a:b + 1])
    except json.JSONDecodeError:
        return None


def ask_model(client, today, items, signals):
    cyber = next((i for i in items if i.get("cat") == "cyber" and i.get("levels")), None)
    example = compact_example(cyber) if cyber else FALLBACK_EXAMPLE
    index = [{"id": i.get("id"), "title": i.get("title"), "status": i.get("status"),
              "cat": i.get("cat"), "date": i.get("date")} for i in items]

    system = (
        "You are the cyber threat analyst for Threat Desk, a daily cyber threat site for New Zealand teams. "
        "Cover cyber only: ransomware, data breaches, actively exploited vulnerabilities, phishing and "
        "malware campaigns, supply chain attacks, outages caused by attacks. Ignore weather, geopolitics "
        "and general crime unless the story is directly a cyber attack. "
        "Use web search. Prefer primary sources: NCSC NZ, CISA, NVD, vendor security advisories, the "
        "affected organisation's own statement, then established security news. "
        "Never invent a source, URL, figure or quote. If you cannot find a real page for a claim, leave the "
        "claim out. Write plain, simple New Zealand English with no hype. "
        "Reply with ONE JSON object and nothing else."
    )
    user = f"""Today (NZ): {today}

EXISTING BRIEFS (do not duplicate). If a new development belongs to an existing brief, do NOT create a
new one; return a status update for it instead.
{json.dumps(index, ensure_ascii=False)}

LIVE SIGNALS:
{signals}

TASK
1. Search for cyber threats from the last 3 days (a Monday run covers the weekend) that matter to New
   Zealand teams. Rank by: actively exploited now, affects software NZ organisations commonly use, NZ
   organisations named as victims, and whether a team can act on it this week. Also check upcoming cyber
   dates in the next 14 days (patch deadlines, end-of-support, major patch releases).
   Status: live = being exploited or still unfolding; upcoming = a dated deadline or release;
   past = resolved or no longer active.
2. Return up to {MAX_NEW} NEW briefs. Fewer is fine. Zero is fine. Quality over quantity.
3. Return status updates for existing briefs only when sources show a real change.

Each new brief must have EXACTLY these keys and types (this is a real brief, shortened):
{json.dumps(example, ensure_ascii=False)}

RULES FOR NEW BRIEFS
- "date" = date of the main event (YYYY-MM-DD). "checked" = {today}. "cat" = "cyber".
- At least 2 sources, each a real page you opened. Source title ends with the page date in brackets.
- "key_terms": 3 to 6 exact strings (names, numbers, CVE IDs) that appear on those source pages. Put CVE IDs in "facts" too.
- "levels": exactly 3 levels named Easy, Medium, Hard, with 4 to 6 questions each.
  Each question has "q", "o" (exactly 4 options), "a" (index 0 to 3 of the correct option),
  "e" (explanation) and "s" (list of source indexes, starting at 0, that support the answer).
  Questions must be answerable from the brief. Hard = apply to a realistic NZ workplace case.
  Spread correct answers across positions; do not always use the same index.
- "actions": concrete steps a team can do this week.

OUTPUT
{{"new_items": [ ...briefs... ], "status_updates": [{{"id": "existing-id", "status": "past", "reason": "..."}}]}}"""

    tools = [{
        "type": "web_search_20250305", "name": "web_search", "max_uses": MAX_SEARCHES,
        "user_location": {"type": "approximate", "country": "NZ", "timezone": "Pacific/Auckland"},
    }]
    messages = [{"role": "user", "content": user}]
    for _ in range(6):  # pause_turn can happen on long web-search runs
        resp = client.messages.create(model=MODEL, max_tokens=14000, system=system,
                                      tools=tools, messages=messages)
        if resp.stop_reason == "pause_turn":
            messages = [messages[0], {"role": "assistant", "content": resp.content}]
            continue
        break
    return extract_json("".join(b.text for b in resp.content if getattr(b, "type", "") == "text"))


def crosscheck_quiz(client, item):
    """Blind second pass. Returns a list of question labels where the AI disagrees with the key."""
    qs, labels = [], []
    for li, lv in enumerate(item["levels"]):
        for qi, q in enumerate(lv["qs"]):
            label = f"L{li}Q{qi}"
            labels.append((label, q["a"]))
            qs.append({"id": label, "question": q["q"], "options": q["o"]})
    brief = {k: item.get(k) for k in ("title", "summary", "timeline", "facts", "actions")}
    prompt = (
        "Answer each multiple-choice question using ONLY this brief. Reply with JSON only: "
        '{"answers": {"<id>": <option index starting at 0>}}\n\nBRIEF:\n'
        + json.dumps(brief, ensure_ascii=False) + "\n\nQUESTIONS:\n" + json.dumps(qs, ensure_ascii=False))
    resp = client.messages.create(model=CHECK_MODEL, max_tokens=3000,
                                  messages=[{"role": "user", "content": prompt}])
    data = extract_json("".join(b.text for b in resp.content if getattr(b, "type", "") == "text")) or {}
    given = data.get("answers", {})
    return [label for label, key in labels if given.get(label) != key]


# ---------------------------------------------------------------- validation
def required_keys(items):
    ex = next((i for i in items if i.get("levels")), None)
    base = set(ex.keys()) if ex else {k for k in FALLBACK_EXAMPLE if k != "key_terms"}
    return base - {"quizReviewed"}


def validate_item(it, req, existing_ids):
    errs = []
    if not isinstance(it, dict):
        return ["not an object"]
    for k in req:
        if k not in it or it[k] in (None, "", []):
            errs.append(f"missing {k}")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{2,79}", str(it.get("id", ""))):
        errs.append("bad id")
    if it.get("id") in existing_ids:
        errs.append("duplicate id")
    if it.get("cat") not in CATS:
        errs.append(f"cat must be one of {sorted(CATS)}")
    if it.get("status") not in STATUSES:
        errs.append("bad status")
    for k in ("date", "checked"):
        if not DATE_RE.match(str(it.get(k, ""))):
            errs.append(f"bad {k}")
    srcs = it.get("sources") or []
    if len(srcs) < 2 or not all(isinstance(s, dict) and str(s.get("u", "")).startswith("https://") and s.get("t")
                                for s in srcs):
        errs.append("need 2+ https sources with titles")
    if len(it.get("key_terms") or []) < 3:
        errs.append("need 3+ key_terms")
    for k in ("timeline", "facts"):
        v = it.get(k)
        if v is not None and not (isinstance(v, list) and all(isinstance(x, dict) for x in v)):
            errs.append(f"bad {k}")
    if not (isinstance(it.get("actions"), list) and all(isinstance(a, str) for a in it["actions"])):
        errs.append("bad actions")
    lv = it.get("levels")
    if not isinstance(lv, list) or [l.get("name") if isinstance(l, dict) else None for l in lv] != LEVELS:
        errs.append("levels must be exactly Easy, Medium, Hard in that order")
    else:
        for level in lv:
            qs = level.get("qs")
            if not isinstance(qs, list) or not 3 <= len(qs) <= 10:
                errs.append(f"{level['name']}: need 3 to 10 questions")
                continue
            for q in qs:
                ok = (isinstance(q, dict) and isinstance(q.get("q"), str) and q["q"].strip()
                      and isinstance(q.get("e"), str) and q["e"].strip()
                      and isinstance(q.get("o"), list) and len(q["o"]) == 4
                      and all(isinstance(o, str) and o.strip() for o in q["o"])
                      and len(set(q["o"])) == 4
                      and isinstance(q.get("a"), int) and not isinstance(q["a"], bool) and 0 <= q["a"] < 4
                      and isinstance(q.get("s"), list)
                      and all(isinstance(i, int) and 0 <= i < len(srcs) for i in q["s"]))
                if not ok:
                    errs.append(f"{level['name']}: malformed question")
                    break
    return errs


def safe_url(u):
    p = urlparse(u)
    if p.scheme != "https" or not p.hostname:
        return False
    try:
        for info in socket.getaddrinfo(p.hostname, 443):
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                return False
    except Exception:
        return False
    return True


def strip_html(html):
    html = re.sub(r"(?is)<(script|style).*?</\1>", " ", html)
    return re.sub(r"\s+", " ", re.sub(r"(?s)<[^>]+>", " ", html))


def verify_sources(it):
    """Keep only sources that open. Returns (kept_sources, lowercase page text). Question 's' indexes are remapped."""
    import requests
    kept, text, remap = [], [], {}
    for idx, s in enumerate(it["sources"]):
        u = s["u"]
        if not safe_url(u):
            log(f"   x blocked or unsafe url: {u}")
            continue
        try:
            r = requests.get(u, headers={"User-Agent": UA}, timeout=25, allow_redirects=True)
        except Exception as e:
            log(f"   x could not open {u} ({type(e).__name__})")
            continue
        if r.status_code >= 400:
            log(f"   x {r.status_code} {u}")  # 401/403/429 = bot blocked; cannot verify, so not counted
            continue
        ct = r.headers.get("content-type", "")
        body = r.text[:600000] if any(x in ct for x in ("html", "text", "json")) else ""
        text.append(strip_html(body))
        remap[idx] = len(kept)
        kept.append({"t": s["t"], "u": s["u"]})
    return kept, " ".join(text).lower(), remap


def remap_question_sources(it, remap, n_kept):
    for lv in it["levels"]:
        for q in lv["qs"]:
            q["s"] = sorted({remap[i] for i in q["s"] if i in remap}) or [0]
            q["s"] = [i for i in q["s"] if i < n_kept]


def terms_found(terms, page_text):
    hits = [t for t in terms if str(t).lower() in page_text]
    return len(hits) >= max(2, math.ceil(len(terms) / 2)), hits


# ---------------------------------------------------------------- main
def main():
    import anthropic
    if not os.getenv("ANTHROPIC_API_KEY"):
        log("ANTHROPIC_API_KEY is not set.")
        sys.exit(1)

    today = nz_today()
    items = load_items()
    before = dump(items)
    req = required_keys(items)
    ids = {i.get("id") for i in items}
    client = anthropic.Anthropic()

    log(f"Date (NZ): {today} | briefs: {len(items)} | research: {MODEL} | check: {CHECK_MODEL} | cats: {sorted(CATS)}")
    signals = grounding()
    log("Signals:\n" + signals)

    result = ask_model(client, today, items, signals) or ask_model(client, today, items, signals)
    if result is None:
        log("Model did not return valid JSON twice. Nothing changed.")
        sys.exit(1)

    changed_status = 0
    for u in result.get("status_updates", []) or []:
        for it in items:
            if it.get("id") == u.get("id") and u.get("status") in STATUSES and it.get("status") != u["status"]:
                log(f"~ {it['id']}: {it.get('status')} -> {u['status']} ({u.get('reason', '')})")
                it["status"] = u["status"]
                it["checked"] = today
                changed_status += 1

    accepted = []
    for cand in (result.get("new_items", []) or [])[:MAX_NEW]:
        name = cand.get("id", "?") if isinstance(cand, dict) else "?"
        log(f"+ checking {name}")
        errs = validate_item(cand, req, ids)
        if errs:
            log(f"   REJECT (format): {errs}")
            continue
        kept, page_text, remap = verify_sources(cand)
        if len(kept) < 2:
            log("   REJECT: fewer than 2 sources opened")
            continue
        ok, hits = terms_found(cand["key_terms"], page_text)
        if not ok:
            log(f"   REJECT: key facts not found on source pages (found {hits})")
            continue
        cand["sources"] = kept
        remap_question_sources(cand, remap, len(kept))
        bad = crosscheck_quiz(client, cand)
        if bad:
            log(f"   REJECT: quiz answer key disagrees on {bad}")
            continue
        cand["checked"] = today
        cand.pop("key_terms", None)
        cand["quizReviewed"] = False  # a human should skim new quizzes
        accepted.append(cand)
        ids.add(cand["id"])
        log("   ACCEPT")

    items = accepted + items
    if len(items) > MAX_ITEMS:  # drop oldest "past" first
        keep, drop = [], len(items) - MAX_ITEMS
        for it in reversed(items):
            if drop and it.get("status") == "past":
                drop -= 1
                continue
            keep.append(it)
        items = list(reversed(keep))[:MAX_ITEMS]

    after = dump(items)
    if after == before:
        log("No changes today.")
        return
    ITEMS_PATH.write_text(after, encoding="utf-8")
    log(f"Wrote {ITEMS_PATH.name}: +{len(accepted)} new, {changed_status} status changes.")


# ---------------------------------------------------------------- offline self test (uses YOUR real data)
def selftest():
    items = json.loads(ITEMS_PATH.read_text(encoding="utf-8")) if ITEMS_PATH.exists() else []
    req = required_keys(items)
    if items:
        # 1) every existing cyber brief must pass the same format check new briefs face
        saved_cats = set(CATS)
        CATS.update(ALL_CATS)
        for it in items:
            probe = copy.deepcopy(it)
            probe["key_terms"] = ["a", "b", "c"]
            probe["id"] = "probe-" + it["id"]
            # older briefs may have no timeline or facts; new ones must (checked by validate_item)
            errs = [e for e in validate_item(probe, req, set())
                    if not e.startswith("need 2+") and e not in ("missing timeline", "missing facts")]
            assert not errs, (it["id"], errs)
        CATS.clear(); CATS.update(saved_cats)
        log(f"validator accepts all {len(items)} existing briefs")
        base = copy.deepcopy(items[0])
    else:
        base = copy.deepcopy(FALLBACK_EXAMPLE)
        base.update(id="test-brief", date="2026-12-01", checked="2026-12-01")
    base["key_terms"] = ["alpha", "beta", "gamma"]
    base["id"] = "selftest-brief"
    base["cat"] = "cyber"
    # 2) bad briefs must be rejected
    bad = copy.deepcopy(base); bad["cat"] = "geo"
    assert any("cat must" in e for e in validate_item(bad, req, set()))
    bad = copy.deepcopy(base); bad["levels"][0]["qs"][0]["a"] = 9
    assert any("malformed" in e for e in validate_item(bad, req, set()))
    bad = copy.deepcopy(base); bad["levels"][0]["qs"][0]["s"] = [99]
    assert any("malformed" in e for e in validate_item(bad, req, set()))
    bad = copy.deepcopy(base); bad["levels"] = bad["levels"][:2]
    assert any("levels must" in e for e in validate_item(bad, req, set()))
    bad = copy.deepcopy(base); bad["sources"] = bad["sources"][:1]
    assert any("2+" in e for e in validate_item(bad, req, set()))
    assert any("duplicate" in e for e in validate_item(base, req, {"selftest-brief"}))
    # 3) helpers
    assert terms_found(["alpha", "beta", "zzz"], "alpha and beta")[0]
    assert not terms_found(["alpha", "beta", "zzz"], "nothing")[0]
    assert extract_json('ok ```json {"a": 1} ```') == {"a": 1}
    assert not safe_url("http://example.com") and not safe_url("https://127.0.0.1/x")
    # 4) source remapping keeps question links correct when a dead source is dropped
    t = copy.deepcopy(base)
    t["sources"] = [{"t": "a", "u": "https://a"}, {"t": "b", "u": "https://b"}, {"t": "c", "u": "https://c"}]
    for lv in t["levels"]:
        for q in lv["qs"]:
            q["s"] = [1, 2]
    remap_question_sources(t, {1: 0, 2: 1}, 2)  # source 0 died
    assert all(q["s"] == [0, 1] for lv in t["levels"] for q in lv["qs"])
    log("selftest passed")


if __name__ == "__main__":
    selftest() if "--selftest" in sys.argv else main()
