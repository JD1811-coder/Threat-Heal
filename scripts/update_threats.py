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
    return json.dumps(items, indent=1, ensure_ascii=False)  # indent=1 matches the existing file, so git diffs stay small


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
def extract_json(text, need_key=None):
    """Return the LAST top-level JSON object in text (optionally one that has need_key).
    Ignores narration around it and ignores a truncated object."""
    dec, best, i = json.JSONDecoder(), None, 0
    while True:
        i = text.find("{", i)
        if i == -1:
            return best
        try:
            obj, end = dec.raw_decode(text, i)
            if isinstance(obj, dict) and (need_key is None or need_key in obj):
                best = obj
            i = end
        except json.JSONDecodeError:
            i += 1


def text_of(resp):
    return "".join(b.text for b in resp.content if getattr(b, "type", "") == "text")


def log_usage(label, resp):
    u = getattr(resp, "usage", None)
    if u:
        log(f"   [{label}] tokens in={getattr(u, 'input_tokens', '?')} out={getattr(u, 'output_tokens', '?')} stop={resp.stop_reason}")


def call_with_search(client, system, user, max_tokens):
    tools = [{
        "type": "web_search_20250305", "name": "web_search", "max_uses": MAX_SEARCHES,
        "user_location": {"type": "approximate", "country": "NZ", "timezone": "Pacific/Auckland"},
    }]
    messages = [{"role": "user", "content": user}]
    for _ in range(6):  # pause_turn can happen on long web-search runs
        resp = client.messages.create(model=MODEL, max_tokens=max_tokens, system=system,
                                      tools=tools, messages=messages)
        log_usage("research", resp)
        if resp.stop_reason == "pause_turn":
            messages = [messages[0], {"role": "assistant", "content": resp.content}]
            continue
        break
    return resp


def research(client, today, items, signals):
    """STEP 1 (web search): find candidate threats. Small answer: no quizzes, just what and where."""
    index = [{"id": i.get("id"), "title": i.get("title"), "status": i.get("status"),
              "cat": i.get("cat"), "date": i.get("date")} for i in items]
    system = (
        "You are the cyber threat analyst for Threat Desk, a daily cyber threat site for New Zealand teams. "
        "Cover cyber only: ransomware, data breaches, actively exploited vulnerabilities, phishing and "
        "malware campaigns, supply chain attacks, outages caused by attacks. Ignore weather, geopolitics "
        "and general crime unless the story is directly a cyber attack. "
        "Use web search. Prefer primary sources: NCSC NZ, CISA, NVD, vendor security advisories, the "
        "affected organisation's own statement, then established security news. "
        "Never invent a URL. Only list pages you actually opened. "
        "Keep any commentary to a minimum. Your final message must be ONE JSON object and nothing after it."
    )
    user = f"""Today (NZ): {today}

EXISTING BRIEFS (do not duplicate). If news is a development of an existing brief, do NOT add a new
candidate; give a status update for it instead:
{json.dumps(index, ensure_ascii=False)}

LIVE SIGNALS:
{signals}

TASK
1. Find cyber threats from the last 3 days (a Monday run covers the weekend) that matter to New Zealand
   teams. Rank by: actively exploited now, affects software NZ organisations commonly use, NZ organisations
   named as victims, and whether a team can act on it this week. Also check upcoming cyber dates in the next
   14 days (patch deadlines, end-of-support, big patch releases).
2. Return up to {MAX_NEW} candidates. Fewer is fine. Zero is fine.
3. Status: live = being exploited or still unfolding; upcoming = a dated deadline or release;
   past = resolved or no longer active.
4. Region is "Global" unless a source says New Zealand is specifically affected.

FINAL MESSAGE FORMAT (JSON only, keep it short):
{{"candidates": [{{"id": "short-kebab-case-id", "title": "Plain title", "cat": "cyber",
   "status": "live", "date": "YYYY-MM-DD", "region": "Global", "period": "e.g. 20 - 22 Dec 2026",
   "angle": "1-2 sentences: what happened and why NZ teams should care",
   "urls": ["https://page-you-opened-1", "https://page-you-opened-2", "https://page-you-opened-3"]}}],
  "status_updates": [{{"id": "existing-id", "status": "past", "reason": "..."}}]}}"""
    resp = call_with_search(client, system, user, 6000)
    data = extract_json(text_of(resp), "candidates")
    if data is None:
        tail = text_of(resp)[-700:]
        log(f"   research answer was not readable JSON (stop={resp.stop_reason}). End of answer was:\n   {tail!r}")
    return data


def write_brief(client, cand, pages, today, example):
    """STEP 2 (no web): write the full brief ONLY from page text we fetched ourselves."""
    docs = "\n\n".join(f"[SOURCE {i}] {p['u']}\n{p['text'][:9000]}" for i, p in enumerate(pages))
    system = (
        "You write cyber threat briefs for New Zealand teams in plain, simple New Zealand English, no hype. "
        "Use ONLY facts that appear in the SOURCE pages given. Do not add outside knowledge, numbers or quotes. "
        "If the pages do not support a fact, leave it out. Reply with ONE JSON object and nothing else."
    )
    user = f"""Today (NZ): {today}
CANDIDATE: {json.dumps({k: v for k, v in cand.items() if k != 'urls'}, ensure_ascii=False)}

SOURCE PAGES (the only material you may use):
{docs}

Write one brief with EXACTLY these keys and types (this is a real brief, shortened):
{json.dumps(example, ensure_ascii=False)}

RULES
- "id", "cat", "status", "date", "region", "period" must equal the CANDIDATE values. "checked" = {today}.
- "sources": list the pages above that you used, as {{"t": "Publisher - headline (page date)", "u": "<exact url from above>"}}.
  Use ONLY the urls given above. Use at least 2.
- "key_terms": 3 to 6 exact strings (names, numbers, CVE IDs) copied from the pages. Put CVE IDs in "facts" too.
- "levels": exactly 3 levels named Easy, Medium, Hard with 4 to 5 questions each.
  Each question: "q", "o" (exactly 4 different options), "a" (index 0 to 3 of the correct option),
  "e" (explanation), "s" (list of indexes into YOUR "sources" list, starting at 0, that support the answer).
  Questions must be answerable from the brief.
  Easy = recall one key fact. Medium = tell apart two things people confuse (affected vs fixed version,
  exploited vs not confirmed). Hard = a realistic NZ workplace case needing at least two facts together;
  every wrong option must be an action or conclusion a sensible but mistaken person would choose.
- Wrong options: believable, same kind of thing and same grammar as the right one, never silly or obviously
  extreme, but clearly wrong according to the brief. Similar length: in at least 3 of every 4 questions,
  some wrong option must be as long as or longer than the right one.
  Spread the correct answer across all four positions.
- "actions": concrete steps a team can do this week.
- "timeline" and "facts": only items the pages support."""
    resp = client.messages.create(model=MODEL, max_tokens=9000, system=system,
                                  messages=[{"role": "user", "content": user}])
    log_usage("write", resp)
    brief = extract_json(text_of(resp), "levels")
    if brief is None:
        log(f"   brief was not readable JSON (stop={resp.stop_reason})")
    return brief


def all_questions(item):
    return [q for lv in item["levels"] for q in lv["qs"]]


def length_giveaways(item):
    """Questions where the right answer is noticeably longer than every wrong one. Empty list = acceptable."""
    qs = all_questions(item)
    longest, obvious = [], []
    for q in qs:
        right = len(q["o"][q["a"]])
        other = max(len(o) for i, o in enumerate(q["o"]) if i != q["a"])
        if right > other:
            longest.append(q)
            if right > 15 and right > other * 1.2:
                obvious.append(q)
    return longest if obvious or len(longest) > len(qs) * 0.35 else []


def rebalance(client, item):
    """Ask for new wrong options only, up to twice. The right answer and its index never change."""
    for _ in range(2):
        flagged = length_giveaways(item)
        if not flagged:
            return True
        log(f"   rebalancing {len(flagged)} question(s) where length gives the answer away")
        ask = [{"id": i, "question": q["q"], "correct": q["o"][q["a"]]} for i, q in enumerate(flagged)]
        prompt = (
            "For each question write 3 NEW wrong options. Each must be believable, clearly wrong according to "
            "the brief, and at least one must be longer than the correct answer. Reply with JSON only: "
            '{"fixes": {"<id>": ["...", "...", "..."]}}\n\nBRIEF:\n'
            + json.dumps({k: item.get(k) for k in ("summary", "facts", "actions", "timeline")}, ensure_ascii=False)
            + "\n\nQUESTIONS:\n" + json.dumps(ask, ensure_ascii=False))
        resp = client.messages.create(model=MODEL, max_tokens=5000,
                                      messages=[{"role": "user", "content": prompt}])
        log_usage("rebalance", resp)
        fixes = (extract_json(text_of(resp), "fixes") or {}).get("fixes", {})
        for i, q in enumerate(flagged):
            new = fixes.get(str(i))
            right = q["o"][q["a"]]
            if (isinstance(new, list) and len(new) == 3 and all(isinstance(o, str) and o.strip() for o in new)
                    and len(set(new + [right])) == 4):
                q["o"] = new[:q["a"]] + [right] + new[q["a"]:]
    return not length_giveaways(item)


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
    log_usage("check", resp)
    given = (extract_json(text_of(resp), "answers") or {}).get("answers", {})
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


def fetch_pages(urls):
    """Open each url ourselves. Returns only pages that opened, with their text."""
    import requests
    pages, seen = [], set()
    for u in (urls or [])[:6]:
        if not isinstance(u, str) or u in seen:
            continue
        seen.add(u)
        if not safe_url(u):
            log(f"   x blocked or unsafe url: {u}")
            continue
        try:
            r = requests.get(u, headers={"User-Agent": UA}, timeout=25, allow_redirects=True)
        except Exception as e:
            log(f"   x could not open {u} ({type(e).__name__})")
            continue
        if r.status_code >= 400:
            log(f"   x {r.status_code} {u}")  # 401/403/429 = site blocks bots; cannot verify, so not used
            continue
        ct = r.headers.get("content-type", "")
        body = r.text[:600000] if any(x in ct for x in ("html", "text", "json")) else ""
        text = strip_html(body).strip()
        if len(text) < 200:
            log(f"   x almost no readable text at {u}")
            continue
        pages.append({"u": u, "text": text})
    return pages


def sources_allowed(brief, pages):
    """Every source in the brief must be a page we really opened. Returns the bad urls."""
    ok = {p["u"] for p in pages}
    return [s.get("u") for s in brief.get("sources", []) if s.get("u") not in ok]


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
    cyber = next((i for i in items if i.get("cat") == "cyber" and i.get("levels")), None)
    example = compact_example(cyber) if cyber else FALLBACK_EXAMPLE

    log(f"Date (NZ): {today} | briefs: {len(items)} | model: {MODEL} | check: {CHECK_MODEL} | cats: {sorted(CATS)}")
    signals = grounding()
    log("Signals:\n" + signals)

    log("STEP 1: research")
    result = research(client, today, items, signals) or research(client, today, items, signals)
    if result is None:
        log("Research did not return readable JSON twice. Nothing changed.")
        sys.exit(1)

    changed_status = 0
    for u in result.get("status_updates", []) or []:
        for it in items:
            if it.get("id") == u.get("id") and u.get("status") in STATUSES and it.get("status") != u["status"]:
                log(f"~ {it['id']}: {it.get('status')} -> {u['status']} ({u.get('reason', '')})")
                it["status"] = u["status"]
                it["checked"] = today
                changed_status += 1

    cands = [c for c in (result.get("candidates", []) or []) if isinstance(c, dict)][:MAX_NEW]
    log(f"STEP 2: write and check {len(cands)} candidate(s)")
    accepted = []
    for cand in cands:
        cid = str(cand.get("id", "?"))
        log(f"+ {cid}")
        if cand.get("cat") not in CATS or cid in ids:
            log("   REJECT: wrong category or id already exists")
            continue
        pages = fetch_pages(cand.get("urls"))
        if len(pages) < 2:
            log("   REJECT: fewer than 2 source pages opened")
            continue
        brief = write_brief(client, cand, pages, today, example)
        if brief is None:
            log("   REJECT: could not read the written brief")
            continue
        brief["id"], brief["cat"], brief["checked"] = cid, cand["cat"], today
        errs = validate_item(brief, req, ids)
        if errs:
            log(f"   REJECT (format): {errs}")
            continue
        bad_urls = sources_allowed(brief, pages)
        if bad_urls:
            log(f"   REJECT: brief cites pages we did not open: {bad_urls}")
            continue
        ok, hits = terms_found(brief["key_terms"], " ".join(p["text"] for p in pages).lower())
        if not ok:
            log(f"   REJECT: key facts not found on source pages (found {hits})")
            continue
        if not rebalance(client, brief):
            log("   REJECT: right answers are still guessable by length")
            continue
        bad = crosscheck_quiz(client, brief)
        if bad:
            log(f"   REJECT: quiz answer key disagrees on {bad}")
            continue
        brief.pop("key_terms", None)
        brief["quizReviewed"] = False  # a human should skim new quizzes
        accepted.append(brief)
        ids.add(cid)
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
    # 4) reply parsing survives narration, fences and a cut-off answer
    assert extract_json('Let me search {not json} ... {"candidates": []} done', "candidates") == {"candidates": []}
    assert extract_json('text {"candidates": [{"id": "x", "urls": ["https://a"') is None  # truncated
    assert extract_json('{"a": 1} then {"a": 2}') == {"a": 2}
    # length giveaway detection
    def quiz(right, wrong):
        return {"levels": [{"qs": [{"o": [right, wrong, "b", "c"], "a": 0}]}]}
    assert length_giveaways(quiz("a much longer correct answer here", "short"))
    assert not length_giveaways(quiz("short right one", "a much longer wrong answer here"))
    # 5) a brief may only cite pages we really opened
    pages = [{"u": "https://a.example/1", "text": "x"}, {"u": "https://b.example/2", "text": "y"}]
    ok_b = {"sources": [{"t": "A", "u": "https://a.example/1"}]}
    bad_b = {"sources": [{"t": "A", "u": "https://a.example/1"}, {"t": "Z", "u": "https://invented.example/9"}]}
    assert sources_allowed(ok_b, pages) == [] and sources_allowed(bad_b, pages) == ["https://invented.example/9"]
    log("selftest passed")


if __name__ == "__main__":
    selftest() if "--selftest" in sys.argv else main()
