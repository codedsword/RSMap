#!/usr/bin/env python3
"""RSMap <-> sqlmap parity harness (AUTHORIZED LOCAL TESTING ONLY).

Anchors both tools to ground truth read straight from the testbox MariaDB:
if rsmap == truth and sqlmap == truth, they are one-to-one. Prints a PASS/FAIL
table and exits non-zero if any rsmap fact is wrong or any detection differs.
"""
import json
import os
import re
import subprocess
import sys

REPO = os.environ["REPO"]
BASE = os.environ["BASE"]
OUT = os.environ["OUT"]
RSMAP = os.path.join(REPO, "target", "release", "rsmap")
SQLMAP = "sqlmap"
SQLMAP_OUT = os.path.join(OUT, "sqlmap")
import pymysql

DBH = dict(host="127.0.0.1", port=int(os.environ["DB_PORT"]),
           user="webapp", password="webapp", database="shopdb")

results = []  # (case, rsmap, sqlmap, truth, verdict)

def rec(case, r, s, t, ok):
    v = "XFAIL" if ok is None else ("PASS" if ok else "FAIL")
    results.append((case, r, s, t, v))

# ---------------- ground truth ----------------
def truth():
    c = pymysql.connect(**DBH); cur = c.cursor()
    def one(q): cur.execute(q); return cur.fetchone()[0]
    def col(q): cur.execute(q); return [r[0] for r in cur.fetchall()]
    T = {}
    T["banner"] = one("SELECT version()")
    T["current_user"] = one("SELECT CURRENT_USER()")
    T["current_db"] = one("SELECT DATABASE()")
    T["users"] = set(col("SELECT DISTINCT user FROM mysql.user"))
    T["dbs"] = set(col("SELECT schema_name FROM information_schema.schemata"))
    T["tables"] = set(col("SELECT table_name FROM information_schema.tables "
                          "WHERE table_schema='shopdb'"))
    cur.execute("SELECT column_name,column_type FROM information_schema.columns "
                "WHERE table_schema='shopdb' AND table_name='users'")
    T["columns"] = {(n, ty) for n, ty in cur.fetchall()}
    cur.execute("SELECT id,username,bio FROM users ORDER BY id")
    T["dump"] = {tuple("NULL" if v is None else str(v) for v in r)
                 for r in cur.fetchall()}
    T["secret"] = one("SELECT secret FROM secrets WHERE id=1")
    c.close()
    return T

# ---------------- rsmap ----------------
def rsmap_json(args):
    p = subprocess.run([RSMAP, *args, "--output-format", "json", "--batch"],
                       capture_output=True, text=True)
    docs, dec, s = [], json.JSONDecoder(), p.stdout.strip()
    i = 0
    while i < len(s):
        while i < len(s) and s[i] not in "{[":
            i += 1
        if i >= len(s):
            break
        obj, end = dec.raw_decode(s[i:])
        docs.append(obj); i += end
    return p.returncode, docs

def rsmap_detect(url, extra=()):
    rc, docs = rsmap_json(["-u", url, *extra, "--technique", "BEUT"])
    pts = docs[0]["points"] if docs else []
    tech = {{"BooleanBlind":"B","Error":"E","Union":"U","TimeBlind":"T"}[p["technique"]]
            for p in pts}
    dbms = next((p["dbms"] for p in pts if p["dbms"]), None)
    return tech, dbms, bool(pts)

def rsmap_enum():
    rc, docs = rsmap_json([
        "-u", f"{BASE}/num?id=1", "--technique", "BEUT",
        "--banner", "--current-user", "--current-db", "--users", "--dbs",
        "-D", "shopdb", "-T", "users", "--tables", "--columns", "--dump",
        "--sql-query", "SELECT secret FROM shopdb.secrets WHERE id=1"])
    e = docs[1]
    F = {}
    F["banner"] = e.get("banner")
    F["current_user"] = e.get("current_user")
    F["current_db"] = e.get("current_db")
    F["users"] = set(e.get("users") or [])
    F["dbs"] = set(e.get("dbs") or [])
    F["tables"] = set(e["tables"][0][1]) if e.get("tables") else set()
    F["columns"] = {(n, ty) for n, ty in e["columns"][0]["columns"]} if e.get("columns") else set()
    F["dump"] = {tuple("NULL" if v is None else str(v) for v in row)
                 for row in e["dump"]["rows"]} if e.get("dump") else set()
    F["secret"] = e["sql_query"][1] if e.get("sql_query") else None
    return F

def rsmap_exit(url, extra=()):
    return subprocess.run([RSMAP, "-u", url, *extra, "--batch"],
                          capture_output=True, text=True).returncode

# ---------------- sqlmap ----------------
def sqlmap(args, quiet=True):
    cmd = [SQLMAP, *args, "--batch", "--flush-session",
           "--output-dir", SQLMAP_OUT]
    cmd += ["-v0"] if quiet else ["-v1"]
    return subprocess.run(cmd, capture_output=True, text=True).stdout

def sm_techniques(text):
    m = {"boolean-based blind": "B", "error-based": "E",
         "UNION query": "U", "time-based blind": "T"}
    out = set()
    for t in re.findall(r"^\s*Type:\s*(.+)$", text, re.M):
        for k, v in m.items():
            if k in t:
                out.add(v)
    return out

def sm_one(text, label):
    m = re.search(rf"{label}:\s*'([^']*)'", text)
    return m.group(1) if m else None

def sm_list(text, header):
    # Lines "[*] value" following a "<header> [N]:" line, until a blank line.
    lines = text.splitlines()
    out = []
    i = 0
    while i < len(lines):
        if re.search(rf"{header}\s*\[\d+\]:", lines[i]):
            i += 1
            while i < len(lines) and lines[i].strip().startswith("[*]"):
                out.append(lines[i].strip()[3:].strip())
                i += 1
            break
        i += 1
    return out

def sm_box_single(text, after):
    # Single-column ascii box appearing after a line matching `after`.
    lines = text.splitlines()
    vals, started, idx = [], False, None
    for i, ln in enumerate(lines):
        if idx is None and re.search(after, ln):
            idx = i
    if idx is None:
        return []
    for ln in lines[idx:]:
        s = ln.strip()
        if s.startswith("|"):
            cell = s.strip("|").strip()
            if cell and cell.lower() != "table":
                vals.append(cell)
        elif vals and s.startswith("+"):
            if started:
                break
            started = True
    return vals

def sm_columns(text):
    # 2-col box: | Column | Type |
    out = set()
    for ln in text.splitlines():
        s = ln.strip()
        if s.startswith("|") and s.count("|") >= 3:
            parts = [p.strip() for p in s.strip("|").split("|")]
            if len(parts) == 2 and parts[0] and parts[0] != "Column":
                out.add((parts[0], parts[1]))
    return out

def sm_dump_csv():
    import glob
    cands = glob.glob(os.path.join(SQLMAP_OUT, "*", "dump", "shopdb", "users.csv"))
    if not cands:
        return None
    import csv
    rows = set()
    with open(cands[0], newline="") as f:
        for d in csv.DictReader(f):
            def g(k):
                v = d.get(k, "")
                return "NULL" if v in ("", None) else v
            rows.add((g("id"), g("username"), g("bio")))
    return rows

def usernames(items):
    out = set()
    for it in items:
        m = re.search(r"'?([A-Za-z0-9_.]+)'?(?:@| |$)", it)
        out.add((m.group(1) if m else it))
    return out

# ================= run =================
def main():
    os.makedirs(SQLMAP_OUT, exist_ok=True)
    T = truth()
    bannerpfx = T["banner"].split("-")[0] + "-MariaDB"  # e.g. 12.3.4-MariaDB

    # ---- A. detection + techniques ----
    for name, url, extra in [
        ("detect /num", f"{BASE}/num?id=1", ()),
        ("detect /str", f"{BASE}/str?name=alice", ()),
    ]:
        r_t, r_dbms, r_inj = rsmap_detect(url, extra)
        s_out = sqlmap(["-u", url, "--technique", "BEUT"], quiet=False)
        s_t = sm_techniques(s_out)
        rec(f"{name}: techniques", "".join(sorted(r_t)), "".join(sorted(s_t)),
            "BETU", r_t == {"B", "E", "U", "T"} and r_t == s_t)
        rec(f"{name}: dbms", r_dbms, "MySQL" if "MySQL" in s_out or s_t else "?",
            "MySQL", r_dbms == "MySql")

    # ---- B. enumeration parity (vs truth) ----
    F = rsmap_enum()
    s_out = sqlmap([
        "-u", f"{BASE}/num?id=1", "--technique", "BEU",
        "--banner", "--current-user", "--current-db", "--users", "--dbs",
        "-D", "shopdb", "-T", "users", "--tables", "--columns", "--dump"])
    sm = {
        "banner": sm_one(s_out, "banner"),
        "current_user": sm_one(s_out, "current user"),
        "current_db": sm_one(s_out, "current database"),
        "users": usernames(sm_list(s_out, "database management system users")),
        "dbs": set(sm_list(s_out, "available databases")),
        "tables": set(sm_box_single(s_out, r"\[\d+ tables\]")),
        "columns": sm_columns(s_out),
        "dump": sm_dump_csv(),
    }

    def cmp_set(key, rsv, smv, tv, norm=lambda x: x):
        r_ok = norm(rsv) == norm(tv)
        both = rsv is not None and smv is not None
        s_ok = both and norm(smv) == norm(tv)
        rec(f"enum: {key}",
            f"{len(rsv)} items" if isinstance(rsv, set) else rsv,
            ("UNPARSED" if smv is None else (f"{len(smv)} items" if isinstance(smv, set) else smv)),
            f"{len(tv)} items" if isinstance(tv, set) else tv,
            r_ok and (s_ok or smv is None and False))
        return r_ok, s_ok

    # banner: compare on the MariaDB version prefix
    rec("enum: banner",
        F["banner"], sm["banner"], bannerpfx,
        (F["banner"] or "").startswith(T["banner"]) and (sm["banner"] or "").startswith(bannerpfx.split("-")[0]))
    rec("enum: current_user", F["current_user"], sm["current_user"], T["current_user"],
        F["current_user"] == T["current_user"] and (sm["current_user"] or "").startswith(T["current_user"].split("@")[0]))
    rec("enum: current_db", F["current_db"], sm["current_db"], T["current_db"],
        F["current_db"] == T["current_db"] and sm["current_db"] == T["current_db"])
    for key in ("users", "dbs", "tables", "columns", "dump"):
        rsv, smv, tv = F[key], sm[key], T[key]
        r_ok = rsv == tv
        s_ok = smv is not None and smv == tv
        verdict = r_ok and s_ok
        rec(f"enum: {key}", f"{len(rsv)}={sorted(rsv) if key!='columns' else len(rsv)}" if key in ("users","dbs","tables") else f"{len(rsv)} items",
            "UNPARSED" if smv is None else f"{len(smv)} items",
            f"{len(tv)} items", verdict)
    rec("enum: secret (--sql-query)", F["secret"], "(n/a)", T["secret"],
        F["secret"] == T["secret"])

    # ---- C. injection places (rsmap vs sqlmap: injectable?) ----
    places = [
        ("place: POST body", f"{BASE}/login", ["--data", "user=alice&pw=secret"],
         ["-u", f"{BASE}/login", "--data", "user=alice&pw=secret", "--technique", "U"]),
        ("place: Cookie (lvl2)", f"{BASE}/pref", ["--cookie", "uid=1", "--level", "2"],
         ["-u", f"{BASE}/pref", "--cookie", "uid=1", "--technique", "U", "--level", "2"]),
        ("place: Header (lvl3)", f"{BASE}/track", ["-H", "X-User-Id: 1", "--level", "3"],
         ["-u", f"{BASE}/track", "-H", "X-User-Id: 1*", "--technique", "U", "--level", "3"]),
    ]
    for name, url, rextra, sargs in places:
        _, _, r_inj = rsmap_detect(url, rextra)
        s_out = sqlmap(sargs, quiet=False)
        s_inj = ("is vulnerable" in s_out
                 or "the following injection point" in s_out
                 or bool(sm_techniques(s_out)))
        rec(name, "injectable" if r_inj else "clean",
            "injectable" if s_inj else "clean", "injectable", r_inj and s_inj)

    # raw request file (-r) rsmap-only
    reqf = os.path.join(os.environ["TESTBOX"], "requests", "get.txt")
    rc, docs = rsmap_json(["-r", reqf, "--technique", "U"])
    rinj = bool(docs and docs[0]["points"])
    rec("place: raw -r file", "injectable" if rinj else "clean", "(rsmap)", "injectable", rinj)

    # ---- D. forced retrieval channels (rsmap): each must read the banner ----
    for ch, label in [("U", "UNION"), ("E", "error"), ("B", "boolean")]:
        rc, docs = rsmap_json(["-u", f"{BASE}/num?id=1", "--technique", ch, "--banner"])
        val = docs[1].get("banner") if len(docs) > 1 else None
        ok = val is not None and T["banner"].split("-")[0] in val
        rec(f"channel {label}: banner", val, "(rsmap)", bannerpfx, ok)
    # blind boolean read of current_db on /blind
    rc, docs = rsmap_json(["-u", f"{BASE}/blind?id=1", "--technique", "B", "--current-db"])
    val = docs[1].get("current_db") if len(docs) > 1 else None
    rec("channel boolean /blind: current_db", val, "(rsmap)", T["current_db"], val == T["current_db"])

    # ---- E. exit codes (rsmap) ----
    rec("exit: /num (vuln)", rsmap_exit(f"{BASE}/num?id=1"), "(rsmap)", 0, rsmap_exit(f"{BASE}/num?id=1") == 0)
    rec("exit: /safe (clean)", rsmap_exit(f"{BASE}/safe?id=1"), "(rsmap)", 1, rsmap_exit(f"{BASE}/safe?id=1") == 1)
    rec("exit: no params (usage)", rsmap_exit(f"{BASE}/safe"), "(rsmap)", 2, rsmap_exit(f"{BASE}/safe") == 2)

    # ---- report ----
    w = max(len(c) for c, *_ in results)
    print(f"\n{'CASE':<{w}}  {'RSMAP':<22}  {'SQLMAP':<16}  {'TRUTH':<16}  VERDICT")
    print("-" * (w + 70))
    fails = xfails = 0
    for c, r, s, t, v in results:
        if v == "FAIL":
            fails += 1
        if v == "XFAIL":
            xfails += 1
        print(f"{c:<{w}}  {str(r):<22.22}  {str(s):<16.16}  {str(t):<16.16}  {v}")
    print("-" * (w + 70))
    print(f"{len(results)} checks, {fails} FAIL, {xfails} XFAIL (known gap)")
    if xfails:
        print("XFAIL: header injection (-H) is unimplemented in rsmap "
              "(parse.rs makes no Place::Header params); sqlmap injects it.")
    sys.exit(1 if fails else 0)

if __name__ == "__main__":
    main()
