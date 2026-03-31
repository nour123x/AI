"""
Smart Bug Detector
==================
GSoC 2026 - Nour Wael
Analyzes GitHub commits and flags high-risk code areas likely to contain bugs.
"""

import urllib.request
import urllib.parse
import json
import re


# ── Config ───────────────────────────────────────────────────────────────────
GITHUB_API = "https://api.github.com"
HEADERS = {
    "Accept": "application/vnd.github+json",
    "User-Agent": "SmartBugDetector/1.0"
}

# Keywords that historically correlate with bug-prone code
BUG_KEYWORDS = {
    "critical": ["null", "none", "undefined", "segfault", "overflow", "crash",
                 "exception", "error", "fatal", "corrupt"],
    "high":     ["fix", "bug", "patch", "hotfix", "revert", "broken",
                 "incorrect", "wrong", "fail", "issue"],
    "medium":   ["todo", "hack", "workaround", "temporary", "temp", "refactor",
                 "cleanup", "deprecat", "legacy"],
    "low":      ["update", "change", "modify", "adjust", "tweak", "minor"],
}

RISKY_PATTERNS = [
    (r"catch\s*\(\s*\)", "Empty catch block"),
    (r"except:\s*pass", "Bare except pass"),
    (r"==\s*null", "Null comparison without type check"),
    (r"eval\s*\(", "Use of eval()"),
    (r"TODO|FIXME|HACK|XXX", "Unresolved TODO/FIXME"),
    (r"password|secret|token|api_key", "Potential hardcoded secret"),
    (r"except Exception as e:\s*\n\s*pass", "Swallowed exception"),
]


# ── GitHub API helpers ────────────────────────────────────────────────────────
def github_get(path, params=None):
    url = f"{GITHUB_API}{path}"
    if params:
        url += "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers=HEADERS)
    try:
        with urllib.request.urlopen(req, timeout=10) as res:
            return json.loads(res.read().decode())
    except Exception as e:
        print(f"  [!] API error: {e}")
        return None


def fetch_commits(owner, repo, max_commits=30):
    data = github_get(f"/repos/{owner}/{repo}/commits", {
        "per_page": max_commits
    })
    return data or []


def fetch_commit_detail(owner, repo, sha):
    return github_get(f"/repos/{owner}/{repo}/commits/{sha}")


# ── Risk Scoring ──────────────────────────────────────────────────────────────
def score_commit_message(message):
    score = 0
    reasons = []
    msg = message.lower()

    for level, keywords in BUG_KEYWORDS.items():
        for kw in keywords:
            if kw in msg:
                pts = {"critical": 5, "high": 3, "medium": 2, "low": 1}[level]
                score += pts
                reasons.append(f'[{level.upper()}] keyword "{kw}" in message')
                break

    return score, reasons


def score_commit_files(files):
    score = 0
    reasons = []

    for f in files:
        filename = f.get("filename", "")
        patch = f.get("patch", "") or ""
        additions = f.get("additions", 0)
        deletions = f.get("deletions", 0)
        changes = f.get("changes", 0)

        # Large change = higher risk
        if changes > 200:
            score += 4
            reasons.append(f"{filename}: large change ({changes} lines)")
        elif changes > 50:
            score += 2
            reasons.append(f"{filename}: moderate change ({changes} lines)")

        # High deletion ratio = risky refactor
        if deletions > 0 and additions > 0:
            ratio = deletions / (additions + deletions)
            if ratio > 0.6:
                score += 3
                reasons.append(f"{filename}: high deletion ratio ({int(ratio*100)}%)")

        # Risky file types
        if filename.endswith((".config", ".env", ".yml", ".yaml", ".json")):
            score += 2
            reasons.append(f"{filename}: config/env file modified")

        # Pattern matching on patch
        for pattern, desc in RISKY_PATTERNS:
            if re.search(pattern, patch, re.IGNORECASE):
                score += 3
                reasons.append(f"{filename}: {desc}")

    return score, reasons


def get_risk_level(score):
    if score >= 15:
        return "🔴 CRITICAL"
    elif score >= 8:
        return "🟠 HIGH"
    elif score >= 4:
        return "🟡 MEDIUM"
    else:
        return "🟢 LOW"


# ── Display ───────────────────────────────────────────────────────────────────
def print_banner():
    print("\n" + "═" * 60)
    print("   🐛  Smart Bug Detector")
    print("   GSoC 2026 — Nour Wael")
    print("═" * 60)


def print_commit(rank, commit, msg_score, file_score, msg_reasons, file_reasons):
    total = msg_score + file_score
    risk  = get_risk_level(total)
    sha   = commit["sha"][:7]
    msg   = commit["commit"]["message"].split("\n")[0][:60]
    author = commit["commit"]["author"]["name"]
    date   = commit["commit"]["author"]["date"][:10]
    url    = commit["html_url"]

    print(f"\n  #{rank}  [{sha}] {msg}")
    print(f"       👤 {author}   📅 {date}")
    print(f"       🔗 {url}")
    print(f"       {risk}   ⭐ Risk Score: {total}")

    all_reasons = msg_reasons + file_reasons
    if all_reasons:
        print(f"       ⚠️  Reasons:")
        for r in all_reasons[:4]:
            print(f"          → {r}")


# ── Main ──────────────────────────────────────────────────────────────────────
def main():
    print_banner()

    print("\n📌 Enter the GitHub repo you want to analyze for bugs.")
    print("   Example: tensorflow/tensorflow  or  django/django\n")

    repo_input = input("  Repo (owner/name): ").strip()
    if "/" not in repo_input:
        print("  [!] Please use the format: owner/repo")
        return

    owner, repo = repo_input.split("/", 1)

    print(f"\n🔍 Fetching recent commits from {owner}/{repo} ...")
    commits = fetch_commits(owner, repo, max_commits=20)

    if not commits:
        print("  [!] No commits found or repo not accessible.")
        return

    print(f"  ✅ Found {len(commits)} commits. Analyzing risk...\n")

    print("📊 How many high-risk commits to show? (1-10, default 5)")
    top_n_input = input("  Number: ").strip()
    top_n = int(top_n_input) if top_n_input.isdigit() else 5
    top_n = max(1, min(10, top_n))

    # Analyze each commit
    results = []
    for i, commit in enumerate(commits):
        sha = commit["sha"]
        msg = commit["commit"]["message"]

        print(f"  Analyzing commit {i+1}/{len(commits)}: {sha[:7]}...", end="\r")

        msg_score, msg_reasons = score_commit_message(msg)

        # Fetch file details
        detail = fetch_commit_detail(owner, repo, sha)
        files = detail.get("files", []) if detail else []
        file_score, file_reasons = score_commit_files(files)

        total = msg_score + file_score
        results.append((total, msg_score, file_score, msg_reasons, file_reasons, commit))

    print(" " * 60, end="\r")  # clear progress line

    # Sort by risk score
    results.sort(key=lambda x: x[0], reverse=True)

    print(f"\n{'═'*60}")
    print(f"  🚨 Top {top_n} Riskiest Commits:")
    print(f"{'═'*60}")

    for rank, (total, ms, fs, mr, fr, commit) in enumerate(results[:top_n], 1):
        print_commit(rank, commit, ms, fs, mr, fr)

    # Summary
    critical = sum(1 for r in results if r[0] >= 15)
    high     = sum(1 for r in results if 8 <= r[0] < 15)
    medium   = sum(1 for r in results if 4 <= r[0] < 8)
    low      = sum(1 for r in results if r[0] < 4)

    print(f"\n{'═'*60}")
    print(f"  📊 Risk Summary ({len(commits)} commits analyzed):")
    print(f"     🔴 Critical: {critical}   🟠 High: {high}   🟡 Medium: {medium}   🟢 Low: {low}")
    print(f"{'═'*60}")
    print("  💡 Tip: Focus your code review on CRITICAL & HIGH risk commits!")
    print(f"{'═'*60}\n")


if __name__ == "__main__":
    main()
