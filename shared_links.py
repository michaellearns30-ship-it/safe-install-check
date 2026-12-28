"""
Shared-link check for Safe Install Check.

Finds share links, room/invite links, and share pages in a repo's web files.
A link has an "off switch" when it has a token or key the owner can change,
an expiry, or a visible way for the owner to turn it off.
Token and secret values in links are masked with the scanner's mask_secret.
"""

import re
from urllib.parse import parse_qsl, urlsplit, urlunsplit

WEB_TEXT_EXTS = (".html", ".htm", ".js", ".mjs", ".jsx", ".ts", ".tsx",
                 ".json", ".md", ".txt", ".vue", ".svelte")
SHARE_PATH_WORDS = {"share", "shared", "room", "rooms", "invite", "join", "collab"}
CONTENT_PATH_WORDS = {"view", "doc", "docs", "file", "files", "canvas",
                      "board", "presentation"}
REVOKE_PATH_WORDS = {"revoke", "unshare", "disable", "delete", "remove"}
SHARE_PARAM_NAMES = {"share", "shared", "invite", "room"}
REVOCABLE_PARAM_NAMES = {"token", "key", "secret", "sig", "signature", "auth",
                         "access", "access_token", "share_token", "invite",
                         "invite_token", "code", "pass", "pwd", "password"}
EXPIRY_PARAM_NAMES = {"expires", "expire", "expiry", "exp", "ttl"}
SHARE_URL_RE = re.compile(
    r'(?i)https?://[^\s"\'<>`\\]+'
    r'|(?<![\w/])/[A-Za-z0-9_./-]*\?[^\s"\'<>`\\]+'
    r'|(?<![\w/])/(?:[A-Za-z0-9_./-]*/)?(?:share|shared|room|invite|join)[A-Za-z0-9_./-]*'
)
ANYONE_LINK_RE = re.compile(
    r"(?i)\b(?:anyone|anybody|everyone)\s+(?:who\s+has\s+the\s+link|with\s+(?:the|this)\s+link)\b"
)
REVOKE_CONTEXT_RE = re.compile(
    r"(?i)\b(?:revoke[ds]?|revoking|unshare|remove access|turn(?:s|ed)?\s+(?:it\s+)?off|"
    r"disable(?:s|d)?\s+(?:the\s+)?link|delete(?:s|d)?\s+(?:the\s+)?link|"
    r"expires?|expiry|off switch)\b"
)


def mask_share_url(url, mask_secret):
    """Hide secret/token values in the query string of a share link."""
    clean = url.replace("&amp;", "&")
    try:
        parts = urlsplit(clean)
    except Exception:
        return clean
    if not parts.query:
        return clean
    out = []
    for name, value in parse_qsl(parts.query, keep_blank_values=True):
        if name.lower() in REVOCABLE_PARAM_NAMES and value:
            out.append(f"{name}={mask_secret(value)}")
        else:
            out.append(f"{name}={value}")
    return urlunsplit((parts.scheme, parts.netloc, parts.path,
                       "&".join(out), parts.fragment))


def share_link_info(url):
    """Return link details when url shares content or gives access, else None."""
    clean = url.replace("&amp;", "&")
    try:
        parts = urlsplit(clean)
    except Exception:
        return None
    words = set()
    for seg in parts.path.lower().split("/"):
        if seg:
            words.update(w for w in re.split(r"[^a-z0-9]+", seg) if w)
    if words & REVOKE_PATH_WORDS:
        return None  # this is the off switch, not a share link
    params = parse_qsl(parts.query, keep_blank_values=True)
    names = {name.lower() for name, _ in params}
    strict_path = bool(words & SHARE_PATH_WORDS) or any(
        w.startswith("share") for w in words)
    param_share = bool(names & SHARE_PARAM_NAMES)
    tokenish = bool(names & REVOCABLE_PARAM_NAMES)
    content_path = bool(words & CONTENT_PATH_WORDS)
    if not (strict_path or param_share or (content_path and tokenish)):
        return None
    return {
        "url": mask_share_url(url, lambda v: "****" if len(v) <= 4 else "****" + v[-4:]),
        "token": tokenish,
        "expiry": bool(names & EXPIRY_PARAM_NAMES),
    }


def check_shared_links(checker, root):
    """Check web files for share links and share pages, using checker.add()."""
    web_files = []
    for f in root.rglob("*"):
        if not f.is_file() or checker.skip_in_self_scan(f, root):
            continue
        if f.suffix.lower() not in WEB_TEXT_EXTS:
            continue
        try:
            if f.stat().st_size >= 2_000_000:
                continue
        except Exception:
            continue
        web_files.append(f)
    found_any = False
    for f in sorted(web_files):
        content = checker.read_text(f)
        if not content:
            continue
        lines = content.split("\n")
        seen = set()
        for idx, line in enumerate(lines):
            lineno = idx + 1
            context = "\n".join(lines[max(0, idx - 2): idx + 3])
            line_has_url = False
            for m in SHARE_URL_RE.finditer(line):
                raw = m.group(0).rstrip(".,;:!?)]}\"'")
                info = share_link_info(raw)
                if info is None:
                    continue
                info["url"] = mask_share_url(raw, checker.mask_secret)
                key = (lineno, info["url"])
                if key in seen:
                    continue
                seen.add(key)
                line_has_url = True
                found_any = True
                if info["token"]:
                    checker.add("PASS", "Shared link: off switch",
                                "Share link has a token or key the owner can delete or change: "
                                + info["url"], str(f), lineno)
                elif info["expiry"]:
                    checker.add("PASS", "Shared link: off switch",
                                f"Share link has an expiry: {info['url']}", str(f), lineno)
                elif REVOKE_CONTEXT_RE.search(context):
                    checker.add("PASS", "Shared link: off switch",
                                "Share link has a visible way for the owner to turn it off: "
                                + info["url"], str(f), lineno)
                else:
                    checker.add("FAIL", "Shared link without off switch",
                                "Share link has no token, no expiry and no revoke control: "
                                f"{info['url']}. This link stays open after the owner turns "
                                "it off; add a token or an expiry", str(f), lineno)
                    checker.add_fix(1, str(f),
                                    f"Line {lineno}: add a token or an expiry to the share link, "
                                    "and a way for the owner to revoke it")
            if line_has_url:
                continue
            if ANYONE_LINK_RE.search(line):
                found_any = True
                if REVOKE_CONTEXT_RE.search(context):
                    checker.add("PASS", "Share page: off switch",
                                "Share page has a visible way for the owner to turn it off",
                                str(f), lineno)
                else:
                    checker.add("WARN", "Share page without off switch",
                                "Page says anyone with the link can view. This link stays open "
                                "after the owner turns it off; add a token or an expiry",
                                str(f), lineno)
                    checker.add_fix(2, str(f),
                                    f"Line {lineno}: add a token or an expiry to the share page, "
                                    "and a way for the owner to revoke it")
    if not found_any:
        checker.add("PASS", "Shared links",
                    "No share links or share pages found in web files", str(root))
