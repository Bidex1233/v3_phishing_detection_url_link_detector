"""URL analysis module for the SMS phishing detector (v3).

Text only: links are parsed and scored as strings. Nothing is ever opened.
"""
import re
import difflib
from urllib.parse import urlparse

import joblib
import pandas as pd
import tldextract

# offline suffix list built into tldextract (no internet lookup)
extractor = tldextract.TLDExtract(suffix_list_urls=())

TLDS = "com|net|org|ng|co|io|ly|do|info|xyz|top|click|link|site|online|app|me|cc|tk|ml|ga|gq|cf|icu|biz|us|uk|work|live|shop"
URL_PATTERN = re.compile(
    r"(?:https?://|www\.)[^\s<>\"']+"
    r"|(?<![@\w.-])[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:" + TLDS + r")\b(?:/[^\s<>\"']*)?",
    re.IGNORECASE,
)

SHORTENERS = {"bit.ly", "bit.do", "tinyurl.com", "t.co", "goo.gl", "is.gd",
              "cutt.ly", "rb.gy", "ow.ly", "tiny.cc", "shorturl.at"}
RISKY_TLDS = {"xyz", "top", "click", "link", "work", "icu", "tk", "ml",
              "ga", "gq", "cf", "live", "shop", "site", "online"}
BRANDS = ["gtbank", "gtb", "zenith", "access", "uba", "firstbank", "fcmb", "sterling",
          "wema", "opay", "kuda", "palmpay", "moniepoint", "paystack", "flutterwave",
          "mtn", "airtel", "glo", "jamb", "waec", "cbn", "paypal", "netflix", "google",
          "facebook", "whatsapp", "instagram", "binance", "dstv",
          "spotify", "youtube", "amazon", "microsoft", "apple", "linkedin", "twitter",
          "github", "yahoo", "jumia", "konga", "piggyvest", "cowrywise", "remita", "nimc"]
LOGIN_WORDS = ["login", "signin", "verify", "secure", "update", "confirm",
               "account", "bvn", "otp", "pin", "password", "unlock", "claim", "reward"]

POPULAR = set()  # filled by load_url_model()


def normalize(u):
    u = u.strip().lower()
    u = re.sub(r"^https?://", "", u)
    u = re.sub(r"^www\.", "", u)
    return u.rstrip("/")


def extract_urls(text):
    found = [m.group(0).rstrip(".,;:!?)\"'") for m in URL_PATTERN.finditer(text)]
    seen, out = set(), []
    for u in found:
        if u.lower() not in seen:
            seen.add(u.lower())
            out.append(u)
    return out


def url_features(url):
    has_scheme = bool(re.match(r"^https?://", url, re.I))
    parsed = urlparse(url if has_scheme else "http://" + url)
    host = (parsed.hostname or "").lower()
    ext = extractor(host)
    label = ext.domain
    path_query = parsed.path + ("?" + parsed.query if parsed.query else "")
    tokens = set(re.split(r"[^a-z0-9]+", (host + " " + path_query).lower()))

    brand_hit = any(b in tokens for b in BRANDS)
    brand_exact = any(b == label for b in BRANDS)
    typo = int(any(len(b) >= 5 and p != b and
                   difflib.SequenceMatcher(None, p, b).ratio() >= 0.8
                   for b in BRANDS for p in label.split("-")))

    return {
        "url_length": len(url),
        "num_dots_host": max(0, host.count(".") - ext.suffix.count(".") - 1),
        "subdomain_depth": len(ext.subdomain.split(".")) if ext.subdomain else 0,
        "is_ip": int(bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host))),
        "has_at": int("@" in url),
        "hyphens_in_domain": label.count("-"),
        "digits_in_domain": sum(c.isdigit() for c in label),
        "https": int(url.lower().startswith("https")),
        "is_shortener": int(ext.top_domain_under_public_suffix in SHORTENERS),
        "risky_tld": int(ext.suffix.split(".")[-1] in RISKY_TLDS),
        "brand_misuse": int(brand_hit and not brand_exact),
        "brand_official": int(brand_exact and ext.suffix.split(".")[-1] not in RISKY_TLDS),
        "typosquat": typo,
        "popular_domain": int(ext.top_domain_under_public_suffix in POPULAR),
        "login_words": sum(w in tokens for w in LOGIN_WORDS),
        "path_length": len(parsed.path),
        "num_params": parsed.query.count("="),
    }


def load_url_model(model_path="url_model_v3.joblib", popular_path="popular_domains.txt"):
    """Load the saved URL model and the popular-domain list."""
    global POPULAR
    with open(popular_path) as f:
        POPULAR = set(line.strip().lower() for line in f if line.strip())
    return joblib.load(model_path)


def explain(feats):
    """Plain-English reasons, built from the same features the model sees."""
    reasons = []
    if feats["brand_misuse"]:
        reasons.append("uses a bank/brand name but is not that brand's real domain")
    if feats["typosquat"]:
        reasons.append("the name is a misspelling of a well-known brand")
    if feats["risky_tld"]:
        reasons.append("ends in an address type often used by scam sites")
    if feats["is_shortener"]:
        reasons.append("is a shortened link that hides the real destination")
    if feats["is_ip"]:
        reasons.append("uses a raw number address instead of a name")
    if feats["has_at"]:
        reasons.append("contains an '@' sign, a known trick to hide the real address")
    if feats["login_words"] >= 2:
        reasons.append("contains several 'login / verify / claim' style words")
    if feats["num_dots_host"] >= 2:
        reasons.append("has many extra sub-parts before the main domain")
    return reasons


def analyze_links(text, bundle):
    """Return a list of {url, risk, reasons} for every link found in a message."""
    results = []
    for raw in extract_urls(text):
        clean = normalize(raw)
        feats = url_features(clean)
        feats["host_length"] = len(clean.split("/")[0])
        row = pd.DataFrame([feats])[bundle["columns"]]
        risk = float(bundle["model"].predict_proba(row)[0][1])
        results.append({"url": raw, "risk": risk, "reasons": explain(feats)})
    return results


def combine(text_risk, link_results, url_weight=0.6):
    """Noisy-OR: either signal can raise the final risk; neither can lower it.

    The weight (0.6) is a hand-chosen design value, not learned, because there is
    no dataset of messages paired with their links.
    """
    if not link_results:
        return text_risk
    worst = max(r["risk"] for r in link_results)
    return 1 - (1 - text_risk) * (1 - url_weight * worst)
