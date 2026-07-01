"""
techdetect.py - Technology fingerprinting via headers, cookies, HTML body
"""
import re

TECH_DB = {
    "WordPress":   {"html":[r"wp-content",r"wp-includes",r"/wp-json/"]},
    "Drupal":      {"html":[r"Drupal\.settings",r"/sites/default/files"],"headers":["x-drupal-cache"]},
    "Joomla":      {"html":[r"/media/jui/",r"Joomla!"]},
    "Laravel":     {"cookies":["laravel_session","xsrf-token"]},
    "Django":      {"cookies":["csrftoken"],"headers":["x-frame-options"]},
    "Express.js":  {"headers":["x-powered-by: express"]},
    "ASP.NET":     {"headers":["x-aspnet-version","x-powered-by: asp.net"],"cookies":["asp.net_sessionid","__requestverificationtoken"]},
    "PHP":         {"headers":["x-powered-by: php"],"cookies":["phpsessid"]},
    "Ruby on Rails":{"headers":["x-runtime","x-request-id"],"cookies":["_session_id"]},
    "Spring Boot": {"headers":["x-application-context"]},
    "Nginx":       {"headers":["server: nginx"]},
    "Apache":      {"headers":["server: apache"]},
    "IIS":         {"headers":["server: microsoft-iis"]},
    "Cloudflare Server":{"headers":["server: cloudflare"]},
    "React":       {"html":[r"__react",r"react-root",r"data-reactroot",r"_next/static"]},
    "Vue.js":      {"html":[r"__vue__",r"data-v-",r"vue\.min\.js"]},
    "Angular":     {"html":[r"ng-version",r"ng-app",r"angular\.min\.js"]},
    "jQuery":      {"html":[r"jquery(\.min)?\.js"]},
    "Bootstrap":   {"html":[r"bootstrap(\.min)?\.css",r"bootstrap(\.min)?\.js"]},
    "Shopify":     {"html":[r"cdn\.shopify\.com"],"headers":["x-shopify-stage"]},
    "Magento":     {"html":[r"/skin/frontend/",r"Mage\.Cookies"]},
    "Wix":         {"html":[r"wixstatic\.com",r"wix\.com"]},
    "Squarespace": {"html":[r"squarespace\.com",r"static\.squarespace"]},
    "Piwik/Matomo":{"html":[r"piwik\.js",r"matomo\.js"]},
    "Google Analytics":{"html":[r"google-analytics\.com/analytics\.js",r"gtag\("]},
    "Cloudflare Rocket Loader":{"html":[r"rocket-loader"]},
}

def detect_tech(headers, body, cookies_txt=""):
    lh = {k.lower(): str(v).lower() for k,v in headers.items()}
    hblob = "; ".join(f"{k}: {v}" for k,v in lh.items())
    ck = (cookies_txt or "").lower()
    bs = (body or "")[:25000]
    found = []
    for tech, sig in TECH_DB.items():
        hit = any(h in hblob for h in sig.get("headers",[]))
        if not hit: hit = any(c in ck for c in sig.get("cookies",[]))
        if not hit: hit = any(re.search(p, bs, re.I) for p in sig.get("html",[]))
        if hit: found.append(tech)
    return found
