"""
takeover.py - Subdomain takeover fingerprint detection
"""
TAKEOVER_DB = {
    "GitHub Pages":    "there isn't a github pages site here",
    "Heroku":          "no such app",
    "Amazon S3":       "the specified bucket does not exist",
    "Shopify":         "sorry, this shop is currently unavailable",
    "Unbounce":        "the requested url was not found on this server",
    "Tumblr":          "there's nothing here",
    "WordPress.com":   "do you want to register",
    "Fastly":          "fastly error: unknown domain",
    "Pantheon":        "the gods are wise",
    "Surge.sh":        "project not found",
    "Bitbucket":       "repository not found",
    "Zendesk":         "help center closed",
    "Netlify":         "not found - request id",
    "CloudFront":      "the request could not be satisfied",
    "Webflow":         "the page you are looking for doesn't exist",
    "Ghost":           "the thing you were looking for is no longer here",
    "HubSpot":         "domain not found in hubspot",
    "Readme.io":       "project doesnt exist... yet",
}

def check_takeover(body):
    if not body: return None
    bl = body.lower()
    for platform, fp in TAKEOVER_DB.items():
        if fp in bl: return platform
    return None
