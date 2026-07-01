"""
cdn.py - CDN detection via response headers
"""
CDN_DB = {
    "Cloudflare":       ["cf-ray","cf-cache-status"],
    "Akamai":           ["x-akamai-transformed","akamai-origin-hop","x-check-cacheable"],
    "Fastly":           ["x-served-by","x-fastly-request-id","fastly-restarts"],
    "Amazon CloudFront":["x-amz-cf-id","x-amz-cf-pop"],
    "Azure CDN":        ["x-azure-ref","x-ms-request-id"],
    "Google Cloud CDN": ["x-goog-cache-status","x-goog-hash"],
    "StackPath":        ["x-hw","x-sp-edge"],
    "KeyCDN":           ["x-edge-location","x-cache-hits"],
    "Sucuri":           ["x-sucuri-id","x-sucuri-cache"],
    "BunnyCDN":         ["bunny-cache-time","cdn-pullzone"],
    "jsDelivr":         ["x-jsd-version"],
    "Netlify":          ["x-nf-request-id"],
    "Vercel":           ["x-vercel-id","x-vercel-cache"],
}

def detect_cdn(headers):
    lh = {k.lower(): str(v).lower() for k,v in headers.items()}
    return [name for name, sigs in CDN_DB.items()
            if any(s in lh for s in sigs)]
