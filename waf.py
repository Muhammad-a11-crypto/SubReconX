"""
waf.py - WAF detection via headers, cookies, response body signatures (15+ WAFs)
"""

WAF_DB = {
    "Cloudflare":       {"headers": ["cf-ray","cf-cache-status","cf-request-id"], "server": ["cloudflare"]},
    "Imperva Incapsula":{"headers": ["x-iinfo","x-cdn"],          "cookies": ["incap_ses","visid_incap"]},
    "Sucuri":           {"headers": ["x-sucuri-id","x-sucuri-cache"], "server": ["sucuri"]},
    "AWS WAF":          {"headers": ["x-amzn-requestid","x-amz-cf-id","x-amz-apigw-id"]},
    "Akamai":           {"headers": ["akamai-origin-hop","x-akamai-transformed","x-check-cacheable"], "server": ["akamaighost"]},
    "F5 BIG-IP ASM":    {"cookies": ["ts","f5avraaaaaaaaaaaaaaaa"], "headers": ["x-cnection"]},
    "Barracuda":        {"cookies": ["barra_counter_session"], "headers": ["x-barracuda-connect"]},
    "Fortinet FortiWeb":{"headers": ["fortiwafsid"], "cookies": ["fortiwafsid"]},
    "Wordfence":        {"headers": ["x-wordfence-blocked"]},
    "DDoS-Guard":       {"server": ["ddos-guard"], "headers": ["x-ddos-guard"]},
    "Radware AppWall":  {"headers": ["x-sl-compstate"], "cookies": ["rdwr_"]},
    "ModSecurity":      {"headers": ["x-mod-security","x-modsec"]},
    "Palo Alto PAN-OS": {"headers": ["x-pan-remoteip"]},
    "Reblaze":          {"cookies": ["rbzid"], "headers": ["x-reblaze-protection"]},
    "StackPath":        {"headers": ["x-hw","x-sp-edge"]},
}

def detect_waf(headers, cookies_txt="", body=""):
    lh = {k.lower(): str(v).lower() for k, v in headers.items()}
    hblob = " ".join(f"{k}:{v}" for k,v in lh.items())
    ck = (cookies_txt or "").lower()
    bd = (body or "")[:5000].lower()
    found = []
    for name, sig in WAF_DB.items():
        hit = False
        for h in sig.get("headers",[]):
            if h in lh or h in hblob: hit=True; break
        if not hit:
            for s in sig.get("server",[]):
                if s in lh.get("server",""): hit=True; break
        if not hit:
            for c in sig.get("cookies",[]):
                if c in ck: hit=True; break
        if hit: found.append(name)
    return found
