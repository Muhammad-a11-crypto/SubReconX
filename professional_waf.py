
"""
professional_waf.py
Professional score-based WAF fingerprinting engine.
"""

from dataclasses import dataclass, field
import re
from typing import Dict, List

@dataclass
class Signature:
    headers: list[str] = field(default_factory=list)
    server: list[str] = field(default_factory=list)
    cookies: list[str] = field(default_factory=list)
    body: list[str] = field(default_factory=list)
    threshold: int = 5

WAF_DB: dict[str, Signature] = {
    "Cloudflare": Signature(
        headers=["cf-ray","cf-cache-status","cf-request-id"],
        server=["cloudflare"],
        cookies=["__cf_bm","cf_clearance"],
        threshold=6
    ),
    "F5 BIG-IP ASM": Signature(
        headers=["x-wa-info","x-cnection"],
        cookies=["bigipserver","f5avr"],
        body=[
            "the requested url was rejected",
            "request rejected",
            "support id"
        ],
        threshold=6
    ),
    "Imperva Incapsula": Signature(
        headers=["x-iinfo","x-cdn"],
        cookies=["incap_ses","visid_incap"],
        threshold=5
    ),
    "Sucuri": Signature(
        headers=["x-sucuri-id","x-sucuri-cache"],
        server=["sucuri"],
        threshold=5
    ),
    "Akamai": Signature(
        headers=["akamai-origin-hop","x-akamai-transformed"],
        server=["akamaighost"],
        threshold=5
    ),
    "AWS WAF": Signature(
        headers=["x-amzn-requestid","x-amz-cf-id","x-amz-apigw-id"],
        threshold=5
    ),
    "Fortinet FortiWeb": Signature(
        headers=["fortiwafsid"],
        cookies=["fortiwafsid"],
        threshold=5
    ),
    "Barracuda": Signature(
        headers=["x-barracuda-connect"],
        cookies=["barra_counter_session"],
        threshold=5
    ),
    "ModSecurity": Signature(
        headers=["x-mod-security","x-modsec"],
        body=["mod_security","modsecurity"],
        threshold=5
    )
}

def _cookie_exists(cookie_blob: str, name: str) -> bool:
    return re.search(r'(^|;\s*)'+re.escape(name)+r'=', cookie_blob, re.I) is not None

def detect_waf(headers: Dict[str,str], cookies: str="", body: str="") -> List[dict]:
    lh = {k.lower():str(v).lower() for k,v in headers.items()}
    server = lh.get("server","")
    body = body.lower()
    cookies = cookies.lower()

    results=[]

    for waf,sig in WAF_DB.items():
        score=0
        evidence=[]

        for h in sig.headers:
            if h in lh:
                score+=3
                evidence.append(f"Header:{h}")

        for s in sig.server:
            if s in server:
                score+=4
                evidence.append(f"Server:{s}")

        for c in sig.cookies:
            if _cookie_exists(cookies,c):
                score+=4
                evidence.append(f"Cookie:{c}")

        for b in sig.body:
            if b in body:
                score+=5
                evidence.append("Body Signature")

        if score>=sig.threshold:
            confidence="HIGH" if score>=10 else "MEDIUM"
            results.append({
                "name":waf,
                "score":score,
                "confidence":confidence,
                "evidence":evidence
            })

    return sorted(results,key=lambda x:x["score"],reverse=True)

if __name__=="__main__":
    headers={
        "Server":"cloudflare",
        "CF-RAY":"abc123",
        "CF-Cache-Status":"HIT"
    }
    cookies="__cf_bm=test;"
    for r in detect_waf(headers,cookies):
        print(r)
