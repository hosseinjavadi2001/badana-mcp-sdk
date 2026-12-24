"""Submit a controller-approved OBO registration artifact, never self-approve.

A trusted deployment controller signs the exact SDK manifest after authenticating
the deployment's ownership and destination. The product receives only the short
lived envelope, not the controller private key, admin tokens or user grants.
HTTP 202 means queued, not provisioned or authorized.
"""
import json
import re
import time
from uuid import UUID
from pathlib import Path
import httpx

ENROLL_URL = "https://yarvis.badana.ir/api/v1/mcp/control/enroll"
MAX_BODY = 240 * 1024

def _canonical(value):
    raw=json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False).encode("utf-8")
    if len(raw)>MAX_BODY:raise ValueError("Enrollment size limit")
    return raw

def _unique(items):
    result={}
    for k,v in items:
        if k in result:raise ValueError("Duplicate enrollment field")
        result[k]=v
    return result

def load_approved_envelope(path):
    with Path(path).open("rb") as file:
        raw=file.read(MAX_BODY+4097)
    if len(raw)>MAX_BODY+4096:raise ValueError("Enrollment artifact size limit")
    value=json.loads(raw,object_pairs_hook=_unique)
    if not isinstance(value,dict):raise ValueError("Invalid enrollment artifact")
    return value

def submit_approved_registration(plan, envelope, *, now=None):
    """Submit only the exact manifest/identity approved by the controller.

    The server verifies Ed25519; this client never holds the signing key.
    No configurable remote URL, redirects, proxy or automatic retries.
    """
    now=int(time.time()) if now is None else now
    if not isinstance(envelope,dict) or set(envelope)!={"event","timestamp","signature"}:
        raise ValueError("Controller-approved registration artifact required")
    e=envelope["event"];stamp=envelope["timestamp"];sig=envelope["signature"]
    if (not isinstance(stamp,str) or not re.fullmatch(r"[0-9]{10}",stamp)
            or abs(now-int(stamp))>120 or not isinstance(sig,str)
            or not re.fullmatch(r"[A-Za-z0-9_-]{86}",sig)
            or not isinstance(plan,dict) or not isinstance(e,dict)
            or set(e) not in ({"kind","id","owner","revision","active","manifest"},
                              {"kind","id","owner","revision","active","manifest","adoption"})
            or e["kind"]!="product" or e["active"] is not True
            or e.get("adoption",False) is not False
            or not isinstance(e["id"],str) or not re.fullmatch(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*",e["id"])
            or len(e["id"])>48 or plan.get("target_audience")!=e["id"]+"-api"
            or not isinstance(e["owner"],str) or not 1<=len(e["owner"])<=128
            or type(e["revision"]) is not int or not 1<=e["revision"]<2**63
            or _canonical(e["manifest"])!=_canonical(plan)):
        raise ValueError("Enrollment artifact expired or does not match local SDK manifest")
    body=_canonical(e)
    headers={"Content-Type":"application/json","Accept":"application/json",
             "X-Badana-Timestamp":stamp,"X-Badana-Signature":sig}
    try:
        with httpx.Client(timeout=httpx.Timeout(10,connect=4),follow_redirects=False,trust_env=False) as client:
            with client.stream("POST",ENROLL_URL,content=body,headers=headers) as response:
                if response.status_code!=202 or response.headers.get("content-type","").split(";")[0].strip().lower()!="application/json":
                    raise ValueError("Registration rejected or unresolved")
                raw=bytearray();deadline=time.monotonic()+12
                for chunk in response.iter_bytes(chunk_size=4096):
                    raw.extend(chunk)
                    if len(raw)>4096 or time.monotonic()>deadline:raise ValueError("Registration acknowledgement limit")
        ack=json.loads(raw,object_pairs_hook=_unique)
        if (not isinstance(ack,dict) or set(ack)!={"enrollmentId","revision","state"}
                or not isinstance(ack["enrollmentId"],str) or str(UUID(ack["enrollmentId"]))!=ack["enrollmentId"]
                or type(ack["revision"]) is not int or ack["revision"]!=e["revision"]
                or ack["state"] not in ("pending","reserved","unknown","blocked","ready","revoked")):
            raise ValueError("Invalid registration acknowledgement")
        return ack
    except (httpx.HTTPError,OSError,ValueError,TypeError,KeyError):
        raise ValueError("Registration rejected or unresolved; no automatic retry") from None

# One platform-standard deployment mount. The signed artifact, not an app
# supplied URL or an environment flag, is the authority for registration.
STARTUP_ENVELOPE = Path("/run/badana-mcp/approved-enrollment.json")

def register_startup(application):
    """Submit the actual local SDK catalog once at an approved deployment start.

    Legacy/private listeners without an artifact continue serving unchanged.
    A present artifact must be valid; a failed registration is not silently
    converted into a published route. Deployment supplies a fresh artifact
    for each new rollout, with no tool-by-tool configuration.
    """
    try:
        envelope=load_approved_envelope(STARTUP_ENVELOPE)
    except FileNotFoundError:
        return None
    if not getattr(application,"standard",False):
        raise ValueError("Approved enrollment requires standard OBO")
    try:
        upstream=envelope["event"]["manifest"]["upstream_url"]
    except (KeyError,TypeError):
        raise ValueError("Invalid deployment artifact") from None
    return submit_approved_registration(application.registration_plan(upstream),envelope)
