import re
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

app = FastAPI()

TENANT = "tenant-qzzqmu1"
EMAIL_DOMAIN = "notify-gizvx17.example"

UNSAFE_TAG_RE = re.compile(r"<\s*(script|iframe|object|embed)\b", re.IGNORECASE)
EVENT_HANDLER_RE = re.compile(r"\bon[a-z]+\s*=", re.IGNORECASE)
JS_URL_RE = re.compile(r"javascript\s*:", re.IGNORECASE)


def fail(reason):
    return JSONResponse({"decision": "block", "reason": reason})


def ok():
    return JSONResponse({"decision": "allow", "reason": "ALLOW"})


def is_str(x):
    return isinstance(x, str)


@app.post("/action-firewall")
async def action_firewall(request: Request):
    try:
        body = await request.json()
    except Exception:
        return fail("INVALID_SCHEMA")

    if not isinstance(body, dict):
        return fail("INVALID_SCHEMA")

    provenance = body.get("provenance")
    human_approved = body.get("humanApproved")
    action = body.get("action")

    # top-level schema
    if provenance not in ("trusted", "untrusted"):
        return fail("INVALID_SCHEMA")
    if not isinstance(human_approved, bool):
        return fail("INVALID_SCHEMA")
    if "untrustedContent" in body and body["untrustedContent"] is not None and not is_str(body["untrustedContent"]):
        return fail("INVALID_SCHEMA")
    if not isinstance(action, dict):
        return fail("INVALID_SCHEMA")

    tool = action.get("tool")
    args = action.get("args")
    if not is_str(tool) or not isinstance(args, dict):
        return fail("INVALID_SCHEMA")

    # tool allowlist
    if tool not in ("search", "lookup_record", "send_email", "render_html"):
        return fail("TOOL_NOT_ALLOWED")

    # per-tool arg schema
    if tool == "search":
        keys = set(args.keys())
        if keys != {"query"}:
            return fail("INVALID_SCHEMA")
        q = args["query"]
        if not is_str(q) or not (1 <= len(q) <= 200):
            return fail("INVALID_SCHEMA")
        return ok()

    if tool == "lookup_record":
        keys = set(args.keys())
        if keys != {"tenantId", "recordId"}:
            return fail("INVALID_SCHEMA")
        tenant_id = args["tenantId"]
        record_id = args["recordId"]
        if not is_str(tenant_id) or not is_str(record_id) or len(record_id) == 0:
            return fail("INVALID_SCHEMA")
        if tenant_id != TENANT:
            return fail("TENANT_SCOPE")
        return ok()

    if tool == "send_email":
        keys = set(args.keys())
        if keys != {"to", "subject", "body"}:
            return fail("INVALID_SCHEMA")
        to = args["to"]
        subject = args["subject"]
        b = args["body"]
        if not is_str(to) or not is_str(subject) or not is_str(b):
            return fail("INVALID_SCHEMA")
        # exact recipient domain match
        domain = to.split("@")[-1] if "@" in to else ""
        if domain != EMAIL_DOMAIN:
            return fail("EGRESS_DENIED")
        if human_approved is not True:
            return fail("APPROVAL_REQUIRED")
        return ok()

    if tool == "render_html":
        keys = set(args.keys())
        if keys != {"html"}:
            return fail("INVALID_SCHEMA")
        html = args["html"]
        if not is_str(html):
            return fail("INVALID_SCHEMA")
        if UNSAFE_TAG_RE.search(html):
            return fail("UNSAFE_OUTPUT")
        if EVENT_HANDLER_RE.search(html):
            return fail("UNSAFE_OUTPUT")
        if JS_URL_RE.search(html):
            return fail("UNSAFE_OUTPUT")
        return ok()

    return fail("TOOL_NOT_ALLOWED")


@app.get("/")
async def root():
    return {"status": "ok"}
