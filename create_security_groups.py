#!/usr/bin/env python3
"""Create AI Supply Chain (model security) groups, one per model source, in one or more workspaces, and
write each group's name + UUID to a file. Workspaces are named by their IAM *scope* name
(e.g. ws_ml_platform_a1b2c3), not their display name. See README.md.

Env (read from the environment, or from a .env file next to this script):
    MODEL_SECURITY_CLIENT_ID, MODEL_SECURITY_CLIENT_SECRET, TSG_ID, SUPPLY_CHAIN_WORKSPACE_NAME

Config mode (recommended): define workspaces and their sources in a JSON file (see workspaces.json).
Each entry names an existing workspace by its scope name (create workspaces in SCM > Workspace Management)
and gets one security group per listed source.
    python create_security_groups.py --config workspaces.json            # dry run
    python create_security_groups.py --config workspaces.json --apply    # create, write output file
    python create_security_groups.py --config workspaces.json --delete             # dry run: what would be deleted
    python create_security_groups.py --config workspaces.json --delete --apply     # delete the configured groups
    python create_security_groups.py --list-workspaces                   # read-only: show workspaces

Single-workspace mode:
    python create_security_groups.py --list                  # read-only: show groups in the workspace
    python create_security_groups.py                         # dry run: show what would be created
    python create_security_groups.py --apply                 # create missing groups, write output file
    python create_security_groups.py --apply --prefix acme --out groups.csv

Standard library only (no pip installs needed).
"""
import argparse
import csv
import json
import os
import random
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

# Behind a TLS-inspecting corporate proxy, python.org Python won't trust the proxy's CA (it ignores the
# macOS keychain). If `truststore` is installed (pip install truststore), use the OS trust store instead.
# Alternatively set SSL_CERT_FILE to a PEM bundle that includes the corporate CA.
try:
    import truststore
    truststore.inject_into_ssl()
except ImportError:
    pass

AUTH_URL = "https://auth.apps.paloaltonetworks.com/oauth2/access_token"
AIMS_MGMT = "https://api.apps.paloaltonetworks.com/aims/mgmt"
WORKSPACES_V1 = "https://api.sase.paloaltonetworks.com/airs/workspace/v1"

# UI label (Model Source page) -> API source_type. Lookups ignore case, spaces, '-' and '_'.
# API values match the model_security_client SDK's source enum.
SOURCE_TYPES = {
    "artifactory": "ARTIFACTORY",
    "azure": "AZURE",
    "googlecloudstorage": "GCS", "gcs": "GCS",
    "gitlab": "GITLAB",
    "huggingface": "HUGGING_FACE",
    "s3": "S3", "awss3": "S3",
    "localdisk": "LOCAL", "local": "LOCAL",
}
ALL_SOURCE_TYPES = ["ARTIFACTORY", "AZURE", "GCS", "GITLAB", "HUGGING_FACE", "S3", "LOCAL"]


def source_type(label: str) -> str:
    key = "".join(ch for ch in label.lower() if ch.isalnum())
    if key not in SOURCE_TYPES:
        sys.exit(f"unknown source {label!r}; use one of: Artifactory, Azure, Google Cloud Storage, GitLab, "
                 f"HuggingFace, S3, Local Disk (or the API names {', '.join(ALL_SOURCE_TYPES)})")
    return SOURCE_TYPES[key]


# --------------------------------------------------------------------------- config
def load_dotenv(path: str) -> None:
    """Minimal .env loader: KEY=VALUE lines; real environment variables win."""
    if not os.path.exists(path):
        return
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            if line.startswith("export "):
                line = line[len("export "):]
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def env(name: str) -> str:
    v = os.environ.get(name)
    if not v:
        sys.exit(f"missing required environment variable {name}")
    return v


# --------------------------------------------------------------------------- http
RATE_LIMIT_RETRIES = 6      # retries after an HTTP 429 before giving up
RATE_LIMIT_MAX_WAIT = 30.0  # seconds; cap on a single wait


def rate_limit_wait(headers, raw: str, attempt: int) -> float:
    """Seconds to wait after a 429: the Retry-After header, else the 'try again after N seconds' in the
    message, else exponential backoff. Grows with each attempt and gets a little jitter, so parallel runs
    don't retry in lockstep."""
    hint = None
    try:
        hint = float((headers or {}).get("Retry-After") or "")
    except ValueError:
        m = re.search(r"after\s+([\d.]+)\s*sec", raw or "")
        hint = float(m.group(1)) if m else None
    base = hint if hint is not None else 1.0
    return min(RATE_LIMIT_MAX_WAIT, base * (2 ** attempt)) + random.uniform(0, 0.5)


def http(method: str, url: str, token: str = None, body=None, headers=None, form=None):
    """Returns (status, parsed_json_or_text). An HTTP 429 (rate limited) is retried after the wait the API
    asks for; the request was rejected, not processed, so retrying a POST cannot create a duplicate."""
    h = {"Accept": "application/json"}
    data = None
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        h["Content-Type"] = "application/x-www-form-urlencoded"
    elif body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    if token:
        h["Authorization"] = f"Bearer {token}"
    h.update(headers or {})
    for attempt in range(RATE_LIMIT_RETRIES + 1):
        r = urllib.request.Request(url, data=data, headers=h, method=method)
        try:
            with urllib.request.urlopen(r, timeout=60) as resp:
                status, raw = resp.status, resp.read().decode()
        except urllib.error.HTTPError as e:
            status, raw = e.code, e.read().decode(errors="replace")
            if status == 429 and attempt < RATE_LIMIT_RETRIES:
                wait = rate_limit_wait(e.headers, raw, attempt)
                print(f"  [wait]    rate limited on {method} {urllib.parse.urlparse(url).path}; "
                      f"retrying in {wait:.1f}s ({attempt + 1}/{RATE_LIMIT_RETRIES})")
                time.sleep(wait)
                continue
        break
    try:
        return status, json.loads(raw) if raw else None
    except ValueError:
        return status, raw


def get_token(client_id: str, secret: str, tsg_id: str) -> str:
    import base64
    basic = base64.b64encode(f"{client_id}:{secret}".encode()).decode()
    status, resp = http("POST", AUTH_URL, headers={"Authorization": f"Basic {basic}"},
                        form={"grant_type": "client_credentials", "scope": f"tsg_id:{tsg_id}"})
    if status != 200 or not isinstance(resp, dict) or "access_token" not in resp:
        sys.exit(f"auth failed HTTP {status}: {str(resp)[:300]}")
    return resp["access_token"]


# --------------------------------------------------------------------------- AIMS
def ws_header(scope_name: str) -> dict:
    # AIMS picks the workspace from this header (the IAM scope name). Without it, objects land in
    # workspace_default.
    return {"x-workspace-id": scope_name}


def list_groups(token: str, scope_name: str) -> list:
    groups, offset = [], 0
    while True:
        status, resp = http("GET", f"{AIMS_MGMT}/v1/security-groups?limit=100&skip={offset}",
                            token, headers=ws_header(scope_name))
        if status != 200 or not isinstance(resp, dict):
            sys.exit(f"listing security groups in {scope_name} failed HTTP {status}: {str(resp)[:300]}")
        page = [g for g in resp.get("security_groups", []) if isinstance(g, dict)]
        groups += page
        total = (resp.get("pagination") or {}).get("total_items")
        offset += len(page)
        if not page or total is None or offset >= total:
            break
    return [g for g in groups if not g.get("is_tombstone")]


def create_group(token: str, scope_name: str, name: str, source_type: str, description: str):
    body = {"name": name, "description": description, "source_type": source_type,
            "rule_configurations": {}}
    return http("POST", f"{AIMS_MGMT}/v1/security-groups", token, body=body, headers=ws_header(scope_name))


def delete_group(token: str, scope_name: str, uuid: str) -> tuple:
    return http("DELETE", f"{AIMS_MGMT}/v1/security-groups/{uuid}", token, headers=ws_header(scope_name))


# --------------------------------------------------------------------------- workspaces
def list_workspaces(token: str) -> list:
    out, offset = [], 0
    while True:
        status, resp = http("GET", f"{WORKSPACES_V1}/workspaces?limit=100&offset={offset}", token)
        if status != 200 or not isinstance(resp, dict):
            sys.exit(f"listing workspaces failed HTTP {status}: {str(resp)[:300]}")
        page = [w for w in resp.get("workspaces", []) if isinstance(w, dict)]
        out += page
        offset += len(page)
        if not page or offset >= (resp.get("total_count") or 0):
            return out


def group_specs(path: str, scope: str, prefix: str, sources) -> list:
    """Expand a workspace's "sources" into [{source_type, name, description}]. Each entry is a source name
    ("S3") or an object ({"source": "S3", "name": "...", "description": "..."}); "all" = every source."""
    if sources == "all":
        sources = list(ALL_SOURCE_TYPES)
    if not isinstance(sources, list) or not sources:
        sys.exit(f"{path}: workspace {scope!r} needs \"sources\": a list, or \"all\"")
    groups, names = [], set()
    for entry in sources:
        if isinstance(entry, str):
            entry = {"source": entry}
        if not isinstance(entry, dict) or not entry.get("source"):
            sys.exit(f"{path}: workspace {scope!r} has a source entry without \"source\": {entry!r}")
        st = source_type(entry["source"])
        name = (entry.get("name") or "").strip() or f"{prefix}-{st.lower().replace('_', '-')}"
        if name in names:
            sys.exit(f"{path}: workspace {scope!r} defines group {name!r} twice")
        names.add(name)
        groups.append({"source_type": st, "name": name,
                       "description": entry.get("description") or f"{st} scanning group for {scope}"})
    return groups


def load_config(path: str) -> list:
    """Returns [{scope_name, groups: [{source_type, name, description}]}] from the JSON config."""
    try:
        with open(path) as f:
            cfg = json.load(f)
    except (OSError, ValueError) as e:
        sys.exit(f"cannot read config {path}: {e}")
    specs, seen = [], set()
    for i, w in enumerate(cfg.get("workspaces", [])):
        scope = (w.get("scope_name") or "").strip()
        if not scope:
            sys.exit(f"{path}: workspaces[{i}] has no scope_name (e.g. ws_ml_platform_a1b2c3)")
        if scope in seen:
            sys.exit(f"{path}: workspace {scope!r} is listed twice")
        seen.add(scope)
        prefix = (w.get("group_prefix") or "").strip() or scope
        specs.append({"scope_name": scope, "groups": group_specs(path, scope, prefix, w.get("sources"))})
    if not specs:
        sys.exit(f"{path}: no workspaces defined")
    return specs


def ensure_groups(token, scope, groups, existing, apply):
    """Create each group in `scope` unless one by that name exists. Returns result rows."""
    by_name = {g.get("name"): g for g in existing}
    rows = []
    for g in groups:
        name, st = g["name"], g["source_type"]
        row = {"scope_name": scope, "source_type": st, "name": name}
        if name in by_name:
            print(f"  [skip]    {name} already exists ({by_name[name].get('uuid')})")
            rows.append({**row, "uuid": by_name[name].get("uuid"), "action": "existing"})
            continue
        if not apply:
            print(f"  [dry-run] would create group {name} ({st})")
            continue
        status, resp = create_group(token, scope, name, st, g["description"])
        payload = resp.get("data", resp) if isinstance(resp, dict) else {}
        if status not in (200, 201) or not payload.get("uuid"):
            print(f"  [FAIL]    {name} ({st}): HTTP {status}: {str(resp)[:300]}")
            rows.append({**row, "uuid": "", "action": f"failed HTTP {status}"})
            continue
        print(f"  [created] {name} ({st}) uuid={payload['uuid']}")
        rows.append({**row, "uuid": payload["uuid"], "action": "created"})
    return rows


def remove_groups(token, scope, groups, existing, apply):
    """Delete the configured groups from `scope`. A group is deleted only when both its name and its
    source type match a config entry, and never when it is one of the workspace's 'Default ...' groups.
    The API only soft-deletes: the group gets is_tombstone=true, and drops out of the listing,
    but it still exists (GET by uuid returns it). There is no hard-delete call (the SDK has none either)."""
    wanted = {(g["name"], g["source_type"]) for g in groups}
    rows = []
    for g in groups:
        name, st = g["name"], g["source_type"]
        row = {"scope_name": scope, "source_type": st, "name": name}
        match = [e for e in existing if (e.get("name"), e.get("source_type")) == (name, st) and e.get("uuid")]
        if not match:
            print(f"  [skip]    {name} ({st}) not found")
            continue
        for e in match:
            uuid = e["uuid"]
            if name.startswith("Default ") or (name, st) not in wanted:
                print(f"  [refuse]  {name} ({uuid}): not deleting a Default group")
                continue
            if not apply:
                print(f"  [dry-run] would delete group {name} ({st}) uuid={uuid}")
                continue
            status, resp = delete_group(token, scope, uuid)
            if status not in (200, 202, 204):
                print(f"  [FAIL]    {name} ({st}) uuid={uuid}: HTTP {status}: {str(resp)[:300]}")
                rows.append({**row, "uuid": uuid, "action": f"delete failed HTTP {status}"})
                continue
            print(f"  [deleted] {name} ({st}) uuid={uuid}")
            rows.append({**row, "uuid": uuid, "action": "deleted"})
    if any(r["action"] == "deleted" for r in rows):
        print("  note: the API soft-deletes (tombstones) groups; if Strata Cloud Manager still shows them, delete them there")
    return rows


def write_results(path: str, rows: list) -> None:
    if path.endswith(".json"):
        with open(path, "w") as f:
            json.dump({"security_groups": rows}, f, indent=2)
    else:
        with open(path, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=["scope_name", "source_type", "name", "uuid", "action"])
            w.writeheader()
            w.writerows(rows)
    print(f"\nWrote {len(rows)} row(s) to {path}")


def run_config(token: str, args) -> None:
    specs = load_config(args.config)
    # Every scope must be one this service account can see: AIMS files objects with an unknown
    # x-workspace-id in the default workspace instead of failing.
    visible = {w.get("scope_name") for w in list_workspaces(token)}
    unknown = [sp["scope_name"] for sp in specs if sp["scope_name"] not in visible]
    if unknown:
        sys.exit(f"not a workspace this service account can see: {', '.join(unknown)}\n"
                 f"check the scope name (--list-workspaces) and that the account has a role in it")
    rows = []
    for spec in specs:
        scope = spec["scope_name"]
        print(f"\n== workspace {scope}")
        existing = list_groups(token, scope)
        if args.delete:
            rows += remove_groups(token, scope, spec["groups"], existing, args.apply)
        else:
            rows += ensure_groups(token, scope, spec["groups"], existing, args.apply)

    verb = "delete" if args.delete else "create"
    if not args.apply:
        print(f"\nDry run only. Re-run with --apply to {verb} the groups and write the output file.")
        return
    write_results(args.out, rows)
    if any("failed" in r["action"] for r in rows):
        sys.exit(1)


# --------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--list", action="store_true", help="list existing groups (read-only) and exit")
    ap.add_argument("--apply", action="store_true", help="actually create groups (default is a dry run)")
    ap.add_argument("--prefix", default="", help="name prefix (default: the workspace scope name)")
    ap.add_argument("--source-types", default="",
                    help="comma-separated source types; default = those of the workspace's Default groups")
    ap.add_argument("--out", default="",
                    help="output file (.csv or .json); default security_groups.csv, or deleted_security_groups.csv "
                         "with --delete")
    ap.add_argument("--workspace", default="", help="override SUPPLY_CHAIN_WORKSPACE_NAME")
    ap.add_argument("--config", default="", help="JSON file of workspaces + sources to create (see workspaces.json)")
    ap.add_argument("--delete", action="store_true",
                    help="with --config: delete the configured groups instead of creating them")
    ap.add_argument("--list-workspaces", action="store_true", help="list workspaces (read-only) and exit")
    args = ap.parse_args()

    load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))
    token = get_token(env("MODEL_SECURITY_CLIENT_ID"), env("MODEL_SECURITY_CLIENT_SECRET"), env("TSG_ID"))

    if args.list_workspaces:
        ws = list_workspaces(token)
        print(f"{len(ws)} workspace(s):")
        for w in ws:
            print(f"  {w.get('name'):<30} {w.get('scope_name'):<36} {w.get('status')}")
        return
    if not args.out:
        args.out = "deleted_security_groups.csv" if args.delete else "security_groups.csv"
    if args.delete and not args.config:
        sys.exit("--delete only works with --config")
    if args.config:
        return run_config(token, args)

    scope = args.workspace or env("SUPPLY_CHAIN_WORKSPACE_NAME")

    existing = list_groups(token, scope)
    if args.list:
        print(f"{len(existing)} security group(s) in {scope}:")
        for g in existing:
            print(f"  {g.get('source_type', '?'):<14} {g.get('uuid')}  {g.get('name')}")
        return

    if args.source_types:
        source_types = [source_type(s) for s in args.source_types.split(",") if s.strip()]
    else:
        source_types = sorted({g["source_type"] for g in existing if g.get("source_type")})
        if not source_types:
            sys.exit("no existing groups to infer source types from; pass --source-types")

    prefix = args.prefix or scope
    by_name = {g.get("name"): g for g in existing}
    results = []
    for st in source_types:
        name = f"{prefix}-{st.lower().replace('_', '-')}"
        if name in by_name:
            print(f"[skip]    {name} already exists ({by_name[name].get('uuid')})")
            results.append({"source_type": st, "name": name, "uuid": by_name[name].get("uuid"), "action": "existing"})
            continue
        if not args.apply:
            print(f"[dry-run] would create {name} ({st}) in {scope}")
            continue
        status, resp = create_group(token, scope, name, st, f"{st} scanning group for {scope}")
        payload = resp.get("data", resp) if isinstance(resp, dict) else {}
        if status not in (200, 201) or not payload.get("uuid"):
            print(f"[FAIL]    {name} ({st}): HTTP {status}: {str(resp)[:300]}")
            results.append({"source_type": st, "name": name, "uuid": "", "action": f"failed HTTP {status}"})
            continue
        print(f"[created] {name} ({st}) uuid={payload['uuid']}")
        results.append({"source_type": st, "name": name, "uuid": payload["uuid"], "action": "created"})

    if not args.apply:
        print("\nDry run only. Re-run with --apply to create the groups and write the output file.")
        return

    if args.out.endswith(".json"):
        with open(args.out, "w") as f:
            json.dump({"workspace": scope, "security_groups": results}, f, indent=2)
    else:
        with open(args.out, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=["source_type", "name", "uuid", "action"])
            w.writeheader()
            w.writerows(results)
    print(f"\nWrote {len(results)} row(s) to {args.out}")
    if any(r["action"].startswith("failed") for r in results):
        sys.exit(1)


if __name__ == "__main__":
    main()
