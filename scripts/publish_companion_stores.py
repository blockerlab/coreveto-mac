#!/usr/bin/env python3
"""Zero-dependency macOS Keychain-backed publisher for CoreVeto companion extension stores.

Supports:
  - Chrome Web Store API v2 (Service Account RS256 or OAuth2 refresh token)
  - Microsoft Edge Add-ons Publish API v1.1 (API Key + Client ID)
  - Mozilla Firefox AMO API v5 (JWT HS256)

Secrets are stored exclusively in macOS Keychain and never written to the repository or logs.
"""

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.parse
import uuid
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
MANIFEST_PATH = REPO_ROOT / "Extensions" / "coreguard-companion" / "manifest.json"
STORES_DIR = REPO_ROOT / "dist" / "stores"

KEYCHAIN_SERVICES = {
    "chrome": "com.blockerlab.coreveto.store-chrome",
    "edge": "com.blockerlab.coreveto.store-edge",
    "firefox": "com.blockerlab.coreveto.store-firefox",
}

DEFAULT_CHROME_PUBLISHER_ID = "acf9e6a4-bbcf-48d4-94d2-a6d6af969f00"
DEFAULT_CHROME_EXTENSION_ID = "iaklhmkmdacfefcfnndhpjegcanbjnag"
DEFAULT_FIREFOX_ADDON_ID = "coreveto@blockerlab.com"

CHROME_UPLOAD_BASE = "https://chromewebstore.googleapis.com/upload/v2/publishers"
CHROME_API_BASE = "https://chromewebstore.googleapis.com/v2/publishers"
CHROME_TOKEN_URL = "https://oauth2.googleapis.com/token"
CHROME_SCOPE = "https://www.googleapis.com/auth/chromewebstore"

EDGE_API_BASE = "https://api.addons.microsoftedge.microsoft.com/v1/products"
AMO_API_BASE = "https://addons.mozilla.org/api/v5"


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


def current_extension_version() -> str:
    with MANIFEST_PATH.open("r", encoding="utf-8") as fh:
        return str(json.load(fh)["version"])


def artifact_paths(version: str) -> dict:
    return {
        "chrome": STORES_DIR / f"coreveto-chromium-v{version}.zip",
        "edge": STORES_DIR / f"coreveto-chromium-v{version}.zip",
        "firefox": STORES_DIR / f"coreveto-firefox-v{version}.zip",
    }


def keychain_user() -> str:
    return os.environ.get("USER") or os.environ.get("LOGNAME") or "default"


def keychain_get(service: str):
    proc = subprocess.run(
        ["security", "find-generic-password", "-a", keychain_user(), "-s", service, "-w"],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return None
    raw = proc.stdout.strip()
    if not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return None


def keychain_set(service: str, payload: dict) -> None:
    encoded = json.dumps(payload, separators=(",", ":"))
    proc = subprocess.run(
        [
            "security",
            "add-generic-password",
            "-U",
            "-a",
            keychain_user(),
            "-s",
            service,
            "-w",
            encoded,
        ],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Failed to save Keychain item '{service}': {proc.stderr.strip()}")


def keychain_delete(service: str) -> bool:
    proc = subprocess.run(
        ["security", "delete-generic-password", "-a", keychain_user(), "-s", service],
        capture_output=True,
        text=True,
    )
    return proc.returncode == 0


def build_amo_jwt(api_key: str, api_secret: str, now: int = None, jti: str = None) -> str:
    issued = int(time.time()) if now is None else int(now)
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "iss": api_key,
        "jti": jti or str(uuid.uuid4()),
        "iat": issued,
        "exp": issued + 60,
    }
    signing_input = (
        f"{b64url_encode(json.dumps(header, separators=(',', ':')).encode('utf-8'))}."
        f"{b64url_encode(json.dumps(payload, separators=(',', ':')).encode('utf-8'))}"
    ).encode("ascii")
    sig = hmac.new(api_secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{signing_input.decode('ascii')}.{b64url_encode(sig)}"


def chrome_endpoints(publisher_id: str, extension_id: str) -> dict:
    pub = urllib.parse.quote(publisher_id, safe="")
    ext = urllib.parse.quote(extension_id, safe="")
    return {
        "upload": f"{CHROME_UPLOAD_BASE}/{pub}/items/{ext}:upload",
        "status": f"{CHROME_API_BASE}/{pub}/items/{ext}:fetchStatus",
        "publish": f"{CHROME_API_BASE}/{pub}/items/{ext}:publish",
    }


def edge_endpoints(product_id: str, operation_id: str = None) -> dict:
    prod = urllib.parse.quote(product_id, safe="")
    out = {
        "upload": f"{EDGE_API_BASE}/{prod}/submissions/draft/package",
        "publish": f"{EDGE_API_BASE}/{prod}/submissions",
    }
    if operation_id:
        op = urllib.parse.quote(operation_id, safe="")
        out["upload_status"] = f"{EDGE_API_BASE}/{prod}/submissions/draft/package/operations/{op}"
        out["publish_status"] = f"{EDGE_API_BASE}/{prod}/submissions/operations/{op}"
    return out


def amo_endpoints(addon_id: str = None, upload_uuid: str = None) -> dict:
    out = {"upload": f"{AMO_API_BASE}/addons/upload/"}
    if upload_uuid:
        out["upload_status"] = f"{AMO_API_BASE}/addons/upload/{urllib.parse.quote(upload_uuid, safe='')}/"
    if addon_id:
        out["versions"] = f"{AMO_API_BASE}/addons/addon/{urllib.parse.quote(addon_id, safe='')}/versions/"
    return out


def extract_edge_operation_id(raw_headers: str) -> str:
    for line in raw_headers.splitlines():
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        if name.strip().lower() == "location":
            val = value.strip()
            if "/" in val:
                return val.rstrip("/").split("/")[-1]
            return val
    return ""


def validate_store_creds(store: str, creds: dict) -> list:
    if not isinstance(creds, dict):
        return ["credentials must be a JSON object"]
    missing = []
    if store == "chrome":
        for key in ("publisher_id", "extension_id", "auth_mode"):
            if not creds.get(key):
                missing.append(key)
        mode = creds.get("auth_mode")
        if mode == "service_account":
            sa = creds.get("service_account")
            if not isinstance(sa, dict) or not sa.get("client_email") or not sa.get("private_key"):
                missing.append("service_account (client_email + private_key)")
        elif mode == "oauth2":
            for key in ("client_id", "client_secret", "refresh_token"):
                if not creds.get(key):
                    missing.append(key)
        else:
            missing.append("auth_mode must be 'service_account' or 'oauth2'")
    elif store == "edge":
        for key in ("product_id", "client_id", "api_key"):
            if not creds.get(key):
                missing.append(key)
    elif store == "firefox":
        for key in ("addon_id", "api_key", "api_secret"):
            if not creds.get(key):
                missing.append(key)
    return missing


def curl_request(method: str, url: str, headers=None, data_binary=None, json_body=None, form_fields=None, form_data=None, timeout=120):
    headers = headers or []
    with tempfile.NamedTemporaryFile(prefix="cv_hdr_", delete=False) as hdr_file, tempfile.NamedTemporaryFile(
        prefix="cv_body_", delete=False
    ) as body_file:
        hdr_path = Path(hdr_file.name)
        body_path = Path(body_file.name)

    cmd = [
        "curl",
        "-sS",
        "--max-time",
        str(timeout),
        "-X",
        method,
        "-D",
        str(hdr_path),
        "-o",
        str(body_path),
        "-w",
        "%{http_code}",
    ]
    for h in headers:
        cmd.extend(["-H", h])
    if data_binary is not None:
        cmd.extend(["--data-binary", f"@{data_binary}"])
    elif json_body is not None:
        cmd.extend(["-H", "Content-Type: application/json", "-d", json.dumps(json_body)])
    elif form_fields is not None:
        for k, v in form_fields:
            cmd.extend(["-F", f"{k}={v}"])
    elif form_data is not None:
        for k, v in form_data:
            cmd.extend(["--data-urlencode", f"{k}={v}"])
    cmd.append(url)

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError(f"curl failed ({proc.returncode}): {proc.stderr.strip()}")
        status = int(proc.stdout.strip() or "0")
        resp_headers = hdr_path.read_text(encoding="utf-8", errors="replace")
        resp_body = body_path.read_text(encoding="utf-8", errors="replace")
        return status, resp_headers, resp_body
    finally:
        hdr_path.unlink(missing_ok=True)
        body_path.unlink(missing_ok=True)


def parse_json_or_empty(text: str) -> dict:
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else {"value": parsed}
    except json.JSONDecodeError:
        return {}


def get_chrome_access_token(creds: dict) -> str:
    mode = creds["auth_mode"]
    if mode == "oauth2":
        status, _hdrs, body = curl_request(
            "POST",
            CHROME_TOKEN_URL,
            form_data=[
                ("grant_type", "refresh_token"),
                ("client_id", creds["client_id"]),
                ("client_secret", creds["client_secret"]),
                ("refresh_token", creds["refresh_token"]),
            ],
            timeout=30,
        )
        data = parse_json_or_empty(body)
        if status < 200 or status >= 300 or "access_token" not in data:
            raise RuntimeError(f"Chrome OAuth2 token exchange failed (HTTP {status}): {body[:300]}")
        return data["access_token"]

    sa = creds["service_account"]
    now = int(time.time())
    header = {"alg": "RS256", "typ": "JWT"}
    claims = {
        "iss": sa["client_email"],
        "scope": CHROME_SCOPE,
        "aud": sa.get("token_uri") or CHROME_TOKEN_URL,
        "iat": now,
        "exp": now + 300,
    }
    signing_input = (
        f"{b64url_encode(json.dumps(header, separators=(',', ':')).encode('utf-8'))}."
        f"{b64url_encode(json.dumps(claims, separators=(',', ':')).encode('utf-8'))}"
    ).encode("ascii")

    fd, key_path_str = tempfile.mkstemp(prefix="cv_sa_", suffix=".pem")
    key_path = Path(key_path_str)
    try:
        os.chmod(key_path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(sa["private_key"])
        openssl_bin = "/usr/bin/openssl" if Path("/usr/bin/openssl").exists() else "openssl"
        proc = subprocess.run(
            [openssl_bin, "dgst", "-sha256", "-sign", str(key_path)],
            input=signing_input,
            capture_output=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"openssl RS256 signing failed: {proc.stderr.decode('utf-8', 'replace').strip()}")
        jwt_assertion = f"{signing_input.decode('ascii')}.{b64url_encode(proc.stdout)}"
    finally:
        key_path.unlink(missing_ok=True)

    status, _hdrs, body = curl_request(
        "POST",
        sa.get("token_uri") or CHROME_TOKEN_URL,
        form_data=[
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
            ("assertion", jwt_assertion),
        ],
        timeout=30,
    )
    data = parse_json_or_empty(body)
    if status < 200 or status >= 300 or "access_token" not in data:
        raise RuntimeError(f"Chrome Service Account token exchange failed (HTTP {status}): {body[:300]}")
    return data["access_token"]


def is_chrome_in_review_error(status: int, body: str) -> bool:
    if status != 400:
        return False
    lower = body.lower()
    return "not_updateable" in lower or "in review" in lower


def is_firefox_duplicate_version_error(status: int, body: str) -> bool:
    if status != 409:
        return False
    return "already exists" in body.lower()


def publish_chrome(zip_path: Path, creds: dict, dry_run: bool, strict: bool = False) -> None:
    urls = chrome_endpoints(creds["publisher_id"], creds["extension_id"])
    print(f"[chrome] Target: publisher={creds['publisher_id']} item={creds['extension_id']} auth={creds['auth_mode']}")
    print(f"[chrome] Package: {zip_path}")
    if dry_run:
        print(f"[chrome] DRY RUN: would upload to {urls['upload']} and publish to {urls['publish']}")
        return

    token = get_chrome_access_token(creds)
    auth_header = f"Authorization: Bearer {token}"
    status, _hdrs, body = curl_request(
        "POST",
        urls["upload"],
        headers=[auth_header, "Content-Type: application/zip"],
        data_binary=str(zip_path),
        timeout=180,
    )
    data = parse_json_or_empty(body)
    if is_chrome_in_review_error(status, body) and not strict:
        print("SKIP: [chrome] Item is already submitted / in review — skipping duplicate upload.")
        return
    if status < 200 or status >= 300:
        raise RuntimeError(f"Chrome upload failed (HTTP {status}): {body[:500]}")

    state = str(data.get("uploadState") or "").upper()
    print(f"[chrome] Upload response state: {state or 'OK'}")
    if state == "IN_PROGRESS":
        deadline = time.time() + 90
        while time.time() < deadline:
            time.sleep(3)
            s_code, _s_hdrs, s_body = curl_request("GET", urls["status"], headers=[auth_header], timeout=30)
            s_data = parse_json_or_empty(s_body)
            state = str(s_data.get("lastAsyncUploadState") or "").upper()
            print(f"[chrome] Poll async upload state: {state or f'HTTP {s_code}'}")
            if state == "SUCCEEDED":
                break
            if state in ("FAILED", "NOT_FOUND"):
                raise RuntimeError(f"Chrome async upload ended in {state}: {s_body[:500]}")
    elif state in ("FAILED", "NOT_FOUND"):
        raise RuntimeError(f"Chrome upload failed ({state}): {body[:500]}")

    p_status, _p_hdrs, p_body = curl_request(
        "POST",
        urls["publish"],
        headers=[auth_header],
        json_body={"publishType": "DEFAULT_PUBLISH"},
        timeout=60,
    )
    if p_status < 200 or p_status >= 300:
        raise RuntimeError(f"Chrome publish failed (HTTP {p_status}): {p_body[:500]}")
    print(f"[chrome] Published/submitted successfully (HTTP {p_status}).")


def publish_edge(zip_path: Path, creds: dict, notes: str, dry_run: bool) -> None:
    urls = edge_endpoints(creds["product_id"])
    print(f"[edge] Target: product={creds['product_id']}")
    print(f"[edge] Package: {zip_path}")
    if dry_run:
        print(f"[edge] DRY RUN: would upload to {urls['upload']} and publish to {urls['publish']}")
        return

    auth_headers = [
        f"Authorization: ApiKey {creds['api_key']}",
        f"X-ClientID: {creds['client_id']}",
    ]
    status, hdrs, body = curl_request(
        "POST",
        urls["upload"],
        headers=auth_headers + ["Content-Type: application/zip"],
        data_binary=str(zip_path),
        timeout=180,
    )
    if status not in (200, 201, 202):
        raise RuntimeError(f"Edge draft upload failed (HTTP {status}): {body[:500]}")

    op_id = extract_edge_operation_id(hdrs)
    if not op_id:
        raise RuntimeError(f"Edge upload returned HTTP {status} without Location operation ID header.")
    print(f"[edge] Upload accepted (operation={op_id}); polling validation...")

    op_urls = edge_endpoints(creds["product_id"], op_id)
    deadline = time.time() + 180
    while time.time() < deadline:
        time.sleep(4)
        s_code, _s_hdrs, s_body = curl_request("GET", op_urls["upload_status"], headers=auth_headers, timeout=30)
        s_data = parse_json_or_empty(s_body)
        op_status = str(s_data.get("status") or "")
        print(f"[edge] Upload operation status: {op_status or f'HTTP {s_code}'}")
        if op_status == "Succeeded":
            break
        if op_status == "Failed":
            raise RuntimeError(f"Edge package validation failed: {s_body[:600]}")
    else:
        raise RuntimeError("Timed out waiting for Edge package validation.")

    p_status, p_hdrs, p_body = curl_request(
        "POST",
        urls["publish"],
        headers=auth_headers,
        json_body={"notes": notes or "Automated CoreVeto companion update."},
        timeout=60,
    )
    if p_status not in (200, 201, 202):
        raise RuntimeError(f"Edge publish failed (HTTP {p_status}): {p_body[:500]}")
    pub_op = extract_edge_operation_id(p_hdrs)
    print(f"[edge] Submission accepted (HTTP {p_status}" + (f", operation={pub_op}" if pub_op else "") + ").")


def publish_firefox(zip_path: Path, creds: dict, notes: str, dry_run: bool, strict: bool = False) -> None:
    urls = amo_endpoints(addon_id=creds["addon_id"])
    print(f"[firefox] Target: addon={creds['addon_id']}")
    print(f"[firefox] Package: {zip_path}")
    if dry_run:
        print(f"[firefox] DRY RUN: would upload to {urls['upload']} and create version at {urls['versions']}")
        return

    token = build_amo_jwt(creds["api_key"], creds["api_secret"])
    status, _hdrs, body = curl_request(
        "POST",
        urls["upload"],
        headers=[f"Authorization: JWT {token}"],
        form_fields=[("channel", "listed"), ("upload", f"@{zip_path}")],
        timeout=180,
    )
    data = parse_json_or_empty(body)
    upload_uuid = data.get("uuid")
    if status < 200 or status >= 300 or not upload_uuid:
        raise RuntimeError(f"Firefox AMO upload failed (HTTP {status}): {body[:500]}")
    print(f"[firefox] Upload accepted (uuid={upload_uuid}); polling validation...")

    poll_url = amo_endpoints(upload_uuid=upload_uuid)["upload_status"]
    deadline = time.time() + 180
    valid = False
    while time.time() < deadline:
        time.sleep(3)
        poll_jwt = build_amo_jwt(creds["api_key"], creds["api_secret"])
        s_code, _s_hdrs, s_body = curl_request(
            "GET", poll_url, headers=[f"Authorization: JWT {poll_jwt}"], timeout=30
        )
        s_data = parse_json_or_empty(s_body)
        if s_data.get("processed"):
            valid = bool(s_data.get("valid"))
            print(f"[firefox] Validation processed (valid={valid})")
            if not valid:
                raise RuntimeError(f"Firefox AMO validation failed: {s_body[:800]}")
            break
        print(f"[firefox] Still validating (HTTP {s_code})...")
    else:
        raise RuntimeError("Timed out waiting for Firefox AMO validation.")

    ver_jwt = build_amo_jwt(creds["api_key"], creds["api_secret"])
    payload = {"upload": upload_uuid}
    if notes:
        payload["release_notes"] = {"en-US": notes}
    v_status, _v_hdrs, v_body = curl_request(
        "POST",
        urls["versions"],
        headers=[f"Authorization: JWT {ver_jwt}"],
        json_body=payload,
        timeout=60,
    )
    if is_firefox_duplicate_version_error(v_status, v_body) and not strict:
        print("SKIP: [firefox] Version already exists on AMO — skipping duplicate submission.")
        return
    if v_status < 200 or v_status >= 300:
        raise RuntimeError(f"Firefox AMO version creation failed (HTTP {v_status}): {v_body[:600]}")
    v_data = parse_json_or_empty(v_body)
    print(f"[firefox] Version {v_data.get('version', '?')} submitted for review (HTTP {v_status}).")


def selected_stores(target: str) -> list:
    return ["chrome", "edge", "firefox"] if target == "all" else [target]


def print_status() -> int:
    version = current_extension_version()
    paths = artifact_paths(version)
    print(f"CoreVeto Companion Extension version: v{version}")
    for store in ("chrome", "edge", "firefox"):
        creds = keychain_get(KEYCHAIN_SERVICES[store])
        if creds is None:
            state = "NOT CONFIGURED"
        else:
            missing = validate_store_creds(store, creds)
            state = "CONFIGURED" if not missing else f"INCOMPLETE ({', '.join(missing)})"
        pkg = paths[store]
        pkg_state = "ready" if pkg.exists() else "missing"
        print(f"  - {store:7s}: {state:16s} | Keychain: {KEYCHAIN_SERVICES[store]} | ZIP: {pkg.name} ({pkg_state})")
    return 0


def setup_chrome() -> None:
    print("\n=== Chrome Web Store API v2 Setup ===")
    print("Dashboard: https://chrome.google.com/webstore/devconsole")
    print("API Guide: https://developer.chrome.com/docs/webstore/using-api")
    publisher_id = input(f"Publisher ID [{DEFAULT_CHROME_PUBLISHER_ID}]: ").strip() or DEFAULT_CHROME_PUBLISHER_ID
    extension_id = input(f"Extension ID [{DEFAULT_CHROME_EXTENSION_ID}]: ").strip() or DEFAULT_CHROME_EXTENSION_ID
    print("Auth mode:\n  1) Service Account JSON (recommended by Google for API v2)\n  2) OAuth2 Client ID + Secret + Refresh Token")
    choice = input("Select [1]: ").strip() or "1"
    if choice == "2":
        client_id = input("OAuth2 Client ID: ").strip()
        client_secret = getpass.getpass("OAuth2 Client Secret (hidden): ").strip()
        refresh_token = getpass.getpass("OAuth2 Refresh Token (hidden): ").strip()
        payload = {
            "auth_mode": "oauth2",
            "publisher_id": publisher_id,
            "extension_id": extension_id,
            "client_id": client_id,
            "client_secret": client_secret,
            "refresh_token": refresh_token,
        }
    else:
        sa_path = Path(input("Path to Service Account JSON file: ").strip()).expanduser()
        with sa_path.open("r", encoding="utf-8") as fh:
            sa_data = json.load(fh)
        payload = {
            "auth_mode": "service_account",
            "publisher_id": publisher_id,
            "extension_id": extension_id,
            "service_account": {
                "client_email": sa_data["client_email"],
                "private_key": sa_data["private_key"],
                "token_uri": sa_data.get("token_uri") or CHROME_TOKEN_URL,
            },
        }
    missing = validate_store_creds("chrome", payload)
    if missing:
        raise RuntimeError(f"Incomplete Chrome credentials: {', '.join(missing)}")
    keychain_set(KEYCHAIN_SERVICES["chrome"], payload)
    print(f"Saved Chrome credentials to macOS Keychain ({KEYCHAIN_SERVICES['chrome']}).")


def setup_edge() -> None:
    print("\n=== Microsoft Edge Add-ons Publish API v1.1 Setup ===")
    print("Partner Center: https://partner.microsoft.com/en-us/dashboard/microsoftedge/overview")
    product_id = input("Product ID (GUID from Partner Center URL): ").strip()
    client_id = input("Publish API Client ID: ").strip()
    api_key = getpass.getpass("Publish API Key (hidden): ").strip()
    payload = {"product_id": product_id, "client_id": client_id, "api_key": api_key}
    missing = validate_store_creds("edge", payload)
    if missing:
        raise RuntimeError(f"Incomplete Edge credentials: {', '.join(missing)}")
    keychain_set(KEYCHAIN_SERVICES["edge"], payload)
    print(f"Saved Edge credentials to macOS Keychain ({KEYCHAIN_SERVICES['edge']}).")


def setup_firefox() -> None:
    print("\n=== Mozilla Firefox AMO API v5 Setup ===")
    print("API Keys: https://addons.mozilla.org/developers/addon/api/key/")
    addon_id = input(f"Add-on ID [{DEFAULT_FIREFOX_ADDON_ID}]: ").strip() or DEFAULT_FIREFOX_ADDON_ID
    api_key = input("JWT Issuer (API Key): ").strip()
    api_secret = getpass.getpass("JWT Secret (hidden): ").strip()
    payload = {"addon_id": addon_id, "api_key": api_key, "api_secret": api_secret}
    missing = validate_store_creds("firefox", payload)
    if missing:
        raise RuntimeError(f"Incomplete Firefox credentials: {', '.join(missing)}")
    keychain_set(KEYCHAIN_SERVICES["firefox"], payload)
    print(f"Saved Firefox credentials to macOS Keychain ({KEYCHAIN_SERVICES['firefox']}).")


def run_self_tests() -> int:
    # 1. Base64url round-trip
    raw = b"\xff\xfe\xfdcoreveto"
    assert b64url_decode(b64url_encode(raw)) == raw

    # 2. AMO HS256 JWT format & HMAC verification
    token = build_amo_jwt("user:123:456", "super-secret", now=1_700_000_000, jti="fixed-jti")
    parts = token.split(".")
    assert len(parts) == 3
    header = json.loads(b64url_decode(parts[0]))
    payload = json.loads(b64url_decode(parts[1]))
    assert header == {"alg": "HS256", "typ": "JWT"}
    assert payload == {"iss": "user:123:456", "jti": "fixed-jti", "iat": 1_700_000_000, "exp": 1_700_000_060}
    expected_sig = hmac.new(b"super-secret", f"{parts[0]}.{parts[1]}".encode("ascii"), hashlib.sha256).digest()
    assert parts[2] == b64url_encode(expected_sig)

    # 3. Endpoint URLs
    c_urls = chrome_endpoints("pub-1", "ext-1")
    assert c_urls["upload"].endswith("/publishers/pub-1/items/ext-1:upload")
    assert c_urls["publish"].endswith("/publishers/pub-1/items/ext-1:publish")
    e_urls = edge_endpoints("guid-1", "op-9")
    assert e_urls["upload_status"].endswith("/products/guid-1/submissions/draft/package/operations/op-9")
    a_urls = amo_endpoints("coreveto@blockerlab.com", "uuid-7")
    assert a_urls["versions"].endswith("/addons/addon/coreveto%40blockerlab.com/versions/")
    assert a_urls["upload_status"].endswith("/addons/upload/uuid-7/")

    # 4. Edge Location header parsing
    assert extract_edge_operation_id("HTTP/2 202\r\nLocation: abc-123\r\n") == "abc-123"
    assert extract_edge_operation_id("HTTP/2 202\r\nlocation: https://host/ops/xyz-789\r\n") == "xyz-789"

    # 5. Credential validation
    assert validate_store_creds("edge", {"product_id": "p", "client_id": "c", "api_key": "k"}) == []
    assert "api_key" in validate_store_creds("edge", {"product_id": "p", "client_id": "c"})
    assert validate_store_creds("firefox", {"addon_id": "a", "api_key": "k", "api_secret": "s"}) == []
    assert validate_store_creds("chrome", {
        "auth_mode": "oauth2",
        "publisher_id": "p",
        "extension_id": "e",
        "client_id": "ci",
        "client_secret": "cs",
        "refresh_token": "rt",
    }) == []
    assert validate_store_creds("chrome", {
        "auth_mode": "service_account",
        "publisher_id": "p",
        "extension_id": "e",
        "service_account": {"client_email": "x@y.iam.gserviceaccount.com", "private_key": "PEM"},
    }) == []

    # 6. Idempotent duplicate/in-review skip helpers
    assert is_chrome_in_review_error(400, '{"error":{"details":[{"reason":"NOT_UPDATEABLE"}]}}')
    assert is_chrome_in_review_error(400, "You may not edit or publish an item that is in review.")
    assert not is_chrome_in_review_error(403, "PERMISSION_DENIED")
    assert is_firefox_duplicate_version_error(409, '{"version":["Version 1.8.0 already exists."]}')
    assert not is_firefox_duplicate_version_error(400, "already exists")

    print("SELF_TEST_OK: All JWT, endpoint, header, and credential validation checks passed.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Publish CoreVeto companion extension to Chrome, Edge, and Firefox stores.")
    parser.add_argument("--store", choices=["all", "chrome", "edge", "firefox"], default="all")
    parser.add_argument("--status", action="store_true", help="Print Keychain & ZIP status (no secrets).")
    parser.add_argument("--setup", nargs="?", const="all", choices=["all", "chrome", "edge", "firefox"], help="Interactive Keychain setup.")
    parser.add_argument("--reset-creds", nargs="?", const="all", choices=["all", "chrome", "edge", "firefox"], help="Delete saved Keychain credentials.")
    parser.add_argument("--dry-run", action="store_true", help="Validate config & ZIPs without uploading.")
    parser.add_argument("--notes", default="", help="Release notes for Edge/Firefox review submissions.")
    parser.add_argument("--strict", action="store_true", help="Fail if any selected store lacks credentials.")
    parser.add_argument("--self-test", action="store_true", help="Run offline unit tests.")
    args = parser.parse_args()

    if args.self_test:
        return run_self_tests()
    if args.status:
        return print_status()
    if args.reset_creds:
        for store in selected_stores(args.reset_creds):
            deleted = keychain_delete(KEYCHAIN_SERVICES[store])
            print(f"[{store}] {'Cleared' if deleted else 'No saved entry in'} Keychain ({KEYCHAIN_SERVICES[store]})")
        return 0
    if args.setup:
        for store in selected_stores(args.setup):
            if store == "chrome":
                setup_chrome()
            elif store == "edge":
                setup_edge()
            elif store == "firefox":
                setup_firefox()
        return 0

    version = current_extension_version()
    paths = artifact_paths(version)
    notes = args.notes or f"CoreVeto companion extension v{version}"
    failures = 0
    published = 0

    for store in selected_stores(args.store):
        zip_path = paths[store]
        if not zip_path.exists():
            print(f"[{store}] ERROR: Missing package {zip_path}. Run scripts/package-companion-stores.sh first.", file=sys.stderr)
            failures += 1
            continue

        creds = keychain_get(KEYCHAIN_SERVICES[store])
        if creds is None:
            if args.dry_run:
                print(f"[{store}] DRY RUN: not configured yet (ZIP ready: {zip_path.name}). Setup: bash ./scripts/publish-companion-stores-local.sh --setup {store}")
                continue
            msg = f"[{store}] Not configured in Keychain ({KEYCHAIN_SERVICES[store]}). Run: bash ./scripts/publish-companion-stores-local.sh --setup {store}"
            if args.strict:
                print(f"ERROR: {msg}", file=sys.stderr)
                failures += 1
            else:
                print(f"SKIP: {msg}")
            continue

        missing = validate_store_creds(store, creds)
        if missing:
            print(f"[{store}] ERROR: Incomplete Keychain credentials ({', '.join(missing)}).", file=sys.stderr)
            failures += 1
            continue

        try:
            if store == "chrome":
                publish_chrome(zip_path, creds, args.dry_run, strict=args.strict)
            elif store == "edge":
                publish_edge(zip_path, creds, notes, args.dry_run)
            elif store == "firefox":
                publish_firefox(zip_path, creds, notes, args.dry_run, strict=args.strict)
            published += 1
        except Exception as exc:
            print(f"[{store}] ERROR: {exc}", file=sys.stderr)
            failures += 1

    if failures > 0:
        return 1
    if published == 0 and not args.dry_run:
        print("No browser extension stores are configured yet. Run: bash ./scripts/publish-companion-stores-local.sh --setup")
    return 0


if __name__ == "__main__":
    sys.exit(main())
