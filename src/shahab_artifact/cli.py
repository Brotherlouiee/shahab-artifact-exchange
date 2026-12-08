from __future__ import annotations

import argparse
import hashlib
import io
import http.client
from importlib.resources import files
import json
import mimetypes
import os
import re
import ssl
import stat
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import __version__

API_HOST = "api.github.com"
UPLOAD_HOST = "uploads.github.com"
ASSET_HOSTS = {
    "api.github.com",
    "github-cloud.s3.amazonaws.com",
    "github-cloud.githubusercontent.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
}
MARKER = "<!-- shahab-artifact:v1 "
MISSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$")
MAX_BYTES = 100 * 1024 * 1024  # Conservative client cap; below GitHub's documented asset ceiling.
MAX_ZIP_ENTRIES = 10_000
MAX_ZIP_EXPANDED = 250 * 1024 * 1024
MAX_REDIRECTS = 5
RETENTION_DAYS = 7
POLICY_PATH = files("shahab_artifact").joinpath("RETENTION_POLICY.json")
SECRET_PATTERNS = (
    re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", re.I),
    re.compile(rb"(?i)(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})"),
    re.compile(rb"(?i)(?:AKIA|ASIA)[A-Z0-9]{16}"),
    re.compile(rb"(?i)(?:authorization\s*:\s*(?:bearer|basic)|cookie\s*:|set-cookie\s*:)") ,
    re.compile(rb"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    re.compile(rb"(?i)(?:password|passwd|secret|api[_-]?key)\s*[:=]\s*['\"]?[^\s'\"]{8,}"),
)
SENSITIVE_PATH_PARTS = {".git", ".ssh", ".aws", ".azure", ".config", ".cache", "venv", ".venv", "node_modules"}
SENSITIVE_NAMES = {".env", "credentials", "secrets.json", "cookies.txt"}


class ArtifactError(Exception):
    """Expected, user-facing failure with a nonzero exit status."""


class SafeRedirect(urllib.request.HTTPRedirectHandler):
    """Allow only HTTPS GitHub/API asset redirects and strip auth cross-host."""

    max_redirections = MAX_REDIRECTS
    max_repeats = MAX_REDIRECTS

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if req.get_method() not in {"GET", "HEAD"}:
            raise ArtifactError("redirect rejected for a write request")
        old = urllib.parse.urlsplit(req.full_url)
        new = urllib.parse.urlsplit(newurl)
        host = (new.hostname or "").lower().rstrip(".")
        if new.scheme != "https" or host not in ASSET_HOSTS or new.username or new.password or new.port not in (None, 443):
            raise ArtifactError("redirect rejected: destination is not an approved HTTPS GitHub asset host")
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is None:
            return None
        if (old.hostname or "").lower() != host:
            for container in (redirected.headers, redirected.unredirected_hdrs):
                for key in list(container):
                    if key.lower() in {"authorization", "cookie", "proxy-authorization"}:
                        container.pop(key, None)
        return redirected


def _opener() -> urllib.request.OpenerDirector:
    # Default proxy environment variables are honored; default CA validation stays enabled.
    return urllib.request.build_opener(
        urllib.request.ProxyHandler(),
        SafeRedirect(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
    )


def _safe_json(resp) -> Any:
    raw = resp.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ArtifactError("response exceeds the client size limit")
    if not raw:
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ArtifactError("GitHub API returned invalid JSON") from exc


def _error_message(code: int, body: bytes) -> str:
    try:
        detail = json.loads(body.decode("utf-8")).get("message", "")
    except Exception:
        detail = ""
    labels = {
        401: "authentication failed (401)",
        403: "permission or rate limit denied (403)",
        404: "repository, release, or asset not found (404)",
        409: "conflict (409)",
        422: "validation or duplicate conflict (422)",
        429: "rate limited (429)",
    }
    label = labels.get(code, f"GitHub/API error ({code})" if code < 500 else f"GitHub server error ({code})")
    if code == 403 and isinstance(detail, str) and "rate limit" in detail.lower():
        label = "rate limited (403)"
    return label


class Client:
    def __init__(self, repo: str | None = None):
        configured_repo = os.environ.get("SHAHAB_ARTIFACT_REPO", "")
        if repo and repo.lower() != configured_repo.lower():
            raise ArtifactError("destination does not match SHAHAB_ARTIFACT_REPO")
        self.repo = configured_repo
        token = os.environ.get("SHAHAB_ARTIFACT_TOKEN", "")
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", self.repo):
            raise ArtifactError("SHAHAB_ARTIFACT_REPO must be owner/repository")
        if not token:
            raise ArtifactError("SHAHAB_ARTIFACT_TOKEN is not configured in the environment")
        self._token = token
        self._opener = _opener()

    def request(self, method: str, url: str, *, data: bytes | None = None,
                headers: dict[str, str] | None = None):
        parsed = urllib.parse.urlsplit(url)
        host = (parsed.hostname or "").lower().rstrip(".")
        if parsed.scheme != "https" or parsed.username or parsed.password or parsed.port not in (None, 443):
            raise ArtifactError("refusing a non-HTTPS or credential-bearing URL")
        if host not in {API_HOST, UPLOAD_HOST} | ASSET_HOSTS:
            raise ArtifactError("refusing an unapproved network destination")
        outgoing = {"User-Agent": f"shahab-artifact/{__version__}", "Accept": "application/vnd.github+json"}
        if host in {API_HOST, UPLOAD_HOST}:
            outgoing["Authorization"] = f"Bearer {self._token}"
            outgoing["X-GitHub-Api-Version"] = "2022-11-28"
        if headers:
            outgoing.update(headers)
        request = urllib.request.Request(url, data=data, headers=outgoing, method=method)
        attempts = 2 if method == "GET" else 1
        for attempt in range(attempts):
            try:
                return self._opener.open(request, timeout=30)
            except urllib.error.HTTPError as exc:
                with exc:
                    body = exc.read(4096)
                    retry_after = exc.headers.get("Retry-After")
                    if attempt + 1 == attempts or exc.code not in {502, 503, 504} or retry_after:
                        raise ArtifactError(_error_message(exc.code, body)) from None
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                reason = getattr(exc, "reason", exc)
                if attempt + 1 == attempts or not isinstance(reason, TimeoutError):
                    raise ArtifactError(f"network/timeout failure ({type(reason).__name__})") from None
            time.sleep(0.5)


    def api(self, method: str, path: str, body: dict[str, Any] | None = None):
        if not path.startswith("/") or ".." in path.split("/"):
            raise ArtifactError("invalid API path")
        data = json.dumps(body, separators=(",", ":")).encode() if body is not None else None
        headers = {"Content-Type": "application/json"} if body is not None else None
        with self.request(method, f"https://{API_HOST}{path}", data=data, headers=headers) as resp:
            return _safe_json(resp), resp.headers

    def repo_info(self, require_write: bool = False) -> dict[str, Any]:
        data, _ = self.api("GET", f"/repos/{self.repo}")
        if data.get("full_name", "").lower() != self.repo.lower():
            raise ArtifactError("GitHub returned a different repository identity")
        if data.get("visibility") not in {"public", "private"} or data.get("private") != (data["visibility"] == "private"):
            raise ArtifactError("repository visibility is unknown or inconsistent")
        permissions = data.get("permissions", {})
        if require_write and not permissions.get("push", False):
            raise ArtifactError("credential lacks repository write permission")
        if not require_write and not permissions.get("pull", False):
            raise ArtifactError("credential lacks repository read permission")
        return data

    def releases(self, page: int = 1):
        data, _ = self.api("GET", f"/repos/{self.repo}/releases?per_page=100&page={page}")
        return data

    def release(self, release_id: int):
        data, _ = self.api("GET", f"/repos/{self.repo}/releases/{release_id}")
        return data


def _marker(release: dict[str, Any]) -> dict[str, Any] | None:
    body = release.get("body")
    suffix = " -->"
    if not isinstance(body, str) or not body.startswith(MARKER) or not body.endswith(suffix):
        return None
    try:
        data = json.loads(body[len(MARKER):-len(suffix)])
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict) or data.get("version") != 1 or not data.get("delivery_id"):
        return None
    try:
        uuid.UUID(data["delivery_id"])
        if not MISSION_RE.fullmatch(data["mission_id"]):
            return None
        _safe_filename(data["filename"])
        if not isinstance(data["size"], int) or not 1 <= data["size"] <= MAX_BYTES:
            return None
        if not re.fullmatch(r"[0-9a-f]{64}", data["sha256"]):
            return None
        created = _utc(data["created_at"])
        expires = _utc(data["expires_at"])
        if expires - created != timedelta(days=RETENTION_DAYS):
            return None
    except (AttributeError, KeyError, ValueError, TypeError, ArtifactError):
        return None
    if release.get("tag_name") != f"shahab-artifact/{data['mission_id']}/{data['delivery_id']}":
        return None
    return data


def _safe_filename(name: str) -> str:
    if not isinstance(name, str) or name in {"", ".", ".."} or Path(name).name != name or "\\" in name or any(ord(c) < 32 for c in name):
        raise ArtifactError("unsafe file name")
    if len(name.encode("utf-8")) > 180 or name.startswith(".") or name.lower() in SENSITIVE_NAMES:
        raise ArtifactError("hidden or sensitive-looking file name rejected")
    return name


def _inspect_bytes(data: bytes, where: str) -> None:
    for pattern in SECRET_PATTERNS:
        if pattern.search(data):
            raise ArtifactError(f"potential secret or credential header found in {where}; upload stopped")


def _scan_payload(payload: bytes, filename: str) -> None:
    _inspect_bytes(payload, filename)
    archive_input = io.BytesIO(payload)
    if zipfile.is_zipfile(archive_input):
        total = 0
        with zipfile.ZipFile(archive_input) as archive:
            entries = archive.infolist()
            if len(entries) > MAX_ZIP_ENTRIES or len({entry.filename for entry in entries}) != len(entries):
                raise ArtifactError("archive contains too many or duplicate entries")
            for info in entries:
                member = Path(info.filename)
                mode = (info.external_attr >> 16) & 0xFFFF
                if member.is_absolute() or ".." in member.parts or "\\" in info.filename or ":" in info.filename:
                    raise ArtifactError("archive contains an unsafe path")
                if stat.S_ISLNK(mode):
                    raise ArtifactError("archive contains a symbolic link")
                if any(part.lower() in SENSITIVE_PATH_PARTS | SENSITIVE_NAMES for part in member.parts):
                    raise ArtifactError("archive contains a sensitive/cache path")
                _inspect_bytes(info.filename.encode(), "archive member name")
                total += info.file_size
                if total > MAX_ZIP_EXPANDED or info.file_size > 5 * 1024 * 1024:
                    raise ArtifactError("archive expanded size exceeds the scan ceiling")
                if not info.is_dir():
                    with archive.open(info) as stream:
                        _scan_text(stream.read(5 * 1024 * 1024 + 1), "archive member")
        return
    _scan_text(payload, filename)


def _scan_text(payload: bytes, filename: str) -> None:
    try:
        payload.decode("utf-8")
    except UnicodeDecodeError:
        raise ArtifactError("opaque binary or nested archive cannot be screened for publication") from None
    if any(control in payload for control in (b"\x00", b"\x1b")) or zipfile.is_zipfile(io.BytesIO(payload)):
        raise ArtifactError("opaque binary or nested archive cannot be screened for publication")
    _inspect_bytes(payload, filename)


def _read_screened_file(path: Path) -> tuple[str, bytes]:
    absolute = path.absolute()
    roots = [Path(root).expanduser().resolve(strict=True)
             for root in os.environ.get("SHAHAB_ARTIFACT_ALLOWED_ROOTS", "/workspace").split(os.pathsep) if root]
    if not any(absolute.resolve(strict=True).is_relative_to(root) for root in roots):
        raise ArtifactError("input is outside the configured allowed source roots")
    for component in (absolute, *absolute.parents):
        if component.is_symlink():
            raise ArtifactError("input must be a non-symlink file with no symbolic link in its path")
        if component.name.lower() in SENSITIVE_PATH_PARTS | SENSITIVE_NAMES:
            raise ArtifactError("input contains a sensitive/cache path")
    if not stat.S_ISREG(absolute.lstat().st_mode):
        raise ArtifactError("input must be a regular, non-symlink file")
    filename = _safe_filename(path.name)
    _inspect_bytes(filename.encode(), "file name")
    with absolute.open("rb") as stream:
        payload = stream.read(MAX_BYTES + 1)
    if not 1 <= len(payload) <= MAX_BYTES:
        raise ArtifactError(f"input size must be 1..{MAX_BYTES} bytes")
    try:
        _scan_payload(payload, filename)
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError) as exc:
        raise ArtifactError(f"archive validation failed ({type(exc).__name__})") from None
    return filename, payload


def scan_file(path: Path) -> tuple[str, int, str]:
    filename, payload = _read_screened_file(path)
    return filename, len(payload), hashlib.sha256(payload).hexdigest()


def _utc(value: str) -> datetime:
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.tzinfo is None:
        raise ValueError("timestamp needs a timezone")
    return result.astimezone(timezone.utc)


def _managed_releases(client: Client) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    result = []
    for page in range(1, 21):
        batch = client.releases(page)
        for release in batch:
            meta = _marker(release)
            if meta:
                result.append((release, meta))
        if len(batch) < 100:
            return result
    raise ArtifactError("release pagination exceeds safety ceiling")


def _matches_asset(release: dict[str, Any], meta: dict[str, Any], asset_id: int) -> dict[str, Any] | None:
    for asset in release.get("assets", []):
        if asset.get("id") == asset_id and asset.get("name") == meta.get("filename") and asset.get("size") == meta.get("size"):
            if meta.get("asset_id") in (None, asset_id):
                digest = asset.get("digest")
                if not digest or digest == f"sha256:{meta['sha256']}":
                    return asset
    return None


def do_upload(client: Client, path: Path, mission: str, public_reviewed: bool = False) -> dict[str, Any]:
    repo = client.repo_info(require_write=True)
    if not repo["private"] and not public_reviewed:
        raise ArtifactError("public upload requires --public-reviewed after reviewing the complete file")
    if not MISSION_RE.fullmatch(mission):
        raise ArtifactError("mission ID must be 1..48 safe ASCII letters, digits, dot, underscore, or hyphen")
    _inspect_bytes(mission.encode("ascii"), "mission ID")
    filename, payload = _read_screened_file(path)
    size, sha = len(payload), hashlib.sha256(payload).hexdigest()
    policy = _policy(POLICY_PATH)
    if policy.get("approved") is not True or policy.get("retention_days") != RETENTION_DAYS or not policy.get("approval_ref"):
        raise ArtifactError("upload blocked: mission requires a versioned, owner-approved retention policy before creating expiring deliveries")
    do_cleanup(client, POLICY_PATH, execute=True)
    matches = [(r, m) for r, m in _managed_releases(client)
               if m.get("mission_id") == mission and m.get("filename") == filename
               and m.get("size") == size and m.get("sha256") == sha]
    if len(matches) > 1:
        raise ArtifactError("multiple matching managed deliveries exist; inspect list before taking action")
    if matches:
        release, meta = matches[0]
        named = [a for a in release.get("assets", []) if a.get("name") == filename]
        if len(named) > 1 or (named and not _matches_asset(release, meta, named[0]["id"])):
            raise ArtifactError("matching delivery has a conflicting asset; refusing duplicate upload")
        if not named and meta.get("asset_id") is not None:
            raise ArtifactError("matching asset was removed; use a new mission ID for redelivery")
        if not named and datetime.now(timezone.utc) >= _utc(meta["expires_at"]):
            raise ArtifactError("incomplete delivery has expired; use a new mission ID")
        if named:
            with tempfile.TemporaryDirectory(prefix="shahab-artifact-resume-") as temp:
                _download_verified(client, named[0]["id"], Path(temp) / "verified.bin")
            if meta.get("asset_id") is None:
                _bind_asset(client, release, meta, named[0])
            receipt = _make_receipt(client, release, meta, named[0])
            receipt["receipt_path"] = str(_save_receipt(receipt))
            return receipt
    else:
        identity = json.dumps([client.repo.lower(), mission, filename, sha])
        delivery = str(uuid.uuid5(uuid.NAMESPACE_URL, identity))
        now = datetime.now(timezone.utc)
        meta = {
            "version": 1,
            "mission_id": mission,
            "delivery_id": delivery,
            "filename": filename,
            "size": size,
            "sha256": sha,
            "created_at": now.isoformat().replace("+00:00", "Z"),
            "expires_at": (now + timedelta(days=RETENTION_DAYS)).isoformat().replace("+00:00", "Z"),
            "asset_id": None,
            "hold": True,
        }
        tag = f"shahab-artifact/{mission}/{delivery}"
        title = f"SHAHAB artifact {mission} {delivery[:8]}"
        body = MARKER + json.dumps(meta, separators=(",", ":")) + " -->"
        release, _ = client.api("POST", f"/repos/{client.repo}/releases", {
            "tag_name": tag, "name": title, "body": body, "draft": False, "prerelease": False, "make_latest": "false",
        })
    upload_url = f"https://{UPLOAD_HOST}/repos/{client.repo}/releases/{release['id']}/assets?name={urllib.parse.quote(filename)}"
    mime = mimetypes.guess_type(filename)[0] or "application/octet-stream"
    with client.request("POST", upload_url, data=payload, headers={"Content-Type": mime}) as response:
        asset = _safe_json(response)
    if asset.get("name") != filename or asset.get("size") != size or not isinstance(asset.get("id"), int):
        raise ArtifactError("upload returned unexpected asset metadata")
    digest = asset.get("digest")
    if digest and digest != f"sha256:{sha}":
        raise ArtifactError("upload returned an unexpected SHA-256")
    if not digest:
        with tempfile.TemporaryDirectory(prefix="shahab-artifact-upload-") as temp:
            _download_verified(client, asset["id"], Path(temp) / "verified.bin")
    _bind_asset(client, release, meta, asset)
    receipt = _make_receipt(client, release, meta, asset)
    receipt["receipt_path"] = str(_save_receipt(receipt))
    return receipt


def _bind_asset(client, release, meta, asset):
    meta["asset_id"] = asset["id"]
    _update_marker(client, release, meta)


def _update_marker(client, release, meta):
    updated = MARKER + json.dumps(meta, separators=(",", ":")) + " -->"
    client.api("PATCH", f"/repos/{client.repo}/releases/{release['id']}", {"body": updated})


def _make_receipt(client: Client, release: dict[str, Any], meta: dict[str, Any], asset: dict[str, Any]) -> dict[str, Any]:
    expected_release_prefix = f"https://github.com/{client.repo}/releases/tag/"
    expected_download_prefix = f"https://github.com/{client.repo}/releases/download/"
    release_url = release.get("html_url", "")
    download_url = asset.get("browser_download_url", "")
    if not release_url.startswith(expected_release_prefix) or not download_url.startswith(expected_download_prefix):
        raise ArtifactError("GitHub returned a release or download URL outside the exact repository")
    return {
        "mission_id": meta["mission_id"],
        "delivery_id": meta["delivery_id"],
        "repository": client.repo,
        "release_id": release["id"],
        "release_url": release_url,
        "asset_id": asset["id"],
        "download_url": download_url,
        "filename": meta["filename"],
        "size": meta["size"],
        "sha256": meta["sha256"],
        "created_at": meta["created_at"],
        "expires_at": meta["expires_at"],
    }


def _save_receipt(receipt: dict[str, Any]) -> Path:
    default_state = Path("/workspace/.local/state") if Path("/workspace").is_dir() else Path.home() / ".local" / "state"
    state_root = Path(os.environ.get("XDG_STATE_HOME", default_state))
    directory = state_root / "shahab-artifact" / "receipts"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    target = directory / f"{receipt['delivery_id']}.json"
    data = (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if target.exists():
        try:
            if target.read_bytes() == data:
                return target
        except OSError:
            pass
        raise ArtifactError("receipt already exists with different content for this delivery ID")
    fd, temp_name = tempfile.mkstemp(prefix=".receipt-", dir=directory)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temp_name, target)
        return target
    except FileExistsError:
        if target.read_bytes() == data:
            return target
        raise ArtifactError("receipt already exists with different content for this delivery ID") from None
    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass


def do_list(client: Client) -> list[dict[str, Any]]:
    client.repo_info()
    items = []
    for release, meta in _managed_releases(client):
        assets = [a for a in release.get("assets", []) if _matches_asset(release, meta, a["id"])]
        items.append({
            "release_id": release["id"], "mission_id": meta.get("mission_id"),
            "delivery_id": meta["delivery_id"], "asset_id": assets[0]["id"] if len(assets) == 1 else meta.get("asset_id"),
            "filename": meta.get("filename"), "size": meta.get("size"), "sha256": meta.get("sha256"),
            "state": "uploaded" if len(assets) == 1 else "incomplete_or_mismatched",
            "expires_at": meta.get("expires_at"), "hold": meta.get("hold") is not False,
            "acknowledged_at": meta.get("acknowledged_at"),
            "release_url": release.get("html_url"),
        })
    return items


def _find_asset(client: Client, asset_id: int):
    client.repo_info()
    for release, meta in _managed_releases(client):
        asset = _matches_asset(release, meta, asset_id)
        if asset:
            return release, meta, asset
    raise ArtifactError("asset is not a verified managed delivery in the configured repository")


def _download_verified(client: Client, asset_id: int, output: Path) -> dict[str, Any]:
    release, meta, asset = _find_asset(client, asset_id)
    if ".." in output.parts:
        raise ArtifactError("output path traversal is not allowed")
    _safe_filename(output.name)
    if output.exists() or output.is_symlink():
        raise ArtifactError("output already exists; refusing overwrite")
    parent = output.parent.resolve(strict=True)
    if not parent.is_dir():
        raise ArtifactError("output parent must be an existing directory")
    temp_path = None
    digest = hashlib.sha256()
    total = 0
    try:
        fd, name = tempfile.mkstemp(prefix=".shahab-artifact-", suffix=".part", dir=parent)
        temp_path = Path(name)
        os.chmod(temp_path, 0o600)
        with os.fdopen(fd, "wb") as stream:
            with client.request("GET", f"https://{API_HOST}/repos/{client.repo}/releases/assets/{asset_id}", headers={"Accept": "application/octet-stream"}) as response:
                while True:
                    block = response.read(1024 * 1024)
                    if not block:
                        break
                    total += len(block)
                    if total > MAX_BYTES:
                        raise ArtifactError("download exceeds client size limit")
                    digest.update(block)
                    stream.write(block)
            stream.flush()
            os.fsync(stream.fileno())
        if total != meta.get("size") or digest.hexdigest() != meta.get("sha256"):
            raise ArtifactError("download size or SHA-256 mismatch; temporary file removed")
        # Hard-link publishes the completed file atomically and fails if output exists.
        os.link(temp_path, output)
        temp_path.unlink()
        temp_path = None
        return {"asset_id": asset_id, "filename": output.name, "size": total, "sha256": digest.hexdigest(), "release_url": release.get("html_url")}
    except FileExistsError:
        raise ArtifactError("output appeared during download; refusing overwrite") from None
    finally:
        if temp_path:
            try:
                temp_path.unlink()
            except FileNotFoundError:
                pass


def do_verify(client: Client, asset_id: int) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="shahab-artifact-verify-") as temp:
        result = _download_verified(client, asset_id, Path(temp) / "verified.bin")
    return result


def do_delete(client: Client, asset_id: int, confirm: str) -> dict[str, Any]:
    if str(asset_id) != confirm:
        raise ArtifactError("delete requires --confirm to exactly equal the asset ID")
    client.repo_info(require_write=True)
    release, _, _ = _find_asset(client, asset_id)
    current = client.release(release["id"])
    meta = _marker(current)
    asset = _matches_asset(current, meta, asset_id) if meta else None
    if not asset or not _confirmed_asset(meta, asset):
        raise ArtifactError("held or unbound asset cannot be deleted; acknowledge receipt first")
    client.api("DELETE", f"/repos/{client.repo}/releases/assets/{asset_id}")
    return {"deleted_asset_id": asset_id, "delivery_id": meta["delivery_id"], "filename": asset["name"]}


def _confirmed_asset(meta: dict[str, Any], asset: dict[str, Any]) -> bool:
    if meta.get("hold") is not False or meta.get("asset_id") != asset["id"]:
        return False
    if asset.get("digest") != f"sha256:{meta.get('sha256')}":
        return False
    try:
        return _utc(asset["created_at"]) <= _utc(meta["acknowledged_at"]) <= datetime.now(timezone.utc)
    except (AttributeError, KeyError, TypeError, ValueError):
        return False


def do_acknowledge(client: Client, asset_id: int, confirm: str, *, hold: bool = False) -> dict[str, Any]:
    command = "hold" if hold else "acknowledge"
    if str(asset_id) != confirm:
        raise ArtifactError(f"{command} requires --confirm to exactly equal the asset ID")
    client.repo_info(require_write=True)
    release, meta, asset = _find_asset(client, asset_id)
    if meta.get("asset_id") != asset_id or asset.get("digest") != f"sha256:{meta['sha256']}":
        raise ArtifactError("asset is not bound to the delivery with a matching GitHub digest")
    if hold:
        meta["hold"] = True
        meta.pop("acknowledged_at", None)
        _update_marker(client, release, meta)
    elif not _confirmed_asset(meta, asset):
        meta["hold"] = False
        meta["acknowledged_at"] = datetime.now(timezone.utc).isoformat()
        _update_marker(client, release, meta)
    return {"asset_id": asset_id, "hold": meta["hold"], "expires_at": meta["expires_at"]}


def _policy(path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"approved": False, "version": "unavailable"}
    return value if isinstance(value, dict) else {"approved": False}


def do_cleanup(client: Client, policy_path, execute: bool) -> dict[str, Any]:
    client.repo_info(require_write=execute)
    policy = _policy(policy_path)
    if execute and (policy.get("approved") is not True or policy.get("retention_days") != RETENTION_DAYS or not policy.get("approval_ref")):
        raise ArtifactError("cleanup execution blocked: versioned 7-day retention policy lacks owner approval")
    now = datetime.now(timezone.utc)
    candidates = []
    for release, meta in _managed_releases(client):
        try:
            expired = now >= _utc(meta["expires_at"])
        except (KeyError, ValueError):
            continue
        if expired and meta.get("hold") is False and isinstance(meta.get("asset_id"), int):
            asset = _matches_asset(release, meta, meta["asset_id"])
            if asset and _confirmed_asset(meta, asset) and _old_enough(asset, now):
                candidates.append((release, meta, asset))
    deleted = []
    if execute:
        for release, _, asset in candidates:
            actual = client.release(release["id"])
            marker = _marker(actual)
            if not marker or marker.get("hold") is not False or marker.get("asset_id") != asset["id"]:
                continue
            current = _matches_asset(actual, marker, asset["id"])
            if not current or not _confirmed_asset(marker, current) or _utc(marker["expires_at"]) > now or not _old_enough(current, now):
                continue
            client.api("DELETE", f"/repos/{client.repo}/releases/assets/{asset['id']}")
            deleted.append(asset["id"])
    return {"mode": "execute" if execute else "dry-run", "policy_version": policy.get("version"),
            "eligible": [{"asset_id": a["id"], "delivery_id": m["delivery_id"], "filename": a["name"]} for _, m, a in candidates],
            "deleted_asset_ids": deleted}


def _old_enough(asset: dict[str, Any], now: datetime) -> bool:
    try:
        return now - _utc(asset["created_at"]) >= timedelta(days=RETENTION_DAYS)
    except (AttributeError, KeyError, TypeError, ValueError):
        return False


def _installed_commit() -> str:
    try:
        return files("shahab_artifact").joinpath("INSTALL_COMMIT").read_text(encoding="ascii").strip()
    except FileNotFoundError:
        return "unknown (source or pip install)"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="shahab-artifact")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--commit", action="version", version=_installed_commit())
    parser.add_argument("--repo", help="repository owner/name; defaults to SHAHAB_ARTIFACT_REPO")
    sub = parser.add_subparsers(dest="command", required=True)
    upload = sub.add_parser("upload", help="scan and upload one file as a dedicated release")
    upload.add_argument("file", type=Path)
    upload.add_argument("--mission", required=True)
    upload.add_argument("--public-reviewed", action="store_true", help="confirm the complete file is cleared for public release")
    sub.add_parser("list", help="list managed deliveries")
    download = sub.add_parser("download", help="download and verify a managed asset")
    download.add_argument("asset_id", type=int)
    download.add_argument("--output", type=Path, required=True)
    verify = sub.add_parser("verify", help="download to a temporary file and verify bytes")
    verify.add_argument("asset_id", type=int)
    delete = sub.add_parser("delete", help="delete one managed asset explicitly")
    delete.add_argument("asset_id", type=int)
    delete.add_argument("--confirm", required=True)
    ack = sub.add_parser("acknowledge", help="record owner receipt and release the retention hold")
    ack.add_argument("asset_id", type=int)
    ack.add_argument("--confirm", required=True)
    hold = sub.add_parser("hold", help="restore the retention hold and clear receipt confirmation")
    hold.add_argument("asset_id", type=int)
    hold.add_argument("--confirm", required=True)
    cleanup = sub.add_parser("cleanup", help="inspect or delete expired managed assets")
    mode = cleanup.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--execute", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        client = Client(args.repo)
        if args.command == "upload":
            result = do_upload(client, args.file, args.mission, args.public_reviewed)
        elif args.command == "list":
            result = do_list(client)
        elif args.command == "download":
            result = _download_verified(client, args.asset_id, args.output)
        elif args.command == "verify":
            result = do_verify(client, args.asset_id)
        elif args.command == "delete":
            result = do_delete(client, args.asset_id, args.confirm)
        elif args.command in {"acknowledge", "hold"}:
            result = do_acknowledge(client, args.asset_id, args.confirm, hold=args.command == "hold")
        else:
            result = do_cleanup(client, POLICY_PATH, args.execute)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except ArtifactError as exc:
        print(f"shahab-artifact: {exc}", file=sys.stderr)
        return 2
    except (OSError, http.client.HTTPException, ValueError) as exc:
        print(f"shahab-artifact: operation failed ({type(exc).__name__}); inspect list before retrying", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("shahab-artifact: interrupted; inspect the release before any retry", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
