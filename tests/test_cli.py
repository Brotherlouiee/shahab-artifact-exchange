from datetime import datetime, timedelta, timezone
import io
import json
import os
import tempfile
import urllib.request
import urllib.error
import unittest
import zipfile
from pathlib import Path
from unittest.mock import Mock, patch

from shahab_artifact.cli import (
    ArtifactError,
    Client,
    SafeRedirect,
    _error_message,
    _marker,
    _make_receipt,
    _save_receipt,
    do_cleanup,
    do_delete,
    MARKER,
    do_upload,
    scan_file,
)


class ArtifactCliTests(unittest.TestCase):
    def scan_allowed(self, path):
        with patch.dict(os.environ, {"SHAHAB_ARTIFACT_ALLOWED_ROOTS": str(path.parent)}):
            return scan_file(path)

    def test_requires_exact_repo_and_token_without_printing_values(self):
        with patch.dict(os.environ, {"SHAHAB_ARTIFACT_REPO": "owner/repo", "SHAHAB_ARTIFACT_TOKEN": "secret"}):
            client = Client()
            self.assertEqual(client.repo, "owner/repo")
            self.assertEqual(client._token, "secret")
        with patch.dict(os.environ, {"SHAHAB_ARTIFACT_REPO": "owner/repo", "SHAHAB_ARTIFACT_TOKEN": ""}):
            with self.assertRaisesRegex(ArtifactError, "TOKEN is not configured"):
                Client()

    def test_public_upload_requires_review(self):
        client = Mock()
        client.repo_info.return_value = {"private": False}
        with self.assertRaisesRegex(ArtifactError, "--public-reviewed"):
            do_upload(client, Path("unused"), "M1")
        client.api.assert_not_called()

    def test_rejects_wrong_repository_identity(self):
        with patch.dict(os.environ, {"SHAHAB_ARTIFACT_REPO": "owner/repo", "SHAHAB_ARTIFACT_TOKEN": "x"}):
            client = Client()
        with patch.object(client, "api", return_value=({"full_name": "other/repo"}, {})):
            with self.assertRaisesRegex(ArtifactError, "different repository"):
                client.repo_info()

    def test_rejects_nested_archive(self):
        inner = io.BytesIO()
        with zipfile.ZipFile(inner, "w") as archive:
            archive.writestr("safe.txt", "harmless")
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "outer.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("nested.zip", inner.getvalue())
            with self.assertRaisesRegex(ArtifactError, "nested archive"):
                self.scan_allowed(path)

    def test_cleanup_deletes_only_bound_expired_acknowledged_asset(self):
        client = Mock(repo="owner/repo")
        now = datetime.now(timezone.utc)
        policy = Path(__file__).parents[1] / "src/shahab_artifact/RETENTION_POLICY.json"
        def delivery(number, *, old=True, hold=False, bound=True):
            delivery_id = f"00000000-0000-4000-8000-{number:012d}"
            creation = now - timedelta(days=8 if old else 1)
            meta = dict(version=1, mission_id="TEST", delivery_id=delivery_id, filename="a.txt",
                        size=1, sha256="a"*64, created_at=creation.isoformat(),
                        expires_at=(creation+timedelta(days=7)).isoformat(),
                        asset_id=number if bound else None, hold=hold)
            meta["acknowledged_at"] = (creation+timedelta(minutes=1)).isoformat()
            asset = dict(id=number, name="a.txt", size=1, digest="sha256:"+"a"*64, created_at=creation.isoformat())
            return dict(id=number, tag_name=f"shahab-artifact/TEST/{delivery_id}",
                        body="<!-- shahab-artifact:v1 "+json.dumps(meta)+" -->",
                        assets=[asset, dict(asset, id=100+number)])
        eligible = delivery(1)
        client.releases.return_value = [eligible, delivery(2, hold=True), delivery(3, old=False),
                                        delivery(4, bound=False), dict(delivery(5), tag_name="unmanaged")]
        client.release.return_value = eligible
        result = do_cleanup(client, policy, execute=True)
        self.assertEqual(result["deleted_asset_ids"], [1])
        client.api.assert_called_once_with("DELETE", "/repos/owner/repo/releases/assets/1")

    def test_scans_regular_file_and_rejects_symlink_and_secret(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "safe.txt"
            source.write_text("harmless", encoding="utf-8")
            name, size, sha = self.scan_allowed(source)
            self.assertEqual((name, size), ("safe.txt", 8))
            self.assertEqual(len(sha), 64)
            link = root / "link.txt"
            link.symlink_to(source)
            with self.assertRaisesRegex(ArtifactError, "non-symlink"):
                self.scan_allowed(link)
            source.write_text("Authorization: Bearer abcdefghijklmnopqrstuvwxyz", encoding="utf-8")
            with self.assertRaisesRegex(ArtifactError, "potential secret"):
                self.scan_allowed(source)

    def test_scans_past_first_megabyte(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "large.txt"
            source.write_bytes(b"a" * (1024 * 1024 + 8) + b"ghp_abcdefghijklmnopqrstuvwxyz123456789")
            with self.assertRaisesRegex(ArtifactError, "potential secret"):
                self.scan_allowed(source)

    def test_archive_path_and_secret_scanning(self):
        with tempfile.TemporaryDirectory() as temp:
            archive = Path(temp) / "payload.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("../escape.txt", "bad")
            with self.assertRaisesRegex(ArtifactError, "unsafe path"):
                self.scan_allowed(archive)
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("reports/leak.txt", "ghp_abcdefghijklmnopqrstuvwxyz123456789")
            with self.assertRaisesRegex(ArtifactError, "potential secret"):
                self.scan_allowed(archive)

    def test_marker_requires_managed_shape(self):
        delivery = "00000000-0000-4000-8000-000000000001"
        meta = {
            "version": 1, "mission_id": "M1", "delivery_id": delivery,
            "filename": "payload.zip", "size": 1, "sha256": "a" * 64,
            "created_at": "2026-12-08T00:00:00Z", "expires_at": "2026-12-15T00:00:00Z",
        }
        release = {"tag_name": f"shahab-artifact/M1/{delivery}", "body": '<!-- shahab-artifact:v1 ' + json.dumps(meta) + " -->"}
        self.assertEqual(_marker(release), meta)
        invalid = {**release, "tag_name": "other/tag", "body": '<!-- shahab-artifact:v1 {"version":2} -->'}
        self.assertIsNone(_marker(invalid))

    def test_marker_requires_a_dedicated_release_body(self):
        delivery = "00000000-0000-4000-8000-000000000001"
        meta = dict(version=1, delivery_id=delivery, mission_id="TEST", filename="report --> final.txt",
                    size=1, sha256="a"*64, created_at="2026-12-08T00:00:00Z",
                    expires_at="2026-12-15T00:00:00Z")
        body = MARKER + json.dumps(meta) + " -->"
        release = {"tag_name": f"shahab-artifact/TEST/{delivery}", "body": body}
        self.assertEqual(_marker(release), meta)
        self.assertIsNone(_marker(dict(release, body="Unrelated release\n" + body)))

    def test_secret_in_mission_is_rejected_before_publication(self):
        client = Mock()
        client.repo_info.return_value = {"private": False}
        with self.assertRaisesRegex(ArtifactError, "mission ID") as error:
            do_upload(client, Path("unused"), "ghp_abcdefghijklmnopqrstuvwxyz123456789", True)
        self.assertNotIn("abcdefghijklmnopqrstuvwxyz", str(error.exception))
        client.api.assert_not_called()

    def test_delete_uses_latest_hold(self):
        client = Mock(repo="owner/repo")
        release = {"id": 42}
        client.release.return_value = release
        with patch("shahab_artifact.cli._find_asset", return_value=(release, {}, {})), patch(
            "shahab_artifact.cli._marker", return_value={"hold": True}
        ), patch("shahab_artifact.cli._matches_asset", return_value={"id": 1}):
            with self.assertRaisesRegex(ArtifactError, "held or unbound"):
                do_delete(client, 1, "1")
        client.release.assert_called_once_with(42)
        client.api.assert_not_called()

    def test_upload_verifies_bytes_before_binding_when_digest_is_missing(self):
        client = Mock(repo="owner/repo")
        client.repo_info.return_value = {"private": True}
        client.api.return_value = ({"id": 42}, {})
        asset = {"id": 1, "name": "report.txt", "size": 1}
        client.request.return_value = io.BytesIO(json.dumps(asset).encode())
        with patch("shahab_artifact.cli._read_screened_file", return_value=("report.txt", b"a")), patch(
            "shahab_artifact.cli._managed_releases", return_value=[]
        ), patch("shahab_artifact.cli._download_verified", side_effect=ArtifactError("mismatch")) as download, patch(
            "shahab_artifact.cli._bind_asset"
        ) as bind:
            with self.assertRaisesRegex(ArtifactError, "mismatch"):
                do_upload(client, Path("report.txt"), "TEST")
        self.assertEqual(download.call_args.args[1], 1)
        bind.assert_not_called()

    def test_receipt_is_reused_without_overwrite(self):
        receipt = {"delivery_id": "d1", "asset_id": 1, "sha256": "a" * 64}
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {"XDG_STATE_HOME": temp}):
            first = _save_receipt(receipt)
            second = _save_receipt(receipt)
            self.assertEqual(first, second)
            receipt["asset_id"] = 2
            with self.assertRaisesRegex(ArtifactError, "different content"):
                _save_receipt(receipt)

    def test_receipt_uses_manifest_metadata(self):
        client = type("ClientStub", (), {"repo": "owner/private-repo"})()
        release = {"id": 4, "html_url": "https://github.com/owner/private-repo/releases/tag/x"}
        meta = {"mission_id": "M1", "delivery_id": "d1", "filename": "a.zip", "size": 3,
                "sha256": "b" * 64, "created_at": "created", "expires_at": "expiry"}
        asset = {"id": 7, "browser_download_url": "https://github.com/owner/private-repo/releases/download/x/a.zip"}
        receipt = _make_receipt(client, release, meta, asset)
        self.assertEqual(receipt["filename"], "a.zip")
        self.assertEqual(receipt["size"], 3)
        self.assertEqual(receipt["asset_id"], 7)

    def test_cleanup_dry_run_and_owner_policy_gate(self):
        class ClientStub:
            repo = "owner/private-repo"
            def __init__(self):
                self.require_write = None
            def repo_info(self, require_write=False):
                self.require_write = require_write
                return {"private": True}
        client = ClientStub()
        with tempfile.TemporaryDirectory() as temp:
            policy = Path(temp) / "policy.json"
            policy.write_text(json.dumps({"version":"1.0.0","approved":False,"retention_days":7,"approval_ref":None}))
            with patch("shahab_artifact.cli._managed_releases", return_value=[]):
                dry = do_cleanup(client, policy, execute=False)
                self.assertEqual(dry["mode"], "dry-run")
                self.assertFalse(client.require_write)
                with self.assertRaisesRegex(ArtifactError, "lacks owner approval"):
                    do_cleanup(client, policy, execute=True)
                policy.write_text(json.dumps({"version":"1.0.0","approved":True,"retention_days":7,"approval_ref":"owner approval"}))
                executed = do_cleanup(client, policy, execute=True)
                self.assertEqual(executed["mode"], "execute")
                self.assertEqual(executed["deleted_asset_ids"], [])
                self.assertTrue(client.require_write)

    def test_error_does_not_echo_signed_url_or_credential(self):
        error = _error_message(403, json.dumps({"message": "blocked https://example.invalid/signed?sig=secret"}).encode())
        self.assertNotIn("example.invalid", error)
        self.assertEqual(error, "permission or rate limit denied (403)")

    def test_redirect_rejects_unknown_host(self):
        handler = SafeRedirect()
        request = type("Req", (), {"full_url": "https://api.github.com/a", "get_method": lambda self: "GET", "headers": {"Authorization": "secret"}, "unredirected_hdrs": {}})()
        with self.assertRaisesRegex(ArtifactError, "destination is not an approved"):
            handler.redirect_request(request, io.BytesIO(), 302, "Found", {}, "https://evil.invalid/file")

    def test_write_redirect_is_rejected(self):
        request = urllib.request.Request("https://uploads.github.com/assets/1", data=b"body")
        with self.assertRaisesRegex(ArtifactError, "write request"):
            SafeRedirect().redirect_request(request, io.BytesIO(), 302, "Found", {},
                                            "https://release-assets.githubusercontent.com/file")

    def test_get_retries_timeout_once_and_write_does_not_retry(self):
        with patch.dict(os.environ, {"SHAHAB_ARTIFACT_REPO": "owner/repo", "SHAHAB_ARTIFACT_TOKEN": "fixture"}):
            client = Client()
        url = "https://api.github.com/repos/owner/repo"
        with patch.object(client._opener, "open", side_effect=[TimeoutError(), "response"]) as opened, patch("shahab_artifact.cli.time.sleep"):
            self.assertEqual(client.request("GET", url), "response")
            self.assertEqual(opened.call_count, 2)
        with patch.object(client._opener, "open", side_effect=TimeoutError()) as opened:
            with self.assertRaisesRegex(ArtifactError, "network/timeout"):
                client.request("POST", url)
            self.assertEqual(opened.call_count, 1)

    def test_cross_host_redirect_strips_authentication(self):
        handler = SafeRedirect()
        request = urllib.request.Request("https://api.github.com/assets/1", headers={
            "Authorization": "Bearer secret", "Cookie": "session=secret",
        })
        redirected = handler.redirect_request(
            request, io.BytesIO(), 302, "Found", {},
            "https://release-assets.githubusercontent.com/download/file?sig=hidden",
        )
        self.assertNotIn("Authorization", redirected.headers)
        self.assertNotIn("Cookie", redirected.headers)


if __name__ == "__main__":
    unittest.main()
