# shahab-artifact

Transfer reviewed files using GitHub Release Assets in the dedicated `Brotherlouiee/shahab-artifact-exchange` repository. The CLI requires Python 3.11+ and has no runtime dependencies.

## Install

From a checkout pinned to the reviewed tool commit:

```sh
python3 -m pip install .
shahab-artifact --version
```

For Cloud setup, append the following to the existing setup script in **Edit**, substituting the reviewed full Git commit. The installer uses only the pinned repository and the Python standard library. It can be rerun and does not change the main MCP checkout.

```sh
artifact_commit=REVIEWED_FULL_COMMIT_SHA
artifact_checkout="$(mktemp -d)"
git -C "$artifact_checkout" init --quiet
git -C "$artifact_checkout" fetch --quiet --depth=1 https://github.com/Brotherlouiee/shahab-artifact-exchange.git "$artifact_commit"
test "$(git -C "$artifact_checkout" rev-parse FETCH_HEAD)" = "$artifact_commit"
git -C "$artifact_checkout" checkout --quiet --detach "$artifact_commit"
bash "$artifact_checkout/install-cloud.sh" /workspace/.local/bin
rm -rf -- "$artifact_checkout"
/workspace/.local/bin/shahab-artifact --version
```

Keep `SHAHAB_ARTIFACT_REPO` and `SHAHAB_ARTIFACT_TOKEN` in the environment's existing variable and secret bindings. The credential needs Contents read/write for the exchange repository. `SHAHAB_ARTIFACT_ALLOWED_ROOTS` is an optional colon-separated source allowlist and defaults to `/workspace`. TLS uses system trust and the inherited proxy. GitHub download redirects remove authorization on cross-host requests.

## Transfer

Review the complete file, its name and mission ID for public disclosure before using `--public-reviewed`. The scanner rejects common credentials, email addresses, unsafe paths and uninspectable binary or nested archives. Account for confidential content and personal data during review. Supported payloads are UTF-8 files or ZIPs containing inspectable UTF-8 files, up to 100 MiB compressed and 5 MiB per archive member. Use a private transfer channel for other deliverables.

```sh
/workspace/.local/bin/shahab-artifact upload /workspace/path/report.zip --mission TASK-ID --public-reviewed
/workspace/.local/bin/shahab-artifact download ASSET_ID --output /workspace/report-copy.zip
/workspace/.local/bin/shahab-artifact verify ASSET_ID
/workspace/.local/bin/shahab-artifact list
```

The receipt includes the direct download URL, asset ID, byte count and SHA-256. A repeated upload of the same mission, filename and content verifies and reuses the existing asset. After an interrupted or conflicting write, inspect `list` before rerunning the same command. Downloads verify size and hash before atomically publishing a new file.

## Retention

Every new delivery starts on hold. After the owner confirms receipt, record it using `shahab-artifact acknowledge ASSET_ID --confirm ASSET_ID`. A successful upload invocation runs cleanup after screening and before publishing the new delivery. Cleanup requires a bound asset, explicit release of the hold, a valid tool marker, and seven days since both delivery creation and asset creation. Cleanup removes only eligible assets. Release and Git tags are preserved. Run `cleanup --dry-run` to preview or `cleanup --execute` to apply the policy immediately. There is no background job. Use a new mission ID if the original delivery expired and a new delivery is required.

## Tests

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Operator reference

- Use the same `upload` command for a reviewed UTF-8 report or a ZIP of reviewed UTF-8 members. Read `download_url` and `asset_id` from the receipt. Keep the receipt with the mission evidence.
- Check `list` for `hold`, `acknowledged_at` and `state`. After the owner confirms receipt, run `acknowledge ID --confirm ID`. To place the file back on hold and clear that confirmation, run `hold ID --confirm ID`.
- Cleanup requires explicit receipt confirmation and a matching GitHub SHA-256 digest. If an older delivery was recorded without a confirmation timestamp, confirm receipt again. A held or unconfirmed asset cannot be deleted with the CLI.
- A 401 indicates authentication failure. For 403 or 404, verify the existing secret binding, repository identity, credential access, and asset ID. The client prints a classification and omits the service response body. Download redirects to approved hosts strip authorization, and write redirects are rejected.
- Opening a GET after a timeout or a gateway 502/503/504 response may be retried once. Writes are never automatically retried. After a network error or a 422 conflict during upload, inspect the delivery with `list`. Re-run the same upload to reuse a verified asset or recover an incomplete release. If GitHub already has an incompatible asset record, ask the operator to inspect that release before retrying.
- `cleanup --dry-run` shows eligible files. `cleanup --execute` applies the approved policy. Cleanup runs when invoked or on upload after screening. Files do not expire on the server automatically.
- The Cloud installer embeds the source commit. Check `shahab-artifact --version` and `shahab-artifact --commit`. Use a reviewed commit reachable from `main` for permanent setup and retain the prior reviewed pin for rollback.
- Secret screening also covers the mission ID. If an upload response omits its digest, the CLI downloads and verifies the bytes before binding the asset to the delivery.
- Explicit `delete` can remove a confirmed asset before the seven-day cleanup deadline. Cleanup and explicit deletion both check current release metadata immediately before deletion. GitHub does not provide an atomic operation combining a release hold check with asset deletion, so do not run hold changes concurrently with removal.
