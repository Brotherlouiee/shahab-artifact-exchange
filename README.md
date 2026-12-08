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
