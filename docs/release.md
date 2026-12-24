# Release procedure

Publishing is deliberately separate from CI. Only the release workflow on main may publish, via manual dispatch with publish=true or an explicit reviewed change to .github/pypi-release-request (the existing main push trigger). The PyPI Trusted Publisher must match the following settings exactly:

- Project: badana-mcp-sdk
- GitHub owner: hosseinjavadi2001
- Repository: badana-mcp-sdk
- Workflow filename: publish.yml
- Environment: pypi

Create the GitHub environment named pypi before releasing. Restrict its deployment branches to main and configure required reviewers if appropriate. Environment settings and branch protection are maintained by the repository owner. A workflow guard is not a substitute for these protections. No PyPI API token is needed.

## Release steps

1. Review the intended release version, changelog, license, dependencies and security issues; merge approved code into main.
2. Open GitHub Actions -> Publish to PyPI -> Run workflow. Select main and enter the exact package version from pyproject.toml. Leave publish unchecked to perform a dry run.
3. Review the verification, build, distribution metadata checks and wheel installation results.
4. To upload, run the workflow again with the same version on the reviewed main commit and check publish. Confirm environment approval if configured. The workflow re-runs verification and build; it uploads only artifacts created in the same run.
For the existing explicit push-triggered release path, first complete SDK CI on the exact candidate, then update `.github/pypi-release-request` to the exact new version in the reviewed main release commit. The same verification/build/publish jobs and `pypi` environment gate apply. Do not edit the workflow or bypass required approvals.

5. Check the PyPI project page, published version and distribution attestations. In a clean environment install the exact version and check the package's CLI and imports.

The verify and build jobs do not have OIDC publishing permission. Only the final publish job has id-token: write; it downloads verified artifacts without checking out or executing the SDK. No skip-existing behavior or automatic upload on push, tag or pull request is enabled. GitHub Actions are pinned to reviewed commit hashes. Update these pins deliberately when updating actions.

PyPI releases cannot be overwritten with a new distribution of the same version. Correct a broken release by incrementing the version and following this procedure again. If an upload partially succeeds, inspect the registry and run logs before taking further action. Do not silently skip existing files.

Version 0.7.0 is a non-prerelease distribution of the documented profiles, not an independent production-security certification. Passing automated release checks does not prove live integration with a new identity provider or product.
