*This is the description from before December 29, 2026. The project is at rest and nothing here is on sale.*

# SecretsGuard

SecretsGuard scans the active VS Code editor and the staged Git snapshot for hardcoded credentials. The free scanner runs locally without npm dependencies, telemetry or network access.

## Use in VS Code

Install the VSIX in desktop VS Code 1.85 or later. Open a source file and run **SecretsGuard: Scan Active File**, or read the automatically updated Problems panel and status bar. Findings report the rule, location and remediation category. Source text, filenames and credential values never flow into report fields. Location fingerprints use the rule and coordinates.

The score starts at 100 and subtracts 25 per critical finding, 15 per high finding and 8 per medium finding, down to zero. Grades A through D start at 90, 80, 70 and 60. A skipped scan has no grade. Binary input, invalid UTF-8 staged blobs and files over 1 MiB receive SEC-000.

## Scan staged files before committing

With Node.js 18 or later and Git available, run the bundled pre-commit entry from a Git working tree. Use the absolute path to the extracted extension's script or to the source checkout.

```sh
node "/path/to/secretsguard/src/pre-commit.js"
```

To run it on every commit, add that command to your existing Git pre-commit hook. The scanner reads staged Git blobs and emits file ordinals and coordinates. It exits 0 if no finding blocks the commit, 1 when it finds a credential or file-hygiene warning, and 2 if it cannot read the snapshot. Binary and oversized blobs are reported as skipped. Review them separately. Submodule commit pointers fall outside this scan.

Use a standalone comment to suppress a specific rule:

```text
# secretsguard-ignore-next-line SEC-010
// secretsguard-ignore-next-line SEC-009
/* secretsguard-ignore-file SEC-014 */
```

SEC-000 always stays visible. Filename and ignore-pattern checks are conservative and do not substitute for Git's full ignore evaluation.

## Pro

Pro adds a redacted fix preview plus SARIF 2.1.0, RFC 4180 CSV and escaped Markdown exports. The unified diff applies to a synthetic redacted document. It suggests an environment lookup for each finding and cannot be applied directly to the source. Simple quoted JavaScript and TypeScript declarations receive a Node.js environment lookup. For other contexts, wire the suggested variable into your runtime's configuration.

Configured Pro builds validate only the license key and product identifiers with Polar when requested. Scan input stays local. VS Code Secret Storage holds a validated key, and offline or unconfirmed grants leave the Pro commands locked. This package uses placeholder Polar identifiers, so checkout and activation are disabled pending product configuration.

Scans are heuristic. Findings flag candidates for review. Rotate exposed credentials through the provider and remove them from repository history where appropriate.

Free to use, not to resell: see `LICENSE`. Built with AI-assisted development by Fabroq.

## Also from the same maker

GuardSuite runs six other offline audits (env files, OpenAPI, GitHub Actions, Dockerfiles, SQL migrations, Kubernetes) over a whole repository with CI gates and report files. Free in-browser playground: https://loaitayem.github.io/guardsuite-cli/ .

© 2026 FABROQ LLC. Terms of use: see [LICENSE](../LICENSE).
