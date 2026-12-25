# SecretsGuard browser playground

Scan credential patterns and high-entropy assignments locally. The scanner uses
the SecretsGuard extension core and includes four synthetic presets. The
.gitignore preset also contains a JavaScript example you can select.

The editor displays the original input. Findings, remediation previews and
exports use scanner metadata. The diff is a redacted illustration of suggested
replacements. Use the source location to review changes in your editor.

The site runs at a web origin. Serve the directory statically over HTTP or HTTPS.
For GitHub Pages, publish the directory contents at the Pages source root.
The public runtime uses index.html, .nojekyll, favicon.png, css/, js/ and LICENSE.
No package installation or build process is needed to serve the generated files.

Run from this directory with Node 22+ and Chrome installed:

```sh
node scripts/bundle-engine.mjs --check
node --test test/*.test.mjs
node scripts/verify-chrome.mjs
node scripts/hygiene.mjs
```

When the adjacent extension core changes, run node scripts/bundle-engine.mjs
to regenerate the browser engine. CHROME_PATH can override the Mac Chrome path
for local verification. The integration suite serves both URL mounts over
loopback and routes browser traffic through a rejecting loopback proxy.

## License

Free to use, not to resell. See [LICENSE](LICENSE).
