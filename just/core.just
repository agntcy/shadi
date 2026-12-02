[group('core')]
[doc('Build the Rust workspace.')]
build:
  cargo build

[group('core')]
[doc('Compatibility alias for Windows users; runs the shared build recipe.')]
windows-build: build

[group('core')]
[doc('Compatibility alias for Windows users; runs the shared test recipe.')]
windows-test: test

[group('core')]
[doc('Run the Rust workspace test suite.')]
test:
  cargo test --workspace

[group('core')]
[doc('Run Clippy across all targets and features.')]
lint:
  cargo clippy --all-targets --all-features

[group('core')]
[doc('Remove Cargo build artifacts.')]
clean:
  cargo clean

[group('core')]
[doc('Drop build artifacts untouched for DAYS (default 30), including the fuzz workspaces.')]
sweep days='30':
  cargo sweep --recursive --time {{days}} .

[group('core')]
[doc('Drop build artifacts left behind by toolchains that are no longer installed.')]
sweep-stale:
  cargo sweep --recursive --installed .

[group('core')]
[doc('Generate LCOV coverage output for the workspace.')]
coverage:
  {{ if os() == "windows" {
    ".\\scripts\\run_coverage.ps1 -Mode lcov"
  } else {
    "SHADI_KEYCHAIN_TESTS=1 scripts/run_coverage.sh lcov"
  } }}

[group('core')]
[doc('Generate HTML coverage output for the workspace.')]
coverage-html:
  {{ if os() == "windows" {
    ".\\scripts\\run_coverage.ps1 -Mode html"
  } else {
    "SHADI_KEYCHAIN_TESTS=1 scripts/run_coverage.sh html"
  } }}

[group('core')]
[doc('Run the Windows integration-oriented Cargo tests.')]
windows-integration:
  $env:SHADI_WINDOWS_INTEGRATION = "1"; cargo test --workspace

[group('docs')]
[doc('Build the MkDocs site locally.')]
docs-build:
  cd docs/mkdocs && mkdocs build --site-dir ../../site

[group('docs')]
[doc('Serve the MkDocs site locally with live reload.')]
docs-serve:
  cd docs/mkdocs && mkdocs serve --livereload --dirty

[group('docs')]
[doc('Run documentation quality checks.')]
docs-lint: docs-lint-spelling docs-lint-markdown docs-lint-links

[group('docs')]
[doc('Spell-check the repository with typos.')]
docs-lint-spelling:
  typos

[group('docs')]
[doc('Lint published Markdown with markdownlint-cli2.')]
docs-lint-markdown:
  npx --yes --package markdownlint-cli2@0.23.2 markdownlint-cli2

[group('docs')]
[doc('Check published Markdown links with lychee.')]
docs-lint-links:
  lychee --include-fragments --remap "https://github\.com/agntcy/shadi/(?:blob|tree)/main/(.*) file://$PWD/\$1" 'docs/content/**/*.md' 'README.md' 'CONTRIBUTING.md' 'SECURITY.md' 'CODE_OF_CONDUCT.md' 'CONTRIBUTORS.md' 'MAINTAINERS.md' 'crates/*/README.md' 'examples/**/README.md'

[group('docs')]
[doc('Check Docs lint workflow path filters against GitHub glob rules.')]
docs-lint-paths:
  python3 scripts/test_docs_lint_paths.py

[group('profiles')]
[doc('Print the strict built-in security profile.')]
secure-profile-strict:
  cargo run -p agntcy-shadi-cli -- --profile strict --print-policy

[group('profiles')]
[doc('Print the balanced built-in security profile.')]
secure-profile-balanced:
  cargo run -p agntcy-shadi-cli -- --profile balanced --print-policy

[group('profiles')]
[doc('Print the connected built-in security profile.')]
secure-profile-connected:
  cargo run -p agntcy-shadi-cli -- --profile connected --print-policy