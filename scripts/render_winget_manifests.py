#!/usr/bin/env python3
# Copyright AGNTCY Contributors (https://github.com/agntcy)
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
from dataclasses import dataclass
from pathlib import Path
import textwrap
import tomllib
import urllib.request
from urllib.error import HTTPError


ROOT = Path(__file__).resolve().parent.parent
WORKSPACE_MANIFEST = ROOT / "Cargo.toml"
DEFAULT_OUTPUT_DIR = ROOT / "dist" / "winget"

MANIFEST_VERSION = "1.12.0"
PACKAGE_LOCALE = "en-US"
PUBLISHER = "AGNTCY"
DOCS_URL = "https://agntcy.github.io/shadi"
REPOSITORY_PATTERN = re.compile(
    r"^https://github\.com/(?P<owner>[^/]+)/(?P<repo>[^/]+?)(?:\.git)?/?$"
)

CLI_MANIFEST = ROOT / "crates" / "shadictl" / "Cargo.toml"
TAG_PATTERN = re.compile(r"^agntcy-shadi-cli-v(?P<version>[0-9A-Za-z.+-]+)$")
PACKAGE_IDENTIFIER = "AGNTCY.shadictl"
PACKAGE_NAME = "shadictl"
MONIKER = "shadictl"
BINARY_NAME = "shadictl"
USER_AGENT = "agntcy-release-tooling"
TAGS = ["agent", "cli", "sandbox", "security"]


@dataclass(frozen=True)
class WindowsBuild:
    architecture: str
    target: str
    dependency: str
    # A release cut before the arm64 build existed carries only the x64
    # archive, so an optional build is skipped when its asset is missing.
    optional: bool = False


WINDOWS_BUILDS = [
    WindowsBuild("x64", "x86_64-pc-windows-msvc", "Microsoft.VCRedist.2015+.x64"),
    WindowsBuild(
        "arm64",
        "aarch64-pc-windows-msvc",
        "Microsoft.VCRedist.2015+.arm64",
        optional=True,
    ),
]


@dataclass(frozen=True)
class ReleaseInstaller:
    build: WindowsBuild
    url: str
    sha256: str


@dataclass(frozen=True)
class ReleaseAssets:
    tag: str
    version: str
    release_date: str
    release_url: str
    installers: tuple[ReleaseInstaller, ...]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Render WinGet manifests for a released shadictl tag."
    )
    parser.add_argument(
        "--tag",
        required=True,
        help="Release tag, e.g. agntcy-shadi-cli-v<version>",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help=f"Output root for generated manifests (default: {DEFAULT_OUTPUT_DIR}).",
    )
    parser.add_argument(
        "--github-output",
        type=Path,
        help="Optional GitHub Actions output file to append manifest metadata to.",
    )
    return parser.parse_args()


def load_toml(path: Path) -> dict:
    with path.open("rb") as handle:
        return tomllib.load(handle)


def resolve_workspace_value(package: dict, workspace_package: dict, key: str) -> str:
    value = package.get(key)
    if isinstance(value, dict) and value.get("workspace"):
        return workspace_package[key]
    if value is None:
        return workspace_package[key]
    if not isinstance(value, str):
        raise SystemExit(f"expected {key} to resolve to a string")
    return value


def github_headers() -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": USER_AGENT,
    }
    token = None
    for env_var in ("GITHUB_TOKEN", "GH_TOKEN"):
        if env_var in os.environ and os.environ[env_var]:
            token = os.environ[env_var]
            break
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def fetch_bytes(url: str) -> bytes:
    request = urllib.request.Request(url, headers=github_headers())
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.read()
    except HTTPError as error:
        raise SystemExit(f"failed to fetch {url}: HTTP {error.code}") from error


def fetch_json(url: str) -> dict:
    data = fetch_bytes(url)
    return json.loads(data)


def fetch_text(url: str) -> str:
    return fetch_bytes(url).decode("utf-8")


def sha256_for_url(url: str) -> str:
    request = urllib.request.Request(url, headers=github_headers())
    digest = hashlib.sha256()
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
    except HTTPError as error:
        raise SystemExit(f"failed to fetch {url}: HTTP {error.code}") from error
    return digest.hexdigest().upper()


def parse_repository_slug(repository_url: str) -> str:
    match = REPOSITORY_PATTERN.match(repository_url)
    if not match:
        raise SystemExit(f"expected GitHub repository URL, got: {repository_url}")
    return f"{match.group('owner')}/{match.group('repo')}"


def parse_release_tag(tag: str) -> str:
    match = TAG_PATTERN.match(tag)
    if not match:
        raise SystemExit(f"expected {TAG_PATTERN.pattern} tag, got: {tag}")
    return match.group("version")


def resolve_release_assets(tag: str, repository_slug: str) -> ReleaseAssets:
    version = parse_release_tag(tag)
    release = fetch_json(
        f"https://api.github.com/repos/{repository_slug}/releases/tags/{tag}"
    )

    assets = {
        asset.get("name"): asset.get("browser_download_url")
        for asset in release.get("assets", [])
    }

    installers = []
    for build in WINDOWS_BUILDS:
        installer_name = f"{BINARY_NAME}-v{version}-{build.target}.zip"
        checksum_name = f"{installer_name}.sha256"
        installer_url = assets.get(installer_name)
        checksum_url = assets.get(checksum_name)

        if installer_url is None:
            if build.optional:
                continue
            raise SystemExit(
                f"release {tag} does not contain the expected Windows asset {installer_name}"
            )

        if checksum_url is not None:
            checksum_lines = [
                line.strip() for line in fetch_text(checksum_url).splitlines() if line.strip()
            ]
            if not checksum_lines:
                raise SystemExit(f"checksum asset {checksum_name} is empty")
            installer_sha256 = checksum_lines[0].split()[0].upper()
        else:
            installer_sha256 = sha256_for_url(installer_url)

        installers.append(
            ReleaseInstaller(build=build, url=installer_url, sha256=installer_sha256)
        )

    release_date = release.get("published_at") or release.get("created_at")
    if release_date is None:
        raise SystemExit(f"release {tag} does not expose a publication date")

    return ReleaseAssets(
        tag=tag,
        version=version,
        release_date=release_date[:10],
        release_url=release["html_url"],
        installers=tuple(installers),
    )


def render_version_manifest(version: str) -> str:
    return textwrap.dedent(
        f"""\
        # yaml-language-server: $schema=https://aka.ms/winget-manifest.version.{MANIFEST_VERSION}.schema.json

        PackageIdentifier: {PACKAGE_IDENTIFIER}
        PackageVersion: {version}
        DefaultLocale: {PACKAGE_LOCALE}
        ManifestType: version
        ManifestVersion: {MANIFEST_VERSION}
        """
    )


def render_default_locale_manifest(
    *,
    tag: str,
    version: str,
    description: str,
    repository_url: str,
    license_id: str,
) -> str:
    # textwrap.dedent() strips the *common* leading whitespace across every
    # line. Interpolating a multi-line block whose own lines start at column 0
    # (as YAML block-sequence items must) breaks that common-prefix
    # computation and leaves every other line indented. Dedent the template
    # with a single-line placeholder first, then splice the tags block in.
    tags = "\n".join(["Tags:"] + [f"- {tag_name}" for tag_name in TAGS])
    template = textwrap.dedent(
        f"""\
        # yaml-language-server: $schema=https://aka.ms/winget-manifest.defaultLocale.{MANIFEST_VERSION}.schema.json

        PackageIdentifier: {PACKAGE_IDENTIFIER}
        PackageVersion: {version}
        PackageLocale: {PACKAGE_LOCALE}
        Publisher: {PUBLISHER}
        PublisherUrl: https://github.com/agntcy
        PublisherSupportUrl: {repository_url}/issues
        Author: AGNTCY Contributors
        PackageName: {PACKAGE_NAME}
        PackageUrl: {repository_url}
        License: {license_id}
        LicenseUrl: {repository_url}/blob/{tag}/LICENSE.md
        ShortDescription: {description}
        Moniker: {MONIKER}
        __TAGS__
        Documentations:
        - DocumentLabel: Documentation
          DocumentUrl: {DOCS_URL}
        ReleaseNotesUrl: {repository_url}/releases/tag/{tag}
        ManifestType: defaultLocale
        ManifestVersion: {MANIFEST_VERSION}
        """
    )
    return template.replace("__TAGS__", tags)


def render_installer_manifest(release_assets: ReleaseAssets) -> str:
    entries = []
    for installer in release_assets.installers:
        relative_file_path = (
            f"{BINARY_NAME}-v{release_assets.version}-{installer.build.target}"
            f"\\{BINARY_NAME}.exe"
        )
        entries.append(
            f"- Architecture: {installer.build.architecture}\n"
            f"  InstallerUrl: {installer.url}\n"
            f"  InstallerSha256: {installer.sha256}\n"
            f"  NestedInstallerFiles:\n"
            f"  - RelativeFilePath: {relative_file_path}\n"
            f"    PortableCommandAlias: {MONIKER}\n"
            f"  Dependencies:\n"
            f"    PackageDependencies:\n"
            f"    - PackageIdentifier: {installer.build.dependency}"
        )
    manifest = textwrap.dedent(
        f"""\
        # yaml-language-server: $schema=https://aka.ms/winget-manifest.installer.{MANIFEST_VERSION}.schema.json

        PackageIdentifier: {PACKAGE_IDENTIFIER}
        PackageVersion: {release_assets.version}
        InstallerType: zip
        NestedInstallerType: portable
        Commands:
        - {MONIKER}
        ReleaseDate: {release_assets.release_date}
        Installers:
        __INSTALLERS__
        ManifestType: installer
        ManifestVersion: {MANIFEST_VERSION}
        """
    )
    return manifest.replace("__INSTALLERS__", "\n".join(entries))


def manifest_directory(output_dir: Path, version: str) -> Path:
    parts = PACKAGE_IDENTIFIER.split(".")
    return output_dir / "manifests" / parts[0].lower()[0] / Path(*parts) / version


def write_github_output(path: Path, values: dict[str, str]) -> None:
    with path.open("a", encoding="utf-8") as handle:
        for key, value in values.items():
            handle.write(f"{key}={value}\n")


def main() -> int:
    args = parse_args()

    workspace_package = load_toml(WORKSPACE_MANIFEST)["workspace"]["package"]
    package = load_toml(CLI_MANIFEST)["package"]

    repository_url = resolve_workspace_value(package, workspace_package, "repository")
    repository_slug = parse_repository_slug(repository_url)
    description = package["description"]
    license_id = resolve_workspace_value(package, workspace_package, "license")

    release_assets = resolve_release_assets(args.tag, repository_slug)

    output_dir = args.output_dir.resolve()
    manifests_dir = manifest_directory(output_dir, release_assets.version)
    if manifests_dir.exists():
        shutil.rmtree(manifests_dir)
    manifests_dir.mkdir(parents=True, exist_ok=True)

    (manifests_dir / f"{PACKAGE_IDENTIFIER}.yaml").write_text(
        render_version_manifest(release_assets.version),
        encoding="utf-8",
    )
    (manifests_dir / f"{PACKAGE_IDENTIFIER}.locale.{PACKAGE_LOCALE}.yaml").write_text(
        render_default_locale_manifest(
            tag=release_assets.tag,
            version=release_assets.version,
            description=description,
            repository_url=repository_url,
            license_id=license_id,
        ),
        encoding="utf-8",
    )
    (manifests_dir / f"{PACKAGE_IDENTIFIER}.installer.yaml").write_text(
        render_installer_manifest(release_assets),
        encoding="utf-8",
    )

    outputs = {
        "manifest_dir": str(manifests_dir),
        "manifest_rel_dir": manifests_dir.relative_to(output_dir).as_posix(),
        "package_identifier": PACKAGE_IDENTIFIER,
        "package_version": release_assets.version,
        "release_url": release_assets.release_url,
    }
    if args.github_output is not None:
        write_github_output(args.github_output, outputs)

    for key, value in outputs.items():
        print(f"{key}={value}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())