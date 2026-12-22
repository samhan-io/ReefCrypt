# Release process

Releases are built by the GitHub Actions workflow `release.yml`.

## Before a release

Check that these describe the new version: `README.md` (it is part of the ZIP file),
`website/index.html` with its roadmap, `docs/index.md` with its version note, and
[Roadmap](roadmap.md).

## Publish a release

Push a tag of the form `v1.2.3`:

```text
git tag v1.2.3
git push origin v1.2.3
```

Tags with a suffix, such as `v1.2.3-rc1`, are published as **pre-releases**. A tag that does not
match `v<major>.<minor>.<patch>` (with an optional suffix) makes the workflow fail.

The workflow:

1. checks out the code and the MinHook submodule,
2. works out the version from the tag,
3. bootstraps OpenSSL and compiles both DLLs with MSBuild (Release, Win32). The version is
   written into the file properties of `fish_10.dll` and `fish_inject.dll`,
4. installs Inno Setup 6 if needed,
5. runs `scripts\package-release.ps1`,
6. verifies the checksums with `sha256sum -c SHA256SUMS.txt`,
7. creates the GitHub release with generated notes.

Pull requests that touch the release tooling (`release.yml`, `scripts\package-release.ps1`,
`installer/**`, `Directory.Build.targets`, the `.rc` and `.rc2` files) run the same build and packaging as a dry run, and publish nothing.

## What a release contains

| File | Content |
| --- | --- |
| `ReefCrypt-setup-<version>.exe` | The Inno Setup installer. |
| `ReefCrypt-<version>-win32.zip` | The five DLLs, `fish_10.mrc`, `README.md`, `README.BLOWINI`, `blow.ini-EXAMPLE` and `SECURITY.md`. |
| `SHA256SUMS.txt` | SHA-256 hashes in `sha256sum` format. |

You can build the same files locally. Give the build and the package the same version, or the
script stops:

```powershell
msbuild .\mirc_fish_10.sln /m /p:Configuration=Release /p:Platform=Win32 /p:ReefCryptVersion=1.2.3
pwsh -File .\scripts\package-release.ps1 -Version 1.2.3 -OutDir dist
```

Add `-SkipInstaller` to skip the installer. The installer needs Inno Setup 6.

## Release checklist: add the compatibility fixture

After a release is published, add its fixture to the compatibility tests:

1. Download `ReefCrypt-<version>-win32.zip` and `SHA256SUMS.txt` from the release. Check the ZIP
   hash and extract it to an empty folder.
2. Build the harness in an empty folder from a Visual Studio x86 developer prompt. The stub must
   be named `fish_inject.dll` and sit next to `compat.exe`:

    ```text
    cl /nologo /EHsc /std:c++20 /LD /I<repo>\src /Fe:fish_inject.dll <repo>\tests\compat\inject-stub.cpp
    cl /nologo /EHsc /std:c++20 /I<repo>\src /I<repo>\tests /Fe:compat.exe <repo>\tests\compat\compat.cpp
    ```

3. Generate the fixture with the **released** DLL, never with a local build:

    ```text
    compat gen <folder>\fish_10.dll <folder> tests\compat\fixtures\reefcrypt-<version>.txt
    ```

    It must report 0 self-check failures.
4. Add the release to `tests\compat\releases.csv` (tag, ZIP name, ZIP SHA256) and to the table in
   `tests\compat\README.md` (with the SHA256 of `fish_10.dll`).
5. Run `test-compat.ps1 -DownloadReleases` and commit the new fixture pair with the updated files.

If a deliberate format change makes an old fixture fail, that is a compatibility break. It needs
an explicit decision and documentation, not a regenerated fixture.

## Before you tag

Run the [tests](tests.md), including the mIRC end-to-end harness, which is not part of CI.

## Website and manual

`.github/workflows/docs.yml` publishes both to GitHub Pages when they change on `master`:

- the home page, from `website/`, at `https://samhan-io.github.io/ReefCrypt/`,
- this manual, built from `docs/` with MkDocs and Material for MkDocs, under `manual/`.

After a release, update the roadmap on the home page (`website/index.html`) and in the
[manual](roadmap.md), and the version named on the manual's first page.

To preview the whole site locally:

```powershell
pip install -r .github/docs-requirements.txt
python scripts/build-site.py
python -m http.server 8000 -d site
```

`mkdocs serve` shows the manual alone.
