"""Build the public site: website/ at the root and the MkDocs manual under manual/.

The manual used to be at the root. Every manual page therefore also gets a small
page at its old address that leads to the new one.
"""
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SITE = ROOT / "site"
MANUAL = SITE / "manual"

REDIRECT = """<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>This page has moved</title>
<meta name="robots" content="noindex">
<script>location.replace("{url}" + location.hash)</script>
<meta http-equiv="refresh" content="0; url={url}">
<p>This page has moved to <a href="{url}">the ReefCrypt manual</a>.</p>
</html>
"""


def main():
    if SITE.exists():
        shutil.rmtree(SITE)
    subprocess.run([sys.executable, "-m", "mkdocs", "build", "--strict", "--site-dir", str(MANUAL)],
                   cwd=ROOT, check=True)
    pages = [p.parent.relative_to(MANUAL) for p in MANUAL.rglob("index.html") if p.parent != MANUAL]
    for page in pages:
        target = SITE / page / "index.html"
        target.parent.mkdir(parents=True, exist_ok=True)
        url = "../" * len(page.parts) + "manual/" + page.as_posix() + "/"
        target.write_text(REDIRECT.format(url=url), encoding="utf-8", newline="\n")
    shutil.copytree(ROOT / "website", SITE, dirs_exist_ok=True)
    shutil.copy(MANUAL / "404.html", SITE / "404.html")
    print(f"Site built in {SITE} with {len(pages)} redirects")


if __name__ == "__main__":
    main()
