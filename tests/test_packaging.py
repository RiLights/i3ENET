"""Offline release checks for both the checkout and an unpacked source distribution."""
from pathlib import Path
import re
import tomllib
import unittest


ROOT = Path(__file__).resolve().parents[1]
DISPLAY_PHOTOS = ("docs/display-annotated.jpg", "docs/display-comparison.jpg")


class PackagingTests(unittest.TestCase):
    def test_distribution_data_allowlists(self):
        expected = {module + suffix for module in ("BDC", "HU", "VSG01")
                    for suffix in (".json", "-AS.pem", "-NCDS.pem")}
        config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        settings = config["tool"]["setuptools"]
        self.assertIs(settings["include-package-data"], False)
        self.assertEqual(set(settings["package-data"]), {"i3enet.data"})
        self.assertEqual(set(settings["package-data"]["i3enet.data"]), expected)

        manifest = (ROOT / "MANIFEST.in").read_text(encoding="utf-8").splitlines()
        includes = {path for line in manifest if line.startswith("include ")
                    for path in line.split()[1:]}
        prefix = "src/i3enet/data/"
        self.assertEqual({p.removeprefix(prefix) for p in includes if p.startswith(prefix)},
                         expected | {"__init__.py"})
        self.assertIn("tests/fixtures/scapy-reference.json", includes)
        self.assertTrue(set(DISPLAY_PHOTOS).issubset(includes))
        for path in includes:
            if "*" not in path:
                self.assertTrue((ROOT / path).is_file(), path)

    def test_readme_photos_exclude_camera_metadata(self):
        for path in DISPLAY_PHOTOS:
            with self.subTest(path=path):
                photo = (ROOT / path).read_bytes()
                self.assertTrue(photo.startswith(b"\xff\xd8") and photo.endswith(b"\xff\xd9"))
                # EXIF and XMP both use JPEG APP1. IPTC can also carry location data.
                for marker in (b"\xff\xe1", b"\xff\xed", b"\xff\xfe"):
                    self.assertEqual(photo.find(marker), -1, f"Private metadata marker {marker.hex()} in {path}")

    def test_relative_documentation_links(self):
        for path in (ROOT / "README.md", ROOT / "docs/protocol.md"):
            for link in re.findall(r"\]\(([^)]+)\)", path.read_text(encoding="utf-8")):
                if "://" not in link and not link.startswith("#"):
                    self.assertTrue((path.parent / link.split("#")[0]).exists(), link)
