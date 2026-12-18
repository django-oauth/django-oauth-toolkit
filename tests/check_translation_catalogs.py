"""Check the translation sources in both artifacts produced by tox -e build."""

import tarfile
import unittest
import zipfile
from pathlib import Path


class TranslationCatalogTests(unittest.TestCase):
    def test_distributions_include_translation_sources(self) -> None:
        catalogs = {
            path.as_posix() for path in Path("oauth2_provider/locale").glob("*/LC_MESSAGES/django.po")
        }
        self.assertTrue(catalogs, "No translation sources found in the checkout")

        (sdist,) = Path("dist").glob("*.tar.gz")
        with self.subTest(artifact=sdist), tarfile.open(sdist) as archive:
            # Strip the top-level project-version directory from the sdist paths.
            missing = catalogs.difference(name.partition("/")[2] for name in archive.getnames())
            self.assertEqual(missing, set())

        (wheel,) = Path("dist").glob("*.whl")
        with self.subTest(artifact=wheel), zipfile.ZipFile(wheel) as archive:
            self.assertEqual(catalogs.difference(archive.namelist()), set())


if __name__ == "__main__":
    unittest.main()
