import importlib.metadata
import importlib.util
from pathlib import Path
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "scripts/check-packaged-dependencies.py"
SPEC = importlib.util.spec_from_file_location("packaged_dependencies", SOURCE)
CHECKER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECKER)


class PackagedDependencies(unittest.TestCase):
    def run_check(self, pins, installed):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "requirements.txt"
            path.write_text(pins)
            def read_version(name):
                if name not in installed:
                    raise importlib.metadata.PackageNotFoundError(name)
                return installed[name]
            return CHECKER.check(path, read_version)

    def test_installed_versions_match_normalized_pins(self):
        self.assertEqual(self.run_check("# bundled tools\nCertbot==5.10.0\nacme_http_connector==0.2.2\n",
                                       {"certbot": "5.10.0", "acme-http-connector": "0.2.2"}), 2)

    def test_former_docker_certbot_version_fails(self):
        with self.assertRaisesRegex(ValueError, "does not match"):
            self.run_check("certbot==5.10.0\n", {"certbot": "5.8.0"})

    def test_absent_package_fails(self):
        with self.assertRaises(importlib.metadata.PackageNotFoundError):
            self.run_check("certbot==5.10.0\n", {})

    def test_empty_or_unpinned_list_fails(self):
        for content in ("# no versions\n", "certbot>=5.10.0\n", "-r other.txt\n"):
            with self.subTest(content=content), self.assertRaises(ValueError):
                self.run_check(content, {})

    def test_canonical_duplicate_fails(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.run_check("acme_http_connector==0.2.2\nacme-http-connector==0.2.2\n",
                           {"acme-http-connector": "0.2.2"})


if __name__ == "__main__":
    unittest.main()
