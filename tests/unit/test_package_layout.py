import unittest
from global_dns_observatory import __version__


class PackageLayoutTests(unittest.TestCase):
    def test_package_version_is_available(self) -> None:
        self.assertEqual(__version__, "0.1.0")


if __name__ == "__main__":
    unittest.main()
