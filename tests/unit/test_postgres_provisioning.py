import unittest
from unittest.mock import MagicMock, patch

from global_dns_observatory.storage.postgres import database


class ExplorerProvisioning(unittest.TestCase):
    def test_existing_roles_are_not_created_again(self):
        manager = MagicMock()
        connection = manager.__enter__.return_value
        connection.execute.return_value.fetchone.return_value = (1,)

        with patch.object(database, "connect", return_value=manager):
            database.provision_explorer("postgresql://unused", "api-password", "worker-password")

        queries = [call.args[0] for call in connection.execute.call_args_list]
        role_checks = [q for q in queries if isinstance(q, str) and q.startswith("SELECT 1 FROM pg_roles")]
        self.assertEqual(len(role_checks), 2)
        self.assertFalse(any(getattr(q, "string", "").startswith("CREATE ROLE") for q in queries))


if __name__ == "__main__":
    unittest.main()
