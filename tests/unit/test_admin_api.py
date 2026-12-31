import os
import tempfile
import unittest
from unittest import mock
from uuid import uuid4

from fastapi.testclient import TestClient

from apps.admin_api.main import API, create_app
from apps.admin_api.password import hash_password
from global_dns_observatory.contracts.policy import PolicyScope
from global_dns_observatory.sweep.targets import PRIMARY_TARGET, sweep_zone

CH = sweep_zone("ch")


class AdminApiCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.hash_path = os.path.join(self.tmp.name, "hash")
        with open(self.hash_path, "w") as f:
            f.write(hash_password("a-long-test-password"))
        self.env = mock.patch.dict(os.environ, {
            "GDO_ADMIN_PASSWORD_HASH_FILE": self.hash_path, "POSTGRES_PASSWORD": "fake-secret",
        })
        self.env.start()
        self.addCleanup(self.env.stop)
        self.addCleanup(self.tmp.cleanup)
        self.client = TestClient(create_app(), base_url="http://localhost")
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)

    def login(self):
        return self.client.post(API + "/login", json={"password": "a-long-test-password"},
                                headers={"Origin": "http://localhost"})


class AdminApiTests(AdminApiCase):
    def test_login_csrf_same_origin_and_logout(self):
        self.assertEqual(self.client.get(API + "/session").status_code, 401)
        self.assertEqual(self.client.post(API + "/login", json={"password": "a-long-test-password"},
                                          headers={"Origin": "http://evil.example"}).status_code, 403)
        response = self.login()
        self.assertEqual(response.status_code, 200)
        csrf = response.json()["csrf_token"]
        self.assertTrue(self.client.cookies.get("gdo_admin_session"))
        self.assertEqual(self.client.get(API + "/session").json(), {"csrf_token": csrf})
        self.assertEqual(self.client.post(API + "/logout").status_code, 403)
        self.assertEqual(self.client.post(API + "/logout", headers={"Origin": "http://localhost",
                                                                    "X-CSRF-Token": csrf}).status_code, 200)
        self.assertEqual(self.client.get(API + "/session").status_code, 401)

    def test_login_throttling_and_api_validation(self):
        for _ in range(5):
            res = self.client.post(API + "/login", json={"password": "wrong"},
                                   headers={"Origin": "http://localhost"})
            self.assertEqual(res.status_code, 401)
        res = self.client.post(API + "/login", json={"password": "a-long-test-password"},
                               headers={"Origin": "http://localhost"})
        self.assertEqual(res.status_code, 429)

    def test_session_can_read_configuration_and_writes_are_revision_checked(self):
        self.assertEqual(self.login().status_code, 200)
        csrf = self.client.get(API + "/session").json()["csrf_token"]
        with mock.patch("apps.admin_api.main.admin.config", return_value={"revision": 8, "zones": []}) as read:
            response = self.client.get(API + "/config?offset=0&limit=1")
        self.assertEqual(response.json(), {"revision": 8, "zones": []})
        read.assert_called_once()
        with mock.patch("apps.admin_api.main.admin.create_group") as create:
            response = self.client.post(API + "/groups", json={"revision": 8, "name": "Swiss", "unexpected": True},
                                        headers={"Origin": "http://localhost", "X-CSRF-Token": csrf})
        self.assertEqual(response.status_code, 422)
        create.assert_not_called()
        self.assertEqual(self.client.get("/docs").status_code, 404)

    def test_group_membership_preview_passes_revision_and_target(self):
        self.assertEqual(self.login().status_code, 200)
        csrf = self.client.get(API + "/session").json()["csrf_token"]
        group = uuid4()
        with mock.patch("apps.admin_api.main.admin.preview_membership", return_value={"changes": []}) as preview:
            response = self.client.post(
                API + f"/zones/{CH}/group/preview",
                json={"revision": 8, "group_id": str(group)},
                headers={"Origin": "http://localhost", "X-CSRF-Token": csrf},
            )
        self.assertEqual(response.status_code, 200)
        preview.assert_called_once_with(mock.ANY, CH, 8, group)

    def test_referral_cache_accepts_never_off_and_seconds(self):
        self.assertEqual(self.login().status_code, 200)
        headers = {"Origin": "http://localhost", "X-CSRF-Token": self.client.get(API + "/session").json()["csrf_token"]}
        with mock.patch("apps.admin_api.main.admin.set_referral_cache") as update:
            for seconds in (-1, 0, 900):
                response = self.client.put(API + "/referral-cache", json={"revision": 8, "seconds": seconds},
                                           headers=headers)
                self.assertEqual(response.status_code, 200)
                update.assert_called_with(mock.ANY, 8, seconds)
            for invalid in (-2, 1.5, "60", 31_536_001):
                response = self.client.put(API + "/referral-cache", json={"revision": 8, "seconds": invalid},
                                           headers=headers)
                self.assertEqual(response.status_code, 422, invalid)
            self.assertEqual(update.call_count, 3)

    def test_rate_limits_validate_and_pass_through(self):
        self.assertEqual(self.login().status_code, 200)
        headers = {"Origin": "http://localhost", "X-CSRF-Token": self.client.get(API + "/session").json()["csrf_token"]}
        rates = {"core": {"total_qps": 100, "server_qps": 5}, "discovery": {"total_qps": 0, "server_qps": 0},
                 "lookup": {"total_qps": 2.5, "server_qps": 0.5}}
        with mock.patch("apps.admin_api.main.admin.set_query_rates") as update:
            response = self.client.put(API + "/rate-limits/queries", json={"revision": 3, **rates}, headers=headers)
            self.assertEqual(response.status_code, 200, response.text)
            update.assert_called_once_with(mock.ANY, 3, rates)
            for bad in ({**rates, "core": {"total_qps": -1, "server_qps": 0}}, {"core": rates["core"]}):
                response = self.client.put(API + "/rate-limits/queries", json={"revision": 3, **bad}, headers=headers)
                self.assertEqual(response.status_code, 422)
            self.assertEqual(update.call_count, 1)
        with mock.patch("apps.admin_api.main.admin.set_api_limits") as update:
            body = {"revision": 3, "anonymous_rpm": 60, "user_rpm": 0}
            self.assertEqual(self.client.put(API + "/rate-limits/api", json=body, headers=headers).status_code, 200)
            update.assert_called_once_with(mock.ANY, 3, 60, 0)
            body["anonymous_rpm"] = 1.5
            self.assertEqual(self.client.put(API + "/rate-limits/api", json=body, headers=headers).status_code, 422)
        user, group = uuid4(), uuid4()
        with mock.patch("apps.admin_api.main.admin.set_user_limit") as update:
            response = self.client.put(API + f"/api-users/{user}", json={"revision": 3, "group_id": str(group), "user_rpm": None},
                                       headers=headers)
            self.assertEqual(response.status_code, 200)
            update.assert_called_once_with(mock.ANY, 3, user, group, None)
        with mock.patch("apps.admin_api.main.admin.create_api_key", return_value={"id": "k", "key": "gdo_x"}) as create:
            response = self.client.post(API + f"/api-users/{user}/keys", json={"revision": 3, "label": "ci"}, headers=headers)
            self.assertEqual(response.json(), {"id": "k", "key": "gdo_x"})
            create.assert_called_once_with(mock.ANY, 3, user, "ci")

    def test_csv_import_auth_validation_and_source_head(self):
        path = API + "/inventory/admin/import"
        headers = {"Origin": "http://localhost", "Content-Type": "text/csv"}
        csv = f"zone\n{CH}\n".encode()
        self.assertEqual(self.client.post(path, headers=headers, content=csv).status_code, 401)
        token = self.login().json()["csrf_token"]
        self.assertEqual(self.client.post(path, headers=headers, content=csv).status_code, 403)
        headers["X-CSRF-Token"] = token
        head = uuid4()
        with mock.patch("apps.admin_api.main.admin.import_entries", return_value={"added": 1, "skipped": 0}) as store:
            invalid = self.client.post(path, headers=headers, content=csv+b"bad..name\n")
            self.assertEqual(invalid.status_code, 422)
            self.assertIn("line 3", invalid.json()["detail"])
            self.assertEqual(self.client.post(path, headers=headers, content=b"x"*65537).status_code, 413)
            store.assert_not_called()
            result = self.client.post(path, params={"head": str(head)}, headers=headers, content=csv)
            self.assertEqual(result.status_code, 200)
            self.assertEqual(result.json(), {"added": 1, "skipped": 0})
            _, source, passed_head, entries = store.call_args.args
            self.assertEqual((source, passed_head, [e.zone for e in entries]), ("admin", head, [CH]))

    def test_run_now_is_an_authenticated_csrf_protected_queue_request(self):
        path = API + f"/zones/{CH}/probes/rdap_enrich/run-now"
        headers = {"Origin": "http://localhost"}
        with mock.patch("apps.admin_api.main.admin.run_now", return_value={
            "task_id": str(uuid4()), "already_active": False,
        }) as submit:
            self.assertEqual(self.client.post(path, headers=headers, json={}).status_code, 401)
            csrf = self.login().json()["csrf_token"]
            self.assertEqual(self.client.post(path, headers=headers, json={}).status_code, 403)
            submit.assert_not_called()
            headers["X-CSRF-Token"] = csrf
            result = self.client.post(path, headers=headers, json={})
            self.assertEqual(result.status_code, 202)
            self.assertEqual(result.json(), submit.return_value)
            submit.assert_called_once_with(mock.ANY, CH, "rdap_enrich", None)

    def test_initial_probe_route_uses_selected_exact_scope(self):
        self.assertEqual(self.login().status_code, 200)
        csrf = self.client.get(API + "/session").json()["csrf_token"]
        headers = {"Origin": "http://localhost", "X-CSRF-Token": csrf}
        body = {"revision": 8, "scope": {"endpoint": "1.1.1.1", "parameters": {}}}
        with mock.patch("apps.admin_api.main.admin.submit_initial_probe", return_value=uuid4()) as submit:
            response = self.client.post(API + f"/zones/{CH}/initial-probes/ns_rate_limit", json=body, headers=headers)
            for protocol in ("zone_transfer", "resolver_behavior"):
                rejected = self.client.post(API + f"/zones/{CH}/initial-probes/{protocol}", json=body, headers=headers)
                self.assertEqual(rejected.status_code, 422, protocol)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["zone"], CH)
        submit.assert_called_once_with(
            mock.ANY, CH, 8, "ns_rate_limit",
            PolicyScope(probe_type="ns_rate_limit", endpoint="1.1.1.1"),
        )


class PolicyApiTests(AdminApiCase):
    GRANT = {"zone": PRIMARY_TARGET, "probe_type": "mx_lookup", "endpoint": "2606:4700::1111", "parameters": {}}

    def setUp(self):
        super().setUp()
        self.policy = os.path.join(self.tmp.name, "policy", "policy.yaml")
        os.mkdir(os.path.dirname(self.policy))
        with open(self.policy, "w") as f:
            f.write(f"authorized:\n  - {{zone: {PRIMARY_TARGET}, endpoint: 2606:4700::1111, probe_type: mx_lookup}}\n")
        env = mock.patch.dict(os.environ, {"GDO_POLICY_CONFIG": self.policy, "GDO_ADMIN_POLICY_EDIT": ""})
        env.start()
        self.addCleanup(env.stop)

    def headers(self):
        return {"Origin": "http://localhost", "X-CSRF-Token": self.login().json()["csrf_token"]}

    def draft(self, revision, authorized, **extra):
        return {"revision": revision, "document": {"authorized": authorized}, **extra}

    def current(self):
        with open(self.policy, "rb") as f:
            return f.read()

    def test_policy_routes_need_a_session_and_csrf(self):
        self.assertEqual(self.client.get(API + "/policy").status_code, 401)
        self.assertEqual(self.client.post(API + "/policy/preview", json={},
                                          headers={"Origin": "http://localhost"}).status_code, 401)
        self.assertEqual(self.login().status_code, 200)
        view = self.client.get(API + "/policy").json()
        self.assertEqual((view["status"], view["editable"]), ("loaded", False))
        self.assertEqual(view["document"]["authorized"], [self.GRANT])
        self.assertEqual(self.client.post(API + "/policy/preview", json=self.draft(view["revision"], []),
                                          headers={"Origin": "http://localhost"}).status_code, 403)

    def test_preview_reports_removed_grants_and_their_impact(self):
        headers = self.headers()
        revision = self.client.get(API + "/policy").json()["revision"]
        with mock.patch("apps.admin_api.main.admin.policy_impact",
                        return_value={"schedules": 1, "live_tasks": 2}) as impact:
            response = self.client.post(API + "/policy/preview", json=self.draft(revision, []), headers=headers)
            stale = self.client.post(API + "/policy/preview", json=self.draft("0" * 64, []), headers=headers)
            invalid = self.client.post(API + "/policy/preview", headers=headers,
                                       json=self.draft(revision, [self.GRANT, self.GRANT]))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["changes"]["removed"], [self.GRANT])
        self.assertEqual(response.json()["impact"], {"schedules": 1, "live_tasks": 2})
        self.assertFalse(response.json()["unchanged"])
        impact.assert_called_once_with(mock.ANY, [self.GRANT])
        self.assertEqual(stale.status_code, 409)
        self.assertEqual(invalid.status_code, 422)
        self.assertIn("duplicate", invalid.json()["detail"])

    def test_save_requires_editing_password_and_attestation(self):
        headers = self.headers()
        revision = self.client.get(API + "/policy").json()["revision"]
        before = self.current()
        added = [self.GRANT, {**self.GRANT, "zone": CH}]
        body = self.draft(revision, added, password="a-long-test-password", confirm=True)
        response = self.client.put(API + "/policy", json=body, headers=headers)
        self.assertEqual(response.status_code, 403)
        self.assertIn("disabled", response.json()["detail"])
        with mock.patch.dict(os.environ, {"GDO_ADMIN_POLICY_EDIT": "1"}):
            self.assertEqual(self.client.put(API + "/policy", json={**body, "confirm": False},
                                             headers=headers).status_code, 422)
            wrong = self.client.put(API + "/policy", json={**body, "password": "wrong"}, headers=headers)
            self.assertEqual(wrong.status_code, 403)
            self.assertEqual(self.client.get(API + "/session").status_code, 200)
            self.assertEqual(self.current(), before)
            saved = self.client.put(API + "/policy", json=body, headers=headers)
            self.assertEqual(saved.status_code, 200)
            view = self.client.get(API + "/policy").json()
            self.assertEqual(view["revision"], saved.json()["revision"])
            self.assertEqual(view["document"]["authorized"], added)
            self.assertEqual(self.client.put(API + "/policy", json=body, headers=headers).status_code, 409)
            captured = view["history"][-1]
            self.assertEqual(captured["kind"], "captured")
            old = self.client.get(API + f"/policy/history/{captured['id']}")
            self.assertEqual(old.json()["document"]["authorized"], [self.GRANT])
            self.assertEqual(self.client.get(API + "/policy/history/not-a-version").status_code, 404)

    def test_wrong_policy_passwords_share_the_login_throttle(self):
        headers = self.headers()
        revision = self.client.get(API + "/policy").json()["revision"]
        body = self.draft(revision, [], password="wrong", confirm=True)
        with mock.patch.dict(os.environ, {"GDO_ADMIN_POLICY_EDIT": "1"}):
            for _ in range(5):
                self.assertEqual(self.client.put(API + "/policy", json=body, headers=headers).status_code, 403)
            body["password"] = "a-long-test-password"
            self.assertEqual(self.client.put(API + "/policy", json=body, headers=headers).status_code, 429)
        self.assertEqual(self.login().status_code, 429)
        self.assertEqual(len(self.current().splitlines()), 2)


if __name__ == "__main__":
    unittest.main()
