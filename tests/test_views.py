"""Run inside the NetBox container, see README."""
import unittest

import django

django.setup()

from netbox_snmp_modulator.views import _compared, _rule_values, _section, match_context, rules_context  # noqa: E402


class RuleValuesTest(unittest.TestCase):
    def test_literal_alternation_splits(self):
        self.assertEqual(_rule_values("ani|ana"), [("ani", False), ("ana", False)])

    def test_regex_stays(self):
        self.assertEqual(_rule_values("[2-9]|[1-9][0-9]+"), [("[2-9]|[1-9][0-9]+", True)])

    def test_list(self):
        self.assertEqual(_rule_values(["a", "b.*"]), [("a", False), ("b.*", True)])


class RulesContextTest(unittest.TestCase):
    def test_rows_and_no_snmp(self):
        rows, info = rules_context({
            "module_policy": "drop",
            "rules": [{"name": "x", "match": {"custom_fields.service_group": "ani"},
                       "modules": {"add": ["a"], "fast": {"try": ["b"]}}, "auth": {"use": None}}],
        })
        self.assertEqual(rows[0]["match"][0]["label"], "service_group")
        self.assertEqual(rows[0]["fast"]["try"], ["b"])
        self.assertEqual(rows[0]["auth"], {"kind": "use", "profiles": []})
        self.assertEqual(info["module_policy"], "drop")


class MatchContextTest(unittest.TestCase):
    def test_would_remove_only_on_drop(self):
        s = {"current": ["a", "b", "c"], "add": ["a"], "try": ["b"]}
        self.assertEqual(_section(s, drop=True)["would_remove"], ["c"])
        self.assertEqual(_section(s, drop=False)["would_remove"], [])

    def test_unknown_keys_and_no_fast(self):
        r = match_context({"schema_version": 9, "new_key": 1, "module_policy": "use",
                           "modules": {"current": []}, "fast": {"field": None},
                           "matched_rules": [{"index": 0, "name": "n", "match": [{"field": "tags", "value": ["x"]}]}]})
        self.assertIsNone(r["fast"])
        self.assertEqual(r["rules"][0]["match"][0][0], "Tag")


class ComparedTest(unittest.TestCase):
    def test_values(self):
        self.assertEqual(_compared(["a", "b"]), "a, b")
        self.assertEqual(_compared([]), "—")
        self.assertEqual(_compared(None), "—")
        self.assertEqual(_compared("3650"), "3650")


class VirtualMachineTest(unittest.TestCase):
    def test_kind_of(self):
        from dcim.models import Device
        from virtualization.models import VirtualMachine

        from netbox_snmp_modulator.views import kind_of
        self.assertEqual(kind_of(VirtualMachine(pk=3)), "vm")
        self.assertEqual(kind_of(Device(pk=3)), "device")

    def test_object_urls(self):
        from dcim.models import Device
        from virtualization.models import VirtualMachine

        from netbox_snmp_modulator.views import object_urls
        vm, dev = object_urls(VirtualMachine(pk=3)), object_urls(Device(pk=3))
        self.assertTrue(vm["probe"].endswith("/vm/3/probe/"))
        self.assertTrue(vm["apply"].endswith("/vm/3/apply/"))
        self.assertTrue(vm["rules"].endswith("?vm=3"))
        self.assertTrue(dev["probe"].endswith("/device/3/probe/"))
        self.assertTrue(dev["rules"].endswith("?device=3"))


class MatchClientTest(unittest.TestCase):
    def _call(self, status, body, kind):
        from unittest import mock

        from netbox_snmp_modulator import client
        resp = mock.Mock(status_code=status, content=b"x", json=mock.Mock(return_value=body))
        resp.raise_for_status = mock.Mock()
        with mock.patch.object(client.requests, "get", return_value=resp) as get:
            out = client.match({"url": "http://m"}, 3, kind)
        return out, get.call_args.kwargs["params"]

    def test_vm_sends_vm_id(self):
        (ok, data, _), params = self._call(200, {"device": {"kind": "vm"}}, "vm")
        self.assertTrue(ok)
        self.assertEqual(params, {"vm_id": 3})

    def test_device_sends_device_id(self):
        _, params = self._call(200, {}, "device")
        self.assertEqual(params, {"device_id": 3})

    def test_old_modulator_without_vm_support(self):
        (ok, data, error), _ = self._call(422, {"detail": [{"loc": ["query", "device_id"]}]}, "vm")
        self.assertFalse(ok)
        self.assertEqual(data, {"unsupported": True})
        self.assertIn("1.14.0", error)


class BulkKindTest(unittest.TestCase):
    def test_entry_keys_round_trip(self):
        from netbox_snmp_modulator.views import entry_key, parse_entry_keys
        self.assertEqual(entry_key("vm", 3), "vm:3")
        self.assertEqual(entry_key("device", 3), "3")
        self.assertEqual(parse_entry_keys(["3", "vm:4", "vm:5", "x:6", "vm:y", ""]), {"device": [3], "vm": [4, 5]})

    def test_bulk_kind(self):
        from django.http import QueryDict

        from netbox_snmp_modulator.views import _bulk_kind, _without_kind
        q = QueryDict("kind=vm&status=active")
        self.assertEqual(_bulk_kind(q), "vm")
        self.assertEqual(_without_kind(q).urlencode(), "status=active")
        self.assertEqual(_bulk_kind(QueryDict("status=active")), "device")
        self.assertEqual(_bulk_kind(QueryDict("kind=cluster")), "device")


class VmClientTest(unittest.TestCase):
    def _health(self, version):
        from unittest import mock

        from netbox_snmp_modulator import client
        with mock.patch.object(client, "health", return_value=(True, {"version": version}, None)):
            return client.supports_vms({"url": "http://m"})

    def test_supports_vms_by_version(self):
        self.assertEqual(self._health("1.14.0"), (True, None))
        self.assertTrue(self._health("2.0.1")[0])
        ok, error = self._health("1.13.1")
        self.assertFalse(ok)
        self.assertIn("1.14.0", error)
        self.assertFalse(self._health("dev")[0])

    def test_probe_run_start_sends_kind_only_for_vms(self):
        from unittest import mock

        from netbox_snmp_modulator import client
        with mock.patch.object(client, "_probe_run", return_value=(True, {}, None)) as run:
            client.probe_run_start({}, [1, 2], dry_run=True, kind="vm")
            client.probe_run_start({}, [1], dry_run=False)
        self.assertEqual(run.call_args_list[0].args[2], [("id", "1"), ("id", "2"), ("dry_run", "true"), ("kind", "vm")])
        self.assertEqual(run.call_args_list[1].args[2], [("id", "1"), ("dry_run", "false")])
