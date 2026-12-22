from dataclasses import replace
import unittest

from badana_mcp.registry_policy import ApprovedProduct, RegistryRoute, approve_route


class RegistryPolicyTests(unittest.TestCase):
    def make_route(self, product):
        return RegistryRoute(product.path, product.upstream, "obo_exchange",
                             product.audience, (product.audience,), True)

    def test_multiple_products_without_code_changes(self):
        for slug, host in [("example-one", "product-one.internal"), ("example-two", "product-two.internal")]:
            p = ApprovedProduct(slug, f"https://{host}:8443/mcp", ("list_records",))
            self.assertEqual(approve_route(p, self.make_route(p), tool="list_records"), p)
            self.assertEqual(p.hostname, host)

    def test_reject_cross_product_and_route_drift(self):
        p = ApprovedProduct("one", "https://product-one.internal/mcp", ("list_records",))
        q = ApprovedProduct("two", "https://product-two.internal/mcp", ("list_records",))
        route = self.make_route(p)
        with self.assertRaises(PermissionError):
            approve_route(p, self.make_route(q))
        for delta in [
            {"upstream": q.upstream}, {"path": q.path}, {"enabled": False},
            {"egress_mode": "none"}, {"audience": q.audience},
            {"scopes": (p.audience, q.audience)}, {"scopes": ()},
        ]:
            with self.subTest(delta=delta), self.assertRaises(PermissionError):
                approve_route(p, replace(route, **delta))
        with self.assertRaises(PermissionError):
            approve_route(p, route, tool="delete_records")

    def test_reject_unsafe_endpoint_shapes_and_wildcards(self):
        for url in [
            "http://host/mcp", "https://user:pass@host/mcp",
            "https://host/mcp?token=foo", "https://host/mcp#fragment",
            "https://127.0.0.1/mcp", "https://[::1]/mcp",
            "https://localhost/mcp", "https://metadata.google.internal/mcp",
            "https://*.example.com/mcp", "https://host/../mcp",
            "https://host./mcp", "https://host:0/mcp",
        ]:
            with self.subTest(url=url), self.assertRaises(ValueError):
                ApprovedProduct("one", url, ("list_records",))
        with self.assertRaises(ValueError):
            ApprovedProduct("one", "https://host/mcp", ("*",))
        with self.assertRaises(ValueError):
            ApprovedProduct("one", "https://host/mcp", ("list_records", "list_records"))


if __name__ == "__main__":
    unittest.main()
