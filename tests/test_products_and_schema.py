import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from fixtures.store import FixtureServer, _home
from lanecheck.acp_check import validate_discovery
from lanecheck.products import (
    _product_paths,
    assess_jsonld,
    check_products,
    extract_jsonld_products,
    extract_microdata_products,
    gtin_valid,
)
from lanecheck.ucp_check import binding_ok


def test_known_gtin13_check_digit():
    assert gtin_valid("4006381333931")
    assert not gtin_valid("123")
    assert not gtin_valid("4006381333932")


def test_price_specification_and_nested_offer_lists():
    html = """
    <script type="application/ld+json">
    {"@type": "Product", "name": "Hat",
     "offers": [[{"@type": "Offer", "priceSpecification": {
        "@type": "UnitPriceSpecification", "price": "18.50", "priceCurrency": "EUR"
     }, "availability": "https://schema.org/InStock"}]]}
    </script>
    """
    record = assess_jsonld(extract_jsonld_products(html))[0]
    assert record["price"] is True
    assert record["availability"] is True


def test_microdata_product_is_a_separate_signal():
    html = """
    <div itemscope itemtype="https://schema.org/Product">
      <span itemprop="name">Mug</span>
      <span itemprop="gtin13">4006381333931</span>
      <div itemprop="offers" itemscope itemtype="https://schema.org/Offer">
        <span itemprop="price">15.00</span>
        <meta itemprop="priceCurrency" content="USD">
        <link itemprop="availability" href="https://schema.org/InStock">
        <div itemprop="shippingDetails" itemscope itemtype="https://schema.org/OfferShippingDetails"></div>
        <div itemprop="hasMerchantReturnPolicy" itemscope itemtype="https://schema.org/MerchantReturnPolicy"></div>
      </div>
    </div>
    """
    assert extract_jsonld_products(html) == []
    record = assess_jsonld(extract_microdata_products(html))[0]
    assert record["gtin"] is True
    assert record["price"] is True
    assert record["availability"] is True
    assert record["shipping"] is True
    assert record["returns"] is True


def test_jsonld_flags_missing_offer_fields():
    html = """
    <script type="application/ld+json">
    {"@type": "Product", "name": "Mug", "gtin13": "123",
     "offers": {"@type": "Offer", "price": "see store", "priceCurrency": "USD"}}
    </script>
    """
    record = assess_jsonld(extract_jsonld_products(html))[0]
    assert record["gtin"] is False
    assert record["price"] is False
    assert record["availability"] is False
    assert record["shipping"] is False
    assert record["returns"] is False


def test_authority_binding_accepts_ucp_and_rejects_a_lookalike():
    assert binding_ok(
        "dev.ucp.shopping.checkout",
        "https://ucp.dev/2026-08-25/schemas/shopping/checkout.json",
    )
    assert not binding_ok("dev.ucp.shopping.checkout", "https://evil.example/checkout.json")
    assert not binding_ok("com.examplecorp.pay", "https://example.com/pay.json")
    assert binding_ok("com.example.pay", "https://pay.example.com/pay.json")


def test_local_fixture_homepage_still_points_at_its_product():
    assert _product_paths(_home("friendly"), "http://127.0.0.1:9") == ["/products/wool-ferry-beanie"]
    assert _product_paths(_home("shoddy"), "http://127.0.0.1:9") == ["/products/mystery-mug"]
    server = FixtureServer("friendly")
    try:
        result = check_products(server.url, 5, None)
    finally:
        server.close()
    urls = [call["url"] for call in result["requests"]]
    assert all(url.startswith("http://127.0.0.1:") for url in urls)
    assert any(url.endswith("/products/wool-ferry-beanie") for url in urls)
    records = result["evidence"][0]["data"]["records"]
    assert any(record["source"] == "json-ld" and record["gtin"] for record in records)
    assert result["status"] == "pass"


def _complete_jsonld(name: str) -> str:
    data = {
        "@context": "https://schema.org",
        "@type": "Product",
        "name": name,
        "gtin13": "4006381333931",
        "offers": {
            "@type": "Offer",
            "price": "18.00",
            "priceCurrency": "USD",
            "availability": "https://schema.org/InStock",
            "shippingDetails": {"@type": "OfferShippingDetails"},
            "hasMerchantReturnPolicy": {"@type": "MerchantReturnPolicy"},
        },
    }
    return f"<html><script type='application/ld+json'>{json.dumps(data)}</script></html>"


def test_owner_probe_reuses_scanner_product_discovery_on_localhost():
    """Paths other than /products/, plus sitemap URLs and microdata, on 127.0.0.1 only."""
    assert _product_paths(
        '<a href="/item/sku">sku</a><a href="/produto/x">x</a><a href="/product/hat">hat</a>',
        "http://127.0.0.1:9",
    ) == ["/product/hat", "/item/sku", "/produto/x"]
    assert _product_paths('<a href="/product-page/cap">cap</a>', "http://127.0.0.1:9") == ["/product-page/cap"]
    hits = []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        origin = ""

        def log_message(self, fmt, *args):
            return

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            hits.append(path)
            if path == "/":
                html = """
                <html>
                  <head>
                    <script type="application/ld+json">
                    {"@type":"ItemList","itemListElement":[
                      {"@type":"ListItem","url":"/item/sku-1"}
                    ]}
                    </script>
                  </head>
                  <body>
                    <a class="product-card" href="/produto/caneca">caneca</a>
                    <a href="/cart">cart</a>
                    <a href="https://example.com/product/nope">off</a>
                  </body>
                </html>
                """
                self._send(200, html.encode(), "text/html")
                return
            if path == "/sitemap.xml":
                xml = (
                    "<?xml version='1.0'?><urlset>"
                    f"<url><loc>{Handler.origin}/product-page/widget</loc></url>"
                    "<url><loc>https://example.com/product/nope</loc></url>"
                    "</urlset>"
                )
                self._send(200, xml.encode(), "application/xml")
                return
            if path == "/item/sku-1":
                html = """
                <div itemscope itemtype="https://schema.org/Product">
                  <span itemprop="name">Sku one</span>
                  <span itemprop="gtin13">4006381333931</span>
                  <div itemprop="offers" itemscope itemtype="https://schema.org/Offer">
                    <span itemprop="price">15.00</span>
                    <meta itemprop="priceCurrency" content="USD">
                    <link itemprop="availability" href="https://schema.org/InStock">
                    <div itemprop="shippingDetails" itemscope itemtype="https://schema.org/OfferShippingDetails"></div>
                    <div itemprop="hasMerchantReturnPolicy" itemscope itemtype="https://schema.org/MerchantReturnPolicy"></div>
                  </div>
                </div>
                """
                self._send(200, html.encode(), "text/html")
                return
            if path == "/produto/caneca":
                self._send(200, _complete_jsonld("Caneca").encode(), "text/html")
                return
            if path == "/product-page/widget":
                self._send(200, _complete_jsonld("Widget").encode(), "text/html")
                return
            self._send(404, b"no", "text/plain")

        def do_POST(self):
            hits.append(("POST", self.path))
            self._send(500, b"post", "text/plain")

        def _send(self, status, body, content_type):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    origin = f"http://127.0.0.1:{httpd.server_address[1]}"
    Handler.origin = origin
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        result = check_products(origin, 5, None)
    finally:
        httpd.shutdown()
        httpd.server_close()

    assert "/item/sku-1" in hits
    assert "/produto/caneca" in hits
    assert "/product-page/widget" in hits
    assert "/sitemap.xml" in hits
    assert "/cart" not in hits
    assert not any(isinstance(hit, tuple) for hit in hits)
    urls = [call["url"] for call in result["requests"]]
    assert urls
    assert all(url.startswith(origin) for url in urls)
    records = result["evidence"][0]["data"]["records"]
    micro = [record for record in records if record["source"] == "microdata"]
    assert micro and micro[0]["gtin"] and micro[0]["price"] and micro[0]["page"] == "/item/sku-1"
    assert any(record["source"] == "json-ld" and record["page"] == "/produto/caneca" for record in records)
    assert any(record["source"] == "json-ld" and record["page"] == "/product-page/widget" for record in records)
    assert result["status"] == "pass"


def test_acp_discovery_schema_accepts_the_minimal_document_and_rejects_a_broken_one():
    good = {
        "protocol": {
            "name": "acp",
            "version": "2026-04-17",
            "supported_versions": ["2026-01-30", "2026-04-17"],
        },
        "api_base_url": "https://merchant.example/acp",
        "transports": ["rest"],
        "capabilities": {"services": ["checkout"]},
    }
    assert validate_discovery(good) == []
    bad = {"protocol": {"name": "acp", "version": "yesterday"}, "transports": ["carrier-pigeon"]}
    errors = validate_discovery(bad)
    assert errors
    assert any("api_base_url" in error for error in errors)
