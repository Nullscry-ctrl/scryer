"""Product detection from headers, pages and banners: every versioned product must reach CVE matching."""
from __future__ import annotations

import pytest

from scryer.config import TOP_PORTS
from scryer.cvedb import product_key
from scryer.models import Service
from scryer.modules.portscan import PORT_NAMES
from scryer.modules.services import HTTP_PORTS, fingerprint
from scryer.modules.web import WebFingerprint

GRAFANA = ('<script>window.grafanaBootData = {"settings":{"appUrl":"http://g/","buildInfo":'
           '{"hideVersion":false,"version":"9.3.2","commit":"abc","env":"production"}}};</script>')
ELASTIC = """{
  "name" : "node-1", "cluster_name" : "elasticsearch",
  "version" : { "number" : "7.10.2", "build_flavor" : "default", "lucene_version" : "8.7.0" },
  "tagline" : "You Know, for Search"
}"""
CONFLUENCE = ('<html><head><meta name="ajs-version-number" content="7.13.0"></head>'
              '<body id="com-atlassian-confluence" class="login">Log in</body></html>')
JIRA = ('<html><head><meta name="application-name" content="JIRA" data-name="jira" data-version="8.20.10">'
        '<meta name="ajs-version-number" content="8.20.10"></head><body id="jira">'
        '<a href="/plugins/servlet/applinks">Linked Confluence</a></body></html>')
GITEA = ('<footer><div class="left-links"><a target="_blank" rel="noopener noreferrer" '
         'href="https://about.gitea.com">Powered by Gitea</a>\n    Version: 1.21.4\n    Page: <strong>2ms</strong>')
PMA = ('<html><head><title>phpMyAdmin</title><link rel="stylesheet" href="./themes/pmahomme/css/theme.css?v=5.1.1">'
       '<script src="js/vendor/jquery/jquery.min.js?v=5.1.1"></script></head></html>')


def detect(headers=(), html=""):
    return {t.name: t.version for t in WebFingerprint.detect(list(headers), [], html, 80)}


@pytest.mark.parametrize("headers, html, name, version", [
    ([("server", "Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f")], "", "OpenSSL", "1.1.1f"),
    ([("server", "Apache/2.2.15 (CentOS) mod_ssl/2.2.15 OpenSSL/1.0.1e-fips")], "", "OpenSSL", "1.0.1e"),
    ([("server", "lighttpd/1.4.59")], "", "lighttpd", "1.4.59"),
    ([("server", "squid/4.13")], "", "Squid", "4.13"),
    ([("via", "1.1 proxy.local (squid/3.5.27)")], "", "Squid", "3.5.27"),
    ([("via", "1.1 varnish (Varnish/6.0)")], "", "Varnish", "6.0"),
    ([("server", "Microsoft-IIS/10.0")], "", "Microsoft IIS", "10.0"),
    ([], "<title>Apache Tomcat/9.0.41</title>", "Apache Tomcat", "9.0.41"),
    ([], "<h3>Apache Tomcat/8.5.32</h3>", "Apache Tomcat", "8.5.32"),
    ([("x-jenkins", "2.387.3")], "", "Jenkins", "2.387.3"),
    ([], GRAFANA, "Grafana", "9.3.2"),
    ([], ELASTIC, "Elasticsearch", "7.10.2"),
    ([("kbn-version", "7.10.2")], "", "Kibana", "7.10.2"),
    ([], CONFLUENCE, "Confluence", "7.13.0"),
    ([], JIRA, "Jira", "8.20.10"),
    ([("server", "MiniServ/1.890")], "", "Webmin", "1.890"),
    ([("server", "CouchDB/3.2.2 (Erlang OTP/24)")], "", "CouchDB", "3.2.2"),
    ([], GITEA, "Gitea", "1.21.4"),
    ([], PMA, "phpMyAdmin", "5.1.1"),
    ([], '<meta content="GitLab" property="og:site_name">', "GitLab", None),
    ([("x-owa-version", "15.1.2375.7")], "", "Microsoft Exchange", "15.1.2375.7"),
])
def test_web_detects_product(headers, html, name, version):
    assert detect(headers, html).get(name, "missing") == version


@pytest.mark.parametrize("name", ["OpenSSL", "lighttpd", "Squid", "Varnish", "Microsoft IIS", "Apache Tomcat",
                                  "Jenkins", "Grafana", "Elasticsearch", "Kibana", "Confluence", "Jira", "Webmin",
                                  "CouchDB", "Gitea", "phpMyAdmin", "Dropbear", "FileZilla Server", "MiniServ"])
def test_every_versioned_detection_maps_to_a_cve_product(name):
    assert product_key(name)


def test_products_nvd_cannot_match_by_version_stay_out_of_cve_matching():
    assert product_key("GitLab") is None and product_key("Microsoft Exchange") is None


def test_jira_page_is_not_confluence():
    found = detect(html=JIRA)
    assert found == {"Jira": "8.20.10"}


def test_plain_pages_detect_nothing_new():
    assert detect([("server", "nginx/1.24.0")], "<html><title>Welcome</title>Confluence docs, Grafana dashboards, "
                  "phpMyAdmin tips, You Know, for Search</html>") == {"nginx": "1.24.0"}


@pytest.mark.parametrize("banner, product, version", [
    (b"SSH-2.0-dropbear_2020.81\r\n", "dropbear", "2020.81"),
    (b"220-FileZilla Server 0.9.60 beta\r\n", "FileZilla Server", "0.9.60"),
])
def test_banner_products(banner, product, version):
    svc = Service(22)
    fingerprint(svc, banner)
    assert (svc.product, svc.version) == (product, version) and product_key(product)


@pytest.mark.parametrize("port, name", [(5601, "http"), (5984, "http"), (8090, "http"), (10000, "http")])
def test_new_web_ports_are_scanned_as_web(port, name):
    assert port in TOP_PORTS and PORT_NAMES[port] == name and port in HTTP_PORTS
