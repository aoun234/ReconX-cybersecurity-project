"""
ReconX - Configuration Management
"""
from __future__ import annotations
import json
from pathlib import Path
from dataclasses import dataclass, field, asdict
from typing import List, Optional

BASE_DIR = Path(__file__).parent.parent
REPORTS_DIR = BASE_DIR / "reports"
SCREENSHOTS_DIR = BASE_DIR / "screenshots"
EXPORTS_DIR = BASE_DIR / "exports"
TEMPLATES_DIR = BASE_DIR / "templates"
ASSETS_DIR = BASE_DIR / "assets"
CONFIG_FILE = BASE_DIR / "reconx_config.json"

for _dir in [REPORTS_DIR, SCREENSHOTS_DIR, EXPORTS_DIR]:
    _dir.mkdir(parents=True, exist_ok=True)


@dataclass
class ScanConfig:
    """Scan configuration options."""
    target: str = ""
    threads: int = 50
    timeout: int = 10
    rate_limit: float = 0.1
    resolve_dns: bool = True
    check_live: bool = True
    fingerprint_http: bool = True
    check_ssl: bool = True
    detect_tech: bool = True
    detect_cdn: bool = True
    detect_waf: bool = True
    audit_headers: bool = True
    scan_ports: bool = True
    check_takeover: bool = True
    whois_lookup: bool = True
    extract_js: bool = True
    favicon_hash: bool = True
    take_screenshots: bool = False
    custom_ports: List[int] = field(default_factory=list)
    user_agent: str = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/125.0.0.0 Safari/537.36"
    )
    resolvers: List[str] = field(default_factory=lambda: [
        "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1"
    ])
    sources: List[str] = field(default_factory=lambda: [
        "crtsh", "alienvault", "rapiddns", "urlscan", "anubis", "threatcrowd"
    ])


@dataclass
class AppConfig:
    """Application-level configuration."""
    theme: str = "dark"
    font_size: int = 13
    auto_save_reports: bool = True
    screenshot_format: str = "png"
    screenshot_width: int = 1280
    screenshot_height: int = 800
    max_concurrent_scans: int = 3
    log_level: str = "INFO"
    proxy: Optional[str] = None
    api_keys: dict = field(default_factory=dict)

    def save(self) -> None:
        CONFIG_FILE.write_text(json.dumps(asdict(self), indent=2))

    @classmethod
    def load(cls) -> "AppConfig":
        if CONFIG_FILE.exists():
            try:
                data = json.loads(CONFIG_FILE.read_text())
                return cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})
            except Exception:
                pass
        return cls()


COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 143, 443, 445,
    465, 587, 993, 995, 1433, 1521, 2181, 3000,
    3306, 3389, 4443, 5432, 5900, 6379, 6443,
    7070, 8000, 8008, 8080, 8443, 8888, 9000,
    9090, 9200, 9300, 10000, 27017, 27018,
]

TAKEOVER_FINGERPRINTS = {
    "GitHub Pages": ["There isn't a GitHub Pages site here"],
    "Heroku": ["No such app"],
    "AWS S3": ["NoSuchBucket"],
    "Fastly": ["Fastly error: unknown domain"],
    "Shopify": ["Sorry, this shop is currently unavailable"],
    "Zendesk": ["Help Center Closed"],
    "Ghost": ["The thing you were looking for is no longer here"],
    "Surge.sh": ["project not found"],
    "Tumblr": ["Whatever you were looking for doesn't live here"],
    "WordPress": ["Do you want to register"],
    "Netlify": ["Not Found - Request ID"],
    "Azure": ["This web app is stopped"],
}

TECH_SIGNATURES = {
    "WordPress": {"html": ["wp-content", "wp-includes"], "headers": {}},
    "Drupal": {"html": ["Drupal.settings", "/sites/default/files/"], "headers": {}},
    "Joomla": {"html": ["/media/jui/", "Joomla!"], "headers": {}},
    "Laravel": {"html": ["laravel"], "cookies": ["laravel_session"]},
    "Django": {"html": ["csrfmiddlewaretoken"], "headers": {}},
    "React": {"html": ["__REACT_DEVTOOLS_GLOBAL_HOOK__", "data-reactroot"], "headers": {}},
    "Angular": {"html": ["ng-version", "_nghost", "_ngcontent"], "headers": {}},
    "Vue.js": {"html": ["__vue__", "data-v-"], "headers": {}},
    "Next.js": {"html": ["__NEXT_DATA__", "_next/static"], "headers": {}},
    "Nuxt.js": {"html": ["__NUXT__", "_nuxt/"], "headers": {}},
    "Shopify": {"html": ["Shopify.theme", "cdn.shopify.com"], "headers": {}},
    "Wix": {"html": ["wix.com", "wixstatic.com"], "headers": {}},
    "Bootstrap": {"html": ["bootstrap.min.css"], "headers": {}},
    "jQuery": {"html": ["jquery.min.js"], "headers": {}},
}

CDN_SIGNATURES = {
    "Cloudflare": {"headers": ["cf-ray", "cf-cache-status"], "cname": ["cloudflare.com"]},
    "Akamai": {"headers": ["x-check-cacheable"], "cname": ["akamaiedge.net", "akamai.net"]},
    "Fastly": {"headers": ["x-fastly-request-id"], "cname": ["fastly.net"]},
    "CloudFront": {"headers": ["x-amz-cf-id"], "cname": ["cloudfront.net"]},
    "Imperva": {"headers": ["x-iinfo"], "cname": ["incapdns.net"]},
    "Azure CDN": {"headers": ["x-azure-ref"], "cname": ["azureedge.net"]},
}

WAF_SIGNATURES = {
    "Cloudflare WAF": {"headers": {"server": "cloudflare"}, "body": ["Attention Required! | Cloudflare"]},
    "AWS WAF": {"headers": {}, "body": ["AWS WAF"]},
    "Imperva": {"headers": {"x-iinfo": ""}, "body": ["Incapsula incident ID"]},
    "Sucuri": {"headers": {}, "body": ["Access Denied - Sucuri"]},
    "ModSecurity": {"headers": {}, "body": ["ModSecurity", "Mod_Security"]},
    "Wordfence": {"headers": {}, "body": ["generated by Wordfence"]},
}

SECURITY_HEADERS = {
    "Strict-Transport-Security": {"weight": 20, "description": "Forces HTTPS connections"},
    "Content-Security-Policy": {"weight": 25, "description": "Controls resource loading"},
    "X-Frame-Options": {"weight": 15, "description": "Prevents clickjacking"},
    "X-Content-Type-Options": {"weight": 10, "description": "Prevents MIME sniffing"},
    "Referrer-Policy": {"weight": 10, "description": "Controls referrer information"},
    "Permissions-Policy": {"weight": 10, "description": "Controls browser features"},
    "X-XSS-Protection": {"weight": 5, "description": "Legacy XSS protection"},
    "Cache-Control": {"weight": 5, "description": "Controls caching behavior"},
}
