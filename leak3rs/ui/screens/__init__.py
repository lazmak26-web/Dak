"""Function screens, grouped as on the dashboard."""
from .dirs import DirScreen
from .full import FullScreen
from .http import CrawlScreen, HeadersScreen, RobotsScreen, TechScreen, WafScreen
from .network import DnsScreen, TlsScreen, WhoisScreen
from .ports import PortScreen
from .settings_screen import SettingsScreen
from .subdomains import SubdomainScreen, WaybackScreen
from .external_tools import ExternalToolsScreen

SECTIONS = [
    ("NETWORK", [PortScreen(), DnsScreen(), WhoisScreen(), TlsScreen()]),
    ("DOMAIN", [SubdomainScreen(), WaybackScreen()]),
    ("WEB", [DirScreen(), HeadersScreen(), TechScreen(), WafScreen(), CrawlScreen(), RobotsScreen()]),
    ("AUTOMATION", [FullScreen()]),
    ("TOOLS", [ExternalToolsScreen()]),
    ("SYSTEM", [SettingsScreen()]),
]
ALL = [screen for _, group in SECTIONS for screen in group]

DESCRIPTIONS = {
    "1": "TCP scan, presets, service banners",
    "2": "Records, SPF/DMARC, zone transfer",
    "3": "Registrar, dates, IP owner, ASN",
    "4": "Certificate, expiry, TLS versions",
    "5": "Wordlists + crt.sh, takeover hints",
    "6": "Archived URLs, params, old files",
    "7": "Paths, backups, exposed files",
    "8": "Security headers, cookies, CORS",
    "9": "Frameworks, CMS, versions",
    "10": "Cloudflare, Akamai, AWS, Imperva…",
    "11": "JS endpoints, forms, emails",
    "12": "robots.txt, sitemaps, security.txt",
    "13": "Chain modules, summary, report",
    "14": "Timeouts, threads, reports, layout",
    "15": "Optional scanners and controlled performance tools",
    "16": "Fast HTTP probing and tech detection",
    "17": "Passive subdomain discovery",
    "18": "Fetch known URLs from web archives",
    "19": "Fast web crawler and spider",
    "20": "Web server misconfiguration scanner",
    "21": "Recursive directory and file brute-force",
    "22": "Technology fingerprinting",
    "23": "Dir / DNS / vhost brute-force",
}
