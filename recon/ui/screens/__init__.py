"""Function screens, in menu order."""
from .dirs import DirScreen
from .full import FullScreen
from .http import HeadersScreen, TechScreen
from .ports import PortScreen
from .settings_screen import SettingsScreen
from .subdomains import SubdomainScreen

SCANNERS = [PortScreen(), SubdomainScreen(), DirScreen(), HeadersScreen(), TechScreen(), FullScreen()]
SYSTEM = [SettingsScreen()]

DESCRIPTIONS = {
    "1": "TCP connect scan, custom ranges",
    "2": "DNS lookups of common names",
    "3": "Common paths and status codes",
    "4": "Response headers, readable table",
    "5": "Servers, frameworks, CMS hints",
    "6": "Chain modules, final summary",
    "7": "Timeouts, threads, layout",
}
