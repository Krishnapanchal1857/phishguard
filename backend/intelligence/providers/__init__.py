"""Provider adapters. Importing this package has no side effects and makes no network calls."""

from .abuseipdb import AbuseIPDBProvider
from .dns import DNSProvider
from .google_web_risk import GoogleWebRiskProvider
from .openphish import FEED_DEFAULT_URL, OpenPhishProvider
from .phishtank import PhishTankProvider
from .rdap import RDAPProvider
from .urlhaus import URLhausProvider
from .virustotal import VirusTotalProvider

#: Stable registration / display order.
PROVIDER_ORDER: tuple[str, ...] = (
    "virustotal",
    "urlhaus",
    "phishtank",
    "google_web_risk",
    "abuseipdb",
    "openphish",
    "rdap",
    "dns",
)

PROVIDER_CLASSES = {
    VirusTotalProvider.key: VirusTotalProvider,
    URLhausProvider.key: URLhausProvider,
    PhishTankProvider.key: PhishTankProvider,
    GoogleWebRiskProvider.key: GoogleWebRiskProvider,
    AbuseIPDBProvider.key: AbuseIPDBProvider,
    OpenPhishProvider.key: OpenPhishProvider,
    RDAPProvider.key: RDAPProvider,
    DNSProvider.key: DNSProvider,
}

__all__ = [
    "AbuseIPDBProvider",
    "DNSProvider",
    "FEED_DEFAULT_URL",
    "GoogleWebRiskProvider",
    "OpenPhishProvider",
    "PROVIDER_CLASSES",
    "PROVIDER_ORDER",
    "PhishTankProvider",
    "RDAPProvider",
    "URLhausProvider",
    "VirusTotalProvider",
]
