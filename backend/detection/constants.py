"""Versioned deterministic rule packs and shared constants for detection analyzers.

These are intentionally static, reviewable data tables. Deterministic analyzer output
is version-stamped via ``MODULE_VERSIONS`` so assessments remain reproducible.
"""

from __future__ import annotations

DETECTION_VERSION = "1.0.0"
KEYWORD_PACK_VERSION = "2026.12-v1"
RULE_PACK_VERSION = "v1"

MODULE_VERSIONS: dict[str, str] = {
    "detection": DETECTION_VERSION,
    "keyword_pack": KEYWORD_PACK_VERSION,
    "rule_pack": RULE_PACK_VERSION,
}

#: Freshness for deterministic rule findings computed at analysis time.
DEFAULT_FRESHNESS = 1.0

#: Heuristic/rule source reliability and severity defaults (rule findings are
#: deterministic local checks, not external verdicts).
SOURCE_RULE = "rule"

# --- URL constants ---------------------------------------------------------

SUSPICIOUS_TLDS = frozenset(
    {
        "zip", "mov", "top", "xyz", "click", "link", "live", "online", "site", "website",
        "info", "buzz", "club", "icu", "cam", "rest", "cfd", "sbs", "fit", "gq", "tk",
        "ml", "ga", "cf", "work", "support", "security", "verify", "country", "stream",
        "download", "racing", "win", "bid", "loan", "men", "date", "review", "party",
        "trade", "science", "accountant", "pw", "monster", "quest", "cyou", "bond",
        "autos", "boats", "hair", "mom", "lol", "makeup", "skin", "beauty", "casa",
        "bar", "restaurant", "financial", "claims", "credit", "finance", "capital",
    }
)

SHORTENER_DOMAINS = frozenset(
    {
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "buff.ly", "rebrand.ly",
        "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "lnkd.in", "t.ly", "v.gd", "s.id",
        "shorte.st", "adf.ly", "bc.vc", "soo.gd", "clck.ru", "u.to", "x.co", "bl.ink",
        "short.io", "snip.ly", "qrco.de", "chilp.it", "tiny.ie", "urlz.fr", "trib.al",
        "amzn.to", "a.co", "bit.do", "mcaf.ee", "su.pr", "tr.im", "twurl.nl", "cli.gs",
        "filo.co", "shorturl.com", "cutt.us", "clicky.me", "zpr.io", "wa.me",
    }
)

#: Scheme-less hosts that are obviously links when they appear in text.
BARE_LINK_HOSTS = SHORTENER_DOMAINS | {"www.google.com", "forms.gle", "docs.google.com", "drive.google.com"}

REDIRECT_PARAMS = frozenset(
    {
        "url", "uri", "link", "redirect", "redirect_url", "redirect_uri", "redirecturl",
        "next", "goto", "go", "target", "dest", "destination", "continue", "return",
        "returnurl", "return_url", "return_to", "returnTo", "r", "u", "to", "out",
        "forward", "forward_url", "callback", "callback_url", "callbackurl", "view",
        "file", "page", "ref", "referrer", "jump", "jump_url", "open", "external",
    }
)

#: Suspicious URL keyword terms. Latin terms are matched on token boundaries.
URL_CREDENTIAL_TERMS = (
    "login", "signin", "sign-in", "log-in", "verify", "verification", "account",
    "accounts", "password", "passwd", "update", "secure", "security", "unlock",
    "confirm", "confirmation", "validate", "recover", "recovery", "reset",
    "kyc", "otp", "aadhaar", "aadhar", "pan", "wallet", "netbanking", "net-banking",
    "banking", "billing", "invoice", "payment", "pay", "refund", "reimburse", "claim",
    "prize", "lottery", "winner", "reward", "gift", "bonus", "urgent", "suspend",
    "suspended", "blocked", "block", "unblock", "expire", "expired", "alert", "notice",
    "support", "helpdesk", "service", "client", "customer", "auth", "sso", "webscr",
    "signin", "session", "credential", "credentials", "card", "cvv", "pin",
)

URL_FILE_TERMS = (
    ".exe", ".scr", ".zip", ".rar", ".7z", ".apk", ".msi", ".bat", ".cmd", ".js",
    ".vbs", ".ps1", ".hta", ".iso", ".img", ".lnk", ".jar", ".docm", ".xlsm", ".pptm",
)

# --- Brand catalogue -------------------------------------------------------

#: brand token (lowercase) -> official registrable domains. Subdomains of these
#: registrable domains are considered official for the brand.
BRAND_DOMAINS: dict[str, frozenset[str]] = {
    "paypal": frozenset({"paypal.com", "paypal.me", "paypal.in"}),
    "amazon": frozenset({"amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazon.co.jp", "amazonaws.com", "amzn.in"}),
    "microsoft": frozenset({"microsoft.com", "live.com", "outlook.com", "office.com", "office365.com", "microsoftonline.com", "azure.com", "sharepoint.com", "msn.com"}),
    "google": frozenset({"google.com", "google.co.in", "gmail.com", "youtube.com", "googleusercontent.com", "googleapis.com", "g.co", "goo.gl", "pay.google.com"}),
    "apple": frozenset({"apple.com", "icloud.com"}),
    "netflix": frozenset({"netflix.com"}),
    "facebook": frozenset({"facebook.com", "fb.com", "messenger.com"}),
    "instagram": frozenset({"instagram.com"}),
    "whatsapp": frozenset({"whatsapp.com", "wa.me"}),
    "linkedin": frozenset({"linkedin.com", "lnkd.in"}),
    "dropbox": frozenset({"dropbox.com"}),
    "adobe": frozenset({"adobe.com"}),
    "dhl": frozenset({"dhl.com", "dhl.de"}),
    "fedex": frozenset({"fedex.com"}),
    "ups": frozenset({"ups.com"}),
    "sbi": frozenset({"onlinesbi.sbi", "sbi.co.in", "onlinesbi.com", "sbicard.com", "sbiyono.in", "sbi.co"}),
    "state bank of india": frozenset({"onlinesbi.sbi", "sbi.co.in", "onlinesbi.com", "sbicard.com", "sbiyono.in"}),
    "hdfc": frozenset({"hdfcbank.com", "hdfc.com", "hdfcsec.com", "hdfclife.com"}),
    "hdfc bank": frozenset({"hdfcbank.com"}),
    "icici": frozenset({"icicibank.com", "icicidirect.com"}),
    "icici bank": frozenset({"icicibank.com"}),
    "axis": frozenset({"axisbank.com"}),
    "axis bank": frozenset({"axisbank.com"}),
    "kotak": frozenset({"kotak.com", "kotakmahindra.com"}),
    "paytm": frozenset({"paytm.com", "paytmbank.com", "paytm.in"}),
    "phonepe": frozenset({"phonepe.com"}),
    "gpay": frozenset({"pay.google.com", "googlepay.com"}),
    "google pay": frozenset({"pay.google.com", "googlepay.com"}),
    "bhim": frozenset({"bhimupi.org.in"}),
    "flipkart": frozenset({"flipkart.com"}),
    "irctc": frozenset({"irctc.co.in", "irctc.com", "irctc.in"}),
    "aadhaar": frozenset({"uidai.gov.in", "aadhaar.uidai.gov.in"}),
    "uidai": frozenset({"uidai.gov.in"}),
    "epfo": frozenset({"epfindia.gov.in", "epfindia.com"}),
    "lic": frozenset({"licindia.in"}),
    "income tax": frozenset({"incometax.gov.in", "incometaxindia.gov.in"}),
    "bank of india": frozenset({"bankofindia.co.in"}),
    "punjab national bank": frozenset({"pnbindia.in"}),
    "bank of baroda": frozenset({"bankofbaroda.in", "bankofbaroda.com"}),
    "canara bank": frozenset({"canarabank.com"}),
    "union bank": frozenset({"unionbankofindia.co.in"}),
    "india post": frozenset({"indiapost.gov.in"}),
    "dtdc": frozenset({"dtdc.in", "dtdc.com"}),
    "blue dart": frozenset({"bluedart.com"}),
    "swiggy": frozenset({"swiggy.com"}),
    "zomato": frozenset({"zomato.com"}),
    "crypto": frozenset(),
}

#: Latin characters commonly substituted for letters in brand lookalikes.
CONFUSABLE_MAP: dict[str, str] = {
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "6": "b", "7": "t", "8": "b", "9": "g",
    "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h", "о": "o", "р": "p",
    "с": "c", "т": "t", "у": "y", "х": "x", "і": "i", "ѕ": "s", "ј": "j", "ԁ": "d",
    "һ": "h", "ӏ": "l", "ɡ": "g", "ԛ": "q", "ԝ": "w", "ѡ": "w", "ү": "y",
    "α": "a", "β": "b", "ε": "e", "η": "n", "ι": "i", "κ": "k", "ν": "v", "ο": "o",
    "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "γ": "y", "ω": "w", "μ": "m",
    "ℓ": "l", "í": "i", "ì": "i", "î": "i", "ï": "i", "ó": "o", "ò": "o", "ô": "o",
    "ö": "o", "á": "a", "à": "a", "â": "a", "ä": "a", "é": "e", "è": "e", "ê": "e",
    "ë": "e", "ú": "u", "ù": "u", "û": "u", "ü": "u", "ñ": "n", "ç": "c", "ý": "y",
    "š": "s", "ž": "z", "ć": "c", "č": "c", "đ": "d", "ř": "r",
}

# --- Multilingual keyword packs (English / Hindi / Marathi / Hinglish) -----

#: group -> detection metadata. ``category`` is the message/QR category;
#: email analyzer folds all groups into content_social_engineering.
KEYWORD_GROUPS: dict[str, dict[str, object]] = {
    "credential_otp_request": {
        "category": "content_social_engineering",
        "severity": 0.60,
        "reliability": 0.80,
        "title": "OTP, password or credential request language",
        "terms": [
            "otp", "o t p", "one time password", "one-time password", "verification code",
            "share otp", "send otp", "share your otp", "otp batao", "otp bhejo", "otp share karo",
            "otp dalo", "enter otp", "tell me otp", "otp confirm karo", "otp de do",
            "share your password", "send password", "enter your password", "password batao",
            "password share karo", "pin batao", "share your pin", "enter your pin", "enter pin",
            "upi pin", "atm pin", "cvv", "share cvv", "card number", "debit card", "credit card",
            "netbanking password", "login id and password", "username and password",
            "otp code", "verification code share", "share verification code",
            "ओटीपी", "ओ.टी.पी.", "ओटीपी बताएं", "ओटीपी बताओ", "ओटीपी शेयर", "ओटीपी भेजें",
            "ओटीपी डालें", "सत्यापन कोड", "वन टाइम पासवर्ड", "पासवर्ड", "पासवर्ड बताएं",
            "पासवर्ड शेयर", "पिन", "पिन बताएं", "सीवीवी", "कार्ड नंबर", "खाता संख्या",
            "ओटीपी सांगा", "ओटीपी द्या", "ओटीपी शेअर करा", "ओटीपी टाका", "पडताळणी कोड",
            "वन टाइम पासवर्ड", "पासवर्ड सांगा", "पासवर्ड शेअर करा", "पिन सांगा", "सीव्हीव्ही",
            "कार्ड क्रमांक", "खाते क्रमांक",
        ],
    },
    "kyc_update": {
        "category": "content_social_engineering",
        "severity": 0.46,
        "reliability": 0.78,
        "title": "KYC or identity-document update request",
        "terms": [
            "kyc", "k y c", "update kyc", "kyc update", "kyc pending", "kyc expired",
            "kyc verify", "kyc verification", "complete kyc", "re-kyc", "rekyc",
            "know your customer", "pan card", "aadhaar", "aadhar", "update pan", "link aadhaar",
            "link pan", "pan aadhaar", "ekyc", "e-kyc", "kyc bhejo", "kyc karo", "kyc update karo",
            "kyc pending hai", "aadhaar update", "pan card update", "documents upload",
            "केवाईसी", "केवायसी", "केवायसी अपडेट", "केवाईसी अपडेट", "केवाईसी पूरी", "केवायसी करा",
            "केवायसी अपडेट करा", "केवायसी पूर्ण", "आधार", "आधार कार्ड", "आधार अपडेट", "पैन कार्ड",
            "पॅन कार्ड", "दस्तावेज", "कागदपत्रे", "ईकेवायसी",
        ],
    },
    "account_block_threat": {
        "category": "content_social_engineering",
        "severity": 0.45,
        "reliability": 0.78,
        "title": "Account block, suspension or closure threat",
        "terms": [
            "account blocked", "account will be blocked", "account suspended",
            "account will be suspended", "account closed", "account will be closed",
            "account deactivated", "account will be deactivated", "account frozen",
            "account freeze", "card blocked", "card will be blocked", "account band",
            "account band ho jayega", "account block ho jayega", "account suspend ho jayega",
            "account band kar diya", "account close ho jayega",
            "खाता बंद", "खाता ब्लॉक", "खाता निलंबित", "खाता सस्पेंड", "खाता बंद हो जाएगा",
            "खाता ब्लॉक हो जाएगा", "खाता निलंबित कर दिया", "अकाउंट बंद", "अकाउंट ब्लॉक",
            "अकाउंट सस्पेंड", "खाते बंद", "खाते ब्लॉक", "खाते निलंबित", "खाते सस्पेंड",
            "खाते बंद होईल", "खाते ब्लॉक होईल", "खाते निलंबित केले", "अकाउंट बंद",
        ],
    },
    "urgency": {
        "category": "content_social_engineering",
        "severity": 0.35,
        "reliability": 0.72,
        "title": "Urgency or limited-time pressure language",
        "terms": [
            "urgent", "urgently", "immediately", "act now", "act fast", "hurry", "last chance",
            "final warning", "final notice", "within 24 hours", "within 24 hrs", "within 48 hours",
            "expires today", "expires soon", "expiring today", "ending today", "limited time",
            "today itself", "right now", "asap", "time bound", "abhi", "turant", "fauran",
            "jaldi karo", "jaldi kijiye", "aaj hi", "aaj ke andar", "last date aaj",
            "turant karo", "jaldi", "abhi karo",
            "तुरंत", "जल्दी", "जल्दी करें", "अभी", "अभी करें", "आज ही", "आज के अंदर",
            "अंतिम मौका", "आखिरी मौका", "अंतिम चेतावनी", "तत्काल", "तुरंत करें", "जल्दी कीजिए",
            "तात्काळ", "लवकर", "लवकर करा", "आत्ता", "आजच", "शेवटची संधी", "अंतिम संधी",
            "तातडीने", "त्वरित",
        ],
    },
    "lottery_prize": {
        "category": "content_social_engineering",
        "severity": 0.46,
        "reliability": 0.78,
        "title": "Lottery, prize or unexpected reward claim",
        "terms": [
            "lottery", "lucky winner", "you have won", "you won", "congratulations you won",
            "congrats you won", "prize money", "cash prize", "jackpot", "grand prize",
            "claim your prize", "claim prize", "claim reward", "claim now", "free gift",
            "gift card", "voucher", "lucky draw", "scratch card", "crorepati", "lakhpati",
            "lottery jeeti", "lottery jiti", "inaam", "inam", "you are the lucky winner",
            "aapne jeeta", "aap jeet gaye", "bhagya", "kismat",
            "लॉटरी", "इनाम", "पुरस्कार", "बधाई हो", "बधाई", "जीत", "विजेता", "लकी विनर",
            "लॉटरी जीती", "इनाम जीता", "पैसे जीते", "मुफ्त उपहार", "गिफ्ट कार्ड",
            "लॉटरी लागली", "बक्षीस", "पारितोषिक", "अभिनंदन", "जिंकले", "लकी ड्रॉ",
        ],
    },
    "loan_job_scam": {
        "category": "content_social_engineering",
        "severity": 0.42,
        "reliability": 0.75,
        "title": "Unsolicited loan or job offer language",
        "terms": [
            "loan approved", "instant loan", "pre-approved loan", "personal loan", "loan offer",
            "loan available", "apply for loan", "work from home", "work from home job",
            "part time job", "part-time job", "online job", "job offer", "job opening",
            "earn money", "earn daily", "earn from home", "earn per day", "easy money",
            "registration fee", "security deposit", "joining fee", "processing fee",
            "data entry job", "typing job", "copy paste job", "daily income", "passive income",
            "ghar baithe", "ghar se karo", "kamai", "naukri", "nokri", "job chahiye",
            "loan chahiye", "loan mil jayega", "part time kaam", "ghar baithe paise",
            "घर बैठे", "नौकरी", "जॉब", "कमाई", "घर से काम", "पार्ट टाइम", "पार्ट टाइम नौकरी",
            "लोन", "ऋण", "लोन मंजूर", "ऋण मंजूर", "पगार", "वेतन", "काम चाहिए", "नौकरी चाहिए",
            "घरबसल्या", "नोकरी", "कमाई", "पगार", "कर्ज", "कर्ज मंजूर", "पार्ट टाइम काम",
        ],
    },
    "refund_delivery": {
        "category": "content_social_engineering",
        "severity": 0.36,
        "reliability": 0.72,
        "title": "Refund, cashback or parcel delivery lure",
        "terms": [
            "refund", "refund pending", "refund approved", "cashback", "cash back", "parcel",
            "delivery failed", "delivery attempt failed", "parcel on hold", "customs fee",
            "custom duty", "redelivery fee", "reschedule delivery", "package held",
            "courier fee", "refund claim", "refund ke liye", "paisa wapas", "cashback milega",
            "parcel ruka hua", "delivery nahi hui",
            "रिफंड", "कैशबैक", "पार्सल", "डिलीवरी", "डिलीवरी विफल", "पार्सल अटका", "पार्सल रुका",
            "कस्टम शुल्क", "पैसे वापस", "रिफंड मिलेगा", "परतावा", "पार्सल अडकले", "डिलिव्हरी",
            "डिलिव्हरी अयशस्वी", "परतावा मिळेल",
        ],
    },
    "payment_request": {
        "category": "payment_patterns",
        "severity": 0.38,
        "reliability": 0.76,
        "title": "Money transfer or UPI payment request language",
        "terms": [
            "upi", "upi id", "upi pin", "google pay", "gpay", "phonepe", "phone pe", "paytm",
            "bhim", "send money", "transfer money", "money transfer", "pay now", "pay immediately",
            "payment pending", "bank transfer", "neft", "imps", "rtgs", "recharge", "bill payment",
            "collect request", "payment request", "request money", "scan and pay", "qr code",
            "paisa bhejo", "paise bhejo", "paisa transfer karo", "paise transfer karo",
            "paisa bhej do", "payment karo", "pay karo", "upi se bhejo", "upi se payment karo",
            "upi id par bhejo", "account me bhejo", "paise daal do", "paise bhejna",
            "यूपीआई", "पैसे भेजें", "पैसे भेजो", "पैसे भेज दो", "पैसे ट्रांसफर", "भुगतान करें",
            "भुगतान करो", "पेमेंट करें", "पेमेंट करो", "पैसे डालें", "अकाउंट में भेजें",
            "यूपीआई आईडी", "यूपीआई पिन", "पैसे पाठवा", "पैसे पाठवा", "पैसे ट्रान्सफर करा",
            "पेमेंट करा", "भुगतान करा", "यूपीआई आयडी", "खात्यात पाठवा", "पैसे जमा करा",
        ],
    },
    "collect_request_framing": {
        "category": "payment_patterns",
        "severity": 0.58,
        "reliability": 0.80,
        "title": "Money-request framing typical of UPI collection scams",
        "terms": [
            "send money to receive money", "pay to receive", "pay first to receive",
            "pay first and get", "send money to get money", "pay to get refund",
            "send money to receive", "send 1 rupee", "send rs 1", "send rs. 1", "send ₹1",
            "reverse collect", "accept collect request", "accept the request to receive",
            "accept request to receive money", "pay to unlock", "pay to withdraw",
            "pay to claim", "pay registration fee", "pay processing fee", "pay security deposit",
            "paisa bhejo to paisa milega", "paise bhejo aur paise pao", "pehle paise bhejo",
            "pehle payment karo phir", "paise bhejo to refund", "paisa bhej ke paisa pao",
            "पैसे भेजो तो पैसे मिलेंगे", "पैसे भेजकर पैसे पाएं", "पहले पैसे भेजें", "पहले भुगतान करें",
            "पैसे भेजो और पैसे पाओ", "रिफंड पाने के लिए पहले पेमेंट करें", "पैसे पाठवा म्हणजे पैसे मिळतील",
            "आधी पैसे पाठवा", "पैसे पाठवून पैसे मिळवा", "रिफंड मिळण्यासाठी आधी पेमेंट करा",
        ],
    },
}

#: High-risk theme names used for composite scoring in the message analyzer.
COMPOSITE_THEMES = ("credential_otp_request", "kyc_update", "account_block_threat", "collect_request_framing", "payment_request")

# --- Message/QR keyword pack for plain-text QR payloads and notes ----------
QR_TEXT_SCAM_TERMS = (
    "lottery", "prize", "winner", "kyc", "urgent", "refund", "cashback", "reward", "gift",
    "loan", "job", "offer", "verify", "support", "helpdesk", "bank", "upi", "pay", "payment",
    "send money", "scan and pay", "लॉटरी", "इनाम", "केवाईसी", "केवाईसी", "तुरंत", "रिफंड",
    "लोन", "नौकरी", "भुगतान", "पैसे भेजें", "बक्षीस", "लवकर", "पैसे पाठवा",
)

# --- UPI constants ---------------------------------------------------------

UPI_HANDLE_SUFFIXES = frozenset(
    {
        "upi", "ybl", "okaxis", "okhdfcbank", "okicici", "oksbi", "paytm", "apl", "axl", "ibl",
        "jupiteraxis", "fam", "indus", "kotak", "barodafcu", "yesbank", "yesg", "yapl", "icici",
        "hdfcbank", "sbi", "axisbank", "pnb", "idfcbank", "rbl", "fbl", "unionbank", "cboi",
        "cnrb", "ucob", "utbi", "abfsp", "airtel", "freecharge", "mobikwik", "slc", "timecos",
        "waaxis", "waicici", "wasbi", "wahdfcbank", "superyes", "tapicici", "pingpay", "zebpay",
        "naviaxis", "slice", "fifederal", "goaxismall", "goicici", "gopay", "aroot",
    }
)

#: UPI handle suffix -> brand token it is commonly associated with (for lookalike checks).
UPI_BRAND_HANDLES: dict[str, frozenset[str]] = {
    "paytm": frozenset({"paytm"}),
    "ybl": frozenset({"phonepe", "phone pe"}),
    "ibl": frozenset({"phonepe", "phone pe"}),
    "okaxis": frozenset({"google", "gpay"}),
    "okhdfcbank": frozenset({"google", "gpay"}),
    "okicici": frozenset({"google", "gpay"}),
    "oksbi": frozenset({"google", "gpay"}),
    "pay.google.com": frozenset({"google", "gpay"}),
}

UPI_BRAND_TOKENS = (
    "paytm", "phonepe", "phone pe", "gpay", "google pay", "bhim", "sbi", "hdfc", "icici",
    "axis", "amazon", "flipkart", "airtel", "jio", "vi", "voda", "bank", "yono", "upi",
    "refund", "kyc", "lottery", "prize", "reward", "cashback", "support", "helpdesk",
    "customer care", "official", "verify", "urgent",
)

# --- File constants --------------------------------------------------------

EXECUTABLE_EXTENSIONS = frozenset(
    {
        "exe", "dll", "scr", "com", "cpl", "msi", "msp", "mst", "bat", "cmd", "ps1", "psm1",
        "vbs", "vbe", "js", "jse", "wsf", "wsh", "wsc", "hta", "jar", "apk", "msix", "appx",
        "reg", "inf", "lnk", "scf", "pif", "gadget", "application", "dmg", "pkg", "deb", "rpm",
        "elf", "bin", "run", "sh", "bash", "zsh", "py", "pl", "rb", "php", "asp", "aspx",
        "jsp", "cgi",
    }
)

SCRIPT_EXTENSIONS = frozenset(
    {
        "js", "jse", "vbs", "vbe", "wsf", "wsh", "ps1", "psm1", "bat", "cmd", "sh", "bash",
        "py", "pl", "rb", "php", "hta", "scr", "jar", "py", "pyw",
    }
)

MACRO_ENABLED_EXTENSIONS = frozenset(
    {"docm", "xlsm", "pptm", "dotm", "xlam", "ppam", "xltm", "potm", "xlsb", "doc", "xls", "ppt", "dot", "xlt", "pot"}
)

OFFICE_EXTENSIONS = frozenset(
    {"doc", "docx", "docm", "dot", "dotx", "dotm", "xls", "xlsx", "xlsm", "xlsb", "xlt", "xltx", "xltm", "ppt", "pptx", "pptm", "pot", "potx", "potm", "pps", "ppsx", "ppsm", "rtf", "odt", "ods", "odp", "one"}
)

ARCHIVE_EXTENSIONS = frozenset({"zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "cab", "iso", "jar", "apk", "docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "odt", "ods", "odp"})

IMAGE_EXTENSIONS = frozenset({"png", "jpg", "jpeg", "gif", "webp", "bmp", "tif", "tiff", "ico", "svg", "heic"})

#: Common document/archive extensions that an attacker mislabels.
DOCUMENT_LIKE_EXTENSIONS = frozenset(
    {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "jpg", "jpeg", "png", "gif", "webp", "csv", "zip", "html", "htm", "odt", "ods", "odp"}
)

#: EICAR antivirus test pattern (harmless inert string; industry-standard test file).
EICAR_SIGNATURE = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)

#: Archive inspection caps (never extract to disk, never decompress unbounded).
MAX_ARCHIVE_ENTRIES_INSPECTED = 100
MAX_ARCHIVE_ENTRY_READ_BYTES = 4096
MAX_ARCHIVE_TOTAL_READ_BYTES = 5 * 1024 * 1024
MAX_ARCHIVE_BOMB_ENTRIES = 2000
MAX_ARCHIVE_BOMB_ENTRIES_HIGH = 10000
MAX_ARCHIVE_BOMB_UNCOMPRESSED = 250 * 1024 * 1024
MAX_ARCHIVE_BOMB_UNCOMPRESSED_HIGH = 1024 * 1024 * 1024
MAX_ARCHIVE_BOMB_RATIO = 100
MAX_ARCHIVE_BOMB_RATIO_HIGH = 1000
MAX_FILE_ANALYSIS_BYTES = 25 * 1024 * 1024

#: Text/binary sniffing helpers.
BIDI_CONTROL_CODEPOINTS = frozenset({0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069, 0x200F, 0x200E})
ZERO_WIDTH_CODEPOINTS = frozenset({0x200B, 0x200C, 0x200D, 0xFEFF, 0x2060, 0x00AD})
