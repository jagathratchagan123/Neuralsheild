
import ipaddress
import re
from urllib.parse import urlparse


# =====================================================
# 1. MODULE NAMES
# =====================================================

MODULE_NAMES = {
    "text": "Text Message",
    "whatsapp": "WhatsApp Message",
    "sms": "SMS Message",
    "email": "Email",
    "url": "URL",
    "website": "Website",
    "file": "File",
    "ip": "IP Address",
}


# =====================================================
# 2. COMMON THREAT DETECTION RULES
# =====================================================

COMMON_CHECKS = [

    (
        r"\b(password|passwd|otp|one[- ]time password|verification code|cvv|pin)\b",
        25,
        "The content requests a password, OTP, PIN, CVV or verification code.",
        "credential theft"
    ),

    (
        r"\b(urgent|immediately|act now|last chance|within\s+\d+\s+(minutes?|hours?))\b",
        15,
        "Urgency or pressure language was detected.",
        "social engineering"
    ),

    (
        r"\b(click here|click the link|open this link|verify your account|login now|confirm your account|verify now)\b",
        20,
        "The content asks you to click a link or verify an account.",
        "phishing"
    ),

    (
        r"\b(free money|you won|winner|prize|lottery|cash reward|congratulations)\b",
        20,
        "A possible prize or reward scam was detected.",
        "scam"
    ),

    (
        r"\b(work[- ]from[- ]home|registration fee|offer letter|selected for a job)\b",
        20,
        "A possible fake job offer or registration-fee scam was detected.",
        "job scam"
    ),

    (
        r"\b(malware|virus|trojan|ransomware|keylogger)\b",
        30,
        "Malware-related wording was detected.",
        "malware"
    ),

    (
        r"https?://[^\s]+|www\.[^\s]+",
        15,
        "A web link was found. Check its destination before opening it.",
        "suspicious link"
    ),

    (
        r"\b(bank|upi|payment|transfer money|send money|credit card|debit card)\b",
        18,
        "A financial or payment-related request was detected.",
        "financial scam"
    ),

    (
        r"\b(free gift|claim now|limited offer|exclusive offer)\b",
        12,
        "Promotional bait or pressure wording was detected.",
        "scam"
    ),

    (
        r"\b(disable antivirus|turn off defender|disable firewall)\b",
        25,
        "The content asks you to disable a security protection.",
        "security bypass"
    ),

    (
        r"\b(remote access|anydesk|teamviewer|remote control)\b",
        15,
        "A remote-access request was detected.",
        "remote access risk"
    ),
]


# =====================================================
# 3. ADVANCED PHISHING DETECTION RULES
# =====================================================

PHISHING_CHECKS = [

    (
        r"\b(account verification required|verify your identity|"
        r"account verification|identity verification|"
        r"confirm your identity)\b",
        20,
        "The message requests identity or account verification.",
        "identity phishing"
    ),

    (
        r"\b(account temporarily blocked|account permanently blocked|"
        r"account will be suspended|account will be deactivated|"
        r"account access restricted)\b",
        25,
        "A threat of account suspension or deactivation was detected.",
        "account takeover attempt"
    ),

    (
        r"\b(enter your otp|share your otp|provide your otp|"
        r"send your otp|tell us your otp|enter your password|"
        r"share your password)\b",
        30,
        "The message explicitly asks for sensitive authentication information.",
        "credential theft"
    ),

    (
        r"\b(kyc update required|complete your kyc|"
        r"kyc verification|update your bank kyc|"
        r"kyc will expire|kyc will be blocked)\b",
        25,
        "A possible KYC verification phishing attempt was detected.",
        "KYC phishing"
    ),

    (
        r"\b(refund pending|claim your refund|"
        r"payment failed|payment reversed|"
        r"receive your refund)\b",
        15,
        "A refund or payment-related lure was detected.",
        "payment phishing"
    ),

    (
        r"\b(bank account details|update bank details|"
        r"confirm card details|enter card details|"
        r"verify debit card|verify credit card)\b",
        25,
        "The message requests sensitive banking or card information.",
        "financial credential theft"
    ),

    (
        r"\b(suspended within 24 hours|"
        r"blocked within 24 hours|"
        r"final warning|legal action will be taken)\b",
        15,
        "A threatening warning or deadline was detected.",
        "social engineering"
    ),

    (
        r"\b(impersonating|pretending to be|"
        r"official support team|customer care verification)\b",
        15,
        "Possible impersonation or fake support wording was detected.",
        "brand impersonation"
    ),

    (
        r"\b(download this app|install this apk|"
        r"install the attached application|"
        r"install remote access app)\b",
        25,
        "The message encourages installation of an application from an unverified source.",
        "malicious application risk"
    ),

    (
        r"\b(scan qr code to receive|"
        r"scan qr to get money|"
        r"scan qr for refund)\b",
        25,
        "The message uses a QR-code payment or refund lure.",
        "QR payment scam"
    ),

]


# =====================================================
# 4. WHATSAPP RULES
# =====================================================

WHATSAPP_CHECKS = [

    (
        r"\b(whatsapp support|whatsapp security|"
        r"your whatsapp account will be banned|"
        r"account will be blocked)\b",
        25,
        "Possible WhatsApp support impersonation or account-ban threat detected.",
        "WhatsApp impersonation"
    ),

    (
        r"\b(forward this message|forward to \d+ people|"
        r"send this to \d+ contacts)\b",
        15,
        "The message pressures you to forward it to other people.",
        "WhatsApp chain message"
    ),

    (
        r"\b(scan this qr|scan the qr|link a device|"
        r"linked devices|share screen)\b",
        20,
        "The message requests QR scanning, device linking or screen sharing.",
        "account takeover"
    ),

    (
        r"\b(blue tick|verified badge|get verified)\b",
        12,
        "Potentially misleading WhatsApp verification wording detected.",
        "verification scam"
    ),

    (
        r"\b(whatsapp.*(otp|verification code)|"
        r"otp.*whatsapp)\b",
        25,
        "The message requests a WhatsApp verification code.",
        "WhatsApp account theft"
    ),

]


# =====================================================
# 5. SMS RULES
# =====================================================

SMS_CHECKS = [

    (
        r"\b(sim (card )?(blocked|suspended)|"
        r"mobile number will be blocked|"
        r"sim will be deactivated)\b",
        25,
        "The SMS threatens to block or deactivate your SIM or mobile number.",
        "SIM service scam"
    ),

    (
        r"\b(kyc pending|update kyc|kyc expired|"
        r"bank kyc|complete kyc)\b",
        25,
        "The SMS asks for a KYC update.",
        "KYC phishing"
    ),

    (
        r"\b(parcel|delivery|courier|customs fee|redelivery fee)\b",
        15,
        "A delivery or parcel-fee lure was detected.",
        "delivery scam"
    ),

    (
        r"\b(challan|traffic fine|e-challan|toll payment)\b",
        15,
        "A traffic-fine or toll-payment lure was detected.",
        "payment phishing"
    ),

    (
        r"\b(sender id|sms alert|bank alert|dear customer)\b",
        5,
        "Automated-SMS wording detected. Verify the sender independently.",
        "SMS sender verification"
    ),

    (
        r"\b(account blocked|account suspended|"
        r"account will be closed)\b",
        20,
        "The SMS threatens account suspension or closure.",
        "SMS phishing"
    ),

]


# =====================================================
# 6. EMAIL RULES
# =====================================================

EMAIL_CHECKS = [

    (
        r"\b(dear valued customer|dear user|mailbox full|"
        r"account suspended|email account disabled)\b",
        15,
        "The email uses generic account-warning wording.",
        "email phishing"
    ),

    (
        r"\b(unsubscribe immediately|attachment enclosed|"
        r"enable macros|open the attachment)\b",
        15,
        "The email asks you to open an attachment or enable active content.",
        "malicious email attachment"
    ),

    (
        r"\b(invoice attached|payment overdue|wire transfer|"
        r"change of bank details)\b",
        20,
        "A payment or invoice request that should be verified was detected.",
        "business email compromise"
    ),

    (
        r"\b(reset your password|mailbox verification|"
        r"suspicious login|unusual sign.in)\b",
        20,
        "A suspicious account-verification or login warning was detected.",
        "email account phishing"
    ),

    (
        r"\b(ceo|director|manager).{0,60}"
        r"\b(gift card|urgent transfer|wire money|bank transfer)\b",
        25,
        "A possible executive impersonation or payment request was detected.",
        "business email compromise"
    ),

]


# =====================================================
# 7. WEBSITE RULES
# =====================================================

WEBSITE_CHECKS = [

    (
        r"\b(download now|install update|allow notifications|"
        r"your device is infected|security warning)\b",
        15,
        "Potentially deceptive download, notification or infection warning detected.",
        "deceptive website"
    ),

    (
        r"\b(sign in|log in|password|payment|card number)\b",
        8,
        "The website requests account or payment information.",
        "sensitive-data collection"
    ),

    (
        r"\b(your phone has a virus|virus detected|"
        r"clean your device now|system infected)\b",
        20,
        "A possible fake virus warning was detected.",
        "fake security alert"
    ),

]


# =====================================================
# 8. SUSPICIOUS URL CONFIGURATION
# =====================================================

SHORTENED_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "rebrand.ly",
    "shorturl.at",
    "rb.gy",
    "buff.ly",
    "ow.ly"
}


# Common brands and their known primary domains.
# This is a basic impersonation-pattern check, not a
# complete or live brand-reputation database.

BRAND_DOMAINS = {
    "google": ["google.com"],
    "facebook": ["facebook.com"],
    "instagram": ["instagram.com"],
    "whatsapp": ["whatsapp.com"],
    "microsoft": ["microsoft.com"],
    "apple": ["apple.com"],
    "amazon": ["amazon.com"],
    "paypal": ["paypal.com"],
    "netflix": ["netflix.com"],
    "sbi": ["sbi.co.in"],
    "hdfc": ["hdfcbank.com"],
    "icici": ["icicibank.com"],
    "axis": ["axisbank.com"],
    "phonepe": ["phonepe.com"],
    "paytm": ["paytm.com"],
    "gpay": ["google.com"],
}


# =====================================================
# 9. INDICATOR MANAGEMENT
# =====================================================

def _add_indicator(result, points, reason, category):

    result["score"] = min(
        100,
        result["score"] + points
    )

    if reason not in result["reasons"]:
        result["reasons"].append(reason)

    if category not in result["types"]:
        result["types"].append(category)

    # Prevent duplicate indicators.
    already_added = any(
        item["description"] == reason
        for item in result["indicators"]
    )

    if not already_added:
        result["indicators"].append({
            "category": category,
            "points": points,
            "description": reason
        })


# =====================================================
# 10. RUN DETECTION RULES
# =====================================================

def _run_checks(content, checks, result):

    for pattern, points, reason, category in checks:

        if re.search(
            pattern,
            content,
            re.IGNORECASE
        ):

            _add_indicator(
                result,
                points,
                reason,
                category
            )


# =====================================================
# 11. URL HOSTNAME ANALYSIS
# =====================================================

def _get_parsed_url(value):

    candidate = value.strip()

    if not re.match(
        r"^[a-z][a-z0-9+.-]*://",
        candidate,
        re.IGNORECASE
    ):
        candidate = "https://" + candidate

    return urlparse(candidate)


def _check_hostname(host, result):

    if not host:
        return

    host = host.lower().rstrip(".")

    if host in SHORTENED_DOMAINS:

        _add_indicator(
            result,
            20,
            "The URL uses a known link-shortening service. Its final destination is hidden.",
            "shortened URL"
        )

    if host.startswith("xn--") or ".xn--" in host:

        _add_indicator(
            result,
            20,
            "The hostname contains an encoded internationalized domain name. Check for lookalike characters.",
            "suspicious URL structure"
        )

    try:

        ipaddress.ip_address(host)

        _add_indicator(
            result,
            20,
            "The URL uses an IP address instead of a recognizable domain name.",
            "suspicious URL structure"
        )

    except ValueError:
        pass

    if len(host) > 45 or host.count("-") >= 4:

        _add_indicator(
            result,
            10,
            "The hostname has an unusual length or many hyphens.",
            "suspicious URL structure"
        )

    # Check for possible brand impersonation.

    for brand, trusted_domains in BRAND_DOMAINS.items():

        if brand not in host:
            continue

        trusted = any(
            host == domain or host.endswith("." + domain)
            for domain in trusted_domains
        )

        if not trusted:

            _add_indicator(
                result,
                25,
                f"The domain contains the name of {brand}, but does not match its listed primary domain.",
                "possible brand impersonation"
            )

            break


# =====================================================
# 12. FULL URL ANALYSIS
# =====================================================

def _check_url(content, result):

    try:

        parsed = _get_parsed_url(content)

        host = parsed.hostname

        if not parsed.scheme or not host:

            raise ValueError("Invalid URL")

        if parsed.username or parsed.password or "@" in parsed.netloc:

            _add_indicator(
                result,
                25,
                "The URL contains user-information syntax that may disguise its destination.",
                "suspicious URL structure"
            )

        _check_hostname(host, result)

        if parsed.scheme.lower() not in {"http", "https"}:

            _add_indicator(
                result,
                25,
                "The URL uses an unusual protocol.",
                "suspicious URL protocol"
            )

        if parsed.scheme.lower() == "http":

            _add_indicator(
                result,
                8,
                "The URL uses HTTP instead of HTTPS. Its connection is not protected by HTTPS.",
                "insecure connection"
            )

    except (ValueError, TypeError):

        _add_indicator(
            result,
            20,
            "The supplied value does not appear to be a valid URL.",
            "invalid URL"
        )


# =====================================================
# 13. FIND LINKS INSIDE MESSAGES
# =====================================================

def _check_embedded_urls(content, result):

    pattern = r"(?:https?://|www\.)[^\s<>\"']+"

    urls = re.findall(
        pattern,
        content,
        re.IGNORECASE
    )

    for raw_url in urls:

        clean_url = raw_url.rstrip(
            ".,!?;:)]}"
        )

        try:

            parsed = _get_parsed_url(clean_url)

            if parsed.hostname:

                _check_hostname(
                    parsed.hostname,
                    result
                )

        except (ValueError, TypeError):
            continue


# =====================================================
# 14. FILE ANALYSIS
# =====================================================

def _check_file(content, result):

    filename = content.strip().lower()

    dangerous = (
        ".exe",
        ".bat",
        ".scr",
        ".vbs",
        ".cmd",
        ".ps1",
        ".js",
        ".jar",
        ".msi",
        ".com",
        ".hta",
        ".pif",
        ".reg"
    )

    if filename.endswith(dangerous):

        _add_indicator(
            result,
            35,
            "The file has an executable or script extension. Do not run it unless you trust its source.",
            "potentially dangerous file"
        )

    elif filename.endswith((".zip", ".rar", ".7z")):

        _add_indicator(
            result,
            12,
            "The file is an archive. Check its contents before extracting or opening files.",
            "archive file"
        )

    elif not re.search(
        r"\.[a-z0-9]{1,8}$",
        filename
    ):

        result["reasons"].append(
            "Only the filename was provided. This checks the extension, not the actual file contents."
        )


# =====================================================
# 15. IP ADDRESS ANALYSIS
# =====================================================

def _check_ip(content, result):

    try:

        address = ipaddress.ip_address(
            content.strip()
        )

        if address.is_private:

            result["reasons"].append(
                "The IP address belongs to a private network range."
            )

        if address.is_loopback:

            result["reasons"].append(
                "The IP address is a loopback address."
            )

        if address.is_multicast or address.is_unspecified:

            _add_indicator(
                result,
                20,
                "The IP address is a special-purpose address and needs context.",
                "special-purpose IP address"
            )

        if not address.is_global and not address.is_private and not address.is_loopback:

            result["reasons"].append(
                "The IP address is not globally routable."
            )

    except ValueError:

        _add_indicator(
            result,
            45,
            "The entered value is not a valid IPv4 or IPv6 address.",
            "invalid IP address"
        )


# =====================================================
# 16. THREAT RECOMMENDATIONS
# =====================================================

def _get_recommendations(risk, types):

    recommendations = []

    if "credential theft" in types:

        recommendations.append(
            "Never share passwords, OTPs, PINs or verification codes."
        )

    if "financial scam" in types or "financial credential theft" in types:

        recommendations.append(
            "Contact your bank through its official app or phone number."
        )

    if "phishing" in types or "email phishing" in types:

        recommendations.append(
            "Do not open suspicious links or enter personal information."
        )

    if (
        "shortened URL" in types
        or "possible brand impersonation" in types
        or "suspicious URL structure" in types
    ):

        recommendations.append(
            "Check the full destination domain before visiting the website."
        )

    if "malicious application risk" in types:

        recommendations.append(
            "Do not install APK files or applications from untrusted sources."
        )

    if "malware" in types or "potentially dangerous file" in types:

        recommendations.append(
            "Do not execute unknown files. Scan files with trusted security software."
        )

    if "remote access risk" in types:

        recommendations.append(
            "Do not grant remote access to unknown callers or senders."
        )

    if risk == "HIGH RISK":

        recommendations.extend([
            "Stop interacting with the suspicious content.",
            "Block or report the sender when appropriate.",
            "If you entered credentials, change them using the official website or app."
        ])

    elif risk == "SUSPICIOUS":

        recommendations.extend([
            "Verify the sender independently.",
            "Avoid sharing sensitive information until the request is confirmed."
        ])

    else:

        recommendations.extend([
            "Continue following safe browsing practices.",
            "Keep your device and security software updated."
        ])

    # Remove duplicate recommendations.

    return list(dict.fromkeys(recommendations))


# =====================================================
# 17. FINALIZE ANALYSIS RESULT
# =====================================================

def _finalize(result, module):

    score = min(
        100,
        result["score"]
    )

    result["score"] = score
    result["risk_score"] = score

    if score >= 70:

        risk = "HIGH RISK"
        alert = "HIGH RISK ALERT"

        description = (
            "Several warning indicators were detected. "
            "Do not interact with this content until its source "
            "has been independently verified."
        )

    elif score >= 30:

        risk = "SUSPICIOUS"
        alert = "SUSPICIOUS CONTENT"

        description = (
            "One or more warning indicators were detected. "
            "Verify the sender and destination before responding "
            "or taking action."
        )

    else:

        risk = "SAFE"
        alert = "CONTENT APPEARS SAFE"

        description = (
            "No major warning indicators from the current rules "
            "were detected. This does not guarantee that the content "
            "is completely safe."
        )

    reasons = result["reasons"] or [
        "No major threat indicators were detected."
    ]

    types = result["types"] or [
        "normal content"
    ]

    module_label = MODULE_NAMES.get(
        module,
        module.title()
    )

    recommendations = _get_recommendations(
        risk,
        types
    )

    if result["indicators"]:

        indicator_text = " ".join(
            item["description"]
            for item in result["indicators"]
        )

        explanation = (
            f"NeuralShield AI analyzed the submitted {module_label}. "
            f"It detected {len(result['indicators'])} warning indicator(s). "
            f"{indicator_text} "
            f"The calculated risk score is {score} out of 100, "
            f"placing the content in the {risk} category. "
            "This is a rule-based security assessment, not a guarantee."
        )

    else:

        explanation = (
            f"NeuralShield AI analyzed the submitted {module_label}. "
            "It did not find the warning patterns covered by its current rules. "
            "The result is SAFE, but this does not prove the content is completely harmless."
        )

    result.update({

        "module": module,

        "risk": risk,
        "status": risk,

        "alert": alert,

        "description": description,
        "message": description,

        "reasons": reasons,

        "types": types,
        "threat_types": types,
        "threat_categories": types,

        "threat_type": ", ".join(types),

        "indicators": result["indicators"],

        "recommendations": recommendations,

        "explanation": explanation,

    })

    return result


# =====================================================
# 18. MAIN ANALYZER FUNCTION
# =====================================================

def analyze_threat(text, module="text"):

    content = str(text or "").strip()

    module = str(
        module or "text"
    ).strip().lower()

    if module not in MODULE_NAMES:

        module = "text"

    result = {

        "module": module,

        "score": 0,

        "reasons": [],

        "types": [],

        "indicators": []

    }

    if not content:

        result.update({

            "score": 0,
            "risk_score": 0,

            "risk": "SAFE",
            "status": "SAFE",

            "reasons": [
                "No content entered for analysis."
            ],

            "types": ["none"],

            "threat_types": [],
            "threat_categories": [],

            "indicators": [],

            "recommendations": [
                "Enter content to begin security analysis."
            ],

            "description": "No content was entered.",

            "explanation": (
                "Please enter some content before starting the analysis."
            ),

            "message": "No content entered.",

            "threat_type": "None",

            "alert": "System ready for analysis"

        })

        return result

    # Common text-based checks.

    if module in {
        "text",
        "whatsapp",
        "sms",
        "email",
        "website"
    }:

        _run_checks(
            content,
            COMMON_CHECKS,
            result
        )

        _run_checks(
            content,
            PHISHING_CHECKS,
            result
        )

        _check_embedded_urls(
            content,
            result
        )

    # Module-specific checks.

    if module == "whatsapp":

        _run_checks(
            content,
            WHATSAPP_CHECKS,
            result
        )

    elif module == "sms":

        _run_checks(
            content,
            SMS_CHECKS,
            result
        )

    elif module == "email":

        _run_checks(
            content,
            EMAIL_CHECKS,
            result
        )

    elif module == "website":

        _run_checks(
            content,
            WEBSITE_CHECKS,
            result
        )

    elif module == "url":

        _check_url(
            content,
            result
        )

        _run_checks(
            content,
            [COMMON_CHECKS[6]],
            result
        )

    elif module == "file":

        _check_file(
            content,
            result
        )

        _run_checks(
            content,
            [COMMON_CHECKS[5]],
            result
        )

    elif module == "ip":

        _check_ip(
            content,
            result
        )

    return _finalize(
        result,
        module
    )

# =====================================================
# 19. NETWORK SECURITY LOG ANALYZER
# =====================================================

from collections import Counter, defaultdict


FAILED_LOGIN_PATTERNS = [
    r"failed password",
    r"authentication failure",
    r"invalid user",
    r"login failed",
    r"failed login",
    r"authentication failed"
]

NETWORK_SOURCE_PATTERNS = [
    r"\bSRC=([0-9a-fA-F:.]+)",
    r"\bsrc=([0-9a-fA-F:.]+)",
    r"\bsource[=: ]+([0-9a-fA-F:.]+)",
    r"\bfrom\s+([0-9a-fA-F:.]+)"
]

NETWORK_PORT_PATTERNS = [
    r"\bDPT=(\d+)",
    r"\bdpt=(\d+)",
    r"\bdst_port[=: ]+(\d+)",
    r"\bdestination_port[=: ]+(\d+)",
    r"\bdport[=: ]+(\d+)"
]

NETWORK_SENSITIVE_PORTS = {
    23: "Telnet",
    139: "NetBIOS",
    445: "SMB",
    1433: "Microsoft SQL Server",
    3306: "MySQL",
    3389: "Remote Desktop",
    4444: "Common remote-control/test port",
    5900: "VNC",
    6379: "Redis",
    27017: "MongoDB"
}


def analyze_network_logs(log_text):
    """
    Analyze uploaded network log text using predefined rules.
    This function does not capture live network traffic.
    """

    if not isinstance(log_text, str) or not log_text.strip():
        raise ValueError("The network log is empty.")

    lines = [
        line.strip()
        for line in log_text.splitlines()
        if line.strip()
    ]

    if len(lines) > 100000:
        raise ValueError("Maximum allowed log lines: 100,000.")

    failed_login_count = 0
    failed_logins_by_ip = Counter()
    source_ip_counts = Counter()
    ports_by_ip = defaultdict(set)
    sensitive_port_counts = Counter()

    alerts = []
    seen_alerts = set()

    def add_alert(severity, title, description, recommendation):

        key = (title, description)

        if key not in seen_alerts:
            seen_alerts.add(key)

            alerts.append({
                "severity": severity,
                "title": title,
                "description": description,
                "recommendation": recommendation
            })

    def extract(patterns, line):

        for pattern in patterns:

            match = re.search(
                pattern,
                line,
                re.IGNORECASE
            )

            if match:
                return match.group(1)

        return None

    for line in lines:

        source = extract(
            NETWORK_SOURCE_PATTERNS,
            line
        )

        source_address = None

        if source:

            try:
                source_address = ipaddress.ip_address(source)
            except ValueError:
                source_address = None

        if source_address:
            source_ip_counts[source] += 1

        failed_login = any(
            re.search(pattern, line, re.IGNORECASE)
            for pattern in FAILED_LOGIN_PATTERNS
        )

        if failed_login:

            failed_login_count += 1

            if source_address:
                failed_logins_by_ip[source] += 1

        port_text = extract(
            NETWORK_PORT_PATTERNS,
            line
        )

        if port_text and source_address:

            port = int(port_text)

            if 1 <= port <= 65535:

                ports_by_ip[source].add(port)

                if port in NETWORK_SENSITIVE_PORTS:
                    sensitive_port_counts[port] += 1

    # Repeated failed login detection.

    for ip, count in failed_logins_by_ip.items():

        if count >= 5:

            add_alert(
                "HIGH",
                "Repeated failed login attempts",
                f"{ip} had {count} failed login attempts.",
                "Investigate the source address and review authentication logs."
            )

        elif count >= 3:

            add_alert(
                "MEDIUM",
                "Multiple failed login attempts",
                f"{ip} had {count} failed login attempts.",
                "Verify whether these login attempts were authorized."
            )

    # Possible port scanning detection.

    for ip, ports in ports_by_ip.items():

        if len(ports) >= 8:

            add_alert(
                "HIGH",
                "Possible port scanning activity",
                f"{ip} contacted {len(ports)} different destination ports.",
                "Investigate the connection source and review firewall logs."
            )

        elif len(ports) >= 5:

            add_alert(
                "MEDIUM",
                "Unusual port activity",
                f"{ip} contacted {len(ports)} different destination ports.",
                "Check whether this connection pattern is expected."
            )

    # Sensitive service port observations.

    for port, count in sensitive_port_counts.items():

        service = NETWORK_SENSITIVE_PORTS[port]

        add_alert(
            "MEDIUM",
            f"Sensitive service port observed: {port}",
            f"{service} port {port} appeared {count} time(s).",
            "Check whether this service should be accessible."
        )

    # Source IP summary.

    source_ips = []

    for ip, count in source_ip_counts.most_common(20):

        address = ipaddress.ip_address(ip)

        source_ips.append({
            "ip": ip,
            "connections": count,
            "address_type": (
                "Private" if address.is_private
                else "Public or other"
            )
        })

    # Risk calculation.

    score = 0

    for alert in alerts:

        if alert["severity"] == "HIGH":
            score += 30

        elif alert["severity"] == "MEDIUM":
            score += 15

    score = min(score, 100)

    if any(
        alert["severity"] == "HIGH"
        for alert in alerts
    ):
        risk = "HIGH RISK"

    elif alerts:
        risk = "SUSPICIOUS"

    else:
        risk = "SAFE"

    if not alerts:

        add_alert(
            "INFO",
            "No matching warning patterns detected",
            "The uploaded logs did not contain the activity patterns checked by this analyzer.",
            "Continue monitoring and review other security logs."
        )

    recommendations = list(dict.fromkeys(
        alert["recommendation"]
        for alert in alerts
    ))

    return {
        "success": True,
        "risk": risk,
        "risk_score": score,
        "total_lines": len(lines),
        "failed_login_attempts": failed_login_count,
        "unique_source_ips": len(source_ip_counts),
        "sensitive_port_events": sum(
            sensitive_port_counts.values()
        ),
        "alerts": alerts,
        "source_ips": source_ips,
        "recommendations": recommendations,
        "message": "Network log analysis completed."
    }

