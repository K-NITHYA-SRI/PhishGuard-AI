
import ipaddress
from urllib.parse import urlparse, unquote
import tldextract


def analyze_url(url):

    findings = []
    risk_score = 0

    try:
        # 1. Parse the URL
        parsed = urlparse(url.strip())

        if parsed.scheme not in ["http", "https"] or not parsed.hostname:
            return {
                "url": url,
                "valid": False,
                "domain": "",
                "risk_score": 0,
                "risk_level": "Unknown",
                "findings": ["Invalid URL format or unsupported scheme."]
            }

        hostname = parsed.hostname.lower()

        # 2. Check whether the hostname is an IP address
        try:
            ipaddress.ip_address(hostname)
            is_ip = True
        except ValueError:
            is_ip = False

        if is_ip:
            findings.append("URL uses an IP address instead of a domain.")
            risk_score += 25

        # 3. Extract domain information
        extractor = tldextract.TLDExtract(suffix_list_urls=())
        extracted = extractor(hostname)

        registered_domain = extracted.top_domain_under_public_suffix

        # 4. Check for HTTP instead of HTTPS
        if parsed.scheme == "http":
            findings.append("URL does not use HTTPS.")
            risk_score += 10

        # 5. Check for suspicious keywords
        suspicious_keywords = [
            "login",
            "verify",
            "account",
            "secure",
            "update",
            "password",
            "bank",
            "confirm"
        ]

        full_url = unquote(url.lower())

        for keyword in suspicious_keywords:
            if keyword in full_url:
                findings.append(
                    f"Suspicious keyword detected: {keyword}"
                )
                risk_score += 5

        # 6. Check URL length
        if len(url) > 100:
            findings.append("Unusually long URL.")
            risk_score += 10

        # 7. Check for punycode
        if "xn--" in hostname:
            findings.append("Punycode detected in hostname.")
            risk_score += 20

        # 8. Check for unusual port
        if parsed.port and parsed.port not in [80, 443]:
            findings.append(
                f"Unusual port detected: {parsed.port}"
            )
            risk_score += 10

        # 9. Check for embedded username
        if parsed.username or parsed.password:
            findings.append("URL contains embedded user information.")
            risk_score += 20

        # 10. Check number of subdomains
        if not is_ip:
            subdomain_count = len(extracted.subdomain.split(".")) \
                if extracted.subdomain else 0

            if subdomain_count >= 3:
                findings.append("Multiple subdomains detected.")
                risk_score += 10

        # 11. Final risk score
        risk_score = min(risk_score, 100)

        if risk_score >= 60:
            risk_level = "High"
        elif risk_score >= 30:
            risk_level = "Medium"
        else:
            risk_level = "Low"

        if not findings:
            findings.append("No configured suspicious URL indicators detected.")

        return {
            "url": url,
            "valid": True,
            "domain": registered_domain or hostname,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "findings": findings
        }

    except (ValueError, TypeError) as error:

        return {
            "url": url,
            "valid": False,
            "domain": "",
            "risk_score": 0,
            "risk_level": "Unknown",
            "findings": [f"URL analysis error: {error}"]
        }


# Independent testing
if __name__ == "__main__":

    test_urls = [
        "https://www.google.com",
        "http://198.51.100.25/verify-account",
        "https://example.com/login/verify"
    ]

    for test_url in test_urls:

        print("\nAnalyzing:", test_url)

        result = analyze_url(test_url)

        print("Domain:", result["domain"])
        print("Valid:", result["valid"])
        print("Risk Score:", result["risk_score"])
        print("Risk Level:", result["risk_level"])
        print("Findings:", result["findings"])
