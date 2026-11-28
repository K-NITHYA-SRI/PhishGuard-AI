
import re
from email import policy
from email.parser import Parser
from email.utils import parseaddr


# Common phrases used in suspicious emails
SUSPICIOUS_PHRASES = [
    "urgent action required",
    "verify your account",
    "account will be blocked",
    "account suspended",
    "click here",
    "reset your password",
    "confirm your identity",
    "limited time",
    "immediate action",
    "unusual activity",
    "payment failed",
    "update your details"
]


def extract_urls(text):

    url_pattern = r'https?://[^\s<>"\']+'

    urls = re.findall(url_pattern, text, flags=re.IGNORECASE)

    # Remove punctuation commonly found at the end of URLs
    cleaned_urls = []

    for url in urls:
        url = url.rstrip(".,;:!?)]}")
        cleaned_urls.append(url)

    # Remove duplicates while preserving order
    return list(dict.fromkeys(cleaned_urls))


def extract_email_body(message):

    body_parts = []

    if message.is_multipart():

        for part in message.walk():

            content_type = part.get_content_type()
            disposition = part.get_content_disposition()

            if content_type == "text/plain" and disposition != "attachment":

                try:
                    content = part.get_content()

                    if isinstance(content, str):
                        body_parts.append(content)

                except (LookupError, UnicodeDecodeError):
                    continue

    else:

        try:
            content = message.get_content()

            if isinstance(content, str):
                body_parts.append(content)

        except (LookupError, UnicodeDecodeError):
            pass

    return "\n".join(body_parts)


def analyze_email(raw_email):

    # 1. Parse the email
    parser = Parser(policy=policy.default)
    message = parser.parsestr(raw_email.lstrip())

    # 2. Extract sender information
    sender_name, sender_email = parseaddr(
        message.get("From", "")
    )

    # 3. Extract subject
    subject = str(message.get("Subject", ""))

    # 4. Extract email body
    body = extract_email_body(message)

    # 5. Extract URLs
    urls = extract_urls(body)

    # 6. Detect suspicious phrases
    combined_text = (subject + " " + body).lower()

    suspicious_phrases = []

    for phrase in SUSPICIOUS_PHRASES:

        if phrase in combined_text:
            suspicious_phrases.append(phrase)

    # 7. Generate findings
    findings = []

    if suspicious_phrases:

        findings.append(
            "Suspicious phrases detected: "
            + ", ".join(suspicious_phrases)
        )

    if urls:

        findings.append(
            f"Email contains {len(urls)} URL(s)."
        )

    if not sender_email:

        findings.append(
            "Sender email address is missing."
        )

    if not subject:

        findings.append(
            "Email subject is missing."
        )

    if not findings:

        findings.append(
            "No configured suspicious email indicators detected."
        )

    # 8. Return structured results
    return {
        "sender_name": sender_name,
        "sender_email": sender_email,
        "subject": subject,
        "body": body,
        "urls": urls,
        "suspicious_phrases": suspicious_phrases,
        "findings": findings
    }


# Independent testing
if __name__ == "__main__":

    sample_email = """
From: Security Team <security-alert@example.invalid>
To: user@example.com
Subject: Urgent action required - Your account will be blocked

Dear Customer,

We detected unusual activity on your account.

Please verify your account immediately to avoid account suspension.

Click here:
http://198.51.100.25/verify-account

Thank you,
Security Team
"""

    result = analyze_email(sample_email)

    print("\nPHISHGUARD AI - EMAIL ANALYSIS")
    print("--------------------------------")

    print("Sender Name:", result["sender_name"])
    print("Sender Email:", result["sender_email"])
    print("Subject:", result["subject"])

    print("\nExtracted URLs:")

    for url in result["urls"]:
        print("-", url)

    print("\nSuspicious Phrases:")

    for phrase in result["suspicious_phrases"]:
        print("-", phrase)

    print("\nFindings:")

    for finding in result["findings"]:
        print("-", finding)
