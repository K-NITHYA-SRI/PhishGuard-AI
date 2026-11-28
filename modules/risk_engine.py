
def calculate_risk(email_result=None, url_results=None, threat_results=None):
    """
    Calculate a heuristic phishing risk score using collected evidence.

    This is a rule-based score, NOT a machine-learning prediction
    or a probability that an email is malicious.
    """

    email_result = email_result or {}
    url_results = url_results or []
    threat_results = threat_results or []

    score = 0
    evidence = []

    # 1. Analyze suspicious email phrases
    phrases = email_result.get("suspicious_phrases", [])

    if phrases:
        points = min(len(phrases) * 5, 20)
        score += points

        evidence.append({
            "source": "Email Analysis",
            "finding": f"{len(phrases)} suspicious phrase(s) detected",
            "points": points
        })

    # 2. Analyze URL structure
    for result in url_results:

        if not result.get("valid"):
            continue

        url_score = result.get("risk_score", 0)
        points = min(url_score * 0.4, 30)

        if points > 0:
            score += points

            evidence.append({
                "source": "URL Analysis",
                "finding": (
                    f"{result.get('domain', 'Unknown domain')}: "
                    + "; ".join(result.get("findings", []))
                ),
                "points": round(points, 2)
            })

    # 3. Analyze VirusTotal results
    for result in threat_results:

        if result.get("status") != "success":
            continue

        malicious = result.get("malicious", 0)
        suspicious = result.get("suspicious", 0)

        if malicious > 0:
            points = min(malicious * 5, 40)
            score += points

            evidence.append({
                "source": "VirusTotal",
                "finding": (
                    f"{malicious} security engine(s) "
                    "flagged the URL as malicious"
                ),
                "points": points
            })

        elif suspicious > 0:
            points = min(suspicious * 3, 15)
            score += points

            evidence.append({
                "source": "VirusTotal",
                "finding": (
                    f"{suspicious} security engine(s) "
                    "flagged the URL as suspicious"
                ),
                "points": points
            })

    # 4. Calculate final score
    score = round(min(score, 100), 2)

    if score >= 60:
        risk_level = "High"
    elif score >= 30:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    if not evidence:
        evidence.append({
            "source": "Investigation",
            "finding": "No configured warning indicators detected",
            "points": 0
        })

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "evidence": evidence,
        "assessment_type": "Heuristic evidence-based assessment",
        "warning": (
            "A low score does not prove that an email or URL is safe."
        )
    }


# Test the Risk Engine independently
if __name__ == "__main__":

    sample_email = {
        "suspicious_phrases": [
            "verify your account",
            "account suspension"
        ]
    }

    sample_urls = [
        {
            "valid": True,
            "domain": "suspicious-example.com",
            "risk_score": 40,
            "findings": [
                "Suspicious keyword detected",
                "Unusual URL structure"
            ]
        }
    ]

    sample_threats = [
        {
            "status": "success",
            "malicious": 2,
            "suspicious": 1
        }
    ]

    result = calculate_risk(
        sample_email,
        sample_urls,
        sample_threats
    )

    print("\nPHISHGUARD AI - RISK ASSESSMENT")
    print("--------------------------------")

    print("Risk Score:", result["risk_score"])
    print("Risk Level:", result["risk_level"])

    print("\nEvidence:")

    for item in result["evidence"]:
        print(item["source"], "-", item["finding"])
        print("Points:", item["points"])

    print("\nWarning:", result["warning"])
