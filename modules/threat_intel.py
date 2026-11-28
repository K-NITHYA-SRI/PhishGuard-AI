
import os
import base64
import requests

from dotenv import load_dotenv

# Load environment variables from the project root
load_dotenv()

VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")

BASE_URL = "https://www.virustotal.com/api/v3/urls"


def encode_url(url):
    """Encode URL into the identifier required by VirusTotal."""

    encoded = base64.urlsafe_b64encode(
        url.encode("utf-8")
    ).decode("utf-8").rstrip("=")

    return encoded


def check_url_reputation(url):
    """Retrieve an existing URL reputation report."""

    if not VIRUSTOTAL_API_KEY:
        return {
            "status": "unavailable",
            "message": "VirusTotal API key is not configured."
        }

    try:
        url_id = encode_url(url)

        headers = {
            "x-apikey": VIRUSTOTAL_API_KEY
        }

        response = requests.get(
            f"{BASE_URL}/{url_id}",
            headers=headers,
            timeout=15
        )

        if response.status_code == 404:
            return {
                "status": "no_report",
                "message": "No existing report found."
            }

        if response.status_code == 429:
            return {
                "status": "rate_limited",
                "message": "API rate limit reached."
            }

        response.raise_for_status()

        data = response.json()
        attributes = data["data"]["attributes"]

        stats = attributes.get("last_analysis_stats", {})

        return {
            "status": "success",
            "url": url,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "total_engines": sum(stats.values()),
            "reputation": attributes.get("reputation", 0)
        }

    except requests.exceptions.Timeout:
        return {
            "status": "error",
            "message": "Request timed out."
        }

    except requests.exceptions.HTTPError as error:
        return {
            "status": "error",
            "message": f"HTTP error: {error}"
        }

    except requests.exceptions.RequestException as error:
        return {
            "status": "error",
            "message": f"Network error: {error}"
        }

    except (KeyError, ValueError, TypeError) as error:
        return {
            "status": "error",
            "message": f"Response processing error: {error}"
        }


if __name__ == "__main__":

    test_url = "https://www.google.com"

    print("Checking VirusTotal reputation...")

    result = check_url_reputation(test_url)

    print("\nVirusTotal Result:")

    for key, value in result.items():
        print(f"{key}: {value}")
