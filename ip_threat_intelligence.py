import requests
import os
import ipaddress
from dotenv import load_dotenv


# Load API key from the .env file
load_dotenv()

API_KEY = os.getenv("ABUSEIPDB_API_KEY")


# Function to get suspicious IP addresses
# from Module 2
def get_suspicious_ips():

    apache_failed = failed_login.check_apache_log()
    firewall_failed = failed_login.check_firewall_log()

    apache_suspicious = failed_login.find_suspicious_ips(
        apache_failed
    )

    firewall_suspicious = failed_login.find_suspicious_ips(
        firewall_failed
    )

    # Combine IP addresses without duplicates
    suspicious_ips = list(apache_suspicious.keys())

    for ip in firewall_suspicious:

        if ip not in suspicious_ips:
            suspicious_ips.append(ip)

    return suspicious_ips


# Function to check an IP address
# using AbuseIPDB
def check_ip_reputation(ip):

    url = "https://api.abuseipdb.com/api/v2/check"

    headers = {
        "Key": API_KEY,
        "Accept": "application/json"
    }

    parameters = {
        "ipAddress": ip,
        "maxAgeInDays": 90
    }

    try:

        response = requests.get(
            url,
            headers=headers,
            params=parameters,
            timeout=15
        )

        response.raise_for_status()

        result = response.json()

        # Get reputation information
        data = result["data"]

        score = data["abuseConfidenceScore"]

        return score

    except requests.exceptions.RequestException as error:

        print("API connection error:", error)
        return None

    except (KeyError, ValueError):

        print("Could not read the API response.")
        return None


# Main program
def main():

    if not API_KEY:

        print("API key not found.")
        print("Please check your .env file.")
        return

    # Get suspicious IP addresses from Module 2
    suspicious_ips = get_suspicious_ips()

    print("\n======================================")
    print("       IP THREAT INTELLIGENCE")
    print("======================================")

    if len(suspicious_ips) == 0:

        print("No suspicious IP addresses to check.")
        return

    print("\nChecking IP addresses using AbuseIPDB...")
    
    malicious_ips = []
    checked = 0

    # Check each suspicious IP address
    for ip in suspicious_ips:

        # Check if IP address is valid
        try:
            address = ipaddress.ip_address(ip)

        except ValueError:
            print("Invalid IP address:", ip)
            continue

        # Private IP addresses cannot be checked
        # using public IP reputation services
        if not address.is_global:
            print(ip, "- Private or non-public IP. Skipped.")
            continue

        # Limit the number of checks in one run
        if checked >= 10:
            print("Check limit reached for this run.")
            break

        score = check_ip_reputation(ip)

        if score is None:
            continue

        checked = checked + 1

        print("\nIP Address:", ip)
        print("Abuse Confidence Score:", score, "/ 100")

        # Classify IP addresses
        if score >= 50:

            print("Result: MALICIOUS")
            malicious_ips.append(ip)

        else:

            print("Result: NON-MALICIOUS")

    # Display malicious IP addresses
    print("\n======================================")
    print("       CONFIRMED MALICIOUS IPs")
    print("======================================")

    if len(malicious_ips) > 0:

        for ip in malicious_ips:
            print(ip)

    else:

        print("No malicious IP addresses found.")

    print("\nThreat intelligence check completed.")


# Run the module
if __name__ == "__main__":
    import failed_login
    main()