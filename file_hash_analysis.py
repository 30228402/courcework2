import hashlib
import requests
import os
import re
import time
from dotenv import load_dotenv


# Load VirusTotal API key
load_dotenv()

API_KEY = os.getenv("VIRUSTOTAL_API_KEY")


# Function to calculate SHA256 hash of PDF files
def calculate_hash(filename):

    file = open(filename, "rb")

    file_data = file.read()

    file.close()

    # Calculate SHA256 hash
    sha256_hash = hashlib.sha256(file_data).hexdigest()

    return sha256_hash


# Function to get hashes from the PDF documents
def get_pdf_hashes():

    pdf_hashes = []

    folder = "downloaded_files"

    for filename in os.listdir(folder):

        if filename.lower().endswith(".pdf"):

            file_path = os.path.join(folder, filename)

            file_hash = calculate_hash(file_path)

            pdf_hashes.append(file_hash)

            print("\nFile:", filename)
            print("SHA256:", file_hash)

    return pdf_hashes


# Function to extract hashes from firewall log
def get_firewall_hashes():

    firewall_hashes = []

    file = open("firewall.log", "r")

    for line in file:

        # Find SHA256 hashes (64 hexadecimal characters)
        hashes = re.findall(r'\b[a-fA-F0-9]{64}\b', line)

        for file_hash in hashes:

            file_hash = file_hash.lower()

            if file_hash not in firewall_hashes:
                firewall_hashes.append(file_hash)

    file.close()

    return firewall_hashes


# Function to check hash using VirusTotal API
def check_hash(file_hash):

    url = "https://www.virustotal.com/api/v3/files/" + file_hash

    headers = {
        "x-apikey": API_KEY
    }

    try:

        response = requests.get(
            url,
            headers=headers,
            timeout=20
        )

        if response.status_code == 404:

            print("Hash not found in VirusTotal.")
            return None

        response.raise_for_status()

        result = response.json()

        # Get malware detection statistics
        stats = result["data"]["attributes"]["last_analysis_stats"]

        malicious = stats["malicious"]
        suspicious = stats["suspicious"]
        harmless = stats["harmless"]

        return malicious, suspicious, harmless

    except requests.exceptions.RequestException as error:

        print("API connection error:", error)
        return None

    except (KeyError, ValueError):

        print("Could not read the API results.")
        return None


# Main program
def main():

    if not API_KEY:

        print("VirusTotal API key not found.")
        print("Please check your .env file.")
        return

    print("\n======================================")
    print("       FILE HASH ANALYSIS")
    print("======================================")

    # Calculate PDF hashes
    print("\nCALCULATING PDF HASHES")
    print("--------------------------------------")

    pdf_hashes = get_pdf_hashes()

    # Extract firewall hashes
    print("\nEXTRACTING FIREWALL HASHES")
    print("--------------------------------------")

    firewall_hashes = get_firewall_hashes()

    print("Number of hashes found in firewall:",
          len(firewall_hashes))

    # Combine all hashes without duplicates
    all_hashes = pdf_hashes + firewall_hashes

    unique_hashes = []

    for file_hash in all_hashes:

        if file_hash not in unique_hashes:
            unique_hashes.append(file_hash)

    # Check hashes using VirusTotal
    print("\nVIRUSTOTAL HASH CHECK")
    print("--------------------------------------")

    for file_hash in unique_hashes:

        print("\nChecking hash:")
        print(file_hash)

        result = check_hash(file_hash)

        if result is None:

            print("Result: No result available")

        else:

            malicious, suspicious, harmless = result

            print("Malicious detections:", malicious)
            print("Suspicious detections:", suspicious)
            print("Harmless detections:", harmless)

            # Classify the file
            if malicious > 0:

                print("RESULT: MALWARE")

            elif suspicious > 0:

                print("RESULT: SUSPICIOUS")

            elif harmless > 0:

                print("RESULT: NO MALWARE DETECTED")

            else:

                print("RESULT: NO DETECTION INFORMATION")

        # Wait between API requests to respect rate limits
        if file_hash != unique_hashes[-1]:

            time.sleep(16)

    print("\n======================================")
    print("       HASH ANALYSIS COMPLETE")
    print("======================================")


# Run the program
if __name__ == "__main__":
    main()