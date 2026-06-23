import re
import os

def extract_strings(filepath, min_length=4):
    try:
        results = {
            "urls":     [],
            "emails":   [],
            "ips":      [],
            "strings":  [],
        }

        with open(filepath, "rb") as f:
            content = f.read()

        # Decode safely
        text = content.decode("utf-8", errors="ignore")

        # Extract URLs
        results["urls"] = re.findall(
            r'https?://[^\s<>"{}|\\^`\[\]]{3,100}', text)[:20]

        # Extract Emails
        results["emails"] = re.findall(
            r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', text)[:20]

        # Extract IPs
        results["ips"] = list(set(re.findall(
            r'\b(?:\d{1,3}\.){3}\d{1,3}\b', text)))[:20]

        # Extract printable strings
        printable = re.findall(
            r'[ -~]{' + str(min_length) + r',}', text)
        results["strings"] = printable[:50]

        results["file_size"] = f"{os.path.getsize(filepath):,} bytes"
        results["total_strings"] = len(printable)
        results["status"] = "success"
        return results

    except Exception as e:
        return {"status": "error", "error": str(e)}