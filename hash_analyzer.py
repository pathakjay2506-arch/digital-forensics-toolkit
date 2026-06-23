import hashlib
import os

def analyze_file_hash(filepath):
    results = {}
    algorithms = {
        "MD5":    hashlib.md5(),
        "SHA1":   hashlib.sha1(),
        "SHA256": hashlib.sha256(),
        "SHA512": hashlib.sha512(),
    }

    try:
        with open(filepath, "rb") as f:
            chunk = f.read(8192)
            while chunk:
                for algo in algorithms.values():
                    algo.update(chunk)
                chunk = f.read(8192)

        results["file_name"] = os.path.basename(filepath)
        results["file_size"] = f"{os.path.getsize(filepath):,} bytes"
        results["hashes"] = {
            name: algo.hexdigest()
            for name, algo in algorithms.items()
        }
        results["status"] = "success"

    except Exception as e:
        results["status"] = "error"
        results["error"] = str(e)

    return results