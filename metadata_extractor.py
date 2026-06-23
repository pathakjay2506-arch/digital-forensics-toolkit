import os
import time
import hashlib
import mimetypes

def extract_metadata(filepath):
    try:
        stat = os.stat(filepath)
        filename = os.path.basename(filepath)
        ext = os.path.splitext(filename)[1].lower()
        mime_type, _ = mimetypes.guess_type(filepath)

        # Detect file type from magic bytes
        with open(filepath, "rb") as f:
            header = f.read(16).hex()

        magic_types = {
            "ffd8ff":       "JPEG Image",
            "89504e47":     "PNG Image",
            "25504446":     "PDF Document",
            "504b0304":     "ZIP Archive",
            "7f454c46":     "ELF Executable (Linux)",
            "4d5a":         "PE Executable (Windows .exe)",
            "52494646":     "RIFF (WAV/AVI)",
            "49443303":     "MP3 Audio",
            "000000":       "MP4/MOV Video",
        }

        detected_type = "Unknown"
        for magic, filetype in magic_types.items():
            if header.startswith(magic):
                detected_type = filetype
                break

        return {
            "filename":      filename,
            "extension":     ext or "None",
            "detected_type": detected_type,
            "mime_type":     mime_type or "Unknown",
            "file_size":     f"{stat.st_size:,} bytes",
            "created":       time.ctime(stat.st_ctime),
            "modified":      time.ctime(stat.st_mtime),
            "accessed":      time.ctime(stat.st_atime),
            "magic_bytes":   header[:16].upper(),
            "permissions":   oct(stat.st_mode)[-3:],
            "status":        "success"
        }

    except Exception as e:
        return {"status": "error", "error": str(e)}