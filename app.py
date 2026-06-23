from flask import Flask, render_template, request, jsonify
import os, json
from modules.hash_analyzer import analyze_file_hash
from modules.log_analyzer import analyze_log
from modules.metadata_extractor import extract_metadata
from modules.string_extractor import extract_strings

app = Flask(__name__)
UPLOAD_FOLDER = "uploads"
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16MB max

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/analyze/hash", methods=["POST"])
def hash_route():
    file = request.files.get("file")
    if not file:
        return jsonify({"status": "error", "error": "No file uploaded"})
    path = os.path.join(UPLOAD_FOLDER, file.filename)
    file.save(path)
    result = analyze_file_hash(path)
    os.remove(path)
    return jsonify(result)

@app.route("/analyze/log", methods=["POST"])
def log_route():
    file = request.files.get("file")
    if not file:
        return jsonify({"status": "error", "error": "No file uploaded"})
    content = file.read().decode("utf-8", errors="ignore")
    return jsonify(analyze_log(content))

@app.route("/analyze/metadata", methods=["POST"])
def metadata_route():
    file = request.files.get("file")
    if not file:
        return jsonify({"status": "error", "error": "No file uploaded"})
    path = os.path.join(UPLOAD_FOLDER, file.filename)
    file.save(path)
    result = extract_metadata(path)
    os.remove(path)
    return jsonify(result)

@app.route("/analyze/strings", methods=["POST"])
def strings_route():
    file = request.files.get("file")
    if not file:
        return jsonify({"status": "error", "error": "No file uploaded"})
    path = os.path.join(UPLOAD_FOLDER, file.filename)
    file.save(path)
    result = extract_strings(path)
    os.remove(path)
    return jsonify(result)

if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5001)