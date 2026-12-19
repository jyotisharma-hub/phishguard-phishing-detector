from flask import Flask, render_template, request
from urllib.parse import urlparse
from detector import analyze_url

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024  # Keep submitted input small.

@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    submitted_url = ""
    error = None

    if request.method == "POST":
        submitted_url = request.form.get("url", "").strip()
        if not submitted_url:
            error = "Please enter a website URL."
        else:
            result = analyze_url(submitted_url)
            if result.get("error"):
                error = result["error"]
                result = None

    return render_template(
        "index.html",
        result=result,
        submitted_url=submitted_url,
        error=error
    )

@app.errorhandler(413)
def too_large(_error):
    return render_template(
        "index.html",
        result=None,
        submitted_url="",
        error="The submitted input is too long. Please enter a shorter URL."
    ), 413

if __name__ == "__main__":
    # Local development server only. Do not expose Flask's debug server publicly.
    app.run(host="127.0.0.1", port=5000, debug=True)
