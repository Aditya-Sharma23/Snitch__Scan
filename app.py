#!/usr/bin/env python3
from flask import Flask, request, render_template
import requests
from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse
import validators

app = Flask(__name__)

# -----------------------------------------------
# PAYLOADS FOR XSS
# -----------------------------------------------
XSS_PAYLOADS = [
    "<script>alert('xss')</script>",
    '"><svg/onload=alert(1)>'
]

# -----------------------------------------------
# UTIL: ADD PAYLOAD TO QUERY PARAM
# -----------------------------------------------
def add_param_payload(url, param="x", payload="PAYLOAD"):
    p = urlparse(url)
    qs = dict(parse_qsl(p.query))
    qs[param] = payload
    new_query = urlencode(qs, doseq=True)
    return urlunparse(p._replace(query=new_query))

# -----------------------------------------------
# UTIL: ADD PAYLOAD TO PATH
# -----------------------------------------------
def add_path_payload(url, payload="PAYLOAD"):
    p = urlparse(url)
    new_path = p.path.rstrip("/") + "/" + payload
    return urlunparse(p._replace(path=new_path))

# -----------------------------------------------
# REFLECTED XSS CHECK
# -----------------------------------------------
def check_reflected_xss(target_url, payload):
    results = []

    try:
        # PARAM TEST
        url_param = add_param_payload(target_url, payload=payload)
        r = requests.get(url_param, timeout=7)
        text = r.text or ""

        if payload in text:
            results.append(("query-param", url_param, True, "Payload reflected raw"))
        elif payload.replace("<","&lt;") in text:
            results.append(("query-param", url_param, False, "Payload escaped"))
        else:
            results.append(("query-param", url_param, False, "No reflection found"))

        # PATH TEST
        url_path = add_path_payload(target_url, payload)
        r2 = requests.get(url_path, timeout=7)
        text2 = r2.text or ""

        if payload in text2:
            results.append(("path", url_path, True, "Payload reflected raw"))
        elif payload.replace("<","&lt;") in text2:
            results.append(("path", url_path, False, "Payload escaped"))
        else:
            results.append(("path", url_path, False, "No reflection found"))

    except Exception as e:
        results.append(("error", str(e), False, "Exception during scan"))

    return results

# -----------------------------------------------
# BROKEN ACCESS CONTROL (UNAUTHENTICATED ACCESS)
# -----------------------------------------------
def check_bac(target):
    sensitive_paths = [
        "/admin", "/dashboard", "/manage", "/settings",
        "/users", "/account", "/profile", "/secret"
    ]
    
    results = []

    for path in sensitive_paths:
        url = target.rstrip("/") + path
        try:
            r = requests.get(url, timeout=7, allow_redirects=True)
            text = r.text.lower()

            # If page loads normally without login → suspicious
            if r.status_code == 200 and "login" not in text:
                results.append(("BAC", url, True, "Accessible without authentication"))
            else:
                results.append(("BAC", url, False, f"Status {r.status_code}"))
        except Exception as e:
            results.append(("error", url, False, str(e)))

    return results

# -----------------------------------------------
# RUN ALL SCANS
# -----------------------------------------------
def run_scanner(target):
    final = []

    # XSS
    for payload in XSS_PAYLOADS:
        final.append((payload, check_reflected_xss(target, payload)))

    # BROKEN ACCESS CONTROL
    final.append(("Broken Access Control", check_bac(target)))

    return final

# -----------------------------------------------
# FLASK ROUTES
# -----------------------------------------------
@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        target = request.form.get("target", "").strip()

        if not target:
            return render_template("index.html", error="Please enter a URL.")

        # Auto-add scheme
        if not validators.url(target):
            if validators.url("http://" + target):
                target = "http://" + target
            else:
                return render_template("index.html", error="Invalid URL format.")

        report = run_scanner(target)
        return render_template("index.html", target=target, report=report)

    return render_template("index.html")

if __name__ == "__main__":
    app.run(debug=True)

