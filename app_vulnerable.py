from flask import Flask, request, jsonify
import time

app = Flask(__name__)

# حسابات تجريبية
USERS = {
    "admin": "admin123",
    "majed": "majed2026"
}

@app.route("/")
def home():
    return "Local Vulnerable App Running. Try POST /login"

@app.route("/login", methods=["POST"])
def login():
    # تأخير بسيط عشان الترافيك يبان واضح في Wireshark
    time.sleep(0.05)

    username = request.form.get("username", "")
    password = request.form.get("password", "")

    if username in USERS and USERS[username] == password:
        return jsonify({"status": "ok", "message": "Login success"}), 200

    return jsonify({"status": "fail", "message": "Invalid credentials"}), 401

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
