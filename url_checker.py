import re
import tkinter as tk
from tkinter import ttk, messagebox
from urllib.parse import urlparse
import whois
from datetime import datetime

# --- Trusted Domains (Whitelist) ---
TRUSTED_DOMAINS = [
    "youtube.com", "google.com", "github.com",
    "wikipedia.org", "microsoft.com", "apple.com",
    "instagram.com", "facebook.com", "twitter.com"
]

# --- Suspicious Keywords ---
SUSPICIOUS_KEYWORDS = [
    "login", "secure", "account", "verify", "update",
    "bank", "paypal", "amazon", "ebay", "admin", "confirm"
]

# --- Free/Anonymous Subdomains (often abused) ---
FREE_SUBDOMAINS = [
    "ngrok-free.dev", "ngrok.io", "trycloudflare.com",
    "localhost.run", "serveo.net", "pagekite.me", "loca.lt"
]

# --- URL Shorteners (often abused) ---
URL_SHORTENERS = [
    "bit.ly", "tinyurl.com", "goo.gl", "ow.ly",
    "t.co", "is.gd", "buff.ly", "cutt.ly"
]

# --- Helper Functions ---
def is_trusted_domain(domain):
    for trusted in TRUSTED_DOMAINS:
        if domain.endswith(trusted):
            return True
    return False

def is_ip_address(domain):
    ip_pattern = r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"
    return re.match(ip_pattern, domain)

def contains_suspicious_keywords(domain):
    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in domain.lower():
            return True, keyword
    return False, None

def is_free_subdomain(domain):
    for sub in FREE_SUBDOMAINS:
        if sub in domain:
            return True, sub
    return False, None

def is_url_shortener(domain):
    for shortener in URL_SHORTENERS:
        if shortener in domain:
            return True, shortener
    return False, None

def check_domain_age(domain):
    try:
        domain_info = whois.whois(domain)
        if isinstance(domain_info.creation_date, list):
            creation_date = domain_info.creation_date[0]
        else:
            creation_date = domain_info.creation_date
        age = (datetime.now() - creation_date).days
        if age < 30:
            return True, f"Domain is only {age} days old (new domains are often used for phishing)."
        return False, f"Domain is {age} days old."
    except Exception as e:
        return False, f"Domain age check failed: {e}"

# --- Main Detection Function ---
def is_phishing_url(url):
    try:
        parsed_url = urlparse(url)
        domain = parsed_url.netloc

        # 1. Whitelist check
        if is_trusted_domain(domain):
            return False, f"Domain '{domain}' is trusted (whitelisted)."

        # 2. Check for IP address
        if is_ip_address(domain):
            return True, f"Domain '{domain}' is an IP address (common in phishing)."

        # 3. Check for URL shortener
        is_short, shortener = is_url_shortener(domain)
        if is_short:
            return True, f"Domain '{domain}' uses a URL shortener ({shortener}), often abused for phishing."

        # 4. Check for free/anonymous subdomain
        is_free, sub = is_free_subdomain(domain)
        if is_free:
            return True, f"Domain '{domain}' uses a free/anonymous subdomain ({sub}), often abused for phishing."

        # 5. Check for suspicious keywords
        has_keyword, keyword = contains_suspicious_keywords(domain)
        if has_keyword:
            return True, f"Domain '{domain}' contains suspicious keyword: '{keyword}'."

        # 6. Check domain age
        is_new, age_reason = check_domain_age(domain)
        if is_new:
            return True, age_reason

        return False, "URL appears safe (basic checks)."

    except Exception as e:
        return True, f"Error analyzing URL: {e}"

# --- GUI Application ---
class URLCheckerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("URL CHECKER")
        self.root.geometry("600x400")
        self.root.resizable(False, False)
        self.root.configure(bg="#1e1e1e")

        # Stylized title
        self.title_label = tk.Label(
            root,
            text="URL CHECKER",
            font=("Arial", 30, "bold"),
            fg="#ff5722",
            bg="#1e1e1e",
            pady=20
        )
        self.title_label.pack()

        # URL input frame
        self.input_frame = tk.Frame(root, bg="#1e1e1e")
        self.input_frame.pack(pady=10)

        self.url_label = tk.Label(
            self.input_frame,
            text="Enter URL:",
            font=("Arial", 12),
            fg="white",
            bg="#1e1e1e"
        )
        self.url_label.pack(side=tk.LEFT, padx=5)

        self.url_entry = ttk.Entry(
            self.input_frame,
            width=50,
            font=("Arial", 12)
        )
        self.url_entry.pack(side=tk.LEFT, padx=5)

        # Check button
        self.check_button = ttk.Button(
            root,
            text="Check URL",
            command=self.check_url
        )
        self.check_button.pack(pady=10)

        # Result display
        self.result_frame = tk.Frame(root, bg="#1e1e1e")
        self.result_frame.pack(pady=20)

        self.result_label = tk.Label(
            self.result_frame,
            text="",
            font=("Arial", 12, "bold"),
            fg="white",
            bg="#1e1e1e",
            pady=10
        )
        self.result_label.pack()

    def check_url(self):
        url = self.url_entry.get().strip()
        if not url:
            messagebox.showerror("Error", "Please enter a URL.")
            return
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        is_phishing, reason = is_phishing_url(url)
        status = "⚠️ PHISHING SUSPECTED" if is_phishing else "✅ SAFE"
        color = "#ff5252" if is_phishing else "#4caf50"
        self.result_label.config(
            text=f"Status: {status}\nReason: {reason}",
            fg=color
        )

# --- Run the App ---
if __name__ == "__main__":
    root = tk.Tk()
    app = URLCheckerApp(root)
    root.mainloop()
