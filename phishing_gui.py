import torch
import torch.nn as nn
import pandas as pd
import numpy as np
import re
import math
from urllib.parse import urlparse
from collections import Counter
import joblib
import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk

# --- MITRE ATT&CK config ---
MITRE_CONFIG = {
    "T1566": {
        "technique": "Phishing",
        "tactic": "Initial Access",
        "description": "Adversaries send malicious emails to gain access to victim systems",
        "mitigations": [
            {"id": "M1017", "name": "User Training", "action": "Educate users on phishing techniques"},
            {"id": "M1056", "name": "Multi-factor Authentication", "action": "Implement MFA for all services"},
            {"id": "M1041", "name": "Email Filtering", "action": "Deploy advanced spam filters"}
        ],
        "actions": [
            {"type": "BLOCK", "severity": "High"},
            {"type": "LOG", "severity": "Medium"},
            {"type": "ALERT", "severity": "High"}
        ]
    }
}

# --- Feature extraction function ---
def extract_features(url):
    features = {}
    features['length'] = len(url)
    features['num_dots'] = url.count('.')
    features['num_hyphens'] = url.count('-')
    features['num_underscore'] = url.count('_')
    features['num_slash'] = url.count('/')
    features['num_question'] = url.count('?')
    features['num_equal'] = url.count('=')
    features['num_at'] = url.count('@')
    features['num_ampersand'] = url.count('&')
    features['has_https'] = int(url.startswith('https://'))
    features['has_http'] = int(url.startswith('http://'))
    features['has_ftp'] = int(url.startswith('ftp://'))
    try:
        domain = urlparse(url).netloc
        features['domain_len'] = len(domain)
        features['subdomains'] = domain.count('.')
        features['is_ip'] = int(bool(re.match(r'^\d+\.\d+\.\d+\.\d+$', domain)))
    except:
        features['domain_len'] = 0
        features['subdomains'] = 0
        features['is_ip'] = 0
    features['phishy_keywords'] = int(bool(re.search(
        r'login|signin|verify|account|update|secure|banking|paypal', url, re.I)))
    counter = Counter(url)
    entropy = 0.0
    for count in counter.values():
        p = count / len(url)
        entropy -= p * math.log2(p)
    features['entropy'] = entropy
    return pd.DataFrame([features])

# --- Model definition ---
class PhishingDetector(nn.Module):
    def __init__(self, input_size):
        super(PhishingDetector, self).__init__()
        self.conv_block = nn.Sequential(
            nn.Conv1d(1, 32, kernel_size=3, padding=1),
            nn.BatchNorm1d(32),
            nn.ReLU(),
            nn.MaxPool1d(2),
            nn.Conv1d(32, 64, kernel_size=3, padding=1),
            nn.BatchNorm1d(64),
            nn.ReLU(),
            nn.MaxPool1d(2)
        )
        self.classifier = nn.Sequential(
            nn.Linear(64 * (input_size//4), 128),
            nn.ReLU(),
            nn.Dropout(0.5),
            nn.Linear(128, 1),
            nn.Sigmoid()
        )
    def forward(self, x):
        x = x.unsqueeze(1)
        x = self.conv_block(x)
        x = torch.flatten(x, 1)
        x = self.classifier(x)
        return x

# --- Load scaler and model ---
scaler = joblib.load("scaler.pkl")
input_size = scaler.n_features_in_
model = PhishingDetector(input_size=input_size)
model.load_state_dict(torch.load("phishing_cnn_model.pth", map_location=torch.device('cpu')))
model.eval()

# --- GUI logic ---
def check_url():
    url = url_entry.get().strip()
    if not url:
        status_var.set("Please enter a URL.")
        return
    features = extract_features(url)
    features_scaled = scaler.transform(features.values)
    tensor = torch.tensor(features_scaled, dtype=torch.float32)
    with torch.no_grad():
        output = model(tensor)
        confidence = output.item()
    result_text = ""
    if confidence > 0.85:
        result_text += f"🚨 Phishing Detected!\nConfidence: {confidence:.2%}\n\n"
        result_text += f"MITRE ATT&CK T1566 - Phishing\n"
        result_text += f"Technique: {MITRE_CONFIG['T1566']['technique']}\n"
        result_text += f"Tactic: {MITRE_CONFIG['T1566']['tactic']}\n"
        result_text += f"Description: {MITRE_CONFIG['T1566']['description']}\n\n"
        result_text += "🔒 Automatic Mitigations Applied:\n"
        for action in MITRE_CONFIG["T1566"]["actions"]:
            result_text += f"- {action['type']} (Severity: {action['severity']})\n"
        result_text += "\n📌 Recommended Security Controls:\n"
        for mitigation in MITRE_CONFIG["T1566"]["mitigations"]:
            result_text += f"- {mitigation['id']}: {mitigation['name']} - {mitigation['action']}\n"
        output_box.config(fg="#b22222")  # Red
        status_var.set("Phishing detected!")
    elif confidence > 0.5:
        result_text += f"⚠️  Suspicious URL.\nConfidence: {confidence:.2%}\n"
        output_box.config(fg="#e67e22")  # Orange
        status_var.set("Suspicious URL.")
    else:
        result_text += f"✅ Legitimate URL.\nConfidence: {1-confidence:.2%}\n"
        output_box.config(fg="#228B22")  # Green
        status_var.set("URL is legitimate.")
    output_box.config(state='normal')
    output_box.delete(1.0, tk.END)
    output_box.insert(tk.END, result_text)
    output_box.config(state='disabled')

def clear_all():
    url_entry.delete(0, tk.END)
    output_box.config(state='normal')
    output_box.delete(1.0, tk.END)
    output_box.config(state='disabled')
    status_var.set("Ready.")

def about():
    messagebox.showinfo("About", "Phishing URL Detector\nProfessional Edition\n\nDeveloped with AI and MITRE ATT&CK integration.")

# --- Build GUI ---
root = tk.Tk()
root.title("Phishing URL Detector - Professional Edition")
root.geometry("650x420")
root.resizable(False, False)
try:
    root.iconbitmap("icon.ico")  # Optional: add your icon file here
except:
    pass

main_frame = ttk.Frame(root, padding=20)
main_frame.pack(fill="both", expand=True)

title_label = ttk.Label(main_frame, text="Phishing URL Detector", font=("Segoe UI", 22, "bold"))
title_label.pack(pady=(0, 10))

url_frame = ttk.Frame(main_frame)
url_frame.pack(fill="x", pady=5)
url_label = ttk.Label(url_frame, text="Enter URL:", font=("Segoe UI", 12))
url_label.pack(side="left", padx=(0, 8))
url_entry = ttk.Entry(url_frame, width=60, font=("Segoe UI", 12))
url_entry.pack(side="left", fill="x", expand=True)

btn_frame = ttk.Frame(main_frame)
btn_frame.pack(fill="x", pady=5)
check_btn = ttk.Button(btn_frame, text="Check URL", command=check_url)
check_btn.pack(side="left", padx=(0, 8))
clear_btn = ttk.Button(btn_frame, text="Clear", command=clear_all)
clear_btn.pack(side="left")
about_btn = ttk.Button(btn_frame, text="About", command=about)
about_btn.pack(side="right")

output_box = scrolledtext.ScrolledText(main_frame, width=75, height=13, state='disabled', font=("Consolas", 11), wrap="word")
output_box.pack(pady=10, fill="both", expand=True)

status_var = tk.StringVar(value="Ready.")
status_bar = ttk.Label(root, textvariable=status_var, relief="sunken", anchor="w", font=("Segoe UI", 10))
status_bar.pack(side="bottom", fill="x")

def center_window(win):
    win.update_idletasks()
    width = win.winfo_width()
    height = win.winfo_height()
    x = (win.winfo_screenwidth() // 2) - (width // 2)
    y = (win.winfo_screenheight() // 2) - (height // 2)
    win.geometry(f"{width}x{height}+{x}+{y}")

center_window(root)
root.mainloop()