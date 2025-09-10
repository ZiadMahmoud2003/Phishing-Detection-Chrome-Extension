import torch
import torch.nn as nn
import pandas as pd
import numpy as np
import re
import math
from urllib.parse import urlparse, unquote # Added unquote
from collections import Counter
import joblib
from flask import Flask, request, jsonify
from flask_cors import CORS # For handling Cross-Origin Resource Sharing

# --- Configuration & Constants ---
# Ensure these model files are in the same directory as app.py,
# or provide the full path to them.
SCALER_PATH = "phishing-backend-service/scaler.pkl"
MODEL_PATH = "phishing-backend-service/phishing_cnn_model.pth"

# --- MITRE ATT&CK config (same as your original script) ---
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

# --- Feature extraction function (same as your original script) ---
def extract_features(url):
    features = {}
    # Decode URL to handle encoded characters before feature extraction
    decoded_url = unquote(url)

    features['length'] = len(decoded_url)
    features['num_dots'] = decoded_url.count('.')
    features['num_hyphens'] = decoded_url.count('-')
    features['num_underscore'] = decoded_url.count('_')
    features['num_slash'] = decoded_url.count('/')
    features['num_question'] = decoded_url.count('?')
    features['num_equal'] = decoded_url.count('=')
    features['num_at'] = decoded_url.count('@')
    features['num_ampersand'] = decoded_url.count('&')
    features['has_https'] = int(decoded_url.startswith('https://'))
    features['has_http'] = int(decoded_url.startswith('http://'))
    features['has_ftp'] = int(decoded_url.startswith('ftp://'))
    try:
        parsed_url = urlparse(decoded_url)
        domain = parsed_url.netloc
        features['domain_len'] = len(domain)
        features['subdomains'] = domain.count('.')
        # Basic IP address check (can be improved for IPv6 etc.)
        features['is_ip'] = int(bool(re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(:\d+)?$", domain)))
    except Exception: # Catch any parsing errors
        features['domain_len'] = 0
        features['subdomains'] = 0
        features['is_ip'] = 0
    
    # Phishy keywords check
    features['phishy_keywords'] = int(bool(re.search(
        r'login|signin|verify|account|update|secure|banking|paypal|confirm|password|credential|support|activity|webscr|cmd=_login',
        decoded_url, re.I))) # Added more keywords

    # Entropy calculation
    if not decoded_url: # Handle empty URL case for entropy
        features['entropy'] = 0.0
    else:
        counter = Counter(decoded_url)
        entropy = 0.0
        for count in counter.values():
            p = count / len(decoded_url)
            entropy -= p * math.log2(p) if p > 0 else 0 # Avoid math.log2(0)
        features['entropy'] = entropy
    
    return pd.DataFrame([features])

# --- Model definition (same as your original script) ---
class PhishingDetector(nn.Module):
    def __init__(self, input_size):
        super(PhishingDetector, self).__init__()
        # Convolutional Block
        self.conv_block = nn.Sequential(
            nn.Conv1d(in_channels=1, out_channels=32, kernel_size=3, padding=1),
            nn.BatchNorm1d(32),
            nn.ReLU(),
            nn.MaxPool1d(kernel_size=2),
            nn.Conv1d(in_channels=32, out_channels=64, kernel_size=3, padding=1),
            nn.BatchNorm1d(64),
            nn.ReLU(),
            nn.MaxPool1d(kernel_size=2)
        )
        # Classifier Block (Fully Connected Layers)
        # The input size to the linear layer depends on the output of the conv_block
        # If input_size is the number of features (e.g., 19), after two MaxPool1d(2),
        # the sequence length becomes input_size / 4.
        # We need to ensure input_size is divisible by 4 or adjust padding/pooling.
        # For now, assuming input_size is appropriate.
        # If input_size is, for example, 20, then 20//4 = 5. So, 64 * 5.
        # Let's make this more robust by calculating it based on a dummy pass if needed,
        # or ensure input_size is always a multiple of 4.
        # For now, we'll stick to input_size // 4 as in the original.
        # It's crucial that 'input_size' matches the number of features from extract_features.
        self.flattened_size = 64 * (input_size // 4) # This must be correct
        self.classifier = nn.Sequential(
            nn.Linear(self.flattened_size, 128),
            nn.ReLU(),
            nn.Dropout(0.5),
            nn.Linear(128, 1),
            nn.Sigmoid()
        )

    def forward(self, x):
        # x shape should be (batch_size, num_features)
        x = x.unsqueeze(1)  # Reshape to (batch_size, 1, num_features) for Conv1d
        x = self.conv_block(x)
        x = torch.flatten(x, 1) # Flatten all dimensions except batch
        if x.shape[1] != self.flattened_size:
            # This is a critical check. If this happens, the model architecture (especially flattened_size)
            # or the input_size is incorrect.
            raise ValueError(f"Flattened size mismatch. Expected {self.flattened_size}, got {x.shape[1]}. Check input_size and CNN architecture.")
        x = self.classifier(x)
        return x

# --- Load scaler and model ---
try:
    scaler = joblib.load(SCALER_PATH)
    # The number of features the scaler was trained on
    # This 'input_size' is critical for the PhishingDetector model's architecture.
    input_size_from_scaler = scaler.n_features_in_
    
    # Initialize and load the model
    model = PhishingDetector(input_size=input_size_from_scaler)
    model.load_state_dict(torch.load(MODEL_PATH, map_location=torch.device('cpu')))
    model.eval() # Set the model to evaluation mode
    print(f"Model and scaler loaded successfully. Expected input features: {input_size_from_scaler}")

except FileNotFoundError as e:
    print(f"Error: Model or scaler file not found. {e}")
    print("Please ensure 'scaler.pkl' and 'phishing_cnn_model.pth' are in the correct directory.")
    # Exit if model files are not found, as the app cannot function.
    exit()
except Exception as e:
    print(f"An error occurred during model loading: {e}")
    exit()


# --- Flask App Initialization ---
app = Flask(__name__)
CORS(app) # Enable CORS for all routes, allowing requests from the browser extension

# --- API Endpoint ---
@app.route('/check-url', methods=['POST'])
def check_url_api():
    """
    API endpoint to check if a URL is phishing.
    Expects a JSON payload with a "url" key.
    e.g., {"url": "http://example.com"}
    """
    if not request.is_json:
        return jsonify({"error": "Request must be JSON"}), 400

    data = request.get_json()
    url_to_check = data.get('url')

    if not url_to_check:
        return jsonify({"error": "Missing 'url' in request payload"}), 400

    try:
        # 1. Extract features
        features_df = extract_features(url_to_check)
        
        # Verify that the number of extracted features matches what the scaler expects
        if features_df.shape[1] != input_size_from_scaler:
            return jsonify({
                "error": f"Feature mismatch. Extracted {features_df.shape[1]} features, but model expects {input_size_from_scaler}."
            }), 500

        # 2. Scale features
        features_scaled = scaler.transform(features_df.values) # .values to get NumPy array

        # 3. Convert to PyTorch tensor
        tensor = torch.tensor(features_scaled, dtype=torch.float32)

        # 4. Make prediction
        with torch.no_grad(): # Ensure gradients are not calculated during inference
            output = model(tensor)
            confidence = output.item() # Get the scalar value from the tensor

        # 5. Prepare response based on confidence
        response_data = {
            "url": url_to_check,
            "raw_confidence": confidence # For debugging or other uses
        }

        if confidence > 0.85: # High confidence phishing
            response_data["result_type"] = "phishing"
            response_data["confidence_display"] = f"{confidence:.2%}"
            response_data["mitre"] = MITRE_CONFIG["T1566"] # Include full MITRE details
        elif confidence > 0.70: # Suspicious
            response_data["result_type"] = "suspicious"
            response_data["confidence_display"] = f"{confidence:.2%}"
            # Optionally, you can include partial or different MITRE info for suspicious
            # response_data["mitre"] = { ... }
        else: # Legitimate
            response_data["result_type"] = "legitimate"
            # For legitimate, confidence is 1 - phishing_confidence
            response_data["confidence_display"] = f"{1 - confidence:.2%}"

        return jsonify(response_data), 200

    except ValueError as ve: # Catch specific errors like the flattened_size mismatch
        print(f"ValueError during prediction: {ve}")
        return jsonify({"error": f"Prediction error: {str(ve)}"}), 500
    except Exception as e:
        print(f"An unexpected error occurred: {e}")
        # Log the full traceback for debugging on the server
        import traceback
        traceback.print_exc()
        return jsonify({"error": "An internal server error occurred while processing the URL."}), 500

# --- Main execution ---
if __name__ == '__main__':
    # Host '0.0.0.0' makes the server accessible externally (e.g., from the browser extension)
    # Default port is 5000. Change if needed.
    # Ensure debug=False for production environments.
    app.run(host='0.0.0.0', port=5000, debug=True)
