// Get references to the HTML elements
const checkUrlBtn = document.getElementById('checkUrlBtn');
const clearBtn = document.getElementById('clearBtn');
const currentUrlDiv = document.getElementById('currentUrl');
const resultArea = document.getElementById('resultArea');
const statusDiv = document.getElementById('status');

// Backend API endpoint
const BACKEND_API_URL = 'http://localhost:5000/check-url';

// Function to display messages and results
function displayResult(message, type = 'info') {
    resultArea.innerHTML = ''; // Clear previous results
    let content = '';
    let statusColor = '#6b7280'; // Default gray for status

    if (type === 'phishing' && message && message.mitre) {
        content += `<p class="result-phishing">🚨 Phishing Detected!</p>`;
        content += `<p><strong>Confidence:</strong> ${message.confidence_display || 'N/A'}</p><br>`;
        content += `<p class="mitre-title">MITRE ATT&CK T1566 - Phishing</p>`;
        content += `<p class="mitre-details"><strong>Technique:</strong> ${message.mitre.technique}</p>`;
        content += `<p class="mitre-details"><strong>Tactic:</strong> ${message.mitre.tactic}</p>`;
        content += `<p class="mitre-details"><strong>Description:</strong> ${message.mitre.description}</p><br>`;
        if (message.mitre.actions && Array.isArray(message.mitre.actions)) {
            content += `<p class="mitre-title">🔒 Automatic Mitigations Applied:</p>`;
            message.mitre.actions.forEach(action => {
                content += `<p class="mitre-details">- ${action.type} (Severity: ${action.severity})</p>`;
            });
        }
        if (message.mitre.mitigations && Array.isArray(message.mitre.mitigations)) {
            content += `<br><p class="mitre-title">📌 Recommended Security Controls:</p>`;
            message.mitre.mitigations.forEach(mitigation => {
                content += `<p class="mitre-details">- ${mitigation.id}: ${mitigation.name} - ${mitigation.action}</p>`;
            });
        }
        resultArea.className = 'result-phishing';
        statusDiv.textContent = 'Phishing Detected!';
        statusDiv.style.color = '#b91c1c';
    } else if (type === 'suspicious' && message) {
        content += `<p class="result-suspicious">⚠️ Suspicious URL.</p>`;
        content += `<p><strong>Confidence:</strong> ${message.confidence_display || 'N/A'}</p>`;
         if (message.mitre && message.mitre.description) {
            content += `<p class="mitre-details"><strong>Details:</strong> ${message.mitre.description}</p>`;
        }
        resultArea.className = 'result-suspicious';
        statusDiv.textContent = 'Suspicious URL.';
        statusDiv.style.color = '#d97706';
    } else if (type === 'legitimate' && message) {
        content += `<p class="result-legitimate">✅ Legitimate URL.</p>`;
        content += `<p><strong>Confidence:</strong> ${message.confidence_display || 'N/A'}</p>`;
        resultArea.className = 'result-legitimate';
        statusDiv.textContent = 'URL is Legitimate.';
        statusDiv.style.color = '#15803d';
    } else if (type === 'error') {
        content += `<p style="color: #ef4444;">Error: ${message}</p>`;
        statusDiv.textContent = 'Error occurred.';
        statusDiv.style.color = '#ef4444';
    } else {
        content += `<p>${typeof message === 'string' ? message : JSON.stringify(message)}</p>`;
        statusDiv.textContent = 'Ready.';
        statusDiv.style.color = '#6b7280';
    }
    resultArea.innerHTML = content;
}

// Event listener for the "Check URL" button
if (checkUrlBtn) { // Add a null check for safety
    checkUrlBtn.addEventListener('click', async () => {
        chrome.tabs.query({ active: true, currentWindow: true }, async (tabs) => {
            if (tabs && tabs.length > 0) {
                const currentTab = tabs[0];
                const url = currentTab.url;

                if (!url || url.startsWith('chrome://') || url.startsWith('edge://')) {
                    displayResult('Cannot analyze browser internal pages or empty URLs.', 'error');
                    if(currentUrlDiv) currentUrlDiv.textContent = 'N/A (Internal Page)';
                    return;
                }

                if(currentUrlDiv) currentUrlDiv.textContent = `URL: ${url}`;
                if(statusDiv) statusDiv.textContent = 'Checking...';
                if(resultArea) resultArea.innerHTML = 'Analyzing URL, please wait...';
                checkUrlBtn.disabled = true;
                checkUrlBtn.textContent = 'Analyzing...';

                try {
                    const response = await fetch(BACKEND_API_URL, {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json', },
                        body: JSON.stringify({ url: url }),
                    });

                    const responseText = await response.text();
                    let data;
                    try { data = JSON.parse(responseText); } catch (e) {
                        console.error("Failed to parse JSON response. Raw text:", responseText);
                        throw new Error(`Server returned non-JSON (Status: ${response.status}). Snippet: ${responseText.substring(0,200)}`);
                    }
                    if (!response.ok) { throw new Error(data.error || `Server error: ${response.status}`); }
                    
                    if (data.result_type === 'phishing') displayResult(data, 'phishing');
                    else if (data.result_type === 'suspicious') displayResult(data, 'suspicious');
                    else if (data.result_type === 'legitimate') displayResult(data, 'legitimate');
                    else {
                        console.warn("Unexpected response structure:", data);
                        displayResult("Unexpected response from server.", "error");
                    }
                } catch (error) {
                    console.error('Error calling backend API:', error);
                    displayResult(`API Error: ${error.message}`, 'error');
                } finally {
                    checkUrlBtn.disabled = false;
                    checkUrlBtn.textContent = 'Check Current URL';
                }
            } else {
                displayResult('Could not get current tab info.', 'error');
                if(currentUrlDiv) currentUrlDiv.textContent = 'Error fetching URL';
            }
        });
    });
} else {
    console.error("checkUrlBtn not found. Ensure your HTML has an element with id='checkUrlBtn'.");
}

// Event listener for the "Clear" button
if (clearBtn) { // Add a null check
    clearBtn.addEventListener('click', () => {
        loadCurrentUrl();
        if(resultArea) resultArea.innerHTML = 'Awaiting URL check...';
        if(resultArea) resultArea.className = '';
        if(statusDiv) statusDiv.textContent = 'Ready.';
        if(statusDiv) statusDiv.style.color = '#6b7280';
    });
} else {
    console.error("clearBtn not found. Ensure your HTML has an element with id='clearBtn'.");
}


// Function to load the current URL when the popup opens
function loadCurrentUrl() {
    if (typeof chrome !== 'undefined' && chrome.tabs) {
        chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
            if (tabs && tabs.length > 0 && tabs[0].url) {
                const currentUrl = tabs[0].url;
                if (currentUrlDiv) { // Check if currentUrlDiv exists
                    if (currentUrl.startsWith('chrome://') || currentUrl.startsWith('edge://')) {
                        currentUrlDiv.textContent = 'N/A (Internal Page)';
                    } else {
                        currentUrlDiv.textContent = `URL: ${currentUrl}`;
                    }
                }
            } else {
                if (currentUrlDiv) currentUrlDiv.textContent = 'Could not retrieve current URL.';
            }
        });
    } else {
         if (currentUrlDiv) currentUrlDiv.textContent = 'Browser API not available.';
    }
}

// Initial setup when the popup loads
document.addEventListener('DOMContentLoaded', () => {
    loadCurrentUrl();
    if(statusDiv) statusDiv.textContent = 'Ready.'; // Check if statusDiv exists

    // Defensive check for elements (though they should exist if HTML is correct)
    if (!checkUrlBtn) console.error("Element with ID 'checkUrlBtn' is missing in popup.html.");
    if (!clearBtn) console.error("Element with ID 'clearBtn' is missing in popup.html.");
    if (!currentUrlDiv) console.error("Element with ID 'currentUrl' is missing in popup.html.");
    if (!resultArea) console.error("Element with ID 'resultArea' is missing in popup.html.");
    if (!statusDiv) console.error("Element with ID 'status' is missing in popup.html.");
});
