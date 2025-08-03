// Listens for messages from the background script.
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === 'extractFeatures') {
    try {
      // The URLFeatureExtractor class is available from the injected feature_extractor.js
      const extractor = new URLFeatureExtractor(window.location.href, document);
      const features = extractor.extractAllFeatures();
      sendResponse(features);
    } catch (error) {
      console.error('Content Script: Error extracting features:', error);
      sendResponse(null);
    }
    return true; // Required for asynchronous sendResponse
  }

  if (request.action === 'showWarning') {
    displayWarningPopup();
  }
});

// Function to inject and display the phishing warning overlay.
function displayWarningPopup() {
  // Prevent duplicate warnings
  if (document.getElementById('phishing-alert-overlay-ext')) {
    return;
  }

  const overlay = document.createElement('div');
  overlay.id = 'phishing-alert-overlay-ext';
  overlay.style.cssText = `
    position: fixed;
    top: 0;
    left: 0;
    width: 100vw;
    height: 100vh;
    background-color: rgba(0, 0, 0, 0.8);
    z-index: 2147483647;
    display: flex;
    justify-content: center;
    align-items: center;
    backdrop-filter: blur(8px);
    -webkit-backdrop-filter: blur(8px);
  `;

  const warningBox = document.createElement('div');
  warningBox.style.cssText = `
    background: linear-gradient(145deg, #3a3a3a, #1e1e1e);
    color: white;
    padding: 30px 40px;
    border-radius: 16px;
    width: 90%;
    max-width: 550px;
    text-align: center;
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Arial, sans-serif;
    border: 1px solid #ff4d4d;
    box-shadow: 0 10px 30px rgba(0,0,0,0.5);
  `;

  const siteUrl = window.location.hostname;

  warningBox.innerHTML = `
    <h1 style="color: #ff4d4d; font-size: 28px; margin: 0 0 15px 0;">⚠️ Deceptive Site Ahead</h1>
    <p style="font-size: 16px; margin: 0 0 10px 0; line-height: 1.6;">Our systems indicate that <strong>${siteUrl}</strong> may be a phishing site designed to trick you into disclosing personal or financial information.</p>
    <p style="font-size: 14px; color: #ccc; margin-bottom: 30px;">Entering any sensitive information on this page may result in identity theft or fraud.</p>
    <div style="display: flex; justify-content: center; gap: 15px;">
      <button id="phishing-alert-back-btn" style="background-color: #4a90e2; color: white; border: none; padding: 12px 25px; border-radius: 8px; cursor: pointer; font-size: 16px; font-weight: 600;">Go Back to Safety</button>
      <button id="phishing-alert-proceed-btn" style="background-color: transparent; color: #ff4d4d; border: 1px solid #ff4d4d; padding: 12px 25px; border-radius: 8px; cursor: pointer; font-size: 16px;">Visit this Unsafe Site</button>
    </div>
  `;

  overlay.appendChild(warningBox);
  document.body.appendChild(overlay);

  // Add event listeners for the buttons
  document.getElementById('phishing-alert-back-btn').addEventListener('click', () => {
    history.back();
  });

  document.getElementById('phishing-alert-proceed-btn').addEventListener('click', () => {
    overlay.remove();
  });
}