// Background service worker for URL Safety Checker extension

const API_ENDPOINT = 'http://localhost:8000/predict_url';

// Listen for tab updates (navigation)
chrome.webNavigation.onCompleted.addListener((details) => {
  // Ensure it's the main frame and not a subframe navigation
  if (details.frameId === 0) {
    checkUrlSafety(details.tabId, details.url);
  }
});

// Listen for messages from the popup (e.g., recheck button)
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === 'recheck') {
    if (request.tabId && request.url) {
      checkUrlSafety(request.tabId, request.url);
    }
    return true; // Indicates an async response
  }
});


// Main function to orchestrate the URL safety check
async function checkUrlSafety(tabId, url) {
  // Ignore URLs that can't be processed
  if (!url || url.startsWith('chrome://') || url.startsWith('chrome-extension://')) {
    updateBadge(tabId, null);
    return;
  }

  try {
    // 1. Request features from the content script
    const features = await chrome.tabs.sendMessage(tabId, {
      action: 'extractFeatures'
    });

    if (!features) {
      console.error('Failed to get features from content script for:', url);
      updateBadge(tabId, null);
      return;
    }

    // 2. Get prediction from the backend API
    const prediction = await getPrediction(features);

    // 3. Store the result for the popup to use
    await chrome.storage.local.set({
      [tabId]: {
        url: url,
        features: features,
        prediction: prediction,
        timestamp: Date.now()
      }
    });

    // 4. Update the extension badge icon
    updateBadge(tabId, prediction);

    // 5. If the site is predicted as unsafe, send a message to the content script to show a warning
    if (prediction === 1) {
      chrome.tabs.sendMessage(tabId, { action: 'showWarning' });
    }

  } catch (error) {
    // This catch block handles errors like when the content script can't be reached (e.g., on PDF files, XML views, etc.)
    console.error(`Error checking URL for tab ${tabId} (${url}):`, error.message);
    updateBadge(tabId, null); // Set badge to '?' on error
    await chrome.storage.local.set({
      [tabId]: {
        url: url,
        features: null,
        prediction: null, // Indicate error
        timestamp: Date.now()
      }
    });
  }
}

// Function to send features to API and get prediction
async function getPrediction(features) {
  try {
    const response = await fetch(API_ENDPOINT, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(features)
    });

    if (!response.ok) {
      throw new Error(`HTTP error! status: ${response.status}`);
    }

    const result = await response.json();
    return result.prediction; // Expects {prediction: 0 or 1}
  } catch (error) {
    console.error('Error calling prediction API:', error);
    return null; // Return null on API failure
  }
}

// Function to update the extension badge text and color
function updateBadge(tabId, prediction) {
  let badgeText = '?';
  let badgeColor = '#666666'; // Gray for unknown

  if (prediction === 1) {
    badgeText = '!';
    badgeColor = '#ff0000'; // Red for unsafe
  } else if (prediction === 0) {
    badgeText = '✓';
    badgeColor = '#00aa00'; // Green for safe
  }
  
  chrome.action.setBadgeText({ text: badgeText, tabId: tabId });
  chrome.action.setBadgeBackgroundColor({ color: badgeColor, tabId: tabId });
}

// Clean up storage when a tab is closed to prevent memory leaks
chrome.tabs.onRemoved.addListener(async (tabId) => {
  await chrome.storage.local.remove(tabId.toString());
});