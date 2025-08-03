// Popup script for URL Safety Checker extension

document.addEventListener('DOMContentLoaded', async () => {
  const elements = {
    loading: document.getElementById('loading'),
    content: document.getElementById('content'),
    error: document.getElementById('error'),
    statusIcon: document.getElementById('statusIcon'),
    statusText: document.getElementById('statusText'),
    urlDisplay: document.getElementById('urlDisplay'),
    featureSummary: document.getElementById('featureSummary'),
    details: document.getElementById('details'),
    featureGrid: document.getElementById('featureGrid'),
    recheckBtn: document.getElementById('recheckBtn'),
    detailsBtn: document.getElementById('detailsBtn'),
    retryBtn: document.getElementById('retryBtn'),
    errorMessage: document.getElementById('errorMessage')
  };

  let currentTabId = null;
  let currentUrl = null;
  let detailsExpanded = false;

  // Event listeners
  elements.recheckBtn.addEventListener('click', recheckCurrentUrl);
  elements.detailsBtn.addEventListener('click', toggleDetails);
  elements.retryBtn.addEventListener('click', recheckCurrentUrl);

  // Main initialization function
  async function initializePopup() {
    try {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!tab || !tab.id) {
        showError('Cannot access the current tab.');
        return;
      }

      currentTabId = tab.id;
      currentUrl = tab.url;

      if (currentUrl.startsWith('chrome://') || currentUrl.startsWith('chrome-extension://')) {
        showError('Cannot analyze internal Chrome pages.');
        return;
      }
      
      // Get the stored result for the current tab. The background script is responsible for creating this.
      const data = await chrome.storage.local.get(currentTabId.toString());
      const result = data[currentTabId.toString()];

      if (result) {
        displayResult(result);
      } else {
        // If no result, the background script might be processing it. Show loading.
        showLoading('Waiting for analysis...');
        // The background script will update storage, but we can also trigger a check just in case.
        recheckCurrentUrl();
      }
    } catch (error) {
      console.error('Error initializing popup:', error);
      showError('An unexpected error occurred.');
    }
  }

  function displayResult(result) {
    const { url, features, prediction, timestamp } = result;

    showContent();
    elements.urlDisplay.textContent = url;

    if (prediction === null) {
      elements.statusIcon.className = 'status-icon status-unknown';
      elements.statusIcon.textContent = '?';
      elements.statusText.textContent = 'Analysis Failed';
      elements.featureSummary.textContent = 'Could not determine the safety of this page.';
    } else if (prediction === 1) {
      elements.statusIcon.className = 'status-icon status-unsafe';
      elements.statusIcon.textContent = '⚠️';
      elements.statusText.textContent = 'Potentially Unsafe';
      elements.featureSummary.textContent = 'This site shows traits of a phishing page.';
    } else {
      elements.statusIcon.className = 'status-icon status-safe';
      elements.statusIcon.textContent = '✓';
      elements.statusText.textContent = 'Appears Safe';
      elements.featureSummary.textContent = 'This website appears to be legitimate.';
    }

    if(features) {
      displayFeatureDetails(features);
      elements.detailsBtn.style.display = 'flex';
    } else {
      elements.detailsBtn.style.display = 'none';
      elements.details.classList.remove('expanded');
    }

    const timeAgo = getTimeAgo(timestamp);
    elements.featureSummary.textContent += ` • Analyzed ${timeAgo}`;
  }

  function displayFeatureDetails(features) {
    const featureDescriptions = {
      'having_IP_Address': 'Uses IP Address', 'URL_Length': 'Long URL', 'Shortining_Service': 'URL Shortener',
      'having_At_Symbol': 'Has "@" Symbol', 'double_slash_redirecting': 'Double Slash', 'Prefix_Suffix': 'Has "-" in Domain',
      'having_Sub_Domain': 'Sub-Domains', 'SSLfinal_State': 'SSL Certificate', 'Domain_registeration_length': 'Domain Age',
      'Favicon': 'External Favicon', 'port': 'Non-Standard Port', 'HTTPS_token': 'HTTPS in Domain',
      'Request_URL': 'External Objects', 'URL_of_Anchor': 'Suspicious Anchors', 'Links_in_tags': 'Links in Tags',
      'SFH': 'Suspicious Form', 'Submitting_to_email': 'Submits to Email', 'Abnormal_URL': 'Abnormal URL',
      'Redirect': 'Many Redirects', 'on_mouseover': 'Mouseover Events', 'RightClick': 'Disables Right-Click',
      'popUpWidnow': 'Has Pop-up', 'Iframe': 'Uses iFrame', 'age_of_domain': 'Domain Age', 'DNSRecord': 'DNS Record',
      'web_traffic': 'Web Traffic', 'Page_Rank': 'Page Rank', 'Google_Index': 'Google Index',
      'Links_pointing_to_page': 'Backlinks', 'Statistical_report': 'Reputation'
    };
    
    elements.featureGrid.innerHTML = '';
    const importantFeatures = [
      'SSLfinal_State', 'having_Sub_Domain', 'URL_Length', 'Prefix_Suffix', 'URL_of_Anchor', 'Request_URL', 
      'SFH', 'Shortining_Service', 'having_IP_Address', 'Iframe', 'popUpWidnow', 'RightClick'
    ];

    importantFeatures.forEach(key => {
      if (features.hasOwnProperty(key)) {
        const value = features[key];
        const item = document.createElement('div');
        item.className = 'feature-item';
        let valueText = 'Safe';
        let valueClass = 'positive';
        if (value === 1) { valueText = 'Risk'; valueClass = 'negative'; }
        if (value === 0) { valueText = 'Suspect'; valueClass = 'neutral'; }
        item.innerHTML = `<span>${featureDescriptions[key] || key}</span><span class="feature-value ${valueClass}">${valueText}</span>`;
        elements.featureGrid.appendChild(item);
      }
    });
  }

  async function recheckCurrentUrl() {
    showLoading('Requesting new analysis...');
    // Tell the background script to re-run the check for the current tab
    chrome.runtime.sendMessage({
      action: 'recheck',
      tabId: currentTabId,
      url: currentUrl
    });

    // Give the background a moment to process and then close the popup.
    // The user can reopen it to see the fresh results.
    setTimeout(() => {
        window.close();
    }, 1500);
  }

  function toggleDetails() {
    detailsExpanded = !detailsExpanded;
    elements.details.classList.toggle('expanded', detailsExpanded);
    elements.detailsBtn.textContent = detailsExpanded ? '📊 Hide Details' : '📊 Details';
  }

  function showLoading(message) {
    elements.loading.querySelector('p').textContent = message;
    elements.loading.style.display = 'block';
    elements.content.style.display = 'none';
    elements.error.style.display = 'none';
  }
  
  function showContent() {
      elements.loading.style.display = 'none';
      elements.content.style.display = 'block';
      elements.error.style.display = 'none';
  }

  function showError(message) {
    elements.errorMessage.textContent = message;
    elements.loading.style.display = 'none';
    elements.content.style.display = 'none';
    elements.error.style.display = 'block';
  }

  function getTimeAgo(timestamp) {
    const seconds = Math.floor((Date.now() - timestamp) / 1000);
    if (seconds < 5) return 'just now';
    if (seconds < 60) return `${seconds}s ago`;
    const minutes = Math.floor(seconds / 60);
    if (minutes < 60) return `${minutes}m ago`;
    const hours = Math.floor(minutes / 60);
    return `${hours}h ago`;
  }

  // Run the initialization
  initializePopup();
});