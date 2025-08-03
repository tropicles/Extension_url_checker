/**
 * Advanced URL Feature Extractor for Phishing Detection
 * Extracts 30 features from URLs and web pages as per the ML model requirements
 */

class URLFeatureExtractor {
  constructor(url, document) {
    this.url = url;
    this.document = document;
    this.urlObj = new URL(url);
    this.domain = this.urlObj.hostname;
    this.path = this.urlObj.pathname;
    this.protocol = this.urlObj.protocol;
  }

  /**
    * Extract all 30 features required by the ML model
    * @returns {Object} Feature dictionary with all 30 features
    */
  extractAllFeatures() {
    const features = {};

    try {
      // 1. having_IP_Address - Check if URL uses IP address instead of domain
      features.having_IP_Address = this.extractIPAddress();

      // 2. URL_Length - Categorize URL length
      features.URL_Length = this.extractURLLength();

      // 3. Shortining_Service - Check if URL uses shortening service
      features.Shortining_Service = this.extractShorteningService();

      // 4. having_At_Symbol - Check for @ symbol in URL
      features.having_At_Symbol = this.extractAtSymbol();

      // 5. double_slash_redirecting - Check for // after protocol
      features.double_slash_redirecting = this.extractDoubleSlash();

      // 6. Prefix_Suffix - Check for - in domain name
      features.Prefix_Suffix = this.extractPrefixSuffix();

      // 7. having_Sub_Domain - Count subdomains
      features.having_Sub_Domain = this.extractSubDomain();

      // 8. SSLfinal_State - Check SSL certificate state
      features.SSLfinal_State = this.extractSSLState();

      // 9. Domain_registeration_length - Domain registration length (simplified)
      features.Domain_registeration_length = this.extractDomainRegistrationLength();

      // 10. Favicon - Check if favicon is from different domain
      features.Favicon = this.extractFavicon();

      // 11. port - Check for non-standard ports
      features.port = this.extractPort();

      // 12. HTTPS_token - Check for HTTPS in domain name
      features.HTTPS_token = this.extractHTTPSToken();

      // 13. Request_URL - Check percentage of external resources
      features.Request_URL = this.extractRequestURL();

      // 14. URL_of_Anchor - Check anchor URL patterns
      features.URL_of_Anchor = this.extractAnchorURL();

      // 15. Links_in_tags - Check external links in script/link tags
      features.Links_in_tags = this.extractLinksInTags();

      // 16. SFH (Server Form Handler) - Check form actions
      features.SFH = this.extractSFH();

      // 17. Submitting_to_email - Check for mailto in forms
      features.Submitting_to_email = this.extractEmailSubmission();

      // 18. Abnormal_URL - Check URL against WHOIS (simplified)
      features.Abnormal_URL = this.extractAbnormalURL();

      // 19. Redirect - Check for redirections in path
      features.Redirect = this.extractRedirect();

      // 20. on_mouseover - Check for mouseover events
      features.on_mouseover = this.extractMouseover();

      // 21. RightClick - Check if right-click is disabled
      features.RightClick = this.extractRightClick();

      // 22. popUpWidnow - Check for popup windows
      features.popUpWidnow = this.extractPopupWindow();

      // 23. Iframe - Check for iframes
      features.Iframe = this.extractIframe();

      // 24-30: These features typically require external APIs
      // Setting reasonable defaults based on other indicators
      features.age_of_domain = this.extractDomainAge();
      features.DNSRecord = this.extractDNSRecord();
      features.web_traffic = this.extractWebTraffic();
      features.Page_Rank = this.extractPageRank();
      features.Google_Index = this.extractGoogleIndex();
      features.Links_pointing_to_page = this.extractBacklinks();
      features.Statistical_report = this.extractStatisticalReport();

      return features;

    } catch (error) {
      console.error('Error extracting features:', error);
      return this.getDefaultFeatures();
    }
  }

  // Feature extraction methods
  extractIPAddress() {
    const ipv4Pattern = /^(\d{1,3}\.){3}\d{1,3}$/;
    const ipv6Pattern = /^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$/;
    
    if (ipv4Pattern.test(this.domain) || ipv6Pattern.test(this.domain)) {
      return 1; // Suspicious
    }
    return -1; // Legitimate
  }

  extractURLLength() {
    const length = this.url.length;
    if (length < 54) return -1; // Legitimate
    if (length <= 75) return 0;  // Suspicious
    return 1; // Phishing
  }

  extractShorteningService() {
    const shorteners = [
      'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'short.link',
      'is.gd', 'buff.ly', 'adf.ly', 'bc.vc', 'shrink-service.it'
    ];
    
    return shorteners.some(shortener => this.domain.includes(shortener)) ? 1 : -1;
  }

  extractAtSymbol() {
    return this.url.includes('@') ? 1 : -1;
  }

  extractDoubleSlash() {
    // Count occurrences of // after the protocol
    const afterProtocol = this.url.substring(this.url.indexOf('://') + 3);
    return afterProtocol.includes('//') ? 1 : -1;
  }

  extractPrefixSuffix() {
    return this.domain.includes('-') ? 1 : -1;
  }

  extractSubDomain() {
    const parts = this.domain.split('.');
    // Remove common TLDs to count actual subdomains
    const tlds = ['com', 'org', 'net', 'edu', 'gov', 'mil', 'int'];
    const nonTldParts = parts.filter(part => !tlds.includes(part.toLowerCase()));
    
    if (nonTldParts.length <= 2) return -1; // Legitimate
    if (nonTldParts.length === 3) return 0;  // Suspicious
    return 1; // Phishing
  }

  extractSSLState() {
    // This is a simplification. A '0' value in the dataset likely represents
    // a valid SSL cert from a suspicious or very new issuer, which is hard
    // to detect in a content script. We stick to the basic check.
    if (this.protocol === 'https:') {
      return -1; // Legitimate
    }
    return 1; // Suspicious (HTTP)
  }

  extractDomainRegistrationLength() {
    // Simplified: would require WHOIS API.
    return -1; // Default to legitimate
  }

  extractFavicon() {
    if (!this.document) return -1;
    
    const faviconElements = this.document.querySelectorAll(
      'link[rel*="icon"], link[rel*="shortcut"]'
    );
    
    for (let favicon of faviconElements) {
      const href = favicon.getAttribute('href');
      if (href && href.startsWith('http') && !href.includes(this.domain)) {
        return 1; // Suspicious - favicon from different domain
      }
    }
    return -1; // Legitimate
  }

  extractPort() {
    const port = this.urlObj.port;
    if (port && !['80', '443', ''].includes(port)) {
      return 1; // Suspicious
    }
    return -1; // Legitimate
  }

  extractHTTPSToken() {
    return this.domain.toLowerCase().includes('https') ? 1 : -1;
  }

  extractRequestURL() {
    if (!this.document) return -1;
    
    const allResources = this.document.querySelectorAll(
      'img[src], script[src], link[href], object[data], embed[src]'
    );
    
    let externalResources = 0;
    let totalResources = 0;
    
    allResources.forEach(resource => {
      const src = resource.src || resource.href || resource.getAttribute('data');
      if (src && src.startsWith('http')) {
        totalResources++;
        if (!src.includes(this.domain)) {
          externalResources++;
        }
      }
    });
    
    if (totalResources === 0) return -1;
    
    const ratio = externalResources / totalResources;
    if (ratio < 0.22) return -1; // Legitimate
    if (ratio <= 0.61) return 0;  // Suspicious
    return 1; // Phishing
  }

  extractAnchorURL() {
    if (!this.document) return -1;
    
    const anchors = this.document.querySelectorAll('a[href]');
    let suspiciousAnchors = 0;
    let totalAnchors = anchors.length;
    
    if (totalAnchors === 0) return -1;
    
    anchors.forEach(anchor => {
      const href = anchor.getAttribute('href');
      if (!href || href.startsWith('#') || href.startsWith('javascript:') ||
          (href.startsWith('http') && !href.includes(this.domain))) {
        suspiciousAnchors++;
      }
    });
    
    const ratio = suspiciousAnchors / totalAnchors;
    if (ratio < 0.31) return -1; // Legitimate
    if (ratio <= 0.67) return 0;  // Suspicious
    return 1; // Phishing
  }

  extractLinksInTags() {
    if (!this.document) return -1;
    
    const tagsWithLinks = this.document.querySelectorAll('script[src], link[href]');
    let externalLinks = 0;
    let totalLinks = tagsWithLinks.length;
    
    if (totalLinks === 0) return -1;
    
    tagsWithLinks.forEach(tag => {
      const src = tag.src || tag.href;
      if (src && src.startsWith('http') && !src.includes(this.domain)) {
        externalLinks++;
      }
    });
    
    const ratio = externalLinks / totalLinks;
    if (ratio < 0.17) return -1; // Legitimate
    if (ratio <= 0.81) return 0;  // Suspicious
    return 1; // Phishing
  }

  extractSFH() {
    if (!this.document) return -1;
    
    const forms = this.document.querySelectorAll('form');
    for (let form of forms) {
      const action = form.getAttribute('action');
      if (!action || action === '' || action.startsWith('about:blank') ||
          (action.startsWith('http') && !action.includes(this.domain))) {
        return 1; // Suspicious
      }
    }
    return -1; // Legitimate
  }

  extractEmailSubmission() {
    if (!this.document) return -1;
    
    const mailtoForms = this.document.querySelector('form[action*="mailto:"]');
    return mailtoForms ? 1 : -1;
  }

  extractAbnormalURL() {
    // Simplified: real check needs WHOIS data.
    return -1;
  }
  
  // ===================================================================
  // == THIS IS THE CORRECTED FUNCTION ==
  // ===================================================================
  extractRedirect() {
    try {
      // Use the Performance Navigation Timing API to check for redirects
      const navEntries = performance.getEntriesByType('navigation');
      if (navEntries.length > 0 && navEntries[0].redirectCount > 0) {
        return 1; // Page was reached via a redirect
      }
      // Check if there's more than one entry in the history for this session
      if (window.history.length > 1) {
         // This is a weak indicator, but can suggest client-side redirects
         return 0; // The dataset uses 0 and 1, so we'll use 0 for "no clear redirect"
      }
      return 0; // No redirect detected
    } catch (e) {
      // Fallback for older browsers or environments where performance API isn't available
      return 0;
    }
  }

  extractMouseover() {
    if (!this.document) return -1;
    const hasMouseover = this.document.querySelector('[onmouseover]');
    return hasMouseover ? 1 : -1;
  }

  extractRightClick() {
    if (!this.document) return -1;
    const bodyContextMenu = this.document.body.getAttribute('oncontextmenu');
    return (bodyContextMenu && bodyContextMenu.toLowerCase().includes('return false')) ? 1 : -1;
  }

  extractPopupWindow() {
    if (!this.document) return -1;
    const scriptContent = this.document.documentElement.innerHTML;
    const hasPopup = /window\.open|alert\(/.test(scriptContent);
    return hasPopup ? 1 : -1;
  }

  extractIframe() {
    if (!this.document) return -1;
    const iframes = this.document.querySelectorAll('iframe');
    return iframes.length > 0 ? 1 : -1;
  }

  // Simplified features that would require external APIs
  extractDomainAge() { return -1; }
  extractDNSRecord() { return -1; }
  extractWebTraffic() { return -1; }
  extractPageRank() { return -1; }
  extractGoogleIndex() { return -1; }
  extractBacklinks() { return -1; }
  extractStatisticalReport() { return -1; }

  getDefaultFeatures() {
    const featureNames = [
      'having_IP_Address', 'URL_Length', 'Shortining_Service', 'having_At_Symbol',
      'double_slash_redirecting', 'Prefix_Suffix', 'having_Sub_Domain', 'SSLfinal_State',
      'Domain_registeration_length', 'Favicon', 'port', 'HTTPS_token', 'Request_URL',
      'URL_of_Anchor', 'Links_in_tags', 'SFH', 'Submitting_to_email', 'Abnormal_URL',
      'Redirect', 'on_mouseover', 'RightClick', 'popUpWidnow', 'Iframe', 'age_of_domain',
      'DNSRecord', 'web_traffic', 'Page_Rank', 'Google_Index', 'Links_pointing_to_page',
      'Statistical_report'
    ];
    const defaults = {};
    featureNames.forEach(name => {
      defaults[name] = -1; // Default to -1 (legitimate)
    });
    defaults['Redirect'] = 0; // Redirect's safe value is 0
    return defaults;
  }
}

// This function is called by the background script.
function extractUrlFeatures(url, document) {
  const extractor = new URLFeatureExtractor(url, document || window.document);
  return extractor.extractAllFeatures();
}