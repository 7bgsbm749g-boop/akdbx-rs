(function() {
  return {url: location.href, shown: document.visibilityState === 'visible' && document.hasFocus(),
          secure: isSecureContext};
})()