(function () {
  'use strict';

  // MAC addresses cannot be collected over the internet; this is passive browser-only telemetry.
  var pageKey = 'rr_fp_sent:' + window.location.pathname;
  var sent = false;
  try {
    if (window.sessionStorage.getItem(pageKey) === '1') return;
  } catch (_) {
    // Continue without persistent duplicate suppression.
  }

  var mouseMoves = 0;
  var scrolls = 0;
  var startedAt = Date.now();
  var sendTimer;

  window.addEventListener('mousemove', function () {
    mouseMoves += 1;
  }, { passive: true });
  window.addEventListener('scroll', function () {
    scrolls += 1;
  }, { passive: true });

  function hashText(value) {
    var hash = 2166136261;
    for (var index = 0; index < value.length; index += 1) {
      hash = Math.imul(hash ^ value.charCodeAt(index), 16777619);
    }
    return (hash >>> 0).toString(16);
  }

  function canvasFingerprint() {
    try {
      var canvas = document.createElement('canvas');
      var context = canvas.getContext('2d');
      if (!context) return '';
      context.textBaseline = 'top';
      context.font = '14px Georgia';
      context.fillStyle = '#c9a24b';
      context.fillText('Repository of Remnants', 3, 5);
      context.fillStyle = 'rgba(22, 18, 14, 0.7)';
      context.fillRect(2, 20, 17, 9);
      return hashText(canvas.toDataURL());
    } catch (_) {
      return '';
    }
  }

  function webglFingerprint() {
    try {
      var canvas = document.createElement('canvas');
      var context = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');
      if (!context) return { vendor: '', renderer: '' };
      var extension = context.getExtension('WEBGL_debug_renderer_info');
      return {
        vendor: extension ? context.getParameter(extension.UNMASKED_VENDOR_WEBGL) : '',
        renderer: extension ? context.getParameter(extension.UNMASKED_RENDERER_WEBGL) : ''
      };
    } catch (_) {
      return { vendor: '', renderer: '' };
    }
  }

  function fontProbes() {
    var fonts = [
      'Arial', 'Arial Black', 'Calibri', 'Cambria', 'Comic Sans MS',
      'Courier New', 'Georgia', 'Helvetica', 'Impact', 'Lucida Console',
      'Palatino Linotype', 'Segoe UI', 'Tahoma', 'Times New Roman',
      'Trebuchet MS', 'Verdana', 'Consolas', 'Menlo', 'Monaco', 'Roboto'
    ];
    try {
      var canvas = document.createElement('canvas');
      var context = canvas.getContext('2d');
      if (!context) return [];
      context.font = '72px monospace';
      var baseline = context.measureText('mmmmmmmmmmlli').width;
      return fonts.filter(function (font) {
        context.font = '72px "' + font + '", monospace';
        return context.measureText('mmmmmmmmmmlli').width !== baseline;
      });
    } catch (_) {
      return [];
    }
  }

  function automationHints() {
    var hints = [];
    if (navigator.webdriver) hints.push('webdriver');
    if (/HeadlessChrome|HeadlessFirefox/i.test(navigator.userAgent)) hints.push('headless-user-agent');
    if (window.callPhantom || window._phantom) hints.push('phantomjs');
    if (window.__nightmare) hints.push('nightmare');
    if (/Chrome/i.test(navigator.userAgent) && navigator.plugins && navigator.plugins.length === 0) {
      hints.push('chrome-no-plugins');
    }
    return hints;
  }

  function sendFingerprint() {
    if (sent) return;
    sent = true;
    try {
      window.sessionStorage.setItem(pageKey, '1');
    } catch (_) {
      // The in-memory sent flag still prevents duplicate posts on this page.
    }
    window.clearTimeout(sendTimer);
    try {
      var payload = {
        userAgent: navigator.userAgent || '',
        platform: navigator.platform || '',
        languages: Array.isArray(navigator.languages) ? navigator.languages : [],
        timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || '',
        screen: {
          width: window.screen ? window.screen.width : 0,
          height: window.screen ? window.screen.height : 0,
          pixelRatio: window.devicePixelRatio || 1
        },
        hardwareConcurrency: navigator.hardwareConcurrency || 0,
        deviceMemory: navigator.deviceMemory || 0,
        touchPoints: navigator.maxTouchPoints || 0,
        canvasHash: canvasFingerprint(),
        webgl: webglFingerprint(),
        fonts: fontProbes(),
        automation: automationHints(),
        behavior: {
          mouseMoves: mouseMoves,
          scrolls: scrolls,
          timeOnPage: Math.max(0, Math.floor((Date.now() - startedAt) / 1000))
        }
      };
      window.fetch('/fp', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        keepalive: true
      }).catch(function () {});
    } catch (_) {
      // Fingerprinting must never interfere with normal page use.
    }
  }

  sendTimer = window.setTimeout(sendFingerprint, 3000);
  window.addEventListener('pagehide', sendFingerprint, { once: true });
}());
