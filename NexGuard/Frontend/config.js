// Flask serves a dynamic same-origin /config.js with live backend capabilities.
// Static hosting (such as Vercel) uses explicit capability flags below.
// Never silently point a public deployment at a visitor's localhost, and never put secrets here.
(function () {
  const localHost = ['localhost', '127.0.0.1', '::1'].includes(location.hostname);
  const isFile = location.protocol === 'file:';
  const configuredApi = typeof window.NEXGUARD_API === 'string'
    ? window.NEXGUARD_API.trim().replace(/\/$/, '')
    : '';
  const defaultLocalApi = (isFile || localHost) ? 'http://127.0.0.1:8000' : '';
  const apiBase = configuredApi || defaultLocalApi;
  const hasApi = Boolean(apiBase);

  window.NEXGUARD_API = apiBase;
  window.NEXGUARD_CAPABILITIES = Object.assign(
    {
      mode: hasApi ? 'local_backend' : 'static_demo',
      apiConfigured: hasApi,
      fileScan: hasApi,
      apkScan: hasApi,
      urlScan: hasApi,
      qrScan: hasApi,
      qrImageUpload: hasApi,
      accounts: hasApi,
      complaintsSubmit: hasApi,
      complaintsLocalDraft: true,
      support: hasApi,
      feedback: hasApi,
      maxUploadMb: hasApi ? 700 : 0,
      persistence: hasApi ? 'sqlite_local' : 'none',
    },
    window.NEXGUARD_CAPABILITIES || {}
  );
})();
