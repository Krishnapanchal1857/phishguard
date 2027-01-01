# browser-extension/

Planned Manifest V3 browser extension prototype (Phase 6).

**Status:** not started. No extension code exists yet.

Intended scope: user-initiated check of the current tab URL, context-menu "Investigate with
PhishGuard", and opening the web Command Center. Minimal permissions (`activeTab`,
`contextMenus`, API host permission); configurable explicit auto-check; no browsing-history
upload, no credential access, no page-content scraping beyond what the user explicitly
submits. Every check uses the public `/api/v1` API with a user session or scoped API key.
