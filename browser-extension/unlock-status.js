/**
 * AgentAIProxy — isolated status bridge for the standalone geo-unlock hook.
 *
 * Receives CustomEvents published by `unlock-hook.js` (MAIN world) and replies
 * to `{ type: "unlockStatus" }` messages from the extension popup.
 */
(() => {
  'use strict';

  const STATE_EVENT = 'aap-unlock:state';
  const REQUEST_EVENT = 'aap-unlock:request';
  const MAX_STATE_LENGTH = 80;
  const MAX_DETAIL_LENGTH = 120;
  const REPLY_TIMEOUT_MS = 250;

  let cached = null;

  const remember = (diagnostic) => {
    cached = { diagnostic, at: Date.now() };
  };

  window.addEventListener(STATE_EVENT, (event) => {
    let diagnostic;
    try {
      diagnostic = JSON.parse(typeof event.detail === 'string' ? event.detail : 'null');
    } catch {
      return;
    }
    if (diagnostic && typeof diagnostic === 'object') remember(diagnostic);
  });

  function requestFresh() {
    return new Promise((resolve) => {
      let settled = false;
      const onState = (event) => {
        if (settled) return;
        settled = true;
        window.removeEventListener(STATE_EVENT, onState);
        try {
          resolve(JSON.parse(event.detail));
        } catch {
          resolve(null);
        }
      };
      window.addEventListener(STATE_EVENT, onState);
      window.dispatchEvent(new CustomEvent(REQUEST_EVENT));
      setTimeout(() => {
        if (settled) return;
        settled = true;
        window.removeEventListener(STATE_EVENT, onState);
        resolve(null);
      }, REPLY_TIMEOUT_MS);
    });
  }

  function describe(diagnostic) {
    return {
      site: typeof diagnostic?.site === 'string' ? diagnostic.site : null,
      state:
        typeof diagnostic?.state === 'string'
          ? diagnostic.state.slice(0, MAX_STATE_LENGTH)
          : 'not-loaded',
      applied: diagnostic?.applied > 0,
      patched: diagnostic?.patched ?? 0,
      requestsSeen: diagnostic?.requestsSeen ?? 0,
      serverBlocked: Boolean(diagnostic?.serverBlocked),
      detail:
        typeof diagnostic?.detail === 'string'
          ? diagnostic.detail.slice(0, MAX_DETAIL_LENGTH)
          : undefined,
      stale: cached ? Date.now() - cached.at > 60000 : false,
    };
  }

  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (sender.id !== chrome.runtime.id || message?.type !== 'unlockStatus') return;

    (async () => {
      const diagnostic = cached?.diagnostic || (await requestFresh());
      sendResponse(describe(diagnostic));
    })();

    return true;
  });
})();
