import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import './index.css';
import App from './App';

const rootEl = document.getElementById('root')!;
let isFramed = false;
try {
  isFramed = window.self !== window.top;
} catch {
  isFramed = true;
}

if (isFramed) {
  const wrapper = document.createElement('div');
  wrapper.className = 'mx-auto max-w-md p-6 text-sm text-zinc-200';
  const title = document.createElement('h1');
  title.className = 'text-base font-semibold text-rose-400';
  title.textContent = 'Blocked Embedded Frame';
  const body = document.createElement('p');
  body.className = 'mt-2 text-zinc-400';
  body.textContent =
    'For keypair and IndexedDB security, ZIRP P2P refuses to run inside an iframe. Open this page directly in a top-level browser tab.';
  wrapper.append(title, body);
  rootEl.replaceChildren(wrapper);
} else {
  const isProd = Boolean((import.meta as unknown as { env?: { PROD?: boolean } }).env?.PROD);
  if (isProd && window.location.protocol !== 'file:' && 'serviceWorker' in navigator) {
    window.addEventListener('load', () => {
      void navigator.serviceWorker.register('./sw.js').catch(() => {
        // Service worker registration is optional (e.g. unsupported contexts)
      });
    });
  }

  createRoot(rootEl).render(
    <StrictMode>
      <App />
    </StrictMode>
  );
}
