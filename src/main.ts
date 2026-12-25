import './host/api';
import { getCurrentWindow } from '@tauri-apps/api/window';
import { beginUpgrade, ready } from './host/bridge';

await ready;
await beginUpgrade();
// Loaded last, because some modules read saved settings as soon as they load.
await import('./root');

document.addEventListener('mousedown', (event) => {
  const target = event.target;
  if (event.button === 0 && event.detail === 1 && target instanceof Element &&
      target.closest('.title-bar') && !target.closest('button,input,select,a,[role="button"]')) {
    void getCurrentWindow().startDragging();
  }
});
