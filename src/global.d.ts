import type { ShellXApi } from './host/types';

declare global {
  interface Window {
    shellx: ShellXApi;
  }
}

export {};
