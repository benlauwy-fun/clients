// MVP, delete with PM-41067

import { AutotypeVaultData } from "./autotype-vault-data";

/**
 * The application that owns the foreground window, resolved by the
 * native layer from the window's process. Autotype matches vault items
 * against this data, never against the window title.
 */
export interface AutotypeActiveApp {
  /** Human-readable name for the app (e.g. `Google Chrome`). */
  displayName: string;
  /** File name of the app's executable (e.g. `chrome.exe`). */
  executableName: string;
}

/**
 * Sent from the main process to the renderer when the autotype
 * keyboard shortcut is pressed.
 */
export interface AutotypeRequest {
  requestId: number;
  activeApp: AutotypeActiveApp;
}

/**
 * Sent from the renderer to the main process with the vault data
 * matched for the request identified by `requestId`.
 */
export interface AutotypeExecuteRequest {
  requestId: number;
  vaultData: AutotypeVaultData;
}
