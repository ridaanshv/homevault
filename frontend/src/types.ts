export interface ServerStatus {
  running: boolean;
  bindAddress: string;
  port: number;
  allowLan: boolean;
  localUrl: string;
  lanUrls: string[];
  storageDir: string;
  ownerReady: boolean;
  maxUploadBytes: number;
}

export interface DesktopState {
  storageDir: string;
  ownerConfigured: boolean;
  port: number;
  allowLan: boolean;
  discoveredIps: string[];
  serverStatus: ServerStatus;
  configPath: string;
  backupWarning: string;
}

export interface EntryInfo {
  name: string;
  relPath: string;
  isDir: boolean;
  size: number;
  modTime: string;
  extension?: string;
}

export interface VaultStats {
  totalFiles: number;
  totalDirs: number;
  totalBytes: number;
  byCategory: Record<string, number>;
}

export interface ListingResult {
  currentDir: string;
  entries: EntryInfo[];
  stats: VaultStats;
}

export interface SessionInfoResponse {
  authenticated: boolean;
  ownerReady: boolean;
  allowLan: boolean;
  maxUploadBytes: number;
  backupNotice: string;
  csrfToken?: string;
}

export interface WailsAppBridge {
  GetDesktopState(): Promise<DesktopState>;
  PickStorageDirectory(): Promise<string>;
  SetStorageDirectory(dirPath: string): Promise<DesktopState>;
  SetupOwnerPassword(currentPassword: string, newPassword: string): Promise<DesktopState>;
  StartServer(): Promise<DesktopState>;
  StopServer(): Promise<DesktopState>;
  SetNetworkMode(allowLAN: boolean, port: number): Promise<DesktopState>;
  OpenInBrowser(targetURL: string): Promise<void>;
}

declare global {
  interface Window {
    go?: {
      main?: {
        App?: WailsAppBridge;
      };
    };
  }
}
