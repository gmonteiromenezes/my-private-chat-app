export interface OlmRoundtripResult {
  ok: boolean;
  durationMs: number;
  messagesRoundtripped: number;
  accountsCreated: number;
  oneTimeKeys: number;
  fallbackKeys: number;
  persisted: boolean;
  errorCode?: string;
}

export interface MpcOlmPlugin {
  runLocalRoundtrip(): Promise<OlmRoundtripResult>;
}
