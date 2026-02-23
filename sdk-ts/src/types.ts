export type Layer = "A" | "B" | "C";

export type Action =
  | "Snapshot"
  | "GoBack"
  | "GoForward"
  | { WaitForNavigation: { timeout_ms?: number; wait_until?: string } }
  | "GetTitle"
  | "GetUrl"
  | "GetCookies"
  | "ListElements"
  | { Open: { url: string; timeout_ms?: number } }
  | { GetText: { selector: string; timeout_ms?: number } }
  | { GetAttribute: { selector: string; name: string; timeout_ms?: number } }
  | { Click: { selector: string; timeout_ms?: number } }
  | { Type: { selector: string; text: string; timeout_ms?: number } }
  | { Scroll: { x: number; y: number } }
  | { Select: { selector: string; value: string; timeout_ms?: number } }
  | { Hover: { selector: string; timeout_ms?: number } }
  | { WaitForSelector: { selector: string; timeout_ms?: number } }
  | {
      Screenshot: {
        full_page?: boolean;
        clip?: { x: number; y: number; width: number; height: number };
      };
    }
  | { EvaluateScript: { script: string } }
  | { GetLocalStorage: { key?: string } }
  | { CustomPlaywright: { name: string; args: unknown } };

export type DomainWhitelist = { domains: string[] };

export type OnErrorPolicy = "skip" | "abort" | { retry: number };
export type PlanStep = Action | { action: Action; on_error?: OnErrorPolicy };

export type PlanRequest = {
  schema_version?: number;
  target_url: string;
  actions: PlanStep[];
  whitelist?: DomainWhitelist;
  continue_on_error?: boolean;
};

export type PlanResponse = {
  plan_id: string;
  plan_hash: string;
  expires_at: string;
  target_domain: string;
  layers_required: Layer[];
  side_effects: string[];
  commit_required: boolean;
  job_id?: string;
  immediate?: JobResult | null;
};

export type CommitRequest = { plan_id: string; plan_hash: string };

export type ActionOutcome = { action: Action; ok: boolean; summary: string };
export type JobStatus = "completed" | "failed";
export type JobResult = {
  job_id: string;
  status: JobStatus;
  evidence_head_hash: string;
  outcomes: ActionOutcome[];
};

export type JobStreamEvent =
  | { type: "step"; seq: number; action: Action; ok: boolean; summary: string }
  | { type: "done"; job: JobResult }
  | { type: "error"; error_code: string; message: string };

export type Health = {
  ok: boolean;
  version: string;
  fingerprint: string;
  bind?: string;
  executor?: string;
  layer_c_enabled?: boolean;
  tls_enabled?: boolean;
  mtls_enabled?: boolean;
};

export type PairRequestBody = { device_name: string; public_key: string };
export type PairResponseBody = {
  our_device_name: string;
  our_public_key: string;
  our_fingerprint: string;
  their_fingerprint: string;
  expires_at: string;
};

export type PeerInfo = {
  fingerprint: string;
  name: string;
  public_key: string;
  added_at: string;
};

export type DevicesResponse = {
  self_fingerprint: string;
  self_public_key: string;
  peers: PeerInfo[];
};

export type KeyRotateRequest = { new_public_key: string };
export type KeyRotateResponse = {
  rotated: boolean;
  old_fingerprint: string;
  new_fingerprint: string;
};

export type AuditEntry = {
  timestamp: string;
  fingerprint: string | null;
  method: string;
  path: string;
  ok: boolean;
  message: string;
  prev_hash?: string | null;
  hash?: string | null;
  signature?: string | null;
};

export type EvidenceRecord = {
  job_id: string;
  seq: number;
  action: Action;
  ok: boolean;
  summary: string;
  timestamp: string;
  prev_hash: string | null;
  hash: string;
  signature: string | null;
};

export type RevokeResponse = { revoked: boolean; fingerprint: string };
