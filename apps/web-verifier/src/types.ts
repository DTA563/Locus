export type Verdict = 'VERIFIED' | 'CAUTION' | 'FAILED';

export type PrivacyMode = 'EXACT' | 'RADIUS' | 'HIDDEN';

export type TsaStatus = 'VERIFIED' | 'PENDING_OFFLINE' | 'FAILED';

export interface GeoRadiusAssertion {
  expected_hash_hex: string;
  bx0: number;
  by0: number;
  bz0: number;
  radius_m: number;
  t_min: number;
  t_max: number;
  landmark_name: string | null;
  proof_hex: string;
  public_inputs: string[];
  vk_hex: string;
}

export interface PixelEditAssertion {
  orig_root: string;
  edit_root: string;
  crop_box: [number, number, number, number];
  blur_mask: boolean[];
  proof_hex: string;
  public_inputs: string[];
  vk_hex: string;
}

export interface CaptureCommitments {
  location_commitment_sha256: string;
  tile_merkle_root: string;
  tsa_status: TsaStatus;
  tsa_timestamp_utc: number | null;
  captured_at_utc?: number | null;
  cert_serial_hex: string;
}

export interface CrlSnapshot {
  revoked_serials_hex: string[];
}

export interface VerificationReport {
  verdict: Verdict;
  c2pa_trusted: boolean;
  cert_revoked: boolean;
  tsa_status: TsaStatus;
  privacy_mode: PrivacyMode;
  redaction_verified: boolean;
  geo_proof_valid: boolean | null;
  pixel_edit_proof_valid: boolean | null;
  parent_location_hash_hex: string | null;
  parent_tile_merkle_root: string | null;
  cert_serial_hex: string | null;
  landmark_name: string | null;
  radius_m: number | null;
  failures: string[];
}

export interface ForensicTiming {
  totalMs: number;
  wasmParseMs: number;
  zkGeoMs: number | null;
  zkPixelEditMs: number | null;
  crsLoadMs: number | null;
}

export interface VerificationResultPayload {
  report: VerificationReport;
  mode: 'embedded' | 'sidecar';
  imageSha256: string;
  imageSizeBytes: number;
  fileName: string;
  sidecarFileName: string | null;
  deviceCapturedAtUtc: number | null;
  tsaTimestampUtc: number | null;
  geoTimeWindow: { tMin: number; tMax: number } | null;
  editSummary: {
    isCropped: boolean;
    blurredTileCount: number;
    cropBox: [number, number, number, number];
    editRoot: string;
  } | null;
  geoVkPinnedMatch: boolean | null;
  pixelEditVkPinnedMatch: boolean | null;
  computedEditRoot: string | null;
  timings: ForensicTiming;
}

export interface WorkerVerifyRequest {
  type: 'VERIFY';
  requestId: number;
  fileName: string;
  imageBuffer: ArrayBuffer;
  sidecarFileName: string | null;
  sidecarBuffer: ArrayBuffer | null;
  trustAnchorPem: string;
  crlJson: string;
  crsBaseUrl: string;
}

export interface WorkerCancelRequest {
  type: 'CANCEL';
  requestId: number;
}

export type WorkerRequest = WorkerVerifyRequest | WorkerCancelRequest;

export interface WorkerProgressEvent {
  type: 'PROGRESS';
  requestId: number;
  stage: string;
  percent: number;
}

export interface WorkerResultEvent {
  type: 'RESULT';
  requestId: number;
  payload: VerificationResultPayload;
}

export interface WorkerErrorEvent {
  type: 'ERROR';
  requestId: number;
  message: string;
}

export type WorkerResponse = WorkerProgressEvent | WorkerResultEvent | WorkerErrorEvent;
