import { VerificationReport } from '../types';
import type { ZkTask } from '../zk/bbVerifier';

export interface PreparedVerificationJson {
  report: VerificationReport;
  mode: 'embedded' | 'sidecar';
  image_sha256: string;
  device_captured_at_utc: number | null;
  tsa_timestamp_utc: number | null;
  geo_time_window: { t_min: number; t_max: number } | null;
  edit_summary: {
    is_cropped: boolean;
    blurred_tile_count: number;
    crop_box: [number, number, number, number];
    edit_root: string;
  } | null;
  geo_vk_pinned_match: boolean | null;
  pixel_edit_vk_pinned_match: boolean | null;
  computed_edit_root: string | null;
  geo_task: ZkTask | null;
  pixel_edit_task: ZkTask | null;
  ready_for_zk: boolean;
  precheck_passed_no_zk: boolean;
}

export interface LocusWasmModule {
  default: (moduleOrPath?: string | URL | { module_or_path: string | URL }) => Promise<unknown>;
  verifier_version: () => string;
  pinned_geo_vk_sha256: () => string;
  pinned_pixel_edit_vk_sha256: () => string;
  prepare_verification: (
    imageBytes: Uint8Array,
    trustAnchorPem: string,
    crlJson: string,
  ) => string;
  prepare_sidecar_verification: (
    imageBytes: Uint8Array,
    sidecarJson: string,
    crlJson: string,
  ) => string;
  finalize_verification: (
    preparedJson: string,
    geoProofOk: boolean | undefined,
    pixelEditProofOk: boolean | undefined,
  ) => string;
}

let wasmModulePromise: Promise<LocusWasmModule> | null = null;

/**
 * Loads the locally bundled `locus-wasm` package from same-origin `/wasm/`.
 * Zero outbound network requests are ever made.
 */
export async function loadLocusWasm(): Promise<LocusWasmModule> {
  if (!wasmModulePromise) {
    wasmModulePromise = (async () => {
      const modUrl = '/wasm/locus_wasm.js';
      const mod = (await import(/* @vite-ignore */ modUrl)) as unknown as LocusWasmModule;
      await mod.default({ module_or_path: '/wasm/locus_wasm_bg.wasm' });
      return mod;
    })().catch((err) => {
      wasmModulePromise = null;
      throw err;
    });
  }
  return wasmModulePromise;
}
