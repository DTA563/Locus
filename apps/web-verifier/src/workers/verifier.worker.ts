/// <reference lib="webworker" />

import {
  VerificationReport,
  VerificationResultPayload,
  WorkerRequest,
  WorkerResponse,
} from '../types';
import {
  loadLocusWasm,
  PreparedVerificationJson,
} from '../wasm/bridge';
import {
  destroyLocalBbApi,
  getLocalBbApi,
  verifyUltraHonkTask,
} from '../zk/bbVerifier';

let activeRequestId = 0;

function post(msg: WorkerResponse): void {
  self.postMessage(msg);
}

self.onmessage = async (event: MessageEvent<WorkerRequest>) => {
  const req = event.data;

  if (req.type === 'CANCEL') {
    activeRequestId = req.requestId + 1;
    await destroyLocalBbApi();
    return;
  }

  const reqId = req.requestId;
  activeRequestId = reqId;
  const totalStart = performance.now();

  let imageBytes: Uint8Array | null = new Uint8Array(req.imageBuffer);
  let sidecarBytes: Uint8Array | null = req.sidecarBuffer ? new Uint8Array(req.sidecarBuffer) : null;

  try {
    post({
      type: 'PROGRESS',
      requestId: reqId,
      stage: 'Loading local verification engine...',
      percent: 18,
    });

    const wasm = await loadLocusWasm();
    if (activeRequestId !== reqId) return;

    post({
      type: 'PROGRESS',
      requestId: reqId,
      stage: sidecarBytes
        ? 'Checking photo against backup proof...'
        : 'Checking camera seal and privacy record...',
      percent: 42,
    });

    const parseStart = performance.now();
    let preparedJson: string;
    if (sidecarBytes) {
      const sidecarText = new TextDecoder().decode(sidecarBytes);
      preparedJson = wasm.prepare_sidecar_verification(
        imageBytes,
        sidecarText,
        req.crlJson,
      );
    } else {
      preparedJson = wasm.prepare_verification(
        imageBytes,
        req.trustAnchorPem,
        req.crlJson,
      );
    }
    const wasmParseMs = performance.now() - parseStart;

    // Immediately drop references to raw image/sidecar buffers once parsed.
    const imageSizeBytes = imageBytes.byteLength;
    imageBytes = null;
    sidecarBytes = null;

    if (activeRequestId !== reqId) return;

    const prepared = JSON.parse(preparedJson) as PreparedVerificationJson;
    let crsLoadMs: number | null = null;
    let zkGeoMs: number | null = null;
    let zkPixelEditMs: number | null = null;
    let geoOk: boolean | undefined = undefined;
    let pixelEditOk: boolean | undefined = undefined;

    if (prepared.ready_for_zk && (prepared.geo_task || prepared.pixel_edit_task)) {
      post({
        type: 'PROGRESS',
        requestId: reqId,
        stage: 'Loading local proof verification keys...',
        percent: 62,
      });

      const { api, crsLoadMs: loadedMs } = await getLocalBbApi(req.crsBaseUrl);
      crsLoadMs = loadedMs;
      if (activeRequestId !== reqId) return;

      if (prepared.geo_task) {
        post({
          type: 'PROGRESS',
          requestId: reqId,
          stage: 'Verifying private location proof...',
          percent: 76,
        });
        const geoRes = await verifyUltraHonkTask(
          api,
          prepared.geo_task,
          wasm.pinned_geo_vk_sha256(),
        );
        geoOk = geoRes.valid;
        zkGeoMs = geoRes.durationMs;
        if (activeRequestId !== reqId) return;
      }

      if (prepared.pixel_edit_task) {
        post({
          type: 'PROGRESS',
          requestId: reqId,
          stage: 'Verifying edit integrity proof...',
          percent: 88,
        });
        const editRes = await verifyUltraHonkTask(
          api,
          prepared.pixel_edit_task,
          wasm.pinned_pixel_edit_vk_sha256(),
        );
        pixelEditOk = editRes.valid;
        zkPixelEditMs = editRes.durationMs;
        if (activeRequestId !== reqId) return;
      }
    }

    post({
      type: 'PROGRESS',
      requestId: reqId,
      stage: 'Finalizing authenticity report...',
      percent: 96,
    });

    const finalJson = wasm.finalize_verification(preparedJson, geoOk, pixelEditOk);
    const report = JSON.parse(finalJson) as VerificationReport;
    const totalMs = performance.now() - totalStart;

    const payload: VerificationResultPayload = {
      report,
      mode: prepared.mode,
      imageSha256: prepared.image_sha256,
      imageSizeBytes,
      fileName: req.fileName,
      sidecarFileName: req.sidecarFileName,
      deviceCapturedAtUtc: prepared.device_captured_at_utc,
      tsaTimestampUtc: prepared.tsa_timestamp_utc,
      geoTimeWindow: prepared.geo_time_window
        ? {
            tMin: prepared.geo_time_window.t_min,
            tMax: prepared.geo_time_window.t_max,
          }
        : null,
      editSummary: prepared.edit_summary
        ? {
            isCropped: prepared.edit_summary.is_cropped,
            blurredTileCount: prepared.edit_summary.blurred_tile_count,
            cropBox: prepared.edit_summary.crop_box,
            editRoot: prepared.edit_summary.edit_root,
          }
        : null,
      geoVkPinnedMatch: prepared.geo_vk_pinned_match,
      pixelEditVkPinnedMatch: prepared.pixel_edit_vk_pinned_match,
      computedEditRoot: prepared.computed_edit_root,
      timings: {
        totalMs,
        wasmParseMs,
        zkGeoMs,
        zkPixelEditMs,
        crsLoadMs,
      },
    };

    post({ type: 'RESULT', requestId: reqId, payload });
  } catch (err) {
    imageBytes = null;
    sidecarBytes = null;
    if (activeRequestId !== reqId) return;
    post({
      type: 'ERROR',
      requestId: reqId,
      message: err instanceof Error ? err.message : 'Local verification failed closed.',
    });
  }
};
