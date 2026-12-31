import React from 'react';
import { CheckCircle2, Clock, KeyRound, Lock, XCircle } from 'lucide-react';
import { VerificationResultPayload } from '../types';
import { formatUtcTimestamp, truncateHex } from '../utils/format';

interface ForensicDrawerProps {
  result: VerificationResultPayload;
}

export const ForensicDrawer: React.FC<ForensicDrawerProps> = ({ result }) => {
  const {
    report,
    mode,
    imageSha256,
    deviceCapturedAtUtc,
    tsaTimestampUtc,
    geoTimeWindow,
    editSummary,
    geoVkPinnedMatch,
    pixelEditVkPinnedMatch,
    computedEditRoot,
    timings,
  } = result;

  return (
    <aside
      aria-label="Cryptographic Proof Inspector"
      data-testid="forensic-drawer"
      className="w-full max-w-3xl mx-auto locus-solid-surface rounded-2xl p-5 sm:p-6 space-y-6"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 pb-4 border-b border-white/10">
        <div>
          <h2 className="text-base font-semibold text-text-primary">
            Cryptographic Proof Inspector
          </h2>
          <p className="text-xs text-text-secondary mt-0.5">
            C2PA v2 manifest evaluation, certificate chain status, and Noir UltraHonk proof checks.
          </p>
        </div>
        <span className="font-mono-forensic text-xs px-2.5 py-1 rounded-md bg-canvas border border-white/10 text-text-secondary">
          mode: {mode}
        </span>
      </div>

      {/* Verification Gate Tree */}
      <section className="space-y-2.5">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-text-secondary flex items-center gap-2">
          <Lock className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Fail-Closed Verification Checks</span>
        </h3>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
          <CheckPill label="C2PA v2 Signature & Trust" ok={report.c2pa_trusted} />
          <CheckPill label="CRL Revocation Check" ok={!report.cert_revoked} />
          <CheckPill label="Soft-Redaction Complete" ok={report.redaction_verified} />
          <CheckPill
            label="RFC 3161 TSA Timestamp"
            ok={report.tsa_status === 'VERIFIED'}
            neutral={report.tsa_status === 'PENDING_OFFLINE' ? 'PENDING' : undefined}
          />
          {report.geo_proof_valid !== null && (
            <CheckPill label="Noir geo_radius UltraHonk" ok={report.geo_proof_valid} />
          )}
          {geoVkPinnedMatch !== null && (
            <CheckPill label="geo_radius Pinned VK Match" ok={geoVkPinnedMatch} />
          )}
          {report.pixel_edit_proof_valid !== null && (
            <CheckPill label="Noir pixel_edit UltraHonk" ok={report.pixel_edit_proof_valid} />
          )}
          {pixelEditVkPinnedMatch !== null && (
            <CheckPill label="pixel_edit Pinned VK Match" ok={pixelEditVkPinnedMatch} />
          )}
        </div>
      </section>

      {/* Commitments & Hashes */}
      <section className="space-y-2.5">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-text-secondary flex items-center gap-2">
          <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Parent Claim Commitments & Digests</span>
        </h3>
        <dl className="space-y-2 text-xs bg-canvas rounded-xl p-4 border border-white/10">
          <MonoRow label="Asset SHA-256" value={imageSha256} />
          <MonoRow
            label="Cert Serial (Hex)"
            value={report.cert_serial_hex ?? 'unavailable'}
          />
          <MonoRow
            label="Parent Claim H_a"
            value={report.parent_location_hash_hex ?? 'unavailable'}
          />
          <MonoRow
            label="Parent Merkle M_orig"
            value={report.parent_tile_merkle_root ?? 'unavailable'}
          />
          {editSummary && (
            <>
              <MonoRow label="Assertion M_edit" value={editSummary.editRoot} />
              <MonoRow
                label="Recomputed M_edit"
                value={computedEditRoot ?? 'not computed'}
              />
              <MonoRow
                label="Crop Box [x1,y1,x2,y2]"
                value={`[${editSummary.cropBox.join(', ')}] | blurred tiles: ${editSummary.blurredTileCount}`}
              />
            </>
          )}
          {geoTimeWindow && (
            <MonoRow
              label="ZK Time Window [t_min, t_max]"
              value={`${geoTimeWindow.tMin} .. ${geoTimeWindow.tMax} (${formatUtcTimestamp(geoTimeWindow.tMin)} to ${formatUtcTimestamp(geoTimeWindow.tMax)})`}
            />
          )}
          {deviceCapturedAtUtc !== null && (
            <MonoRow
              label="Device Capture UTC"
              value={`${deviceCapturedAtUtc} (${formatUtcTimestamp(deviceCapturedAtUtc)})`}
            />
          )}
          {tsaTimestampUtc !== null && (
            <MonoRow
              label="TSA Timestamp UTC"
              value={`${tsaTimestampUtc} (${formatUtcTimestamp(tsaTimestampUtc)})`}
            />
          )}
          <MonoRow label="Privacy Mode" value={report.privacy_mode} />
          <MonoRow label="TSA Status" value={report.tsa_status} />
        </dl>
      </section>

      {/* Timing Metrics */}
      <section className="space-y-2.5">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-text-secondary flex items-center gap-2">
          <Clock className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Local Verification Timings</span>
        </h3>
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 text-xs">
          <MetricTile label="Total" value={`${timings.totalMs.toFixed(1)} ms`} />
          <MetricTile label="WASM Parse" value={`${timings.wasmParseMs.toFixed(1)} ms`} />
          <MetricTile
            label="CRS Load"
            value={timings.crsLoadMs !== null ? `${timings.crsLoadMs.toFixed(1)} ms` : 'cached'}
          />
          <MetricTile
            label="ZK Geo"
            value={timings.zkGeoMs !== null ? `${timings.zkGeoMs.toFixed(1)} ms` : 'n/a'}
          />
          <MetricTile
            label="ZK Edit"
            value={timings.zkPixelEditMs !== null ? `${timings.zkPixelEditMs.toFixed(1)} ms` : 'n/a'}
          />
        </div>
      </section>

      {/* Raw Failure Reasons */}
      {report.failures.length > 0 && (
        <section className="space-y-2">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-failed">
            Diagnostic Failures
          </h3>
          <ul className="space-y-1.5 bg-canvas rounded-xl p-4 border border-failed/40 font-mono-forensic text-xs text-failed">
            {report.failures.map((f, idx) => (
              <li key={idx} className="break-all">
                [{idx + 1}] {f}
              </li>
            ))}
          </ul>
        </section>
      )}
    </aside>
  );
};

interface CheckPillProps {
  label: string;
  ok: boolean;
  neutral?: string;
}

const CheckPill: React.FC<CheckPillProps> = ({ label, ok, neutral }) => (
  <div className="flex items-center justify-between gap-2 px-3 py-2 rounded-lg bg-canvas border border-white/10 text-xs">
    <span className="text-text-primary">{label}</span>
    {neutral ? (
      <span className="font-mono-forensic text-caution font-semibold">{neutral}</span>
    ) : ok ? (
      <span className="inline-flex items-center gap-1 font-mono-forensic text-verified font-semibold">
        <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
        PASS
      </span>
    ) : (
      <span className="inline-flex items-center gap-1 font-mono-forensic text-failed font-semibold">
        <XCircle className="h-3.5 w-3.5" aria-hidden="true" />
        FAIL
      </span>
    )}
  </div>
);

interface MonoRowProps {
  label: string;
  value: string;
}

const MonoRow: React.FC<MonoRowProps> = ({ label, value }) => (
  <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-1 py-1 border-b border-white/5 last:border-b-0">
    <dt className="text-text-secondary shrink-0">{label}</dt>
    <dd className="font-mono-forensic text-text-primary break-all sm:text-right" title={value}>
      {value.length > 68 ? truncateHex(value, 24, 16) : value}
    </dd>
  </div>
);

interface MetricTileProps {
  label: string;
  value: string;
}

const MetricTile: React.FC<MetricTileProps> = ({ label, value }) => (
  <div className="p-2.5 rounded-lg bg-canvas border border-white/10">
    <div className="text-text-secondary">{label}</div>
    <div className="font-mono-forensic text-text-primary font-semibold mt-0.5">{value}</div>
  </div>
);
