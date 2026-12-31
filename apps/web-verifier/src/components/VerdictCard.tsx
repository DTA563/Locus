import React from 'react';
import {
  AlertTriangle,
  Camera,
  CheckCircle2,
  Clock,
  Crop,
  MapPin,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { VerificationResultPayload } from '../types';
import {
  formatBytes,
  formatRadiusMeters,
  formatUtcTimestamp,
  humanizePrimaryFailure,
} from '../utils/format';

interface VerdictCardProps {
  result: VerificationResultPayload;
  previewUrl: string | null;
  inspectorOpen: boolean;
  onToggleInspector: () => void;
  onReset: () => void;
}

export const VerdictCard: React.FC<VerdictCardProps> = ({
  result,
  previewUrl,
  inspectorOpen,
  onToggleInspector,
  onReset,
}) => {
  const { report, mode, deviceCapturedAtUtc, tsaTimestampUtc, geoTimeWindow, editSummary } = result;

  const isVerified = report.verdict === 'VERIFIED';
  const isCaution = report.verdict === 'CAUTION';

  const headline = isVerified
    ? 'Authentic Capture'
    : isCaution
      ? mode === 'sidecar'
        ? 'Backup Proof Matched'
        : 'Verified (Offline Timestamp)'
      : 'Tampered or Unverified';

  const subheadline = isVerified
    ? 'This photo matches its camera seal and privacy checks.'
    : isCaution
      ? mode === 'sidecar'
        ? 'Matched using the detached backup proof file. The embedded camera record was stripped before arrival.'
        : 'Camera signature and privacy checks passed, but a trusted network timestamp is still pending.'
      : humanizePrimaryFailure(report.failures, report.cert_revoked);

  const badgeClasses = isVerified
    ? 'text-verified border-verified/50 bg-verified/15'
    : isCaution
      ? 'text-caution border-caution/50 bg-caution/15'
      : 'text-failed border-failed/50 bg-failed/15';

  const ringClass = isVerified
    ? 'status-ring-verified'
    : isCaution
      ? 'status-ring-caution'
      : 'status-ring-failed';

  const StatusIcon = isVerified ? CheckCircle2 : isCaution ? AlertTriangle : ShieldAlert;

  // Plain-English facts (strictly zero crypto jargon on primary surface)
  const cameraFact = report.cert_revoked
    ? 'Camera signing key was revoked'
    : report.c2pa_trusted
      ? 'Hardware-attested mobile camera'
      : mode === 'sidecar'
        ? 'Verified from backup proof only (embedded record missing)'
        : 'Unverified or missing camera signature';

  let locationFact = 'Location hidden';
  if (report.privacy_mode === 'EXACT') {
    locationFact = 'Exact location attached to camera record';
  } else if (report.privacy_mode === 'RADIUS') {
    const place = report.landmark_name ? ` of ${report.landmark_name}` : '';
    const radius = report.radius_m ? formatRadiusMeters(report.radius_m) : 'the stated area';
    if (report.geo_proof_valid === true && report.redaction_verified) {
      locationFact = `Proven within ${radius}${place} (exact GPS hidden)`;
    } else if (!report.redaction_verified) {
      locationFact = 'Private location data was not cleanly removed';
    } else {
      locationFact = `Location privacy check failed for area${place}`;
    }
  }

  let editsFact = 'Original unedited pixels';
  if (editSummary) {
    const blurLabel =
      editSummary.blurredTileCount > 0
        ? `${editSummary.blurredTileCount} region${editSummary.blurredTileCount === 1 ? '' : 's'} blurred`
        : null;
    const parts: string[] = [];
    if (editSummary.isCropped) parts.push('Cropped');
    if (blurLabel) parts.push(blurLabel);
    const desc = parts.length > 0 ? parts.join(' & ') : 'Edited';
    editsFact =
      report.pixel_edit_proof_valid === true
        ? `${desc} (linked to original photo)`
        : `${desc} (integrity check failed)`;
  }

  const showDualTimestamps =
    deviceCapturedAtUtc !== null &&
    tsaTimestampUtc !== null &&
    deviceCapturedAtUtc !== tsaTimestampUtc;

  return (
    <section
      aria-label="Verification verdict"
      className={`w-full max-w-3xl mx-auto rounded-2xl overflow-hidden border bg-surface-solid ${ringClass}`}
    >
      {/* Photo Preview Header with Adaptive Dark Scrim */}
      <div className="relative h-56 sm:h-64 w-full overflow-hidden bg-black">
        {previewUrl ? (
          <img
            src={previewUrl}
            alt={`Preview of ${result.fileName}`}
            className="w-full h-full object-contain bg-[#05070A]"
          />
        ) : (
          <div className="w-full h-full flex items-center justify-center text-text-secondary text-sm">
            No preview available
          </div>
        )}

        <div className="locus-scrim absolute inset-0 pointer-events-none" />

        {/* Top floating pill */}
        <div className="absolute top-4 left-4 right-4 flex items-center justify-between gap-2">
          <div
            className={`locus-glass-pill inline-flex items-center gap-2 px-3 py-1.5 rounded-full text-xs font-semibold ${badgeClasses}`}
          >
            <StatusIcon className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{report.verdict}</span>
          </div>
          <div className="locus-glass-pill px-3 py-1.5 rounded-full text-xs text-text-primary max-w-[60%] truncate">
            {result.fileName} ({formatBytes(result.imageSizeBytes)})
          </div>
        </div>

        {/* Bottom headline over adaptive scrim */}
        <div className="absolute bottom-4 left-5 right-5">
          <h1
            data-testid="verdict-headline"
            className="text-2xl sm:text-3xl font-semibold tracking-tight text-text-primary"
          >
            {headline}
          </h1>
          <p className="mt-1 text-sm text-text-primary/90 leading-snug max-w-2xl">
            {subheadline}
          </p>
        </div>
      </div>

      {/* Plain-English Facts on Solid High-Contrast Surface */}
      <div className="p-5 sm:p-6 space-y-5 bg-surface-solid">
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
          <FactRow
            icon={<Camera className="h-4 w-4 text-text-secondary" aria-hidden="true" />}
            label="Camera"
            value={cameraFact}
          />
          <FactRow
            icon={<MapPin className="h-4 w-4 text-text-secondary" aria-hidden="true" />}
            label="Location"
            value={locationFact}
          />
          <FactRow
            icon={<Crop className="h-4 w-4 text-text-secondary" aria-hidden="true" />}
            label="Edits"
            value={editsFact}
          />
          <FactRow
            icon={<Clock className="h-4 w-4 text-text-secondary" aria-hidden="true" />}
            label="Time"
            value={
              showDualTimestamps ? (
                <span className="block space-y-1">
                  <span className="block">
                    Device capture: {formatUtcTimestamp(deviceCapturedAtUtc)}
                  </span>
                  <span className="block text-text-secondary text-xs">
                    Trusted timestamp: {formatUtcTimestamp(tsaTimestampUtc)}
                  </span>
                </span>
              ) : tsaTimestampUtc !== null ? (
                `${formatUtcTimestamp(tsaTimestampUtc)} (Trusted timestamp)`
              ) : deviceCapturedAtUtc !== null ? (
                `${formatUtcTimestamp(deviceCapturedAtUtc)} (Device clock, pending trusted timestamp)`
              ) : geoTimeWindow ? (
                `Between ${formatUtcTimestamp(geoTimeWindow.tMin)} and ${formatUtcTimestamp(geoTimeWindow.tMax)}`
              ) : (
                'Timestamp unavailable'
              )
            }
          />
        </div>

        {/* Summary Action Bar */}
        <div className="flex flex-wrap items-center justify-between gap-3 pt-4 border-t border-white/10">
          <div className="flex items-center gap-2 text-xs text-text-secondary">
            <ShieldCheck className="h-3.5 w-3.5 text-verified" aria-hidden="true" />
            <span>Checked locally in {result.timings.totalMs.toFixed(0)} ms</span>
          </div>
          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              onClick={onToggleInspector}
              aria-expanded={inspectorOpen}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-white/10 border border-white/15 text-sm font-medium text-text-primary hover:bg-white/15 transition focus:outline-none focus:ring-2 focus:ring-verified"
            >
              <Terminal className="h-4 w-4" aria-hidden="true" />
              <span>{inspectorOpen ? 'Hide Proof Details' : 'Inspect Cryptographic Proof'}</span>
            </button>
            <button
              type="button"
              onClick={onReset}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-transparent border border-white/15 text-sm font-medium text-text-secondary hover:text-text-primary hover:bg-white/5 transition focus:outline-none focus:ring-2 focus:ring-verified"
            >
              <RotateCcw className="h-4 w-4" aria-hidden="true" />
              <span>Verify Another</span>
            </button>
          </div>
        </div>
      </div>
    </section>
  );
};

interface FactRowProps {
  icon: React.ReactNode;
  label: string;
  value: React.ReactNode;
}

const FactRow: React.FC<FactRowProps> = ({ icon, label, value }) => (
  <div className="flex items-start gap-3 p-3.5 rounded-xl bg-canvas border border-white/10">
    <div className="mt-0.5 shrink-0">{icon}</div>
    <div className="min-w-0">
      <p className="text-xs font-medium text-text-secondary uppercase tracking-wider">{label}</p>
      <div className="mt-0.5 text-sm text-text-primary leading-snug">{value}</div>
    </div>
  </div>
);
