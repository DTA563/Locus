import React, { useRef, useState } from 'react';
import { FileCheck2, ImagePlus, ShieldCheck, SlidersHorizontal, X } from 'lucide-react';
import { formatBytes } from '../utils/format';

interface DropzoneProps {
  selectedPhoto: File | null;
  selectedSidecar: File | null;
  trustRootLabel: string;
  crlCount: number;
  disabled: boolean;
  onSelectPhoto: (file: File | null) => void;
  onSelectSidecar: (file: File | null) => void;
  onVerify: () => void;
  onLoadTrustPem: (pem: string, label: string) => void;
  onLoadCrlJson: (json: string, count: number) => void;
  onResetTrust: () => void;
}

export const Dropzone: React.FC<DropzoneProps> = ({
  selectedPhoto,
  selectedSidecar,
  trustRootLabel,
  crlCount,
  disabled,
  onSelectPhoto,
  onSelectSidecar,
  onVerify,
  onLoadTrustPem,
  onLoadCrlJson,
  onResetTrust,
}) => {
  const [dragging, setDragging] = useState(false);
  const [showOptions, setShowOptions] = useState(false);
  const [trustError, setTrustError] = useState<string | null>(null);
  const photoInputRef = useRef<HTMLInputElement>(null);
  const sidecarInputRef = useRef<HTMLInputElement>(null);
  const rootInputRef = useRef<HTMLInputElement>(null);
  const crlInputRef = useRef<HTMLInputElement>(null);

  const assignFiles = (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return;
    let photo: File | null = null;
    let sidecar: File | null = null;
    for (const file of Array.from(fileList)) {
      const lower = file.name.toLowerCase();
      if (lower.endsWith('.locus.proof') || lower.endsWith('.proof') || lower.endsWith('.json')) {
        sidecar = file;
      } else {
        photo = file;
      }
    }
    if (photo) onSelectPhoto(photo);
    if (sidecar) onSelectSidecar(sidecar);
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragging(false);
    if (disabled) return;
    assignFiles(e.dataTransfer.files);
  };

  const handleRootFile = async (file: File | null) => {
    if (!file) return;
    setTrustError(null);
    const text = await file.text();
    if (!text.includes('BEGIN CERTIFICATE')) {
      setTrustError('Selected file does not look like a PEM certificate.');
      return;
    }
    onLoadTrustPem(text, file.name);
  };

  const handleCrlFile = async (file: File | null) => {
    if (!file) return;
    setTrustError(null);
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as { revoked_serials_hex?: unknown };
      if (!Array.isArray(parsed.revoked_serials_hex)) {
        setTrustError('Revocation file must contain a revoked_serials_hex array.');
        return;
      }
      onLoadCrlJson(text, parsed.revoked_serials_hex.length);
    } catch {
      setTrustError('Revocation list file is not valid JSON.');
    }
  };

  return (
    <div className="w-full max-w-2xl mx-auto">
      <div
        role="region"
        aria-label="Photo verification dropzone"
        onDragOver={(e) => {
          e.preventDefault();
          if (!disabled) setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={handleDrop}
        className={`locus-glass rounded-2xl p-8 sm:p-10 transition-colors duration-200 ${
          dragging ? 'border-verified bg-surface-solid/80' : ''
        }`}
      >
        <div className="flex flex-col items-center text-center gap-4">
          <div className="h-14 w-14 rounded-2xl bg-white/5 border border-white/15 flex items-center justify-center text-verified">
            <ImagePlus className="h-7 w-7" aria-hidden="true" />
          </div>

          <div className="space-y-2">
            <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-text-primary">
              Drop a photo to verify its origin.
            </h1>
            <p className="text-sm sm:text-base text-text-secondary max-w-lg mx-auto leading-relaxed">
              Runs 100% locally in your browser. Nothing is uploaded, stored, or shared with any
              server.
            </p>
          </div>

          <div className="flex flex-wrap items-center justify-center gap-3 pt-2">
            <button
              type="button"
              disabled={disabled}
              onClick={() => photoInputRef.current?.click()}
              className="px-5 py-2.5 rounded-xl bg-text-primary text-canvas font-medium text-sm hover:bg-white transition-colors focus:outline-none focus:ring-2 focus:ring-verified disabled:opacity-50"
            >
              Choose Photo
            </button>
            <button
              type="button"
              disabled={disabled}
              onClick={() => sidecarInputRef.current?.click()}
              className="px-4 py-2.5 rounded-xl bg-white/10 border border-white/15 text-text-primary font-medium text-sm hover:bg-white/15 transition-colors focus:outline-none focus:ring-2 focus:ring-verified disabled:opacity-50"
            >
              Add Backup Proof
            </button>
          </div>

          <p className="text-xs text-text-secondary">
            Supports JPEG or PNG photos, plus optional detached <span className="font-mono-forensic">.locus.proof</span> backup files.
          </p>

          <input
            ref={photoInputRef}
            type="file"
            accept="image/jpeg,image/png,.jpg,.jpeg,.png"
            className="hidden"
            onChange={(e) => {
              assignFiles(e.target.files);
              e.target.value = '';
            }}
          />
          <input
            ref={sidecarInputRef}
            type="file"
            accept=".proof,.json,.locus.proof"
            className="hidden"
            onChange={(e) => {
              assignFiles(e.target.files);
              e.target.value = '';
            }}
          />
        </div>

        {(selectedPhoto || selectedSidecar) && (
          <div className="mt-6 pt-5 border-t border-white/10 space-y-3">
            {selectedPhoto && (
              <div className="flex items-center justify-between gap-3 px-4 py-2.5 rounded-xl bg-black/30 border border-white/10">
                <div className="flex items-center gap-3 min-w-0">
                  <ImagePlus className="h-4 w-4 text-verified shrink-0" aria-hidden="true" />
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-text-primary truncate">
                      {selectedPhoto.name}
                    </p>
                    <p className="text-xs text-text-secondary">
                      {formatBytes(selectedPhoto.size)}
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  aria-label="Remove selected photo"
                  onClick={() => onSelectPhoto(null)}
                  className="p-1.5 rounded-lg text-text-secondary hover:text-text-primary hover:bg-white/10 focus:outline-none focus:ring-2 focus:ring-verified"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            )}

            {selectedSidecar && (
              <div className="flex items-center justify-between gap-3 px-4 py-2.5 rounded-xl bg-black/30 border border-white/10">
                <div className="flex items-center gap-3 min-w-0">
                  <FileCheck2 className="h-4 w-4 text-caution shrink-0" aria-hidden="true" />
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-text-primary truncate">
                      {selectedSidecar.name}
                    </p>
                    <p className="text-xs text-text-secondary">
                      Backup proof file ({formatBytes(selectedSidecar.size)})
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  aria-label="Remove backup proof file"
                  onClick={() => onSelectSidecar(null)}
                  className="p-1.5 rounded-lg text-text-secondary hover:text-text-primary hover:bg-white/10 focus:outline-none focus:ring-2 focus:ring-verified"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            )}

            {selectedPhoto && (
              <button
                type="button"
                disabled={disabled}
                onClick={onVerify}
                className="w-full py-3 rounded-xl bg-verified text-canvas font-semibold text-sm hover:brightness-110 transition focus:outline-none focus:ring-2 focus:ring-white disabled:opacity-50"
              >
                Verify Authenticity Locally
              </button>
            )}
          </div>
        )}
      </div>

      <div className="mt-4 flex flex-wrap items-center justify-between gap-2 px-1">
        <div className="flex items-center gap-2 text-xs text-text-secondary">
          <ShieldCheck className="h-3.5 w-3.5 text-verified" aria-hidden="true" />
          <span>
            {trustRootLabel}
            {crlCount > 0 ? ` | ${crlCount} revoked serial${crlCount === 1 ? '' : 's'}` : ''}
          </span>
        </div>
        <button
          type="button"
          onClick={() => setShowOptions((v) => !v)}
          className="inline-flex items-center gap-1.5 text-xs text-text-secondary hover:text-text-primary transition-colors focus:outline-none focus:ring-2 focus:ring-verified rounded px-2 py-1"
        >
          <SlidersHorizontal className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Trust Sources</span>
        </button>
      </div>

      {showOptions && (
        <div className="mt-3 locus-solid-surface rounded-xl p-4 space-y-3 text-sm">
          <div className="flex items-center justify-between">
            <h2 className="font-medium text-text-primary">Local Trust Sources</h2>
            <button
              type="button"
              onClick={onResetTrust}
              className="text-xs text-text-secondary hover:text-text-primary underline focus:outline-none focus:ring-2 focus:ring-verified rounded px-1"
            >
              Reset to Default
            </button>
          </div>
          <p className="text-xs text-text-secondary leading-relaxed">
            Checks run entirely offline against the loaded root authority certificate and optional
            revocation list snapshot.
          </p>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => rootInputRef.current?.click()}
              className="px-3 py-1.5 rounded-lg bg-white/10 border border-white/15 text-xs text-text-primary hover:bg-white/15 focus:outline-none focus:ring-2 focus:ring-verified"
            >
              Load Root Certificate (.pem)
            </button>
            <button
              type="button"
              onClick={() => crlInputRef.current?.click()}
              className="px-3 py-1.5 rounded-lg bg-white/10 border border-white/15 text-xs text-text-primary hover:bg-white/15 focus:outline-none focus:ring-2 focus:ring-verified"
            >
              Load Revocation List (.json)
            </button>
          </div>
          {trustError && <p className="text-xs text-failed">{trustError}</p>}
          <input
            ref={rootInputRef}
            type="file"
            accept=".pem,.crt,.cer"
            className="hidden"
            onChange={(e) => {
              void handleRootFile(e.target.files?.[0] ?? null);
              e.target.value = '';
            }}
          />
          <input
            ref={crlInputRef}
            type="file"
            accept=".json"
            className="hidden"
            onChange={(e) => {
              void handleCrlFile(e.target.files?.[0] ?? null);
              e.target.value = '';
            }}
          />
        </div>
      )}
    </div>
  );
};
