import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Loader2, Shield, XCircle } from 'lucide-react';
import { Dropzone } from './components/Dropzone';
import { ForensicDrawer } from './components/ForensicDrawer';
import { VerdictCard } from './components/VerdictCard';
import { VerificationResultPayload, WorkerResponse } from './types';

const DEFAULT_ROOT_URL = '/trust/test_root_ca.pem';
const DEFAULT_CRL_JSON = JSON.stringify({ revoked_serials_hex: [] });

type AppPhase = 'idle' | 'verifying' | 'result' | 'error';

export const App: React.FC = () => {
  const [phase, setPhase] = useState<AppPhase>('idle');
  const [selectedPhoto, setSelectedPhoto] = useState<File | null>(null);
  const [selectedSidecar, setSelectedSidecar] = useState<File | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [progressStage, setProgressStage] = useState<string>('Preparing local verifier...');
  const [progressPercent, setProgressPercent] = useState<number>(0);
  const [result, setResult] = useState<VerificationResultPayload | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [inspectorOpen, setInspectorOpen] = useState<boolean>(false);

  const [trustAnchorPem, setTrustAnchorPem] = useState<string>('');
  const [trustRootLabel, setTrustRootLabel] = useState<string>('Loading local root certificate...');
  const [crlJson, setCrlJson] = useState<string>(DEFAULT_CRL_JSON);
  const [crlCount, setCrlCount] = useState<number>(0);

  const workerRef = useRef<Worker | null>(null);
  const requestIdRef = useRef<number>(0);

  const loadDefaultRoot = useCallback(async () => {
    try {
      const res = await fetch(DEFAULT_ROOT_URL, { cache: 'no-store' });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const pem = await res.text();
      setTrustAnchorPem(pem);
      setTrustRootLabel('Fixture test root active (offline)');
    } catch {
      setTrustAnchorPem('');
      setTrustRootLabel('No root certificate loaded');
    }
  }, []);

  useEffect(() => {
    void loadDefaultRoot();
  }, [loadDefaultRoot]);

  const disposeWorker = useCallback(() => {
    if (workerRef.current) {
      workerRef.current.terminate();
      workerRef.current = null;
    }
  }, []);

  const ensureWorker = useCallback((): Worker => {
    if (!workerRef.current) {
      workerRef.current = new Worker(new URL('./workers/verifier.worker.ts', import.meta.url), {
        type: 'module',
      });
    }
    return workerRef.current;
  }, []);

  useEffect(() => {
    return () => {
      disposeWorker();
    };
  }, [disposeWorker]);

  useEffect(() => {
    return () => {
      if (previewUrl) {
        URL.revokeObjectURL(previewUrl);
      }
    };
  }, [previewUrl]);

  const clearPreview = useCallback(() => {
    setPreviewUrl((prev) => {
      if (prev) URL.revokeObjectURL(prev);
      return null;
    });
  }, []);

  const handleReset = useCallback(() => {
    requestIdRef.current += 1;
    // Terminate active worker to release any in-memory ArrayBuffers/WASM state immediately.
    disposeWorker();
    clearPreview();
    setSelectedPhoto(null);
    setSelectedSidecar(null);
    setResult(null);
    setErrorMessage(null);
    setInspectorOpen(false);
    setProgressPercent(0);
    setProgressStage('Preparing local verifier...');
    setPhase('idle');
  }, [clearPreview, disposeWorker]);

  const handleCancel = useCallback(() => {
    if (workerRef.current) {
      workerRef.current.postMessage({ type: 'CANCEL', requestId: requestIdRef.current });
    }
    disposeWorker();
    setPhase('idle');
    setProgressPercent(0);
    setProgressStage('Cancelled. Buffers cleared.');
  }, [disposeWorker]);

  const handleVerify = useCallback(async () => {
    if (!selectedPhoto) return;

    const reqId = ++requestIdRef.current;
    setPhase('verifying');
    setErrorMessage(null);
    setResult(null);
    setInspectorOpen(false);
    setProgressStage('Reading file into local memory...');
    setProgressPercent(8);

    clearPreview();
    const objectUrl = URL.createObjectURL(selectedPhoto);
    setPreviewUrl(objectUrl);

    try {
      const imageBuffer = await selectedPhoto.arrayBuffer();
      const sidecarBuffer = selectedSidecar ? await selectedSidecar.arrayBuffer() : null;

      if (requestIdRef.current !== reqId) return;

      const worker = ensureWorker();
      worker.onmessage = (event: MessageEvent<WorkerResponse>) => {
        const msg = event.data;
        if (msg.requestId !== requestIdRef.current) return;

        if (msg.type === 'PROGRESS') {
          setProgressStage(msg.stage);
          setProgressPercent(msg.percent);
        } else if (msg.type === 'RESULT') {
          setResult(msg.payload);
          setPhase('result');
        } else if (msg.type === 'ERROR') {
          setErrorMessage(msg.message);
          setPhase('error');
        }
      };

      worker.onerror = (ev) => {
        if (requestIdRef.current !== reqId) return;
        setErrorMessage(ev.message || 'Local verifier encountered an unexpected error.');
        setPhase('error');
      };

      const transferables: Transferable[] = [imageBuffer];
      if (sidecarBuffer) transferables.push(sidecarBuffer);

      worker.postMessage(
        {
          type: 'VERIFY',
          requestId: reqId,
          fileName: selectedPhoto.name,
          imageBuffer,
          sidecarFileName: selectedSidecar?.name ?? null,
          sidecarBuffer,
          trustAnchorPem,
          crlJson,
          crsBaseUrl: `${window.location.origin}/crs`,
        },
        transferables,
      );
    } catch (err) {
      if (requestIdRef.current !== reqId) return;
      setErrorMessage(err instanceof Error ? err.message : 'Unable to read the selected file.');
      setPhase('error');
    }
  }, [clearPreview, crlJson, ensureWorker, selectedPhoto, selectedSidecar, trustAnchorPem]);

  return (
    <div className="optical-canvas min-h-screen flex flex-col">
      {/* Minimal Floating Liquid Glass Header */}
      <header className="sticky top-0 z-20 px-4 sm:px-6 pt-4 pb-2">
        <div className="max-w-4xl mx-auto flex items-center justify-between gap-3">
          <button
            type="button"
            onClick={handleReset}
            className="locus-glass-pill inline-flex items-center gap-2.5 px-3.5 py-2 rounded-full focus:outline-none focus:ring-2 focus:ring-verified"
          >
            <Shield className="h-4 w-4 text-verified" aria-hidden="true" />
            <span className="text-sm font-semibold tracking-tight text-text-primary">Locus</span>
          </button>

          <div className="locus-glass-pill inline-flex items-center gap-2 px-3.5 py-1.5 rounded-full text-xs text-text-secondary">
            <span className="h-2 w-2 rounded-full bg-verified" aria-hidden="true" />
            <span>Offline Local Mode</span>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="flex-1 flex flex-col items-center justify-center px-4 sm:px-6 py-8 sm:py-12 gap-5">
        {phase === 'idle' && (
          <Dropzone
            selectedPhoto={selectedPhoto}
            selectedSidecar={selectedSidecar}
            trustRootLabel={trustRootLabel}
            crlCount={crlCount}
            disabled={false}
            onSelectPhoto={setSelectedPhoto}
            onSelectSidecar={setSelectedSidecar}
            onVerify={() => void handleVerify()}
            onLoadTrustPem={(pem, label) => {
              setTrustAnchorPem(pem);
              setTrustRootLabel(`Custom root: ${label}`);
            }}
            onLoadCrlJson={(json, count) => {
              setCrlJson(json);
              setCrlCount(count);
            }}
            onResetTrust={() => {
              void loadDefaultRoot();
              setCrlJson(DEFAULT_CRL_JSON);
              setCrlCount(0);
            }}
          />
        )}

        {phase === 'verifying' && (
          <section
            aria-live="polite"
            className="w-full max-w-lg mx-auto locus-glass rounded-2xl p-8 text-center space-y-5"
          >
            <div className="mx-auto h-12 w-12 rounded-2xl bg-white/5 border border-white/15 flex items-center justify-center">
              <Loader2 className="h-6 w-6 text-verified animate-spin" aria-hidden="true" />
            </div>
            <div className="space-y-1.5">
              <h1 className="text-xl font-semibold text-text-primary">Checking photo locally</h1>
              <p className="text-sm text-text-secondary">{progressStage}</p>
            </div>
            <div className="w-full h-1.5 rounded-full bg-white/10 overflow-hidden">
              <div
                className="h-full bg-verified transition-all duration-300"
                style={{ width: `${Math.max(4, Math.min(100, progressPercent))}%` }}
              />
            </div>
            <button
              type="button"
              onClick={handleCancel}
              className="px-4 py-2 rounded-xl bg-white/10 border border-white/15 text-xs font-medium text-text-primary hover:bg-white/15 focus:outline-none focus:ring-2 focus:ring-verified"
            >
              Cancel & Clear Memory
            </button>
          </section>
        )}

        {phase === 'result' && result && (
          <>
            <VerdictCard
              result={result}
              previewUrl={previewUrl}
              inspectorOpen={inspectorOpen}
              onToggleInspector={() => setInspectorOpen((v) => !v)}
              onReset={handleReset}
            />
            {inspectorOpen && <ForensicDrawer result={result} />}
          </>
        )}

        {phase === 'error' && (
          <section
            role="alert"
            className="w-full max-w-lg mx-auto locus-solid-surface status-ring-failed rounded-2xl p-7 text-center space-y-4"
          >
            <div className="mx-auto h-12 w-12 rounded-2xl bg-failed/15 border border-failed/40 flex items-center justify-center text-failed">
              <XCircle className="h-6 w-6" aria-hidden="true" />
            </div>
            <div className="space-y-1.5">
              <h1 className="text-xl font-semibold text-text-primary">Unable to verify photo</h1>
              <p className="text-sm text-text-secondary leading-relaxed">
                {errorMessage || 'An unexpected local error occurred. Verification failed closed.'}
              </p>
            </div>
            <button
              type="button"
              onClick={handleReset}
              className="px-5 py-2.5 rounded-xl bg-white/10 border border-white/15 text-sm font-medium text-text-primary hover:bg-white/15 focus:outline-none focus:ring-2 focus:ring-verified"
            >
              Try Another Photo
            </button>
          </section>
        )}
      </main>

      <footer className="px-4 py-4 text-center text-xs text-text-secondary">
        Zero telemetry. Zero uploads. All checks execute inside your browser sandbox.
      </footer>
    </div>
  );
};
