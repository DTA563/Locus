export function formatUtcTimestamp(unixSeconds: number): string {
  const date = new Date(unixSeconds * 1000);
  if (Number.isNaN(date.getTime())) {
    return 'Unknown time';
  }
  return new Intl.DateTimeFormat(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    timeZoneName: 'short',
  }).format(date);
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatRadiusMeters(meters: number): string {
  if (meters >= 1000) {
    const km = meters / 1000;
    return `${Number.isInteger(km) ? km : km.toFixed(1)} km`;
  }
  return `${meters} m`;
}

export function truncateHex(value: string, lead = 12, tail = 8): string {
  if (value.length <= lead + tail + 3) return value;
  return `${value.slice(0, lead)}...${value.slice(-tail)}`;
}

/**
 * Maps technical verification failures to plain-English messages for the
 * primary Instant Verdict Card (zero crypto jargon on primary surface).
 */
export function humanizePrimaryFailure(failures: string[], certRevoked: boolean): string {
  if (certRevoked) {
    return 'The camera signing certificate used for this photo has been revoked.';
  }
  const joined = failures.join(' ').toLowerCase();
  if (joined.includes('pixel') || joined.includes('tile') || joined.includes('tamper')) {
    return 'Photo pixels were altered after the privacy seal was created.';
  }
  if (joined.includes('raw_location') || joined.includes('unredacted') || joined.includes('leak')) {
    return 'Private location data was not cleanly stripped when this photo was prepared.';
  }
  if (joined.includes('hash mismatch') || joined.includes('replay')) {
    return 'The attached privacy proof belongs to a different photo.';
  }
  if (joined.includes('verification key') || joined.includes('vk')) {
    return 'The attached proof uses an unrecognized verification key.';
  }
  if (joined.includes('sidecar') && joined.includes('sha-256')) {
    return 'This photo does not match the attached backup proof file.';
  }
  if (joined.includes('geo_radius') || joined.includes('ultrahonk') || joined.includes('proof')) {
    return 'The attached privacy proof failed verification.';
  }
  if (joined.includes('manifest') || joined.includes('trust') || joined.includes('signature')) {
    return 'No trusted camera record was found in this file.';
  }
  return 'One or more authenticity checks did not pass.';
}
