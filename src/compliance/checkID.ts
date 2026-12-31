/**
 * Bring a Trivy check ID into one format, so that IDs written by different
 * Trivy versions can be compared: AVD-KSV-0014, KSV-0014 and KSV014 all
 * become KSV-14. Other IDs, such as those of custom checks, are kept as is.
 */
export function normalizeCheckID(id: string): string {
  const match = /^(?:AVD-)?([A-Z]+)-?(\d+)$/.exec(id);
  return match ? `${match[1]}-${parseInt(match[2], 10)}` : id;
}
