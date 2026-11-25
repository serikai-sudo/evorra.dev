const COUNT = new Intl.NumberFormat("en-US");

/** 14392 → "14,392"; locale fixed so the output never depends on the host. */
export function formatCount(value: number | bigint): string {
  return COUNT.format(value);
}
