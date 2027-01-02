export function applyDiscount(priceCents, percent) {
  const clamped = Math.max(0, Math.min(100, percent));
  return Math.round(priceCents - (priceCents * clamped) / 100);
}
